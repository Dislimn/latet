//! Zero-Leak Native Rust Privacy Cash Client implementing `PrivacyRail`.
//!
//! Combines:
//! - Sequential public commitment & nullifier sync into `PublicSyncCache` (`sync.rs`)
//! - 100% local Rust Poseidon Merkle tree (height 26) & local Merkle proof generation (`merkle.rs`)
//! - Pure Stage-1 Formal-Verification cores (`gross_up.rs` + `utxo_select.rs`)
//! - Local multi-threaded Rust Groth16 proving (`zk-prover-client`, secrets never leave RAM)
//! - Full 9-asset Solana allowlist (Devnet & Mainnet) & permissionless custom relayer support

use crate::assets::{
    cache_rail_id, resolve_asset_by_symbol, PrivacyCashAssetSpec, PRIVACY_CASH_ASSETS,
};
use crate::encryption::{encrypt_utxo_v2, encrypt_utxo_v3_asymmetric};
use crate::gross_up::{
    compute_gross_up, validate_onchain_fee, FeeBasis, GrossUpError, GrossUpQuote,
    WithdrawalFeeSchedule, BPS_DENOMINATOR,
};
use crate::protocol::GlobalConfigState;
use crate::merkle::{LocalMerkleProof, LocalPoseidonMerkleTree};
use crate::protocol::{
    assemble_signed_v0_tx, build_compute_unit_limit_ix, build_sol_transact_instruction,
    build_spl_transact_instruction, build_transact_witness_json, calculate_complete_ext_data_hash,
    check_public_amount, compile_and_sign_v0_tx, compile_and_sign_v1_tx, compile_v0_message,
    derive_associated_token_address, derive_global_config_pda, derive_nullifier_pdas,
    derive_sol_tree_pda, derive_spl_tree_pda, derive_tree_token_pda, serialize_transact_ix_data,
    ExtDataMinified, OnChainProof, SolanaInstruction, TxV1Config, MAX_LEGACY_OR_V0_TX_BYTES,
};
use crate::relayer::{
    RelayerEndpointConfig, RelayerSignedDepositRequest, RelayerSolWithdrawRequest,
    RelayerSplWithdrawRequest, RelayerTransport,
};
use crate::sync::{
    apply_public_sync_chunk, apply_public_sync_snapshot, bootstrap_frontier_snapshot_sync,
    fetch_onchain_global_config, finalize_public_sync_root_verification, hydrate_local_merkle_tree,
    scan_local_unspent_utxos, AssetSyncReport, PublicChainFeed, SyncProgressUpdate,
    SyncStartPolicy, DEFAULT_SYNC_TX_CHUNK_SIZE, FRONTIER_ANCHOR_SIGNATURE_WINDOW,
    MAX_SYNC_PASS_SIGNATURES,
};
use crate::utxo::{
    parse_canonical_bn254_fr_be_hex, parse_x25519_pubkey_hex, PrivacyCashKeyBundle,
    ShieldedRecipientAddress, ShieldedUtxo,
};
use crate::utxo_select::{
    plan_deposit_with_consolidation, plan_merge_round, plan_shielded_transfer, plan_withdrawal,
    JoinSplitPlan, MergeOrder, MergeStrategy, SelectedInput, ShieldedNoteRef, WithdrawalSelection,
};
use crate::{
    privacy_cash_program_id, privacy_cash_supported_assets, AnonymityMetrics, PrivacyRail,
    RailError, RailTxReceipt, ShieldRequest, ShieldedTransferRequest, SupportedAsset,
    UnshieldRequest, PRIVACY_CASH_MERKLE_HEIGHT,
};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use zk_prover_client::LocalGroth16Prover;
use zk_wallet_core::{
    policy::check_ledger_tx_version, NetworkKind, PublicSyncCache, ShieldedVaultKeys,
    SolanaPubkey, SolanaSignature, TxWireVersion, WalletSigner,
};

/// Minimum rent-exempt balance for a 0-byte Solana system account (`0.00089088 SOL`).
pub const SOL_SYSTEM_ACCOUNT_RENT_EXEMPT_LAMPORTS: u64 = 890_880;

/// Fee-deducted maximum withdrawal quote respecting Privacy Cash's 2-in/2-out UTXO input cap,
/// live relayer `/config`, on-chain `GlobalConfig` fee guardrails, and clean round denominations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxWithdrawalQuote {
    pub asset_symbol: String,
    pub decimals: u8,
    /// Total locally decrypted unspent shielded balance across ALL UTXOs.
    pub total_balance_units: u64,
    /// Maximum units spendable in a single 2-in/2-out Privacy Cash withdrawal (sum of top 2 UTXOs).
    pub max_two_input_units: u64,
    /// Total number of unspent UTXOs for this asset.
    pub utxo_count: usize,
    /// `true` when `total_balance_units > max_two_input_units` (more than 2 UTXOs exist).
    pub requires_consolidation: bool,
    /// Minimum public withdrawal enforced by the active relayer/pool schedule.
    pub min_withdrawal_units: u64,
    /// Active cross-checked withdrawal fee schedule used for computation.
    pub fee_schedule: WithdrawalFeeSchedule,
    /// Exact maximum net payout `M` (`>= min_withdrawal_units`) such that `compute_gross_up(M, schedule)`
    /// succeeds, passes `validate_onchain_fee`, and `total_shielded_debit_units <= max_two_input_units`.
    pub exact_max_net_units: Option<u64>,
    /// Full `GrossUpQuote` for `exact_max_net_units`, if spendable balance meets pool minimum + fees.
    pub exact_max_quote: Option<GrossUpQuote>,
    /// Total shielded balance remaining across all UTXOs after withdrawing `exact_max_net_units`.
    pub remaining_after_exact_max_units: u64,
    /// Largest clean round denomination (`<= exact_max_net_units`, `>= min_withdrawal_units`)
    /// helping avoid odd-amount fingerprinting (always a whole token when `>= 1` token, satisfying
    /// Cold Vault `policy.rs` whole-SOL rules).
    pub clean_round_max_net_units: Option<u64>,
    /// Full `GrossUpQuote` for `clean_round_max_net_units`, if a clean round step fits.
    pub clean_round_max_quote: Option<GrossUpQuote>,
    /// Total shielded balance remaining across all UTXOs after withdrawing `clean_round_max_net_units`.
    pub remaining_after_clean_round_units: u64,
}

fn select_clean_round_denomination_candidate(
    exact_max_net_units: u64,
    decimals: u8,
    min_withdrawal_units: u64,
) -> Option<u64> {
    if exact_max_net_units == 0 || exact_max_net_units < min_withdrawal_units {
        return None;
    }
    let unit = 10u64.checked_pow(u32::from(decimals))?;
    if exact_max_net_units >= unit {
        // Whole tokens (`1, 2, 3, ..., 10, ...`) resist amount fingerprinting AND satisfy
        // Cold Vault `policy.rs::is_clean_round_sol_chunk` (>= 1 SOL whole multiple).
        let whole = (exact_max_net_units / unit).checked_mul(unit)?;
        if whole >= min_withdrawal_units && whole <= exact_max_net_units {
            return Some(whole);
        }
    }
    if decimals >= 2 {
        // Descending clean fractional steps: 0.1, 0.05, 0.01 tokens (covers 0.5, 0.2, 0.1, 0.05, 0.01).
        for divisor in [10u64, 20u64, 100u64] {
            let step = unit / divisor;
            if step == 0 || exact_max_net_units < step {
                continue;
            }
            let cand = (exact_max_net_units / step).checked_mul(step)?;
            if cand >= min_withdrawal_units && cand <= exact_max_net_units {
                return Some(cand);
            }
        }
    }
    None
}

/// Pure, overflow-free solver computing BOTH `exact_max_net_units` and `clean_round_max_net_units`
/// directly against unmodified formally verified `gross_up::compute_gross_up` & `validate_onchain_fee`.
pub fn compute_max_withdrawal_quote_from_schedule(
    asset: &PrivacyCashAssetSpec,
    unspent_amounts: &[u64],
    schedule: WithdrawalFeeSchedule,
    onchain_cfg: &GlobalConfigState,
) -> Result<MaxWithdrawalQuote, RailError> {
    // Enforce client & on-chain fee guardrails upfront so hostile admin/relayer fee hikes NEVER silently return None.
    if schedule.fee_bps > BPS_DENOMINATOR as u16 {
        return Err(RailError::GrossUp(GrossUpError::InvalidFeeBps(
            schedule.fee_bps,
        )));
    }
    if onchain_cfg.deposit_fee_rate > BPS_DENOMINATOR as u16 {
        return Err(RailError::GrossUp(GrossUpError::InvalidFeeBps(
            onchain_cfg.deposit_fee_rate,
        )));
    }
    if onchain_cfg.withdrawal_fee_rate > BPS_DENOMINATOR as u16 {
        return Err(RailError::GrossUp(GrossUpError::InvalidFeeBps(
            onchain_cfg.withdrawal_fee_rate,
        )));
    }
    if onchain_cfg.fee_error_margin > BPS_DENOMINATOR as u16 {
        return Err(RailError::GrossUp(GrossUpError::InvalidFeeBps(
            onchain_cfg.fee_error_margin,
        )));
    }
    if onchain_cfg.withdrawal_fee_rate > schedule.max_allowed_fee_bps {
        return Err(RailError::GrossUp(
            GrossUpError::FeeRateExceedsClientGuardrail {
                fee_bps: onchain_cfg.withdrawal_fee_rate,
                max_allowed_bps: schedule.max_allowed_fee_bps,
            },
        ));
    }
    if schedule.fee_bps > schedule.max_allowed_fee_bps {
        return Err(RailError::GrossUp(
            GrossUpError::FeeRateExceedsClientGuardrail {
                fee_bps: schedule.fee_bps,
                max_allowed_bps: schedule.max_allowed_fee_bps,
            },
        ));
    }
    if schedule.fee_basis == FeeBasis::GrossDebit && schedule.fee_bps == BPS_DENOMINATOR as u16 {
        return Err(RailError::GrossUp(
            GrossUpError::GrossBasisRateCannotBe100Percent,
        ));
    }

    let total_balance_units = unspent_amounts.iter().try_fold(0u64, |acc, &amt| {
        acc.checked_add(amt)
            .ok_or_else(|| RailError::Internal("shielded balance overflow".to_string()))
    })?;

    // Privacy Cash's circuit accepts at most 2 input notes per transaction; sum top 2 largest UTXOs.
    let mut top0 = 0u64;
    let mut top1 = 0u64;
    for &amt in unspent_amounts {
        if amt >= top0 {
            top1 = top0;
            top0 = amt;
        } else if amt > top1 {
            top1 = amt;
        }
    }
    let max_two_input_units = top0
        .checked_add(top1)
        .ok_or_else(|| RailError::Internal("top-2 UTXO balance overflow".to_string()))?;
    let requires_consolidation = total_balance_units > max_two_input_units;

    let try_valid_quote = |net: u64| -> Option<GrossUpQuote> {
        let quote = compute_gross_up(net, schedule).ok()?;
        if quote.total_shielded_debit_units > max_two_input_units {
            return None;
        }
        validate_onchain_fee(
            -(quote.recipient_net_units as i64),
            quote.total_fee_units,
            onchain_cfg.deposit_fee_rate,
            onchain_cfg.withdrawal_fee_rate,
            onchain_cfg.fee_error_margin,
        )
        .ok()?;
        Some(quote)
    };

    let min_net = schedule.min_withdrawal_units.max(1);
    let upper_bound = max_two_input_units
        .saturating_sub(schedule.flat_fee_units)
        .min(i64::MAX as u64);

    let (exact_max_net_units, exact_max_quote) = if upper_bound >= min_net {
        if let Some(min_quote) = try_valid_quote(min_net) {
            let mut best_net = min_net;
            let mut best_quote = min_quote;
            let mut lo = min_net;
            let mut hi = upper_bound;
            while lo <= hi {
                let mid = lo + (hi - lo) / 2;
                if let Some(q) = try_valid_quote(mid) {
                    best_net = mid;
                    best_quote = q;
                    if mid == u64::MAX {
                        break;
                    }
                    lo = mid + 1;
                } else {
                    if mid == 0 {
                        break;
                    }
                    hi = mid - 1;
                }
            }
            (Some(best_net), Some(best_quote))
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    let remaining_after_exact_max_units = match exact_max_quote {
        Some(q) => total_balance_units.saturating_sub(q.total_shielded_debit_units),
        None => total_balance_units,
    };

    let (clean_round_max_net_units, clean_round_max_quote) = match exact_max_net_units {
        Some(exact_net) => {
            match select_clean_round_denomination_candidate(
                exact_net,
                asset.decimals,
                schedule.min_withdrawal_units,
            )
            .and_then(|cand| try_valid_quote(cand).map(|q| (cand, q)))
            {
                Some((cand, q)) => (Some(cand), Some(q)),
                None => (None, None),
            }
        }
        None => (None, None),
    };

    let remaining_after_clean_round_units = match clean_round_max_quote {
        Some(q) => total_balance_units.saturating_sub(q.total_shielded_debit_units),
        None => total_balance_units,
    };

    Ok(MaxWithdrawalQuote {
        asset_symbol: asset.symbol.to_string(),
        decimals: asset.decimals,
        total_balance_units,
        max_two_input_units,
        utxo_count: unspent_amounts.len(),
        requires_consolidation,
        min_withdrawal_units: schedule.min_withdrawal_units,
        fee_schedule: schedule,
        exact_max_net_units,
        exact_max_quote,
        remaining_after_exact_max_units,
        clean_round_max_net_units,
        clean_round_max_quote,
        remaining_after_clean_round_units,
    })
}

/// Full proven Privacy Cash transaction artifact (useful for both submission and trace audits).
#[derive(Debug, Clone)]
pub struct ProvenTransactBundle {
    pub asset_symbol: String,
    pub is_spl: bool,
    pub plan: JoinSplitPlan,
    pub proof: OnChainProof,
    pub ext_data_minified: ExtDataMinified,
    pub encrypted_output1: Vec<u8>,
    pub encrypted_output2: Vec<u8>,
    pub instruction_data: Vec<u8>,
    pub recipient: SolanaPubkey,
    pub fee_recipient: SolanaPubkey,
    pub mint: SolanaPubkey,
}

/// Zero-leak native Rust Privacy Cash client.
pub struct PrivacyCashClient {
    network: NetworkKind,
    program_id: SolanaPubkey,
    keys: Arc<PrivacyCashKeyBundle>,
    prover: Arc<dyn LocalGroth16Prover>,
    chain: Arc<dyn PublicChainFeed>,
    relayer_transport: Arc<dyn RelayerTransport>,
    relayers: Arc<Mutex<Vec<RelayerEndpointConfig>>>,
    active_relayer_index: Arc<Mutex<usize>>,
    cache: Arc<Mutex<PublicSyncCache>>,
    local_trees: Arc<Mutex<BTreeMap<String, LocalPoseidonMerkleTree>>>,
    sync_start_policy: Arc<Mutex<SyncStartPolicy>>,
    default_merge_strategy: MergeStrategy,
}

impl PrivacyCashClient {
    /// Constructs a new zero-leak `PrivacyCashClient` bound to `vault_keys`, local prover,
    /// public chain feed, relayer transport, and `PublicSyncCache`.
    pub fn new(
        network: NetworkKind,
        vault_keys: &ShieldedVaultKeys,
        prover: Arc<dyn LocalGroth16Prover>,
        chain: Arc<dyn PublicChainFeed>,
        relayer_transport: Arc<dyn RelayerTransport>,
        cache: Arc<Mutex<PublicSyncCache>>,
    ) -> Result<Self, RailError> {
        let keys = PrivacyCashKeyBundle::derive_from_vault_keys(vault_keys)?;
        Self::with_key_bundle(
            network,
            keys,
            prover,
            chain,
            relayer_transport,
            cache,
            RelayerEndpointConfig::privacy_cash_hosted(network),
        )
    }

    /// Constructs a client from an explicit `PrivacyCashKeyBundle` and initial relayer config.
    pub fn with_key_bundle(
        network: NetworkKind,
        keys: PrivacyCashKeyBundle,
        prover: Arc<dyn LocalGroth16Prover>,
        chain: Arc<dyn PublicChainFeed>,
        relayer_transport: Arc<dyn RelayerTransport>,
        cache: Arc<Mutex<PublicSyncCache>>,
        initial_relayer: RelayerEndpointConfig,
    ) -> Result<Self, RailError> {
        let program_id = SolanaPubkey::from_base58(privacy_cash_program_id(network))
            .expect("static Privacy Cash program ID");
        Ok(Self {
            network,
            program_id,
            keys: Arc::new(keys),
            prover,
            chain,
            relayer_transport,
            relayers: Arc::new(Mutex::new(vec![initial_relayer])),
            active_relayer_index: Arc::new(Mutex::new(0)),
            cache,
            local_trees: Arc::new(Mutex::new(BTreeMap::new())),
            sync_start_policy: Arc::new(Mutex::new(SyncStartPolicy::FullFromGenesis)),
            // Default per Guardrail #1: opportunistically consolidate on real deposits.
            default_merge_strategy: MergeStrategy::OpportunisticOnDeposit,
        })
    }

    /// Configures how an empty local SQLite rail bootstraps on first sync (`FullFromGenesis` vs
    /// `FrontierFastForNewWallet`).
    pub fn with_sync_start_policy(self, policy: SyncStartPolicy) -> Self {
        if let Ok(mut guard) = self.sync_start_policy.lock() {
            *guard = policy;
        }
        self
    }

    /// Updates the runtime `SyncStartPolicy` shared across this client and its compartment views.
    pub fn set_sync_start_policy(&self, policy: SyncStartPolicy) -> Result<(), RailError> {
        let mut guard = self
            .sync_start_policy
            .lock()
            .map_err(|_| RailError::Internal("sync_start_policy mutex poisoned".to_string()))?;
        *guard = policy;
        Ok(())
    }

    /// Returns the active `SyncStartPolicy`.
    pub fn sync_start_policy(&self) -> SyncStartPolicy {
        self.sync_start_policy
            .lock()
            .map(|g| *g)
            .unwrap_or(SyncStartPolicy::FullFromGenesis)
    }

    /// Clears all in-memory hydrated Merkle trees (called after resetting SQLite rails for a
    /// full historical or fresh frontier re-sync).
    pub fn clear_cached_local_trees(&self) {
        if let Ok(mut trees) = self.local_trees.lock() {
            trees.clear();
        }
    }

    /// Returns a compartment-isolated view of this client sharing the same local SQLite cache,
    /// hydrated Poseidon Merkle trees, prover, keys, and relayer registry, while routing RPC and
    /// relayer traffic through dedicated per-compartment transports (`CompartmentIsolationKey`).
    pub fn with_transports(
        &self,
        chain: Arc<dyn PublicChainFeed>,
        relayer_transport: Arc<dyn RelayerTransport>,
    ) -> Self {
        Self {
            network: self.network,
            program_id: self.program_id,
            keys: Arc::clone(&self.keys),
            prover: Arc::clone(&self.prover),
            chain,
            relayer_transport,
            relayers: Arc::clone(&self.relayers),
            active_relayer_index: Arc::clone(&self.active_relayer_index),
            cache: Arc::clone(&self.cache),
            local_trees: Arc::clone(&self.local_trees),
            sync_start_policy: Arc::clone(&self.sync_start_policy),
            default_merge_strategy: self.default_merge_strategy,
        }
    }

    pub fn network(&self) -> NetworkKind {
        self.network
    }

    pub fn program_pubkey(&self) -> SolanaPubkey {
        self.program_id
    }

    pub fn chain_feed(&self) -> &dyn PublicChainFeed {
        self.chain.as_ref()
    }

    pub fn relayer_transport(&self) -> &dyn RelayerTransport {
        self.relayer_transport.as_ref()
    }

    /// Builds a locally proven `ProvenTransactBundle` + Privacy Cash `SolanaInstruction` for a
    /// deposit (`ext_amount > 0`) from `signer_pk` directly into this wallet's Master Shielded Vault
    /// UTXO pubkey, opportunistically consolidating up to 2 smallest existing notes.
    pub async fn prepare_deposit_instruction(
        &self,
        asset_symbol: &str,
        amount_units: u64,
        signer_pk: &SolanaPubkey,
        relayer: &RelayerEndpointConfig,
    ) -> Result<(ProvenTransactBundle, SolanaInstruction), RailError> {
        let asset = resolve_asset_by_symbol(asset_symbol)?;
        if !asset.deposits_enabled {
            return Err(RailError::UnsupportedAsset(format!(
                "deposits are disabled for {} (withdraw-only)",
                asset.symbol
            )));
        }

        let report = self.sync_asset(asset.symbol).await?;
        let onchain_cfg = fetch_onchain_global_config(self.chain.as_ref(), &self.program_id).await?;
        if onchain_cfg.deposit_fee_rate > relayer.max_allowed_fee_bps {
            return Err(RailError::GrossUp(
                GrossUpError::FeeRateExceedsClientGuardrail {
                    fee_bps: onchain_cfg.deposit_fee_rate,
                    max_allowed_bps: relayer.max_allowed_fee_bps,
                },
            ));
        }

        let unspent = self.unspent_utxos(asset.symbol)?;
        let note_refs: Vec<ShieldedNoteRef> = unspent
            .iter()
            .map(|u| ShieldedNoteRef {
                leaf_index: u.leaf_index,
                amount_units: u.amount,
            })
            .collect();

        let deposit_fee = ((amount_units as u128) * (onchain_cfg.deposit_fee_rate as u128)
            / 10_000u128) as u64;
        let plan = plan_deposit_with_consolidation(
            &note_refs,
            amount_units,
            deposit_fee,
            report.max_deposit_amount,
        )?;

        let mint = asset.mint_pubkey(self.network);
        let (recipient_ext, fee_recipient_ext) = if asset.is_native_sol {
            (relayer.fee_recipient, relayer.fee_recipient)
        } else {
            let fee_ata = derive_associated_token_address(&relayer.fee_recipient, &mint)?;
            (fee_ata, fee_ata)
        };

        let proven = self
            .prove_join_split_async(
                asset,
                plan,
                &unspent,
                &recipient_ext,
                &fee_recipient_ext,
                None,
            )
            .await?;

        let ix = if asset.is_native_sol {
            build_sol_transact_instruction(
                &self.program_id,
                &proven.proof,
                proven.ext_data_minified,
                &proven.encrypted_output1,
                &proven.encrypted_output2,
                &relayer.fee_recipient,
                &relayer.fee_recipient,
                signer_pk,
            )?
        } else {
            let signer_ata = derive_associated_token_address(signer_pk, &mint)?;
            build_spl_transact_instruction(
                &self.program_id,
                &mint,
                &proven.proof,
                proven.ext_data_minified,
                &proven.encrypted_output1,
                &proven.encrypted_output2,
                signer_pk,
                &signer_ata,
                &relayer.fee_recipient,
                &recipient_ext,
                &fee_recipient_ext,
            )?
        };

        Ok((proven, ix))
    }

    /// Compiles and signs an arbitrary single-signer instruction bundle (e.g., Clean Sweep
    /// `[HarvestWithheldTokensToMint, Burn, CloseAccount, PrivacyCash::transact]`), choosing:
    /// 1. **Versioned v0 + ALT** (`<= 1,232 B`) if `relayer.lookup_table_address` is configured & fits,
    /// 2. **Standard Versioned v0 without ALT** (`<= 1,232 B`) ALWAYS before SIMD-0385 v1 (works
    ///    universally on Mainnet & Devnet RPCs today without ALT!),
    /// 3. **SIMD-0385 Transaction v1** (`<= 4,096 B`) ONLY for direct RPC submission
    ///    (`submit_via_relayer == false`) when v0 exceeds `1,232` bytes.
    pub async fn compile_and_sign_instruction_bundle(
        &self,
        payer: &SigningKey,
        blockhash: &[u8; 32],
        instructions: &[SolanaInstruction],
        relayer: &RelayerEndpointConfig,
        submit_via_relayer: bool,
    ) -> Result<(Vec<u8>, String, crate::SolanaTxWireVersion), RailError> {
        let cu_ix = build_compute_unit_limit_ix(400_000);
        let mut with_cu = Vec::with_capacity(instructions.len() + 1);
        with_cu.push(cu_ix);
        with_cu.extend_from_slice(instructions);

        // 1. Try v0 + ALT when configured (most compact on Mainnet).
        if let Some(alt_addr) = relayer.lookup_table_address {
            if let Ok(alt) = self.chain.fetch_address_lookup_table(&alt_addr).await {
                if let Ok((bytes, sig)) = compile_and_sign_v0_tx(payer, blockhash, &with_cu, &[alt])
                {
                    return Ok((bytes, sig, crate::SolanaTxWireVersion::V0));
                }
            }
        }

        // 2. Always try standard Versioned v0 without ALT BEFORE SIMD-0385 v1.
        match compile_and_sign_v0_tx(payer, blockhash, &with_cu, &[]) {
            Ok((bytes, sig)) => return Ok((bytes, sig, crate::SolanaTxWireVersion::V0)),
            Err(err) if submit_via_relayer => return Err(err),
            Err(_) => {}
        }

        // 3. Direct RPC fallback ONLY when standard v0 exceeds 1,232 B: SIMD-0385 v1 (<= 4,096 B).
        let (bytes, sig) = compile_and_sign_v1_tx(
            payer,
            blockhash,
            instructions,
            TxV1Config::privacy_cash_default(),
        )?;
        Ok((bytes, sig, crate::SolanaTxWireVersion::V1))
    }

    /// Registers an independent/custom non-custodial relayer and optionally activates it.
    pub fn add_relayer(&self, relayer: RelayerEndpointConfig, make_active: bool) -> Result<usize, RailError> {
        let mut relayers = self
            .relayers
            .lock()
            .map_err(|_| RailError::Internal("relayers mutex poisoned".to_string()))?;
        relayers.push(relayer);
        let idx = relayers.len() - 1;
        if make_active {
            let mut active = self
                .active_relayer_index
                .lock()
                .map_err(|_| RailError::Internal("active relayer mutex poisoned".to_string()))?;
            *active = idx;
        }
        Ok(idx)
    }

    pub fn list_relayers(&self) -> Result<Vec<RelayerEndpointConfig>, RailError> {
        let relayers = self
            .relayers
            .lock()
            .map_err(|_| RailError::Internal("relayers mutex poisoned".to_string()))?;
        Ok(relayers.clone())
    }

    pub fn active_relayer_index(&self) -> Result<usize, RailError> {
        let idx = *self
            .active_relayer_index
            .lock()
            .map_err(|_| RailError::Internal("active relayer mutex poisoned".to_string()))?;
        Ok(idx)
    }

    /// Selects the active relayer by index (enforcing consistent lock order `relayers` -> `active_relayer_index`).
    pub fn set_active_relayer(&self, index: usize) -> Result<RelayerEndpointConfig, RailError> {
        let relayers = self
            .relayers
            .lock()
            .map_err(|_| RailError::Internal("relayers mutex poisoned".to_string()))?;
        let selected = relayers.get(index).cloned().ok_or_else(|| {
            RailError::Protocol(format!(
                "relayer index {index} out of range (configured: {})",
                relayers.len()
            ))
        })?;
        let mut active = self
            .active_relayer_index
            .lock()
            .map_err(|_| RailError::Internal("active relayer mutex poisoned".to_string()))?;
        *active = index;
        Ok(selected)
    }

    pub fn active_relayer(&self) -> Result<RelayerEndpointConfig, RailError> {
        let relayers = self
            .relayers
            .lock()
            .map_err(|_| RailError::Internal("relayers mutex poisoned".to_string()))?;
        let idx = *self
            .active_relayer_index
            .lock()
            .map_err(|_| RailError::Internal("active relayer mutex poisoned".to_string()))?;
        relayers
            .get(idx)
            .cloned()
            .ok_or_else(|| RailError::Internal("no active relayer configured".to_string()))
    }

    /// Resolves a registered `RelayerEndpointConfig` matching `url` (case-insensitive, ignoring
    /// trailing `/`), defaulting to the active relayer ONLY when `url` is empty.
    ///
    /// Security invariants (C1):
    /// - Never acquires `self.relayers` re-entrantly (eliminating self-deadlock).
    /// - Strictly rejects unregistered URLs so callers cannot dial arbitrary unconfigured
    ///   relayers with mismatched `fee_recipient` / `fee_basis` / `lookup_table_address`.
    pub fn resolve_relayer_by_url(&self, url: &str) -> Result<RelayerEndpointConfig, RailError> {
        let trimmed = url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return self.active_relayer();
        }
        let relayers = self
            .relayers
            .lock()
            .map_err(|_| RailError::Internal("relayers mutex poisoned".to_string()))?;
        if let Some(found) = relayers
            .iter()
            .find(|r| r.base_url.trim_end_matches('/').eq_ignore_ascii_case(trimmed))
        {
            return Ok(found.clone());
        }
        drop(relayers);
        Err(RailError::Protocol(format!(
            "relayer URL '{trimmed}' is not registered; add custom relayers explicitly with verified fee_recipient and fee_basis before use"
        )))
    }

    /// Returns the public Privacy Cash UTXO owner pubkey (decimal BN254 Fr) for receiving
    /// shielded notes.
    pub fn shielded_utxo_pubkey_decimal(&self) -> String {
        self.keys.utxo_keypair_v2().pubkey_decimal()
    }

    /// Returns this wallet's canonical 64-byte shielded receive address
    /// (`utxo_pubkey_be` + `viewing_pubkey_x25519`) for receiving cross-party V3 ECIES
    /// shielded transfers.
    pub fn shielded_recipient_address(&self) -> Result<ShieldedRecipientAddress, RailError> {
        self.keys.shielded_recipient_address()
    }

    /// Sequentially syncs a single Privacy Cash asset tree into `PublicSyncCache` and the
    /// local height-26 Poseidon Merkle tree (ZERO SDK metadata leaks).
    pub async fn sync_asset(&self, asset_symbol: &str) -> Result<AssetSyncReport, RailError> {
        self.sync_asset_with_progress(asset_symbol, |_| {}).await
    }

    /// Sequentially syncs a single Privacy Cash asset tree with incremental SQLite chunk
    /// checkpointing (`DEFAULT_SYNC_TX_CHUNK_SIZE` txs per atomic commit), `until` signature
    /// pagination, and live progress telemetry (`synced_leaf_count / onchain_next_index`).
    pub async fn sync_asset_with_progress<F>(
        &self,
        asset_symbol: &str,
        mut on_progress: F,
    ) -> Result<AssetSyncReport, RailError>
    where
        F: FnMut(SyncProgressUpdate) + Send,
    {
        let asset = resolve_asset_by_symbol(asset_symbol)?;
        let rail_id = cache_rail_id(self.network, asset);
        let tree_pda = if asset.is_native_sol {
            derive_sol_tree_pda(&self.program_id)?.0
        } else {
            derive_spl_tree_pda(&self.program_id, &asset.mint_pubkey(self.network))?.0
        };

        // Race-safe Zero-Trust On-Chain Frontier Bootstrap (~2 RPC calls, ~2s on Mainnet):
        // Activates strictly on an empty rail when `SyncStartPolicy::FrontierFastForNewWallet`
        // is enabled (never discards historical sync for imported wallets!).
        let is_empty_cache = {
            let cache = self
                .cache
                .lock()
                .map_err(|_| RailError::Internal("cache mutex poisoned".to_string()))?;
            let has_frontier = cache
                .get_frontier_snapshot(&rail_id)
                .map_err(|e| RailError::Cache(e.to_string()))?
                .is_some();
            let cached_next = cache
                .next_expected_leaf_index(&rail_id)
                .map_err(|e| RailError::Cache(e.to_string()))?;
            !has_frontier && cached_next == 0
        };

        if is_empty_cache
            && self.sync_start_policy() == SyncStartPolicy::FrontierFastForNewWallet
            && self.chain.supports_frontier_sync()
        {
            // 1. Fetch a small safety-overlap window of newest confirmed signatures BEFORE
            //    fetching `MerkleTreeAccount`, picking the oldest confirmed sig in that window as
            //    `anchor_sig` so `anchor_sig` is strictly older than `onchain_tree`.
            let recent_sigs = self
                .chain
                .fetch_recent_pool_signatures(&tree_pda, FRONTIER_ANCHOR_SIGNATURE_WINDOW)
                .await?;
            let anchor = recent_sigs.last().cloned();

            // 2. Fetch on-chain `MerkleTreeAccount` + RPC `context.slot`. If a load-balanced RPC
            //    returned a lagging tree account older than `anchor_slot`, retry once and fail
            //    closed if still lagging OR if retry omits `context.slot` (Red-Team MEDIUM-1).
            let (mut onchain_tree, mut tree_ctx_slot) =
                self.chain.fetch_tree_account_with_slot(&tree_pda).await?;
            if let (Some((_, anchor_slot)), Some(ctx_slot)) = (&anchor, tree_ctx_slot) {
                if ctx_slot < *anchor_slot {
                    let (retry_tree, retry_slot) =
                        self.chain.fetch_tree_account_with_slot(&tree_pda).await?;
                    onchain_tree = retry_tree;
                    tree_ctx_slot = retry_slot;
                    if tree_ctx_slot.is_none_or(|rs| rs < *anchor_slot) {
                        return Err(RailError::Transport(format!(
                            "lagging RPC returned MerkleTreeAccount at context slot {tree_ctx_slot:?} < frontier anchor slot {anchor_slot}; refusing to commit skewed frontier"
                        )));
                    }
                }
            }

            let (anchor_slot, anchor_sig) = if onchain_tree.next_index == 0 {
                (0u64, None)
            } else if let Some((sig, slot)) = anchor {
                (slot, Some(sig))
            } else if let Some(ctx_slot) = tree_ctx_slot {
                (ctx_slot, None)
            } else {
                // Fail closed instead of silently persisting `(0, None)` which would trigger a
                // full-genesis scan on the next sync (Red-Team MEDIUM-1).
                return Err(RailError::Transport(
                    "cannot establish race-safe frontier anchor: RPC returned neither recent pool signatures nor getAccountInfo context.slot".to_string(),
                ));
            };

            // 3 & 4. Cryptographically verify `recomputed_root(next_index, subtrees) == root`
            //        and atomically persist the verified frontier + overlap checkpoint in SQLite.
            let maybe_bootstrapped = {
                let mut cache = self
                    .cache
                    .lock()
                    .map_err(|_| RailError::Internal("cache mutex poisoned".to_string()))?;
                let still_empty = cache
                    .get_frontier_snapshot(&rail_id)
                    .map_err(|e| RailError::Cache(e.to_string()))?
                    .is_none()
                    && cache
                        .next_expected_leaf_index(&rail_id)
                        .map_err(|e| RailError::Cache(e.to_string()))?
                        == 0;
                if still_empty {
                    Some(bootstrap_frontier_snapshot_sync(
                        &mut cache,
                        self.network,
                        asset,
                        &onchain_tree,
                        anchor_slot,
                        anchor_sig.as_deref(),
                    )?)
                } else {
                    None
                }
            };

            if let Some((frontier_tree, report)) = maybe_bootstrapped {
                on_progress(SyncProgressUpdate {
                    asset_symbol: asset.symbol.to_string(),
                    rail_id: rail_id.clone(),
                    synced_leaf_count: report.total_commitments,
                    onchain_next_index: report.onchain_next_index,
                    new_commitments: 0,
                    new_nullifiers: 0,
                    last_slot: anchor_slot,
                    last_signature: report.last_signature.clone(),
                });
                let mut trees = self
                    .local_trees
                    .lock()
                    .map_err(|_| RailError::Internal("local_trees mutex poisoned".to_string()))?;
                trees.insert(rail_id, frontier_tree);
                return Ok(report);
            }
        }

        // Clone/hydrate local tree cleanly outside async await points.
        let mut tree = {
            let mut trees = self
                .local_trees
                .lock()
                .map_err(|_| RailError::Internal("local_trees mutex poisoned".to_string()))?;
            if let Some(existing) = trees.get(&rail_id) {
                existing.clone()
            } else {
                let cache = self
                    .cache
                    .lock()
                    .map_err(|_| RailError::Internal("cache mutex poisoned".to_string()))?;
                let hydrated = hydrate_local_merkle_tree(&cache, &rail_id)?;
                trees.insert(rail_id.clone(), hydrated.clone());
                hydrated
            }
        };

        // Ensure cloned tree matches SQLite frontier & catches up with any previously persisted chunks.
        let (mut cursor_slot, mut cursor_sig) = {
            let cache = self
                .cache
                .lock()
                .map_err(|_| RailError::Internal("cache mutex poisoned".to_string()))?;
            let cached_frontier_base = cache
                .get_frontier_snapshot(&rail_id)
                .map_err(|e| RailError::Cache(e.to_string()))?
                .map(|f| f.base_index)
                .unwrap_or(0);
            let cached_next = cache
                .next_expected_leaf_index(&rail_id)
                .map_err(|e| RailError::Cache(e.to_string()))?;
            if tree.frontier_base_index() != cached_frontier_base || tree.next_index() > cached_next
            {
                tree = hydrate_local_merkle_tree(&cache, &rail_id)?;
            } else if tree.next_index() < cached_next {
                let missing = cache
                    .load_commitments_from(&rail_id, tree.next_index())
                    .map_err(|e| RailError::Cache(e.to_string()))?;
                for rec in missing {
                    tree.append(rec.commitment)?;
                }
            }
            let cp = cache
                .get_checkpoint(&rail_id)
                .map_err(|e| RailError::Cache(e.to_string()))?;
            (
                cp.as_ref().map(|c| c.last_slot).unwrap_or(0),
                cp.and_then(|c| c.last_signature),
            )
        };

        let mut onchain_tree = self.chain.fetch_tree_account(&tree_pda).await?;
        let initial_onchain_next_index = onchain_tree.next_index;
        on_progress(SyncProgressUpdate {
            asset_symbol: asset.symbol.to_string(),
            rail_id: rail_id.clone(),
            synced_leaf_count: tree.next_index(),
            onchain_next_index: onchain_tree.next_index,
            new_commitments: 0,
            new_nullifiers: 0,
            last_slot: cursor_slot,
            last_signature: cursor_sig.clone(),
        });

        let report = if tree.next_index() < onchain_tree.next_index
            && self.chain.supports_chunked_sync()
        {
            let mut total_new_commitments = 0u64;
            let mut total_new_nullifiers = 0u64;

            // Process pool history in bounded passes of at most `MAX_SYNC_PASS_SIGNATURES`
            // (`16_000`, strictly below `SplitPlanePrivacyTransport`'s `16_384`-sig
            // `ObservedPoolSigRing` cap) so long Mainnet pools never trigger mid-sync ring
            // eviction (Red-Team MEDIUM-3).
            while tree.next_index() < onchain_tree.next_index {
                let mut sigs = self
                    .chain
                    .fetch_public_pool_signatures(&tree_pda, cursor_slot, cursor_sig.as_deref())
                    .await?;
                if sigs.is_empty() {
                    break;
                }
                let truncated_window = sigs.len() > MAX_SYNC_PASS_SIGNATURES;
                if truncated_window {
                    sigs.truncate(MAX_SYNC_PASS_SIGNATURES);
                }

                let mut pass_processed_sigs = 0usize;
                for sig_chunk in sigs.chunks(DEFAULT_SYNC_TX_CHUNK_SIZE) {
                    let batch_txs = self
                        .chain
                        .fetch_public_pool_tx_batch(&self.program_id, sig_chunk)
                        .await?;
                    let tail_cursor = sig_chunk.last().map(|(s, sl)| (s.as_str(), *sl));

                    let outcome_res = {
                        let mut cache = self
                            .cache
                            .lock()
                            .map_err(|_| RailError::Internal("cache mutex poisoned".to_string()))?;
                        let res = apply_public_sync_chunk(
                            &mut cache,
                            &mut tree,
                            self.network,
                            asset,
                            &batch_txs,
                            cursor_slot,
                            cursor_sig.as_deref(),
                            tail_cursor,
                        );
                        if res.is_err() {
                            // Roll back any unverified tail on `SyncGap` / corruption so cache
                            // never bricks permanently (Red-Team CRITICAL-1).
                            let _ = cache.rollback_unverified_tail(&rail_id);
                        }
                        res
                    };
                    let outcome = match outcome_res {
                        Ok(o) => o,
                        Err(err) => {
                            if let Ok(mut trees) = self.local_trees.lock() {
                                trees.remove(&rail_id);
                            }
                            return Err(err);
                        }
                    };
                    pass_processed_sigs += sig_chunk.len();
                    total_new_commitments =
                        total_new_commitments.saturating_add(outcome.new_commitments);
                    total_new_nullifiers =
                        total_new_nullifiers.saturating_add(outcome.new_nullifiers);
                    cursor_slot = outcome.last_slot;
                    cursor_sig = outcome.last_signature;

                    on_progress(SyncProgressUpdate {
                        asset_symbol: asset.symbol.to_string(),
                        rail_id: rail_id.clone(),
                        synced_leaf_count: outcome.local_next_index,
                        onchain_next_index: onchain_tree.next_index.max(outcome.local_next_index),
                        new_commitments: total_new_commitments,
                        new_nullifiers: total_new_nullifiers,
                        last_slot: cursor_slot,
                        last_signature: cursor_sig.clone(),
                    });
                }

                if !truncated_window || pass_processed_sigs == 0 {
                    break;
                }
            }

            // Red-Team HIGH-3: NEVER accept a stale `root_history` root or advance `sync_checkpoints`
            // if a lagging/censoring RPC failed to deliver all leaves already present in the initial
            // `MerkleTreeAccount` snapshot (`initial_onchain_next_index`).
            if tree.next_index() < initial_onchain_next_index {
                if let Ok(mut cache) = self.cache.lock() {
                    let _ = cache.rollback_unverified_tail(&rail_id);
                }
                if let Ok(mut trees) = self.local_trees.lock() {
                    trees.remove(&rail_id);
                }
                return Err(RailError::Transport(format!(
                    "incomplete sync on {rail_id}: local tree reached {} leaves, behind initial on-chain next_index {initial_onchain_next_index} (RPC omitted confirmed pool transactions)",
                    tree.next_index()
                )));
            }

            // If new deposits landed on-chain while chunks were streaming, re-fetch `tree_pda`
            // once so the final Poseidon root check compares against the fresh on-chain root.
            if tree.next_index() > onchain_tree.next_index {
                onchain_tree = self.chain.fetch_tree_account(&tree_pda).await?;
            }

            let finalize_res = {
                let mut cache = self
                    .cache
                    .lock()
                    .map_err(|_| RailError::Internal("cache mutex poisoned".to_string()))?;
                finalize_public_sync_root_verification(
                    &mut cache,
                    &tree,
                    self.network,
                    asset,
                    &onchain_tree,
                    total_new_commitments,
                    total_new_nullifiers,
                    cursor_slot,
                    cursor_sig.as_deref(),
                )
            };
            match finalize_res {
                Ok(report) => report,
                Err(err) => {
                    if let Ok(mut trees) = self.local_trees.lock() {
                        trees.remove(&rail_id);
                    }
                    return Err(err);
                }
            }
        } else {
            let txs = if tree.next_index() < onchain_tree.next_index {
                self.chain
                    .fetch_public_pool_txs(&tree_pda, &self.program_id, cursor_slot)
                    .await?
            } else {
                Vec::new()
            };

            let snap_res = {
                let mut cache = self
                    .cache
                    .lock()
                    .map_err(|_| RailError::Internal("cache mutex poisoned".to_string()))?;
                apply_public_sync_snapshot(
                    &mut cache,
                    &mut tree,
                    self.network,
                    asset,
                    &onchain_tree,
                    &txs,
                    cursor_slot,
                )
            };
            match snap_res {
                Ok(report) => report,
                Err(err) => {
                    if let Ok(mut trees) = self.local_trees.lock() {
                        trees.remove(&rail_id);
                    }
                    return Err(err);
                }
            }
        };

        let mut trees = self
            .local_trees
            .lock()
            .map_err(|_| RailError::Internal("local_trees mutex poisoned".to_string()))?;
        let should_update = trees.get(&rail_id).is_none_or(|existing| {
            existing.frontier_base_index() != tree.frontier_base_index()
                || existing.next_index() <= tree.next_index()
        });
        if should_update {
            trees.insert(rail_id, tree);
        }

        Ok(report)
    }

    /// Scans local `PublicSyncCache` strictly in RAM to return owned unspent UTXOs for `asset_symbol`.
    pub fn unspent_utxos(&self, asset_symbol: &str) -> Result<Vec<ShieldedUtxo>, RailError> {
        let asset = resolve_asset_by_symbol(asset_symbol)?;
        let cache = self
            .cache
            .lock()
            .map_err(|_| RailError::Internal("cache mutex poisoned".to_string()))?;
        scan_local_unspent_utxos(&cache, &self.keys, self.network, asset)
    }

    /// Returns the total locally decrypted unspent shielded balance in base units for `asset_symbol`.
    pub fn shielded_balance_units(&self, asset_symbol: &str) -> Result<u64, RailError> {
        let notes = self.unspent_utxos(asset_symbol)?;
        notes.iter().try_fold(0u64, |acc, n| {
            acc.checked_add(n.amount)
                .ok_or_else(|| RailError::Internal("shielded balance overflow".to_string()))
        })
    }

    /// Fetches the live relayer `/config` and on-chain `GlobalConfig`, returning a cross-checked
    /// `WithdrawalFeeSchedule` that never underpays on-chain `validate_fee` or hides admin fee hikes.
    async fn resolve_withdrawal_fee_schedule(
        &self,
        asset: &PrivacyCashAssetSpec,
        relayer: &RelayerEndpointConfig,
    ) -> Result<(WithdrawalFeeSchedule, GlobalConfigState), RailError> {
        let relayer_cfg = self.relayer_transport.fetch_config(relayer).await?;
        let mut schedule = relayer_cfg.to_fee_schedule(asset, relayer)?;

        // Cross-check on-chain GlobalConfig so a stale relayer config never underpays on-chain
        // `validate_fee` OR hides an on-chain admin fee hike past `max_allowed_fee_bps`!
        let onchain_cfg = fetch_onchain_global_config(self.chain.as_ref(), &self.program_id).await?;
        if onchain_cfg.withdrawal_fee_rate > schedule.fee_bps {
            schedule.fee_bps = onchain_cfg.withdrawal_fee_rate;
        }
        Ok((schedule, onchain_cfg))
    }

    /// Computes a live exact round-denomination `GrossUpQuote` for `asset_symbol` against `relayer`,
    /// cross-checking on-chain `GlobalConfig` fee rates against client safety guardrails.
    pub async fn quote_withdrawal(
        &self,
        asset_symbol: &str,
        target_net_units: u64,
        relayer: &RelayerEndpointConfig,
    ) -> Result<GrossUpQuote, RailError> {
        let asset = resolve_asset_by_symbol(asset_symbol)?;
        let (schedule, onchain_cfg) = self
            .resolve_withdrawal_fee_schedule(asset, relayer)
            .await?;

        let quote = compute_gross_up(target_net_units, schedule)?;
        validate_onchain_fee(
            -(quote.recipient_net_units as i64),
            quote.total_fee_units,
            onchain_cfg.deposit_fee_rate,
            onchain_cfg.withdrawal_fee_rate,
            onchain_cfg.fee_error_margin,
        )?;
        Ok(quote)
    }

    /// Computes a fee-deducted `MaxWithdrawalQuote` for `asset_symbol` against `relayer`,
    /// respecting Privacy Cash's 2-in/2-out UTXO input cap, live relayer `/config`, and on-chain
    /// `GlobalConfig` fee guardrails so clicking `Max` never fails with `InsufficientShieldedBalance`.
    pub async fn quote_max_withdrawal(
        &self,
        asset_symbol: &str,
        relayer: &RelayerEndpointConfig,
    ) -> Result<MaxWithdrawalQuote, RailError> {
        let asset = resolve_asset_by_symbol(asset_symbol)?;
        let (schedule, onchain_cfg) = self
            .resolve_withdrawal_fee_schedule(asset, relayer)
            .await?;
        let unspent = self.unspent_utxos(asset.symbol)?;
        let amounts: Vec<u64> = unspent.iter().map(|u| u.amount).collect();
        compute_max_withdrawal_quote_from_schedule(asset, &amounts, schedule, &onchain_cfg)
    }

    /// Prepares local Merkle proofs, encrypted output notes, `ext_data_hash`, and zeroizing Circom
    /// witness JSON for a 2-in/2-out Privacy Cash join-split (without running Groth16 proving yet).
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn prepare_join_split_witness(
        &self,
        asset: &PrivacyCashAssetSpec,
        plan: JoinSplitPlan,
        unspent_notes: &[ShieldedUtxo],
        recipient_ext_data: &SolanaPubkey,
        fee_recipient_ext_data: &SolanaPubkey,
        output0_recipient: Option<ShieldedRecipientAddress>,
    ) -> Result<
        (
            [u8; 32],
            [u8; 32],
            Vec<u8>,
            Vec<u8>,
            SolanaPubkey,
            zeroize::Zeroizing<Vec<u8>>,
        ),
        RailError,
    > {
        let rail_id = cache_rail_id(self.network, asset);
        let mint = asset.mint_pubkey(self.network);

        let (root, next_index, local_proofs, real_inputs) = {
            let trees = self
                .local_trees
                .lock()
                .map_err(|_| RailError::Internal("local_trees mutex poisoned".to_string()))?;
            let tree = trees.get(&rail_id).ok_or_else(|| {
                RailError::Internal(format!(
                    "local Merkle tree for {rail_id} not synced; call sync_asset first"
                ))
            })?;
            let root = tree.root();
            let next_index = tree.next_index();

            let resolve_input = |sel: SelectedInput| -> Result<(ShieldedUtxo, LocalMerkleProof), RailError> {
                match sel {
                    SelectedInput::Real(note_ref) => {
                        let note = unspent_notes
                            .iter()
                            .find(|u| u.leaf_index == note_ref.leaf_index && u.amount == note_ref.amount_units)
                            .cloned()
                            .ok_or_else(|| {
                                RailError::Internal(format!(
                                    "selected UTXO leaf {} missing from unspent set",
                                    note_ref.leaf_index
                                ))
                            })?;
                        let proof = tree.merkle_proof(note.leaf_index)?;
                        Ok((note, proof))
                    }
                    SelectedInput::Dummy => {
                        let dummy = ShieldedUtxo::dummy(
                            self.keys.utxo_keypair_v2().pubkey_fr(),
                            mint,
                        );
                        let proof = LocalMerkleProof::dummy(PRIVACY_CASH_MERKLE_HEIGHT as usize, root);
                        Ok((dummy, proof))
                    }
                }
            };

            let (in0, p0) = resolve_input(plan.inputs[0])?;
            let (in1, p1) = resolve_input(plan.inputs[1])?;
            (root, next_index, [p0, p1], [in0, in1])
        };

        let kp0 = self
            .keys
            .utxo_keypair(real_inputs[0].version)
            .ok_or_else(|| RailError::Crypto("missing keypair for input 0".to_string()))?;
        let kp1 = self
            .keys
            .utxo_keypair(real_inputs[1].version)
            .ok_or_else(|| RailError::Crypto("missing keypair for input 1".to_string()))?;

        let my_pub = self.keys.utxo_keypair_v2().pubkey_fr();
        let (out0, encrypted_output1) = match output0_recipient {
            Some(recipient) => {
                let recipient_utxo_fr = recipient.utxo_pubkey_fr()?;
                let note =
                    ShieldedUtxo::new_random_v2(plan.outputs[0], recipient_utxo_fr, next_index, mint);
                // Asymmetric X25519 ECIES + AES-256-GCM encryption to recipient's viewing key
                // (NEVER encrypt cross-party outputs with the sender's symmetric AES key!).
                let ct = encrypt_utxo_v3_asymmetric(&recipient.viewing_pubkey_x25519, &note)?;
                (note, ct)
            }
            None => {
                let note = ShieldedUtxo::new_random_v2(plan.outputs[0], my_pub, next_index, mint);
                let ct = encrypt_utxo_v2(&self.keys, &note)?;
                (note, ct)
            }
        };
        let out1 = ShieldedUtxo::new_random_v2(plan.outputs[1], my_pub, next_index + 1, mint);
        let encrypted_output2 = encrypt_utxo_v2(&self.keys, &out1)?;

        let ext_hash = calculate_complete_ext_data_hash(
            recipient_ext_data,
            plan.ext_amount,
            &encrypted_output1,
            &encrypted_output2,
            plan.fee_units,
            fee_recipient_ext_data,
            &mint,
        )?;

        let witness_json = build_transact_witness_json(
            &root,
            plan.ext_amount,
            plan.fee_units,
            ext_hash.circuit_fr,
            &mint,
            [&real_inputs[0], &real_inputs[1]],
            [kp0, kp1],
            [&local_proofs[0], &local_proofs[1]],
            [&out0, &out1],
        )?;

        Ok((
            root,
            ext_hash.proof_be_bytes,
            encrypted_output1,
            encrypted_output2,
            mint,
            witness_json,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_proven_join_split(
        asset: &PrivacyCashAssetSpec,
        plan: JoinSplitPlan,
        root: [u8; 32],
        expected_ext_hash_be: [u8; 32],
        encrypted_output1: Vec<u8>,
        encrypted_output2: Vec<u8>,
        recipient_ext_data: &SolanaPubkey,
        fee_recipient_ext_data: &SolanaPubkey,
        mint: SolanaPubkey,
        bundle: zk_prover_client::Groth16ProofBundle,
    ) -> Result<ProvenTransactBundle, RailError> {
        let proof = OnChainProof::from_prover_bundle(&bundle)?;

        // Defense-in-depth local sanity checks before any network submission.
        if proof.root != root {
            return Err(RailError::Protocol(
                "prover public root does not match local Merkle root".to_string(),
            ));
        }
        if proof.ext_data_hash != expected_ext_hash_be {
            return Err(RailError::Protocol(
                "prover public ext_data_hash does not match calculated Borsh hash".to_string(),
            ));
        }
        if !check_public_amount(plan.ext_amount, plan.fee_units, &proof.public_amount) {
            return Err(RailError::Protocol(
                "prover public_amount failed local check_public_amount".to_string(),
            ));
        }

        let ext_data_minified = ExtDataMinified {
            ext_amount: plan.ext_amount,
            fee: plan.fee_units,
        };
        let is_spl = !asset.is_native_sol;
        let instruction_data = serialize_transact_ix_data(
            &proof,
            ext_data_minified,
            &encrypted_output1,
            &encrypted_output2,
            is_spl,
        )?;

        Ok(ProvenTransactBundle {
            asset_symbol: asset.symbol.to_string(),
            is_spl,
            plan,
            proof,
            ext_data_minified,
            encrypted_output1,
            encrypted_output2,
            instruction_data,
            recipient: *recipient_ext_data,
            fee_recipient: *fee_recipient_ext_data,
            mint,
        })
    }

    /// Builds and locally proves a 2-in/2-out Privacy Cash transaction from a verified `JoinSplitPlan`.
    ///
    /// - Computes all Merkle paths 100% locally in Rust from `LocalPoseidonMerkleTree`.
    /// - Generates the BN254 Groth16 proof 100% locally via `self.prover`.
    /// - Verifies `check_public_amount` & `ext_data_hash` consistency before returning.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_join_split(
        &self,
        asset: &PrivacyCashAssetSpec,
        plan: JoinSplitPlan,
        unspent_notes: &[ShieldedUtxo],
        recipient_ext_data: &SolanaPubkey,
        fee_recipient_ext_data: &SolanaPubkey,
        output0_recipient: Option<ShieldedRecipientAddress>,
    ) -> Result<ProvenTransactBundle, RailError> {
        let (root, expected_ext_hash_be, encrypted_output1, encrypted_output2, mint, witness_json) =
            self.prepare_join_split_witness(
                asset,
                plan,
                unspent_notes,
                recipient_ext_data,
                fee_recipient_ext_data,
                output0_recipient,
            )?;

        // 100% local multi-threaded Rust Groth16 proving (secrets wiped via Zeroizing on drop).
        let bundle = self
            .prover
            .prove_transact_2in2out(witness_json)
            .map_err(|e| RailError::Prover(e.to_string()))?;

        Self::finalize_proven_join_split(
            asset,
            plan,
            root,
            expected_ext_hash_be,
            encrypted_output1,
            encrypted_output2,
            recipient_ext_data,
            fee_recipient_ext_data,
            mint,
            bundle,
        )
    }

    /// Async counterpart to `prove_join_split` that offloads CPU-intensive multi-threaded Groth16
    /// proving onto `tokio::task::spawn_blocking` so the Tauri desktop UI and async runtime never stall.
    #[allow(clippy::too_many_arguments)]
    pub async fn prove_join_split_async(
        &self,
        asset: &PrivacyCashAssetSpec,
        plan: JoinSplitPlan,
        unspent_notes: &[ShieldedUtxo],
        recipient_ext_data: &SolanaPubkey,
        fee_recipient_ext_data: &SolanaPubkey,
        output0_recipient: Option<ShieldedRecipientAddress>,
    ) -> Result<ProvenTransactBundle, RailError> {
        let (root, expected_ext_hash_be, encrypted_output1, encrypted_output2, mint, witness_json) =
            self.prepare_join_split_witness(
                asset,
                plan,
                unspent_notes,
                recipient_ext_data,
                fee_recipient_ext_data,
                output0_recipient,
            )?;

        let prover = Arc::clone(&self.prover);
        let bundle = tokio::task::spawn_blocking(move || prover.prove_transact_2in2out(witness_json))
            .await
            .map_err(|e| RailError::Prover(format!("prover worker task failed: {e}")))?
            .map_err(|e| RailError::Prover(e.to_string()))?;

        Self::finalize_proven_join_split(
            asset,
            plan,
            root,
            expected_ext_hash_be,
            encrypted_output1,
            encrypted_output2,
            recipient_ext_data,
            fee_recipient_ext_data,
            mint,
            bundle,
        )
    }

    /// Shields public SOL or SPL from `payer` into the Master Shielded Vault, opportunistically
    /// consolidating up to 2 smallest existing UTXOs in the same transaction (Guardrail #1 default).
    ///
    /// Supports both direct permissionless RPC submission (`submit_via_relayer == false`) and
    /// signed-transaction relay submission (`submit_via_relayer == true`).
    pub async fn shield_with_signer(
        &self,
        asset_symbol: &str,
        amount_units: u64,
        payer: &SigningKey,
        submit_via_relayer: bool,
    ) -> Result<(RailTxReceipt, ProvenTransactBundle, SolanaInstruction), RailError> {
        let asset = resolve_asset_by_symbol(asset_symbol)?;
        if !asset.deposits_enabled {
            return Err(RailError::UnsupportedAsset(format!(
                "deposits are disabled for {} (withdraw-only)",
                asset.symbol
            )));
        }

        let report = self.sync_asset(asset.symbol).await?;
        let onchain_cfg = fetch_onchain_global_config(self.chain.as_ref(), &self.program_id).await?;
        let relayer = self.active_relayer()?;

        // Guardrail against Privacy Cash's uncapped mutable on-chain `deposit_fee_rate`
        // (matching `quote_withdrawal`'s defense against hostile admin fee hikes).
        if onchain_cfg.deposit_fee_rate > relayer.max_allowed_fee_bps {
            return Err(RailError::GrossUp(
                GrossUpError::FeeRateExceedsClientGuardrail {
                    fee_bps: onchain_cfg.deposit_fee_rate,
                    max_allowed_bps: relayer.max_allowed_fee_bps,
                },
            ));
        }

        let unspent = self.unspent_utxos(asset.symbol)?;
        let note_refs: Vec<ShieldedNoteRef> = unspent
            .iter()
            .map(|u| ShieldedNoteRef {
                leaf_index: u.leaf_index,
                amount_units: u.amount,
            })
            .collect();

        // Compute deposit fee matching on-chain GlobalConfig (`utils.rs:157-161`, typically 0 bps).
        let deposit_fee = ((amount_units as u128) * (onchain_cfg.deposit_fee_rate as u128)
            / 10_000u128) as u64;
        let plan = plan_deposit_with_consolidation(
            &note_refs,
            amount_units,
            deposit_fee,
            report.max_deposit_amount,
        )?;

        let signer_pk = SolanaPubkey::new(payer.verifying_key().to_bytes());
        let mint = asset.mint_pubkey(self.network);

        let (recipient_ext, fee_recipient_ext) = if asset.is_native_sol {
            (relayer.fee_recipient, relayer.fee_recipient)
        } else {
            let fee_ata = derive_associated_token_address(&relayer.fee_recipient, &mint)?;
            (fee_ata, fee_ata)
        };

        let proven = self
            .prove_join_split_async(
                asset,
                plan,
                &unspent,
                &recipient_ext,
                &fee_recipient_ext,
                None,
            )
            .await?;

        let ix = if asset.is_native_sol {
            build_sol_transact_instruction(
                &self.program_id,
                &proven.proof,
                proven.ext_data_minified,
                &proven.encrypted_output1,
                &proven.encrypted_output2,
                &relayer.fee_recipient,
                &relayer.fee_recipient,
                &signer_pk,
            )?
        } else {
            let signer_ata = derive_associated_token_address(&signer_pk, &mint)?;
            build_spl_transact_instruction(
                &self.program_id,
                &mint,
                &proven.proof,
                proven.ext_data_minified,
                &proven.encrypted_output1,
                &proven.encrypted_output2,
                &signer_pk,
                &signer_ata,
                &relayer.fee_recipient,
                &recipient_ext,
                &fee_recipient_ext,
            )?
        };

        let blockhash = self.chain.fetch_latest_blockhash().await?;
        let (signed_tx, local_sig) = self
            .compile_and_sign_deposit_tx(payer, &blockhash, &ix, &relayer, submit_via_relayer)
            .await?;

        let sig = if submit_via_relayer {
            let req = RelayerSignedDepositRequest {
                signed_transaction: BASE64.encode(&signed_tx),
                sender_address: signer_pk.to_base58(),
                mint_address: if asset.is_native_sol {
                    None
                } else {
                    Some(mint.to_base58())
                },
            };
            self.relayer_transport
                .submit_signed_deposit(&relayer, !asset.is_native_sol, &req)
                .await?
        } else {
            let sent = self.chain.send_raw_transaction(&signed_tx).await?;
            if sent.is_empty() {
                local_sig
            } else {
                sent
            }
        };

        Ok((
            RailTxReceipt {
                signature: sig,
                slot: None,
            },
            proven,
            ix,
        ))
    }

    /// Shields public SOL or SPL into the Master Shielded Vault using an external signer callback
    /// (e.g., physical Ledger hardware wallet over USB HID `INS 0x06`) that NEVER exposes raw
    /// Ed25519 secret key bytes.
    ///
    /// Security invariants enforced BEFORE prompting the hardware device:
    /// - Delegates wire-version checks directly to `zk_wallet_core::policy::check_ledger_tx_version`,
    ///   strictly rejecting SIMD-0385 Transaction v1 (`TxWireVersion::V1Simd0385`).
    /// - Compiles STRICTLY Solana Versioned Transaction v0 (`0x80`) — NEVER falls back to v1!
    /// - Pre-checks `1 + 64 + message.len() <= 1,232` bytes before requesting a hardware signature.
    /// - Cryptographically verifies the returned 64-byte Ed25519 signature against `signer_pk`
    ///   and the exact compiled v0 message bytes before broadcasting via relayer or fail-closed RPC.
    pub async fn shield_with_external_signer<F, Fut>(
        &self,
        asset_symbol: &str,
        amount_units: u64,
        signer_pk: SolanaPubkey,
        tx_version: TxWireVersion,
        submit_via_relayer: bool,
        sign_v0_message: F,
    ) -> Result<(RailTxReceipt, ProvenTransactBundle, SolanaInstruction, Vec<u8>), RailError>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<SolanaSignature, RailError>>,
    {
        // 1. Strictly enforce verified `policy.rs::check_ledger_tx_version` and Versioned v0 ONLY.
        check_ledger_tx_version(tx_version)
            .map_err(|e| RailError::PrivacyViolation(e.to_string()))?;
        if tx_version != TxWireVersion::V0 {
            return Err(RailError::PrivacyViolation(
                "hardware Ledger re-shield requires Solana Versioned v0 (TxWireVersion::V0) wire format"
                    .to_string(),
            ));
        }

        let asset = resolve_asset_by_symbol(asset_symbol)?;
        let relayer = self.active_relayer()?;
        let (proven, ix) = self
            .prepare_deposit_instruction(asset.symbol, amount_units, &signer_pk, &relayer)
            .await?;

        let cu_ix = build_compute_unit_limit_ix(400_000);
        let lookup_tables = match relayer.lookup_table_address {
            Some(alt_addr) => vec![self.chain.fetch_address_lookup_table(&alt_addr).await?],
            None => Vec::new(),
        };
        let blockhash = self.chain.fetch_latest_blockhash().await?;

        // 2. Compile STRICTLY Versioned v0 (`0x80`) — ZERO fallback to SIMD-0385 v1!
        let (message, ordered_signers) = compile_v0_message(
            signer_pk,
            &blockhash,
            &[cu_ix, ix.clone()],
            &lookup_tables,
        )?;
        let projected_wire_len = 1usize
            .saturating_add(64)
            .saturating_add(message.len());
        if projected_wire_len > MAX_LEGACY_OR_V0_TX_BYTES {
            return Err(RailError::Protocol(format!(
                "Ledger Versioned v0 deposit wire size ({projected_wire_len} bytes) exceeds Solana {MAX_LEGACY_OR_V0_TX_BYTES}-byte limit; configure an Address Lookup Table on the active relayer (SIMD-0385 v1 is disabled for Ledger)"
            )));
        }

        // 3. Request external/hardware signature over exact v0 message bytes and strictly verify it.
        let signature = sign_v0_message(message.clone()).await?;
        let (signed_tx, local_sig) =
            assemble_signed_v0_tx(signer_pk, &message, &ordered_signers, signature)?;

        // 4. Broadcast via non-custodial relayer or active fail-closed RPC feed.
        let mint = asset.mint_pubkey(self.network);
        let sig = if submit_via_relayer {
            let req = RelayerSignedDepositRequest {
                signed_transaction: BASE64.encode(&signed_tx),
                sender_address: signer_pk.to_base58(),
                mint_address: if asset.is_native_sol {
                    None
                } else {
                    Some(mint.to_base58())
                },
            };
            self.relayer_transport
                .submit_signed_deposit(&relayer, !asset.is_native_sol, &req)
                .await?
        } else {
            let sent = self.chain.send_raw_transaction(&signed_tx).await?;
            if sent.is_empty() {
                local_sig
            } else {
                sent
            }
        };

        Ok((
            RailTxReceipt {
                signature: sig,
                slot: None,
            },
            proven,
            ix,
            signed_tx,
        ))
    }

    /// Shields public SOL or SPL using a `WalletSigner` (e.g. `LedgerSolanaSigner<HidLedgerTransport>`),
    /// offloading synchronous hardware USB HID signing (`INS 0x06`) onto `tokio::task::spawn_blocking`.
    pub async fn shield_with_wallet_signer<S: WalletSigner + 'static>(
        &self,
        asset_symbol: &str,
        amount_units: u64,
        signer: Arc<S>,
        tx_version: TxWireVersion,
        submit_via_relayer: bool,
    ) -> Result<(RailTxReceipt, ProvenTransactBundle, SolanaInstruction, Vec<u8>), RailError> {
        signer
            .supports_tx_version(tx_version)
            .map_err(|e| RailError::PrivacyViolation(e.to_string()))?;
        let signer_pk = signer.pubkey();
        self.shield_with_external_signer(
            asset_symbol,
            amount_units,
            signer_pk,
            tx_version,
            submit_via_relayer,
            move |message| async move {
                tokio::task::spawn_blocking(move || {
                    signer.sign_transaction_message(&message, tx_version)
                })
                .await
                .map_err(|e| RailError::Internal(format!("hardware signer worker failed: {e}")))?
                .map_err(|e| RailError::Crypto(e.to_string()))
            },
        )
        .await
    }

    /// Executes an exact round-denomination grossed-up withdrawal via the specified relayer,
    /// returning both the transaction receipt and full proven bundle for trace verification.
    pub async fn unshield_via_relayer_detailed(
        &self,
        req: UnshieldRequest,
    ) -> Result<(RailTxReceipt, GrossUpQuote, ProvenTransactBundle), RailError> {
        self.unshield_via_relayer_detailed_with_quote(req, None)
            .await
    }

    /// Executes an exact round-denomination grossed-up withdrawal reusing an already-verified live
    /// `GrossUpQuote` (when provided by a caller that pre-checked minimums & fee guardrails before
    /// loading the local Groth16 prover), avoiding a redundant `/config` Tor round-trip.
    pub async fn unshield_via_relayer_detailed_with_quote(
        &self,
        req: UnshieldRequest,
        prechecked_quote: Option<GrossUpQuote>,
    ) -> Result<(RailTxReceipt, GrossUpQuote, ProvenTransactBundle), RailError> {
        let asset = resolve_asset_by_symbol(&req.asset_symbol)?;
        let relayer = self.resolve_relayer_by_url(&req.relayer_url)?;

        let quote = match prechecked_quote {
            Some(q) => {
                if q.recipient_net_units != req.target_net_units {
                    return Err(RailError::Protocol(format!(
                        "prechecked quote net amount ({}) does not match requested target_net_units ({})",
                        q.recipient_net_units, req.target_net_units
                    )));
                }
                q
            }
            None => {
                self.quote_withdrawal(asset.symbol, req.target_net_units, &relayer)
                    .await?
            }
        };
        let _ = self.sync_asset(asset.symbol).await?;

        let unspent = self.unspent_utxos(asset.symbol)?;
        let note_refs: Vec<ShieldedNoteRef> = unspent
            .iter()
            .map(|u| ShieldedNoteRef {
                leaf_index: u.leaf_index,
                amount_units: u.amount,
            })
            .collect();

        let plan = match plan_withdrawal(&note_refs, quote)? {
            WithdrawalSelection::Ready(plan) => plan,
            WithdrawalSelection::RequiresConsolidation {
                total_balance_units,
                max_two_input_units,
                needed_units,
                min_merge_rounds_needed,
            } => {
                return Err(RailError::ConsolidationRequired {
                    asset_symbol: asset.symbol.to_string(),
                    total_balance_units,
                    max_two_input_units,
                    needed_units,
                    min_merge_rounds_needed,
                });
            }
        };

        let mint = asset.mint_pubkey(self.network);
        let (recipient_ext, fee_recipient_ext) = if asset.is_native_sol {
            (req.destination_pubkey, relayer.fee_recipient)
        } else {
            let recipient_ata = derive_associated_token_address(&req.destination_pubkey, &mint)?;
            let fee_ata = derive_associated_token_address(&relayer.fee_recipient, &mint)?;
            (recipient_ata, fee_ata)
        };

        let proven = self
            .prove_join_split_async(
                asset,
                plan,
                &unspent,
                &recipient_ext,
                &fee_recipient_ext,
                None,
            )
            .await?;

        let sig = self
            .submit_relayed_withdrawal(asset, &relayer, &req.destination_pubkey, &proven)
            .await?;

        Ok((
            RailTxReceipt {
                signature: sig,
                slot: None,
            },
            quote,
            proven,
        ))
    }

    /// Executes a standalone UTXO consolidation round with an explicit `MergeStrategy`.
    ///
    /// Enforces Guardrail #1:
    /// - Under default `OpportunisticOnDeposit`, returns `Ok(None)` without sending a
    ///   1-lamport Solscan fingerprint tx (merges happen automatically on real deposits).
    /// - Under `PermissionlessRelayerMicroWithdraw`, binds `recipient` strictly to the relayer's
    ///   own `fee_recipient` (or `fee_recipient_ata` for SPL) and verifies on-chain lamports
    ///   meet rent-exemption before planning or proving.
    pub async fn merge_utxos_with_strategy(
        &self,
        asset_symbol: &str,
        order: MergeOrder,
        strategy: MergeStrategy,
        relayer: &RelayerEndpointConfig,
        optional_payer: Option<&SigningKey>,
    ) -> Result<Option<(RailTxReceipt, ProvenTransactBundle)>, RailError> {
        let asset = resolve_asset_by_symbol(asset_symbol)?;
        let _ = self.sync_asset(asset.symbol).await?;
        let unspent = self.unspent_utxos(asset.symbol)?;
        if unspent.len() < 2 {
            return Ok(None);
        }

        if matches!(strategy, MergeStrategy::OpportunisticOnDeposit) {
            return Ok(None);
        }

        let note_refs: Vec<ShieldedNoteRef> = unspent
            .iter()
            .map(|u| ShieldedNoteRef {
                leaf_index: u.leaf_index,
                amount_units: u.amount,
            })
            .collect();

        let mint = asset.mint_pubkey(self.network);

        // Guardrail #1: for permissionless micro-withdrawals (ext_amount = -1), verify that
        // `relayer.supports_micro_merge` AND the recipient account (`fee_recipient` or
        // `fee_recipient_ata`) is ALREADY rent-exempt on-chain.
        let checked_strategy = match strategy {
            MergeStrategy::PermissionlessRelayerMicroWithdraw {
                relayer_fee_units,
                recipient_is_rent_exempt: caller_claim,
            } => {
                if !relayer.supports_micro_merge {
                    return Err(RailError::Protocol(format!(
                        "relayer '{}' does not support permissionless micro-merge (ext_amount = -1); configure an independent relayer or consolidate on next deposit",
                        relayer.name
                    )));
                }
                let (sink_account, min_rent) = if asset.is_native_sol {
                    (
                        relayer.fee_recipient,
                        self.chain.fetch_rent_exemption_lamports(0).await?,
                    )
                } else {
                    (
                        derive_associated_token_address(&relayer.fee_recipient, &mint)?,
                        self.chain.fetch_rent_exemption_lamports(165).await?,
                    )
                };
                let lamports = self.chain.fetch_account_lamports(&sink_account).await?;
                let verified_rent_exempt = caller_claim && lamports >= min_rent;
                MergeStrategy::PermissionlessRelayerMicroWithdraw {
                    relayer_fee_units,
                    recipient_is_rent_exempt: verified_rent_exempt,
                }
            }
            other => other,
        };

        let Some(plan) = plan_merge_round(&note_refs, order, checked_strategy)? else {
            return Ok(None);
        };

        let (recipient_ext, fee_recipient_ext) = if asset.is_native_sol {
            (relayer.fee_recipient, relayer.fee_recipient)
        } else {
            let fee_ata = derive_associated_token_address(&relayer.fee_recipient, &mint)?;
            (fee_ata, fee_ata)
        };

        let proven = self
            .prove_join_split_async(
                asset,
                plan,
                &unspent,
                &recipient_ext,
                &fee_recipient_ext,
                None,
            )
            .await?;

        let sig = if plan.ext_amount < 0 {
            self.submit_relayed_withdrawal(asset, relayer, &relayer.fee_recipient, &proven)
                .await?
        } else {
            let payer = optional_payer.ok_or_else(|| {
                RailError::Protocol(
                    "MinimalDepositTopUp merge requires a user SigningKey payer".to_string(),
                )
            })?;
            let onchain_cfg =
                fetch_onchain_global_config(self.chain.as_ref(), &self.program_id).await?;
            if onchain_cfg.deposit_fee_rate > relayer.max_allowed_fee_bps {
                return Err(RailError::GrossUp(
                    GrossUpError::FeeRateExceedsClientGuardrail {
                        fee_bps: onchain_cfg.deposit_fee_rate,
                        max_allowed_bps: relayer.max_allowed_fee_bps,
                    },
                ));
            }
            let signer_pk = SolanaPubkey::new(payer.verifying_key().to_bytes());
            let ix = if asset.is_native_sol {
                build_sol_transact_instruction(
                    &self.program_id,
                    &proven.proof,
                    proven.ext_data_minified,
                    &proven.encrypted_output1,
                    &proven.encrypted_output2,
                    &relayer.fee_recipient,
                    &relayer.fee_recipient,
                    &signer_pk,
                )?
            } else {
                let signer_ata = derive_associated_token_address(&signer_pk, &mint)?;
                build_spl_transact_instruction(
                    &self.program_id,
                    &mint,
                    &proven.proof,
                    proven.ext_data_minified,
                    &proven.encrypted_output1,
                    &proven.encrypted_output2,
                    &signer_pk,
                    &signer_ata,
                    &relayer.fee_recipient,
                    &recipient_ext,
                    &fee_recipient_ext,
                )?
            };
            let bh = self.chain.fetch_latest_blockhash().await?;
            let (tx_bytes, _) = self
                .compile_and_sign_deposit_tx(payer, &bh, &ix, relayer, false)
                .await?;
            self.chain.send_raw_transaction(&tx_bytes).await?
        };

        Ok(Some((
            RailTxReceipt {
                signature: sig,
                slot: None,
            },
            proven,
        )))
    }

    /// Compiles and signs a user-paid Privacy Cash deposit / top-up transaction cleanly within
    /// Solana wire limits:
    /// 1. When `relayer.lookup_table_address` is configured (e.g. Privacy Cash Mainnet ALT
    ///    `HEN49U2ySJ85Vc78qprSW9y6mFDhs1NczRxyppNHjofe`), fetches the on-chain ALT via
    ///    `getAccountInfo` and compiles a Ledger- and relayer-compatible **Versioned v0 (`0x80`)**
    ///    transaction strictly `<= 1,232` bytes.
    /// 2. Always tries standard **Versioned v0 without ALT** (`<= 1,232` bytes) NEXT before
    ///    falling back to v1 (ensures Devnet & Mainnet direct-RPC single deposits always emit
    ///    standard universally accepted v0 transactions!).
    /// 3. For direct RPC submission (`submit_via_relayer == false`) ONLY when standard v0 exceeds
    ///    `1,232` bytes, falls back to **SIMD-0385 Transaction v1 (`0x81`, `<= 4,096` bytes)**.
    async fn compile_and_sign_deposit_tx(
        &self,
        payer: &SigningKey,
        blockhash: &[u8; 32],
        transact_ix: &SolanaInstruction,
        relayer: &RelayerEndpointConfig,
        submit_via_relayer: bool,
    ) -> Result<(Vec<u8>, String), RailError> {
        let cu_ix = build_compute_unit_limit_ix(400_000);
        let with_cu = [cu_ix, transact_ix.clone()];

        // 1. Try v0 + ALT when configured.
        if let Some(alt_addr) = relayer.lookup_table_address {
            let alt_res = self.chain.fetch_address_lookup_table(&alt_addr).await;
            match alt_res {
                Ok(alt) => {
                    if let Ok(v0) = compile_and_sign_v0_tx(payer, blockhash, &with_cu, &[alt]) {
                        return Ok(v0);
                    }
                }
                Err(err) if submit_via_relayer => return Err(err),
                Err(_) => {}
            }
        }

        // 2. Always try standard Versioned v0 without ALT BEFORE SIMD-0385 v1.
        match compile_and_sign_v0_tx(payer, blockhash, &with_cu, &[]) {
            Ok(v0) => return Ok(v0),
            Err(err) if submit_via_relayer => {
                return Err(RailError::Protocol(format!(
                    "{err}; configure relayer.lookup_table_address (e.g. Mainnet ALT) for relayed deposits"
                )));
            }
            Err(_) => {}
        }

        // 3. Direct RPC fallback ONLY when v0 exceeds 1,232 B: SIMD-0385 Transaction v1 (<= 4,096 B).
        compile_and_sign_v1_tx(
            payer,
            blockhash,
            std::slice::from_ref(transact_ix),
            TxV1Config::privacy_cash_default(),
        )
    }

    async fn submit_relayed_withdrawal(
        &self,
        asset: &PrivacyCashAssetSpec,
        relayer: &RelayerEndpointConfig,
        recipient_wallet: &SolanaPubkey,
        proven: &ProvenTransactBundle,
    ) -> Result<String, RailError> {
        let mint = asset.mint_pubkey(self.network);
        let (tree_token_pda, _) = derive_tree_token_pda(&self.program_id)?;
        let (global_config_pda, _) = derive_global_config_pda(&self.program_id)?;
        let nfs = derive_nullifier_pdas(
            &self.program_id,
            &proven.proof.input_nullifiers[0],
            &proven.proof.input_nullifiers[1],
        )?;

        if asset.is_native_sol {
            let (tree_pda, _) = derive_sol_tree_pda(&self.program_id)?;
            let body = RelayerSolWithdrawRequest {
                serialized_proof: BASE64.encode(&proven.instruction_data),
                tree_account: tree_pda.to_base58(),
                nullifier0_pda: nfs.nullifier0.to_base58(),
                nullifier1_pda: nfs.nullifier1.to_base58(),
                nullifier2_pda: nfs.nullifier2_crosscheck.to_base58(),
                nullifier3_pda: nfs.nullifier3_crosscheck.to_base58(),
                tree_token_account: tree_token_pda.to_base58(),
                global_config_account: global_config_pda.to_base58(),
                recipient: recipient_wallet.to_base58(),
                fee_recipient_account: relayer.fee_recipient.to_base58(),
                ext_amount: proven.plan.ext_amount,
                encrypted_output1: BASE64.encode(&proven.encrypted_output1),
                encrypted_output2: BASE64.encode(&proven.encrypted_output2),
                fee: proven.plan.fee_units,
                lookup_table_address: relayer.lookup_table_address.map(|k| k.to_base58()),
            };
            self.relayer_transport
                .submit_sol_withdraw(relayer, &body)
                .await
        } else {
            let (tree_pda, _) = derive_spl_tree_pda(&self.program_id, &mint)?;
            let tree_ata = derive_associated_token_address(&global_config_pda, &mint)?;
            let recipient_ata = derive_associated_token_address(recipient_wallet, &mint)?;
            let fee_recipient_ata = derive_associated_token_address(&relayer.fee_recipient, &mint)?;
            let body = RelayerSplWithdrawRequest {
                serialized_proof: BASE64.encode(&proven.instruction_data),
                tree_account: tree_pda.to_base58(),
                nullifier0_pda: nfs.nullifier0.to_base58(),
                nullifier1_pda: nfs.nullifier1.to_base58(),
                nullifier2_pda: nfs.nullifier2_crosscheck.to_base58(),
                nullifier3_pda: nfs.nullifier3_crosscheck.to_base58(),
                tree_token_account: tree_token_pda.to_base58(),
                global_config_account: global_config_pda.to_base58(),
                recipient: recipient_wallet.to_base58(),
                fee_recipient_account: relayer.fee_recipient.to_base58(),
                ext_amount: proven.plan.ext_amount,
                fee: proven.plan.fee_units,
                lookup_table_address: relayer.lookup_table_address.map(|k| k.to_base58()),
                tree_ata: tree_ata.to_base58(),
                recipient_ata: recipient_ata.to_base58(),
                mint_address: mint.to_base58(),
                fee_recipient_token_account: fee_recipient_ata.to_base58(),
            };
            self.relayer_transport
                .submit_spl_withdraw(relayer, &body)
                .await
        }
    }

    /// Executes an asymmetric V3 ECIES shielded-to-shielded transfer via an explicitly requested
    /// registered relayer URL (or the active relayer when `relayer_url` is `None`).
    pub async fn shielded_transfer_via_relayer(
        &self,
        req: ShieldedTransferRequest,
        relayer_url: Option<&str>,
    ) -> Result<RailTxReceipt, RailError> {
        let asset = resolve_asset_by_symbol(&req.asset_symbol)?;
        let relayer = match relayer_url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(url) => self.resolve_relayer_by_url(url)?,
            None => self.active_relayer()?,
        };
        if !relayer.supports_micro_merge {
            return Err(RailError::Protocol(
                "Privacy Cash on-chain utils.rs:111 rejects ext_amount == 0; shielded_transfer requires a permissionless relayer supporting ext_amount = -1 micro-withdrawals"
                    .to_string(),
            ));
        }

        // Strictly validate BOTH 32-byte recipient keys before any proving or network call:
        // 1) canonical BN254 Fr Poseidon UTXO pubkey (`len == 32`, `0 < x < Fr::MODULUS`)
        // 2) contributory X25519 viewing pubkey (`len == 32`, rejects all-zero / low-order points)
        let (utxo_pubkey_be, _recipient_pub_fr) =
            parse_canonical_bn254_fr_be_hex(&req.recipient_utxo_pubkey_hex)?;
        let viewing_pubkey_x25519 = parse_x25519_pubkey_hex(&req.recipient_viewing_pubkey_hex)?;
        let recipient_address = ShieldedRecipientAddress {
            utxo_pubkey_be,
            viewing_pubkey_x25519,
        };

        let _ = self.sync_asset(asset.symbol).await?;
        let onchain_cfg = fetch_onchain_global_config(self.chain.as_ref(), &self.program_id).await?;
        if onchain_cfg.withdrawal_fee_rate > relayer.max_allowed_fee_bps {
            return Err(RailError::GrossUp(
                GrossUpError::FeeRateExceedsClientGuardrail {
                    fee_bps: onchain_cfg.withdrawal_fee_rate,
                    max_allowed_bps: relayer.max_allowed_fee_bps,
                },
            ));
        }

        let unspent = self.unspent_utxos(asset.symbol)?;
        let note_refs: Vec<ShieldedNoteRef> = unspent
            .iter()
            .map(|u| ShieldedNoteRef {
                leaf_index: u.leaf_index,
                amount_units: u.amount,
            })
            .collect();

        let mint = asset.mint_pubkey(self.network);
        let (sink_account, min_rent) = if asset.is_native_sol {
            (
                relayer.fee_recipient,
                self.chain.fetch_rent_exemption_lamports(0).await?,
            )
        } else {
            (
                derive_associated_token_address(&relayer.fee_recipient, &mint)?,
                self.chain.fetch_rent_exemption_lamports(165).await?,
            )
        };
        let lamports = self.chain.fetch_account_lamports(&sink_account).await?;
        let cfg = self.relayer_transport.fetch_config(&relayer).await?;
        let sched = cfg.to_fee_schedule(asset, &relayer)?;

        let strategy = MergeStrategy::PermissionlessRelayerMicroWithdraw {
            relayer_fee_units: sched.flat_fee_units,
            recipient_is_rent_exempt: lamports >= min_rent,
        };

        let plan = match plan_shielded_transfer(&note_refs, req.amount_units, strategy)? {
            WithdrawalSelection::Ready(p) => p,
            WithdrawalSelection::RequiresConsolidation {
                total_balance_units,
                max_two_input_units,
                needed_units,
                min_merge_rounds_needed,
            } => {
                return Err(RailError::ConsolidationRequired {
                    asset_symbol: asset.symbol.to_string(),
                    total_balance_units,
                    max_two_input_units,
                    needed_units,
                    min_merge_rounds_needed,
                });
            }
        };

        let (recipient_ext, fee_recipient_ext) = if asset.is_native_sol {
            (relayer.fee_recipient, relayer.fee_recipient)
        } else {
            let fee_ata = derive_associated_token_address(&relayer.fee_recipient, &mint)?;
            (fee_ata, fee_ata)
        };

        let proven = self
            .prove_join_split_async(
                asset,
                plan,
                &unspent,
                &recipient_ext,
                &fee_recipient_ext,
                Some(recipient_address),
            )
            .await?;

        let sig = self
            .submit_relayed_withdrawal(asset, &relayer, &relayer.fee_recipient, &proven)
            .await?;

        Ok(RailTxReceipt {
            signature: sig,
            slot: None,
        })
    }
}

#[async_trait]
impl PrivacyRail for PrivacyCashClient {
    fn rail_id(&self) -> &'static str {
        "privacy-cash-native-rust"
    }

    fn program_id(&self, network: NetworkKind) -> &'static str {
        privacy_cash_program_id(network)
    }

    fn supported_assets(&self) -> Vec<SupportedAsset> {
        privacy_cash_supported_assets()
    }

    async fn sync(&self) -> Result<AnonymityMetrics, RailError> {
        // Sync native SOL tree as primary heartbeat; additional SPL trees sync on demand.
        let report = self.sync_asset("SOL").await?;
        Ok(AnonymityMetrics {
            rail_id: report.rail_id,
            program_id: self.program_id.to_base58(),
            merkle_height: PRIVACY_CASH_MERKLE_HEIGHT,
            synced_commitments: report.total_commitments,
            synced_nullifiers: report.total_nullifiers,
            local_proving_enabled: true,
            sdk_metadata_leaks_eliminated: true,
        })
    }

    async fn shield(&self, _req: ShieldRequest) -> Result<RailTxReceipt, RailError> {
        // Deposits on Privacy Cash require a user-signed Solana payer (`deposit.ts:363`).
        // Call `shield_with_signer(...)` with the stealth/Ghost/source Ed25519 signer.
        Err(RailError::Protocol(
            "Privacy Cash deposits require a transaction signer; call PrivacyCashClient::shield_with_signer"
                .to_string(),
        ))
    }

    async fn unshield_via_relayer(&self, req: UnshieldRequest) -> Result<RailTxReceipt, RailError> {
        let (receipt, _, _) = self.unshield_via_relayer_detailed(req).await?;
        Ok(receipt)
    }

    async fn shielded_transfer(
        &self,
        req: ShieldedTransferRequest,
    ) -> Result<RailTxReceipt, RailError> {
        self.shielded_transfer_via_relayer(req, None).await
    }

    async fn merge_utxos(&self, asset_symbol: &str) -> Result<Option<RailTxReceipt>, RailError> {
        let relayer = self.active_relayer()?;
        let res = self
            .merge_utxos_with_strategy(
                asset_symbol,
                MergeOrder::SmallestFirst,
                self.default_merge_strategy,
                &relayer,
                None,
            )
            .await?;
        Ok(res.map(|(receipt, _)| receipt))
    }

    async fn anonymity_metrics(&self) -> Result<AnonymityMetrics, RailError> {
        let cache = self
            .cache
            .lock()
            .map_err(|_| RailError::Internal("cache mutex poisoned".to_string()))?;
        let mut total_commitments = 0u64;
        let mut total_nullifiers = 0u64;
        for asset in PRIVACY_CASH_ASSETS {
            let rid = cache_rail_id(self.network, asset);
            total_commitments = total_commitments.saturating_add(
                cache
                    .verified_leaf_count_for_rail(&rid)
                    .map_err(|e| RailError::Cache(e.to_string()))?,
            );
            total_nullifiers = total_nullifiers.saturating_add(
                cache
                    .spent_nullifier_count_for_rail(&rid)
                    .map_err(|e| RailError::Cache(e.to_string()))?,
            );
        }
        Ok(AnonymityMetrics {
            rail_id: self.rail_id().to_string(),
            program_id: self.program_id.to_base58(),
            merkle_height: PRIVACY_CASH_MERKLE_HEIGHT,
            synced_commitments: total_commitments,
            synced_nullifiers: total_nullifiers,
            local_proving_enabled: true,
            sdk_metadata_leaks_eliminated: true,
        })
    }
}
