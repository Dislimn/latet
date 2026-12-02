//! Permissionless & configurable non-custodial relayer client for Privacy Cash.
//!
//! Verified primary source (`Privacy-Cash/privacy-cash/anchor/programs/zkcash/src/lib.rs`):
//! there is **NO on-chain relayer whitelist** — any `signer` can submit valid Groth16 proofs,
//! and `fee_recipient_account` is proof-committed via `ext_data_hash`.
//!
//! Supports BOTH Privacy Cash's hosted relayer (`https://api3.privacycash.org`) AND arbitrary
//! independent / self-hosted relayers with a hard compile/runtime guard blocking leaky SDK
//! endpoints (`/utxos/indices`, `/merkle/proofv2`, `/utxos/check`).

use crate::assets::PrivacyCashAssetSpec;
use crate::gross_up::{
    FeeBasis, WithdrawalFeeSchedule, CLIENT_MAX_ALLOWED_FEE_BPS, PRIVACY_CASH_DEFAULT_FEE_BPS,
};
use crate::protocol::{
    inspect_partially_signed_tx, parse_transact_ix_data, AddressLookupTableAccount, ParsedSignedTx,
    SolanaTxWireVersion, PRIVACY_CASH_HOSTED_FEE_RECIPIENT,
};
use crate::sync::{
    is_retryable_net_privacy_error, is_retryable_read_http_status, sleep_with_cancel,
    RpcRetryPolicy,
};
use crate::token_ops::{parse_token_or_system_ix, ParsedTokenOrSystemIx};
use crate::{
    RailError, PRIVACY_CASH_DEFAULT_RELAYER_URL, PRIVACY_CASH_MAINNET_ALT,
    PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use zk_net_privacy::{
    CompartmentIsolationKey, PrivacyHttpMethod, PrivacyHttpRequest, PrivacyTransport,
};
use zk_wallet_core::{NetworkKind, SolanaPubkey};

/// Forbidden leaky endpoints from `privacy-cash-sdk` that our native Rust client MUST NEVER call.
const FORBIDDEN_LEAKY_PATHS: &[&str] = &["/utxos/indices", "/merkle/proofv2", "/utxos/check"];

/// Configuration for a non-custodial Privacy Cash relayer (hosted or independent/custom).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerEndpointConfig {
    pub name: String,
    pub base_url: String,
    /// Relayer's funded fee recipient address (committed in `ext_data_hash` and also used as
    /// guaranteed rent-exempt sink for permissionless micro-merges).
    pub fee_recipient: SolanaPubkey,
    /// Percentage fee basis (`GrossDebit` for hosted `api3.privacycash.org`, `NetOutput` for
    /// independent net-basis relayers).
    pub fee_basis: FeeBasis,
    /// Optional Solana Address Lookup Table address used by the relayer for v0 transactions.
    pub lookup_table_address: Option<SolanaPubkey>,
    /// Client-side maximum acceptable fee rate in basis points (default: 500 bps = 5%).
    pub max_allowed_fee_bps: u16,
    /// Whether this relayer permits permissionless `ext_amount = -1` micro-merges (false for
    /// hosted `api3.privacycash.org`, true for custom/independent relayers that support it).
    pub supports_micro_merge: bool,
    /// Optional non-custodial 1-tx atomic flash-sponsor pubkey for `0 SOL` USDC/USDT/SPL
    /// stealth receives (`None` for hosted `api3.privacycash.org`; set on flash-sponsor relayers).
    #[serde(default)]
    pub flash_sponsor_pubkey: Option<SolanaPubkey>,
}

impl RelayerEndpointConfig {
    /// Default Privacy Cash hosted relayer (`https://api3.privacycash.org`).
    pub fn privacy_cash_hosted(network: NetworkKind) -> Self {
        let alt = match network {
            NetworkKind::Mainnet => Some(
                SolanaPubkey::from_base58(PRIVACY_CASH_MAINNET_ALT)
                    .expect("static Mainnet ALT pubkey"),
            ),
            NetworkKind::Devnet => None,
        };
        Self {
            name: "Privacy Cash Hosted Relayer".to_string(),
            base_url: PRIVACY_CASH_DEFAULT_RELAYER_URL.to_string(),
            fee_recipient: SolanaPubkey::from_base58(PRIVACY_CASH_HOSTED_FEE_RECIPIENT)
                .expect("static hosted fee recipient"),
            fee_basis: FeeBasis::GrossDebit,
            lookup_table_address: alt,
            max_allowed_fee_bps: CLIENT_MAX_ALLOWED_FEE_BPS,
            supports_micro_merge: false,
            flash_sponsor_pubkey: None,
        }
    }

    /// Configures an independent/custom permissionless Privacy Cash relayer.
    pub fn custom_independent(
        name: impl Into<String>,
        base_url: impl Into<String>,
        fee_recipient: SolanaPubkey,
        fee_basis: FeeBasis,
        lookup_table_address: Option<SolanaPubkey>,
        supports_micro_merge: bool,
    ) -> Self {
        Self {
            name: name.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            fee_recipient,
            fee_basis,
            lookup_table_address,
            max_allowed_fee_bps: CLIENT_MAX_ALLOWED_FEE_BPS,
            supports_micro_merge,
            flash_sponsor_pubkey: None,
        }
    }

    /// Attaches a non-custodial 1-tx atomic flash-sponsor pubkey to this relayer endpoint.
    pub fn with_flash_sponsor(mut self, sponsor_pubkey: SolanaPubkey) -> Self {
        self.flash_sponsor_pubkey = Some(sponsor_pubkey);
        self
    }
}

/// JSON response returned by `GET <relayer>/config` (verified against live `api3.privacycash.org/config`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayerConfigResponse {
    pub withdraw_fee_rate: f64,
    #[serde(default)]
    pub deposit_fee_rate: f64,
    #[serde(default)]
    pub withdraw_rent_fee: f64,
    #[serde(default)]
    pub rent_fees: BTreeMap<String, f64>,
    #[serde(default)]
    pub minimum_withdrawal: BTreeMap<String, f64>,
}

impl RelayerConfigResponse {
    /// Converts a relayer's JSON `/config` response into a safe integer `WithdrawalFeeSchedule`
    /// for `asset`, clamping floats via ceiling conversion and enforcing `max_allowed_fee_bps`.
    pub fn to_fee_schedule(
        &self,
        asset: &PrivacyCashAssetSpec,
        relayer: &RelayerEndpointConfig,
    ) -> Result<WithdrawalFeeSchedule, RailError> {
        if !self.withdraw_fee_rate.is_finite() || self.withdraw_fee_rate < 0.0 {
            return Err(RailError::Transport(
                "relayer returned invalid withdraw_fee_rate".to_string(),
            ));
        }
        let fee_bps_f = (self.withdraw_fee_rate * 10_000.0).round();
        if fee_bps_f < 0.0 || fee_bps_f > 10_000.0 {
            return Err(RailError::Transport(format!(
                "relayer withdraw_fee_rate out of bounds: {}",
                self.withdraw_fee_rate
            )));
        }
        let fee_bps = fee_bps_f as u16;
        let units = asset.units_per_token() as f64;

        let flat_tokens = self
            .rent_fees
            .get(asset.relayer_token_key)
            .copied()
            .unwrap_or_else(|| {
                if asset.is_native_sol && self.withdraw_rent_fee > 0.0 {
                    self.withdraw_rent_fee
                } else {
                    (asset.default_flat_fee_units as f64) / units
                }
            });
        if !flat_tokens.is_finite() || flat_tokens < 0.0 {
            return Err(RailError::Transport(
                "relayer returned invalid rent_fee".to_string(),
            ));
        }
        // Ceiling converts fractional token rent fees to integer base units so we never underpay.
        let flat_fee_units = (flat_tokens * units).ceil() as u64;

        let min_tokens = self
            .minimum_withdrawal
            .get(asset.relayer_token_key)
            .copied()
            .unwrap_or_else(|| (asset.default_min_withdrawal_units as f64) / units);
        let min_withdrawal_units = if min_tokens.is_finite() && min_tokens > 0.0 {
            (min_tokens * units).ceil() as u64
        } else {
            asset.default_min_withdrawal_units
        };

        Ok(WithdrawalFeeSchedule {
            fee_bps,
            flat_fee_units,
            min_withdrawal_units,
            max_allowed_fee_bps: relayer.max_allowed_fee_bps,
            fee_basis: relayer.fee_basis,
        })
    }

    /// Static default config matching live `api3.privacycash.org/config` for offline quoting/tests.
    pub fn default_static() -> Self {
        let mut rent_fees = BTreeMap::new();
        rent_fees.insert("sol".to_string(), 0.006);
        rent_fees.insert("usdc".to_string(), 0.423);
        rent_fees.insert("usdt".to_string(), 0.423);
        rent_fees.insert("zec".to_string(), 0.00059);
        rent_fees.insert("ore".to_string(), 0.00528);
        rent_fees.insert("newstore".to_string(), 0.00521);
        rent_fees.insert("store".to_string(), 0.00491);
        rent_fees.insert("jlusdc".to_string(), 0.395);
        rent_fees.insert("jlwsol".to_string(), 0.00571);

        let mut minimum_withdrawal = BTreeMap::new();
        minimum_withdrawal.insert("sol".to_string(), 0.01);
        minimum_withdrawal.insert("usdc".to_string(), 2.0);
        minimum_withdrawal.insert("usdt".to_string(), 2.0);
        minimum_withdrawal.insert("ore".to_string(), 0.02);
        minimum_withdrawal.insert("newstore".to_string(), 0.02);
        minimum_withdrawal.insert("store".to_string(), 0.02);
        minimum_withdrawal.insert("zec".to_string(), 0.01);
        minimum_withdrawal.insert("jlusdc".to_string(), 2.0);
        minimum_withdrawal.insert("jlwsol".to_string(), 0.01);

        Self {
            withdraw_fee_rate: (PRIVACY_CASH_DEFAULT_FEE_BPS as f64) / 10_000.0,
            deposit_fee_rate: 0.0,
            withdraw_rent_fee: 0.006,
            rent_fees,
            minimum_withdrawal,
        }
    }
}

/// Exact JSON body for `POST /withdraw` (native SOL, `withdraw.ts:257-274`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayerSolWithdrawRequest {
    pub serialized_proof: String,
    pub tree_account: String,
    #[serde(rename = "nullifier0PDA")]
    pub nullifier0_pda: String,
    #[serde(rename = "nullifier1PDA")]
    pub nullifier1_pda: String,
    #[serde(rename = "nullifier2PDA")]
    pub nullifier2_pda: String,
    #[serde(rename = "nullifier3PDA")]
    pub nullifier3_pda: String,
    pub tree_token_account: String,
    pub global_config_account: String,
    pub recipient: String,
    pub fee_recipient_account: String,
    pub ext_amount: i64,
    pub encrypted_output1: String,
    pub encrypted_output2: String,
    pub fee: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookup_table_address: Option<String>,
}

/// Exact JSON body for `POST /withdraw/spl` (SPL tokens, `withdrawSPL.ts:309-328`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayerSplWithdrawRequest {
    pub serialized_proof: String,
    pub tree_account: String,
    #[serde(rename = "nullifier0PDA")]
    pub nullifier0_pda: String,
    #[serde(rename = "nullifier1PDA")]
    pub nullifier1_pda: String,
    #[serde(rename = "nullifier2PDA")]
    pub nullifier2_pda: String,
    #[serde(rename = "nullifier3PDA")]
    pub nullifier3_pda: String,
    pub tree_token_account: String,
    pub global_config_account: String,
    pub recipient: String,
    pub fee_recipient_account: String,
    pub ext_amount: i64,
    pub fee: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookup_table_address: Option<String>,
    pub tree_ata: String,
    pub recipient_ata: String,
    pub mint_address: String,
    pub fee_recipient_token_account: String,
}

/// Exact JSON body for `POST /deposit` and `POST /deposit/spl` (`deposit.ts:400`, `depositSPL.ts:480`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayerSignedDepositRequest {
    pub signed_transaction: String,
    pub sender_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mint_address: Option<String>,
}

/// Request body for `POST /flash-sponsor/spl` (1-tx atomic flash-sponsor for `0 SOL` SPL receives).
///
/// The client partially signs `[System::Transfer(Sponsor -> S, 1_907_040),
/// PrivacyCash::TransactSpl(S -> Pool -> Master Vault UTXO), SPL::CloseAccount(S_ata -> Sponsor)]`
/// with `S`, and the non-custodial sponsor verifies all 3 instructions before co-signing slot 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayerFlashSponsorSplRequest {
    pub partially_signed_transaction: String,
    pub stealth_signer: String,
    pub mint_address: String,
    pub sponsor_advance_lamports: u64,
    pub expected_reclaimed_rent_lamports: u64,
}

/// Verified audit summary of a partially-signed 1-tx atomic flash-sponsor SPL transaction,
/// checked by a non-custodial sponsor BEFORE co-signing slot 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFlashSponsorTx {
    pub parsed: ParsedSignedTx,
    pub sponsor_pubkey: SolanaPubkey,
    pub stealth_pubkey: SolanaPubkey,
    pub stealth_ata: SolanaPubkey,
    pub mint: SolanaPubkey,
    pub sponsor_advance_lamports: u64,
    pub shielded_token_units: u64,
}

/// Hard ceiling on priority fees a non-custodial flash-sponsor will ever co-sign (`50,000` lamports).
///
/// Against a standard `2,039,280` lamport SPL ATA rent refund, `1,907,040` nullifier rent advance,
/// and `10,000` 2-signature base tx fee, capping priority fees at `50,000` lamports guarantees the
/// sponsor always remains strictly net-positive (`>= +72,240` lamports) and blocks priority-fee
/// drain attacks (`SetComputeUnitPrice` on v0 or `priority_fee_lamports` on SIMD-0385 v1).
pub const MAX_FLASH_SPONSOR_PRIORITY_FEE_LAMPORTS: u64 = 50_000;

/// Hard ceiling on compute unit limits a non-custodial flash-sponsor will co-sign (`600,000` CU).
pub const MAX_FLASH_SPONSOR_COMPUTE_UNIT_LIMIT: u32 = 600_000;

/// Solana runtime default compute-unit limit per non-ComputeBudget instruction (`200,000` CU).
const SOLANA_DEFAULT_CU_PER_IX: u32 = 200_000;

/// Non-custodial sponsor-side verification of a partially-signed 1-tx atomic flash-sponsor SPL tx
/// using the legacy `PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS` (`1,907,040`) advance constant.
///
/// For live Solana Mainnet/Devnet clusters where runtime rent differs (e.g. Mainnet `1,391,920`
/// or Devnet `705,550`), call [`verify_flash_sponsor_spl_tx_with_expected_rent`] with the live
/// `2 × getMinimumBalanceForRentExemption(9)` value.
pub fn verify_flash_sponsor_spl_tx(
    partial_tx_bytes: &[u8],
    sponsor_pubkey: SolanaPubkey,
    privacy_cash_program_id: SolanaPubkey,
    lookup_tables: &[AddressLookupTableAccount],
) -> Result<VerifiedFlashSponsorTx, RailError> {
    verify_flash_sponsor_spl_tx_with_expected_rent(
        partial_tx_bytes,
        sponsor_pubkey,
        privacy_cash_program_id,
        lookup_tables,
        PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS,
    )
}

/// Non-custodial sponsor-side verification of a partially-signed 1-tx atomic flash-sponsor SPL tx
/// against an explicit live `expected_nullifier_pair_rent` (`2 × getMinimumBalanceForRentExemption(9)`).
///
/// Verifies:
/// 1. Exact 2 signers `[sponsor_pubkey, stealth_pubkey]` and valid Ed25519 signature by `stealth_pubkey`.
/// 2. Strict fee & compute-budget guardrails blocking priority-fee drain attacks:
///    - On **SIMD-0385 v1**: `priority_fee_lamports.unwrap_or(0) <= MAX_FLASH_SPONSOR_PRIORITY_FEE_LAMPORTS`,
///      `compute_unit_limit <= MAX_FLASH_SPONSOR_COMPUTE_UNIT_LIMIT`, and zero `ComputeBudgetProgram` ixs.
///    - On **Legacy / v0**: inspects every `ComputeBudgetProgram` instruction, allowing ONLY a single
///      bounded `SetComputeUnitLimit` (`tag == 2`, `1..=600_000`) and a single bounded
///      `SetComputeUnitPrice` (`tag == 3`, `ceil(effective_cu_limit * micro_lamports / 1_000_000) <= 50_000`),
///      rejecting any other/unknown ComputeBudget tag.
/// 3. Exact 3 operational instructions:
///    - Ix 0: `System::Transfer(from = sponsor_pubkey, to = stealth_pubkey, lamports = expected_nullifier_pair_rent)`
///    - Ix 1: `PrivacyCash::transact_spl(ext_amount > 0, signer = stealth_pubkey, signer_token_account = stealth_ata)`,
///      AND `sponsor_pubkey` MUST NOT appear as a writable account in `ops[1]`.
///    - Ix 2: `SplToken::CloseAccount(account = stealth_ata, destination = sponsor_pubkey, authority = stealth_pubkey)`
/// 4. Zero extra instructions that could drain sponsor funds.
pub fn verify_flash_sponsor_spl_tx_with_expected_rent(
    partial_tx_bytes: &[u8],
    sponsor_pubkey: SolanaPubkey,
    privacy_cash_program_id: SolanaPubkey,
    lookup_tables: &[AddressLookupTableAccount],
    expected_nullifier_pair_rent: u64,
) -> Result<VerifiedFlashSponsorTx, RailError> {
    if expected_nullifier_pair_rent == 0 {
        return Err(RailError::Protocol(
            "expected_nullifier_pair_rent must be > 0".to_string(),
        ));
    }
    let (parsed, _signable, _offset) =
        inspect_partially_signed_tx(partial_tx_bytes, lookup_tables)?;
    if parsed.signers.len() != 2 || parsed.signers[0] != sponsor_pubkey {
        return Err(RailError::Protocol(
            "flash-sponsor tx must have exactly 2 signers with sponsor as fee payer (slot 0)"
                .to_string(),
        ));
    }
    let stealth_pubkey = parsed.signers[1];
    let cb_prog = SolanaPubkey::from_base58(crate::assets::COMPUTE_BUDGET_PROGRAM_ID_STR)
        .expect("compute budget id");

    let mut cb_ixs = Vec::new();
    let mut ops = Vec::new();
    for ix in &parsed.instructions {
        if ix.program_id == cb_prog {
            cb_ixs.push(ix);
        } else {
            ops.push(ix);
        }
    }

    if ops.len() != 3 {
        return Err(RailError::Protocol(format!(
            "flash-sponsor tx must contain exactly 3 operational instructions [Transfer, TransactSpl, CloseAccount], got {}",
            ops.len()
        )));
    }

    // Strict priority-fee & compute-unit guardrails for both SIMD-0385 v1 and Legacy/v0!
    match parsed.version {
        SolanaTxWireVersion::V1 => {
            if !cb_ixs.is_empty() {
                return Err(RailError::Protocol(
                    "flash-sponsor SIMD-0385 v1 tx must not contain ComputeBudgetProgram instructions"
                        .to_string(),
                ));
            }
            let v1_cfg = parsed.v1_config.ok_or_else(|| {
                RailError::Protocol("flash-sponsor v1 tx missing decoded TxV1Config".to_string())
            })?;
            let prio_fee = v1_cfg.priority_fee_lamports.unwrap_or(0);
            if prio_fee > MAX_FLASH_SPONSOR_PRIORITY_FEE_LAMPORTS {
                return Err(RailError::Protocol(format!(
                    "flash-sponsor rejected v1 priority_fee_lamports ({prio_fee}) exceeding cap ({MAX_FLASH_SPONSOR_PRIORITY_FEE_LAMPORTS})"
                )));
            }
            if let Some(cu_limit) = v1_cfg.compute_unit_limit {
                if cu_limit == 0 || cu_limit > MAX_FLASH_SPONSOR_COMPUTE_UNIT_LIMIT {
                    return Err(RailError::Protocol(format!(
                        "flash-sponsor rejected v1 compute_unit_limit ({cu_limit}) outside 1..={MAX_FLASH_SPONSOR_COMPUTE_UNIT_LIMIT}"
                    )));
                }
            }
        }
        SolanaTxWireVersion::V0 | SolanaTxWireVersion::Legacy => {
            let mut observed_cu_limit: Option<u32> = None;
            let mut observed_cu_price: Option<u64> = None;
            for cb_ix in &cb_ixs {
                if !cb_ix.accounts.is_empty() {
                    return Err(RailError::Protocol(
                        "flash-sponsor rejected ComputeBudget instruction with unexpected accounts"
                            .to_string(),
                    ));
                }
                let Some(&tag) = cb_ix.data.first() else {
                    return Err(RailError::Protocol(
                        "flash-sponsor rejected empty ComputeBudget instruction".to_string(),
                    ));
                };
                match tag {
                    // ComputeBudgetInstruction::SetComputeUnitLimit(u32)
                    2 => {
                        if cb_ix.data.len() != 5 {
                            return Err(RailError::Protocol(
                                "flash-sponsor rejected malformed SetComputeUnitLimit".to_string(),
                            ));
                        }
                        if observed_cu_limit.is_some() {
                            return Err(RailError::Protocol(
                                "flash-sponsor rejected duplicate SetComputeUnitLimit".to_string(),
                            ));
                        }
                        let units =
                            u32::from_le_bytes(cb_ix.data[1..5].try_into().expect("4B"));
                        if units == 0 || units > MAX_FLASH_SPONSOR_COMPUTE_UNIT_LIMIT {
                            return Err(RailError::Protocol(format!(
                                "flash-sponsor rejected SetComputeUnitLimit ({units}) outside 1..={MAX_FLASH_SPONSOR_COMPUTE_UNIT_LIMIT}"
                            )));
                        }
                        observed_cu_limit = Some(units);
                    }
                    // ComputeBudgetInstruction::SetComputeUnitPrice(u64 micro-lamports/CU)
                    3 => {
                        if cb_ix.data.len() != 9 {
                            return Err(RailError::Protocol(
                                "flash-sponsor rejected malformed SetComputeUnitPrice".to_string(),
                            ));
                        }
                        if observed_cu_price.is_some() {
                            return Err(RailError::Protocol(
                                "flash-sponsor rejected duplicate SetComputeUnitPrice".to_string(),
                            ));
                        }
                        let micro_lamports =
                            u64::from_le_bytes(cb_ix.data[1..9].try_into().expect("8B"));
                        observed_cu_price = Some(micro_lamports);
                    }
                    other => {
                        return Err(RailError::Protocol(format!(
                            "flash-sponsor rejected disallowed ComputeBudget instruction tag {other}"
                        )));
                    }
                }
            }
            if let Some(micro_lamports) = observed_cu_price {
                // Solana defaults to `200_000 * non_cb_ix_count` CU (600,000 for 3 ops) if omitted.
                let default_cu = (ops.len() as u32) * SOLANA_DEFAULT_CU_PER_IX;
                let effective_cu = observed_cu_limit.unwrap_or(default_cu) as u128;
                let numerator = effective_cu
                    .checked_mul(micro_lamports as u128)
                    .and_then(|v| v.checked_add(999_999))
                    .ok_or_else(|| {
                        RailError::Protocol("flash-sponsor priority fee overflow".to_string())
                    })?;
                let ceil_priority_fee = numerator / 1_000_000u128;
                if ceil_priority_fee > MAX_FLASH_SPONSOR_PRIORITY_FEE_LAMPORTS as u128 {
                    return Err(RailError::Protocol(format!(
                        "flash-sponsor rejected v0 SetComputeUnitPrice priority fee ({ceil_priority_fee} lamports) exceeding cap ({MAX_FLASH_SPONSOR_PRIORITY_FEE_LAMPORTS})"
                    )));
                }
            }
        }
    }

    // Ix 0: System::Transfer(Sponsor -> Stealth, exact live 2x nullifier rent)
    let advance_lamports = match parse_token_or_system_ix(ops[0])? {
        Some(ParsedTokenOrSystemIx::SystemTransfer { from, to, lamports })
            if from == sponsor_pubkey
                && to == stealth_pubkey
                && lamports == expected_nullifier_pair_rent =>
        {
            lamports
        }
        _ => {
            return Err(RailError::Protocol(format!(
                "flash-sponsor Ix 0 must transfer exact {expected_nullifier_pair_rent} lamports from sponsor to stealth"
            )));
        }
    };

    // Ix 1: PrivacyCash::transact_spl(ext_amount > 0, signer = stealth)
    if ops[1].program_id != privacy_cash_program_id || ops[1].accounts.len() < 16 {
        return Err(RailError::Protocol(
            "flash-sponsor Ix 1 must invoke Privacy Cash transact_spl".to_string(),
        ));
    }
    if ops[1]
        .accounts
        .iter()
        .any(|acc| acc.pubkey == sponsor_pubkey && acc.is_writable)
    {
        return Err(RailError::Protocol(
            "flash-sponsor Ix 1 (transact_spl) must not include sponsor_pubkey as a writable account"
                .to_string(),
        ));
    }
    let Some(parsed_pc) = parse_transact_ix_data(&ops[1].data)? else {
        return Err(RailError::Protocol(
            "flash-sponsor Ix 1 failed transact_spl parse".to_string(),
        ));
    };
    if !parsed_pc.is_spl || parsed_pc.ext_data.ext_amount <= 0 {
        return Err(RailError::Protocol(
            "flash-sponsor Ix 1 must be a positive-amount SPL deposit".to_string(),
        ));
    }
    let pc_signer = ops[1].accounts[6].pubkey;
    let mint = ops[1].accounts[7].pubkey;
    let stealth_ata = ops[1].accounts[8].pubkey;
    if pc_signer != stealth_pubkey {
        return Err(RailError::Protocol(
            "flash-sponsor Ix 1 signer must match stealth pubkey".to_string(),
        ));
    }

    // Ix 2: SPL::CloseAccount(stealth_ata -> sponsor_pubkey, authority = stealth_pubkey)
    match parse_token_or_system_ix(ops[2])? {
        Some(ParsedTokenOrSystemIx::SplCloseAccount {
            program_id,
            account,
            destination,
            authority,
        }) if program_id.to_base58() == crate::assets::SPL_TOKEN_PROGRAM_ID_STR
            && account == stealth_ata
            && destination == sponsor_pubkey
            && authority == stealth_pubkey => {}
        _ => {
            return Err(RailError::Protocol(
                "flash-sponsor Ix 2 must close stealth ATA refunding rent directly to sponsor"
                    .to_string(),
            ));
        }
    }

    Ok(VerifiedFlashSponsorTx {
        parsed,
        sponsor_pubkey,
        stealth_pubkey,
        stealth_ata,
        mint,
        sponsor_advance_lamports: advance_lamports,
        shielded_token_units: parsed_pc.ext_data.ext_amount as u64,
    })
}

/// Relayer submission response (`relayTransaction.ts:27-33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerSubmitResponse {
    pub success: bool,
    pub signature: Option<String>,
    pub error: Option<String>,
}

/// Async transport abstraction for non-custodial relayers (hosted or custom/independent).
#[async_trait]
pub trait RelayerTransport: Send + Sync {
    async fn fetch_config(
        &self,
        relayer: &RelayerEndpointConfig,
    ) -> Result<RelayerConfigResponse, RailError>;

    async fn submit_sol_withdraw(
        &self,
        relayer: &RelayerEndpointConfig,
        req: &RelayerSolWithdrawRequest,
    ) -> Result<String, RailError>;

    async fn submit_spl_withdraw(
        &self,
        relayer: &RelayerEndpointConfig,
        req: &RelayerSplWithdrawRequest,
    ) -> Result<String, RailError>;

    async fn submit_signed_deposit(
        &self,
        relayer: &RelayerEndpointConfig,
        is_spl: bool,
        req: &RelayerSignedDepositRequest,
    ) -> Result<String, RailError>;

    async fn submit_flash_sponsor_spl(
        &self,
        relayer: &RelayerEndpointConfig,
        req: &RelayerFlashSponsorSplRequest,
    ) -> Result<String, RailError>;
}

/// Zero-OpenSSL (`reqwest` + `rustls-tls`) HTTP relayer client with hard leak-endpoint blocking.
pub struct HttpRelayerTransport {
    http: reqwest::Client,
}

impl HttpRelayerTransport {
    pub fn new() -> Result<Self, RailError> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| RailError::Transport(format!("failed to build relayer HTTP client: {e}")))?;
        Ok(Self { http })
    }

    fn build_safe_url(base_url: &str, path: &str) -> Result<String, RailError> {
        let lower = path.to_ascii_lowercase();
        for forbidden in FORBIDDEN_LEAKY_PATHS {
            if lower.contains(forbidden) {
                return Err(RailError::PrivacyViolation(format!(
                    "blocked forbidden leaky Privacy Cash SDK endpoint: {path}"
                )));
            }
        }
        Ok(format!("{}{}", base_url.trim_end_matches('/'), path))
    }

    async fn post_relayed<T: Serialize>(&self, url: &str, body: &T) -> Result<String, RailError> {
        let resp = self
            .http
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|e| RailError::Transport(format!("relayer POST {url} failed: {e}")))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| RailError::Transport(format!("relayer body read failed: {e}")))?;
        let parsed: RelayerSubmitResponse = serde_json::from_str(&text).map_err(|_| {
            RailError::Transport(format!("relayer returned non-JSON ({status}): {text}"))
        })?;
        if status.is_success() && parsed.success {
            parsed.signature.ok_or_else(|| {
                RailError::Transport("relayer succeeded without returning tx signature".to_string())
            })
        } else {
            Err(RailError::Transport(
                parsed
                    .error
                    .unwrap_or_else(|| format!("relayer rejected request (HTTP {status})")),
            ))
        }
    }
}

#[async_trait]
impl RelayerTransport for HttpRelayerTransport {
    async fn fetch_config(
        &self,
        relayer: &RelayerEndpointConfig,
    ) -> Result<RelayerConfigResponse, RailError> {
        let url = Self::build_safe_url(&relayer.base_url, "/config")?;
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| RailError::Transport(format!("GET {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(RailError::Transport(format!(
                "GET {url} returned HTTP {}",
                resp.status()
            )));
        }
        resp.json::<RelayerConfigResponse>()
            .await
            .map_err(|e| RailError::Transport(format!("decode relayer /config failed: {e}")))
    }

    async fn submit_sol_withdraw(
        &self,
        relayer: &RelayerEndpointConfig,
        req: &RelayerSolWithdrawRequest,
    ) -> Result<String, RailError> {
        let url = Self::build_safe_url(&relayer.base_url, "/withdraw")?;
        self.post_relayed(&url, req).await
    }

    async fn submit_spl_withdraw(
        &self,
        relayer: &RelayerEndpointConfig,
        req: &RelayerSplWithdrawRequest,
    ) -> Result<String, RailError> {
        let url = Self::build_safe_url(&relayer.base_url, "/withdraw/spl")?;
        self.post_relayed(&url, req).await
    }

    async fn submit_signed_deposit(
        &self,
        relayer: &RelayerEndpointConfig,
        is_spl: bool,
        req: &RelayerSignedDepositRequest,
    ) -> Result<String, RailError> {
        let path = if is_spl { "/deposit/spl" } else { "/deposit" };
        let url = Self::build_safe_url(&relayer.base_url, path)?;
        self.post_relayed(&url, req).await
    }

    async fn submit_flash_sponsor_spl(
        &self,
        relayer: &RelayerEndpointConfig,
        req: &RelayerFlashSponsorSplRequest,
    ) -> Result<String, RailError> {
        let url = Self::build_safe_url(&relayer.base_url, "/flash-sponsor/spl")?;
        self.post_relayed(&url, req).await
    }
}

/// Fail-closed privacy-preserving relayer client implementing `RelayerTransport` exclusively
/// over `zk_net_privacy::PrivacyTransport` (RFC 9458 OHTTP or embedded Arti Tor).
///
/// Security guarantees:
/// - Holds ZERO `reqwest::Client` handle — cannot fall back to clearnet IP calls.
/// - Enforces hard `FORBIDDEN_LEAKY_PATHS` blocking (`/utxos/indices`, `/merkle/proofv2`, `/utxos/check`).
/// - Isolates per-compartment traffic via `CompartmentIsolationKey`.
/// - Self-heals via Tor circuit rotation strictly on idempotent read-only `GET /config` failures;
///   enforces **STRICTLY ZERO** retries on non-idempotent write endpoints (`POST /withdraw`,
///   `POST /withdraw/spl`, `POST /deposit`, `POST /deposit/spl`, `POST /flash-sponsor/spl`).
#[derive(Clone)]
pub struct PrivateRelayerTransport {
    transport: Arc<dyn PrivacyTransport>,
    isolation: CompartmentIsolationKey,
    retry_policy: RpcRetryPolicy,
    cancel_check: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl PrivateRelayerTransport {
    pub fn new(
        transport: Arc<dyn PrivacyTransport>,
        isolation: CompartmentIsolationKey,
    ) -> Self {
        Self {
            transport,
            isolation,
            retry_policy: RpcRetryPolicy::default(),
            cancel_check: None,
        }
    }

    pub fn with_retry_policy(mut self, policy: RpcRetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    pub fn with_cancel_check(
        mut self,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        self.cancel_check = Some(cancel_check);
        self
    }

    pub fn with_isolation(&self, isolation: CompartmentIsolationKey) -> Self {
        Self {
            transport: Arc::clone(&self.transport),
            isolation,
            retry_policy: self.retry_policy,
            cancel_check: self.cancel_check.clone(),
        }
    }

    pub fn isolation(&self) -> CompartmentIsolationKey {
        self.isolation
    }

    /// Submits a state-mutating relayer POST request with **STRICTLY ZERO retries** so an
    /// ambiguous timeout or 5xx never re-broadcasts a non-idempotent withdrawal/deposit!
    async fn post_relayed<T: Serialize>(&self, url: &str, body: &T) -> Result<String, RailError> {
        if let Some(ref check) = self.cancel_check {
            if check() {
                return Err(RailError::Transport(
                    "privacy relayer POST aborted: vault locked or session cancelled".to_string(),
                ));
            }
        }
        let raw_body = serde_json::to_vec(body)
            .map_err(|e| RailError::Transport(format!("serialize relayer body failed: {e}")))?;
        let resp = self
            .transport
            .send_request(
                self.isolation,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Post,
                    url: url.to_string(),
                    content_type: Some("application/json".to_string()),
                    body: raw_body,
                    extra_headers: BTreeMap::new(),
                },
            )
            .await
            .map_err(|e| RailError::Transport(format!("privacy relayer POST failed: {e}")))?;
        let status = resp.status;
        let text = String::from_utf8_lossy(&resp.body);
        let parsed: RelayerSubmitResponse = serde_json::from_str(&text).map_err(|_| {
            RailError::Transport(format!("relayer returned non-JSON (HTTP {status})"))
        })?;
        if (200..300).contains(&status) && parsed.success {
            parsed.signature.ok_or_else(|| {
                RailError::Transport("relayer succeeded without returning tx signature".to_string())
            })
        } else {
            Err(RailError::Transport(
                parsed
                    .error
                    .unwrap_or_else(|| format!("relayer rejected request (HTTP {status})")),
            ))
        }
    }
}

#[async_trait]
impl RelayerTransport for PrivateRelayerTransport {
    async fn fetch_config(
        &self,
        relayer: &RelayerEndpointConfig,
    ) -> Result<RelayerConfigResponse, RailError> {
        let url = HttpRelayerTransport::build_safe_url(&relayer.base_url, "/config")?;
        let mut attempt_isolation = self.isolation;
        let mut attempt = 0usize;
        loop {
            if let Some(ref check) = self.cancel_check {
                if check() {
                    return Err(RailError::Transport(
                        "privacy relayer GET /config aborted: vault locked or session cancelled"
                            .to_string(),
                    ));
                }
            }
            let resp = match self
                .transport
                .send_request(
                    attempt_isolation,
                    PrivacyHttpRequest {
                        method: PrivacyHttpMethod::Get,
                        url: url.clone(),
                        content_type: None,
                        body: Vec::new(),
                        extra_headers: BTreeMap::new(),
                    },
                )
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    if is_retryable_net_privacy_error(&err)
                        && attempt < self.retry_policy.max_retries
                    {
                        self.transport.rotate_circuit(attempt_isolation);
                        if matches!(
                            self.isolation,
                            CompartmentIsolationKey::EphemeralOperation { .. }
                        ) {
                            attempt_isolation = CompartmentIsolationKey::EphemeralOperation {
                                op_id: uuid::Uuid::new_v4(),
                            };
                        }
                        let delay = self.retry_policy.next_delay(attempt, None);
                        attempt += 1;
                        sleep_with_cancel(delay, self.cancel_check.as_ref()).await?;
                        continue;
                    }
                    return Err(RailError::Transport(format!(
                        "privacy relayer GET /config failed: {err}"
                    )));
                }
            };

            if is_retryable_read_http_status(resp.status)
                && attempt < self.retry_policy.max_retries
            {
                self.transport.rotate_circuit(attempt_isolation);
                if matches!(
                    self.isolation,
                    CompartmentIsolationKey::EphemeralOperation { .. }
                ) {
                    attempt_isolation = CompartmentIsolationKey::EphemeralOperation {
                        op_id: uuid::Uuid::new_v4(),
                    };
                }
                let delay = self
                    .retry_policy
                    .next_delay(attempt, resp.retry_after_secs);
                attempt += 1;
                sleep_with_cancel(delay, self.cancel_check.as_ref()).await?;
                continue;
            }

            if !(200..300).contains(&resp.status) {
                return Err(RailError::Transport(format!(
                    "privacy relayer GET /config failed: target HTTP status {}",
                    resp.status
                )));
            }

            return serde_json::from_slice::<RelayerConfigResponse>(&resp.body)
                .map_err(|e| RailError::Transport(format!("decode relayer /config failed: {e}")));
        }
    }

    async fn submit_sol_withdraw(
        &self,
        relayer: &RelayerEndpointConfig,
        req: &RelayerSolWithdrawRequest,
    ) -> Result<String, RailError> {
        let url = HttpRelayerTransport::build_safe_url(&relayer.base_url, "/withdraw")?;
        self.post_relayed(&url, req).await
    }

    async fn submit_spl_withdraw(
        &self,
        relayer: &RelayerEndpointConfig,
        req: &RelayerSplWithdrawRequest,
    ) -> Result<String, RailError> {
        let url = HttpRelayerTransport::build_safe_url(&relayer.base_url, "/withdraw/spl")?;
        self.post_relayed(&url, req).await
    }

    async fn submit_signed_deposit(
        &self,
        relayer: &RelayerEndpointConfig,
        is_spl: bool,
        req: &RelayerSignedDepositRequest,
    ) -> Result<String, RailError> {
        let path = if is_spl { "/deposit/spl" } else { "/deposit" };
        let url = HttpRelayerTransport::build_safe_url(&relayer.base_url, path)?;
        self.post_relayed(&url, req).await
    }

    async fn submit_flash_sponsor_spl(
        &self,
        relayer: &RelayerEndpointConfig,
        req: &RelayerFlashSponsorSplRequest,
    ) -> Result<String, RailError> {
        let url = HttpRelayerTransport::build_safe_url(&relayer.base_url, "/flash-sponsor/spl")?;
        self.post_relayed(&url, req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::resolve_asset_by_symbol;

    #[test]
    fn safe_url_builder_blocks_all_leaky_privacy_cash_sdk_endpoints() {
        assert!(HttpRelayerTransport::build_safe_url(
            "https://api3.privacycash.org",
            "/utxos/indices"
        )
        .is_err());
        assert!(HttpRelayerTransport::build_safe_url(
            "https://api3.privacycash.org",
            "/merkle/proofv2?commitments=abc"
        )
        .is_err());
        assert!(HttpRelayerTransport::build_safe_url(
            "https://api3.privacycash.org",
            "/utxos/check/deadbeef"
        )
        .is_err());
        assert_eq!(
            HttpRelayerTransport::build_safe_url("https://api3.privacycash.org/", "/withdraw")
                .expect("withdraw allowed"),
            "https://api3.privacycash.org/withdraw"
        );
    }

    #[test]
    fn parses_live_privacy_cash_config_json_for_all_9_assets_including_store_aliases() {
        // Exact live payload captured from https://api3.privacycash.org/config on Nov 28, 2026.
        let live_json = r#"{"withdraw_fee_rate":0.0035,"withdraw_rent_fee":0.006,"deposit_fee_rate":0,"rent_fees":{"sol":0.006,"usdc":0.42256823955353756,"usdt":0.42289391346124977,"zec":0.0005832160300596748,"ore":0.0052708884900233175,"store":0.004904524451787581,"newstore":0.0052072185657446824,"jlusdc":0.3943919382544736,"jlwsol":0.005702263414654196},"minimum_withdrawal":{"sol":0.01,"usdt":2,"usdc":2,"ore":0.02,"store":0.02,"newstore":0.02,"zec":0.01,"jlusdc":2,"jlwsol":0.01}}"#;
        let cfg: RelayerConfigResponse = serde_json::from_str(live_json).expect("parse live cfg");
        let relayer = RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Mainnet);

        let sol_sched = cfg
            .to_fee_schedule(resolve_asset_by_symbol("SOL").expect("sol"), &relayer)
            .expect("sol sched");
        assert_eq!(sol_sched.fee_bps, 35);
        assert_eq!(sol_sched.flat_fee_units, 6_000_000);
        assert_eq!(sol_sched.min_withdrawal_units, 10_000_000);

        let usdc_sched = cfg
            .to_fee_schedule(resolve_asset_by_symbol("USDC").expect("usdc"), &relayer)
            .expect("usdc sched");
        assert_eq!(usdc_sched.flat_fee_units, 422_569); // ceil(0.42256823955353756 * 1e6)
        assert_eq!(usdc_sched.min_withdrawal_units, 2_000_000);

        // stORE maps to "newstore", stORE-legacy maps to "store"
        let store_sched = cfg
            .to_fee_schedule(resolve_asset_by_symbol("stORE").expect("store"), &relayer)
            .expect("store sched");
        let legacy_sched = cfg
            .to_fee_schedule(
                resolve_asset_by_symbol("stORE-legacy").expect("legacy"),
                &relayer,
            )
            .expect("legacy sched");
        assert_ne!(store_sched.flat_fee_units, legacy_sched.flat_fee_units);
    }
}
