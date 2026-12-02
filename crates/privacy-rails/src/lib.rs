//! Pluggable Solana L1 `PrivacyRail` abstraction and Zero-Leak Native Rust Privacy Cash Client.
//!
//! Architecture & Stage-1 Formal Verification Cores (`AGENTS.md` §2 & §4):
//! - `gross_up` (`#[forbid(unsafe_code)]`, 100% pure + `proptest`): exact round-denomination
//!   gross-up arithmetic aligned with both hosted `api3.privacycash.org` (`FeeBasis::GrossDebit`)
//!   and on-chain `validate_fee` (`FeeBasis::NetOutput`).
//! - `utxo_select` (`#[forbid(unsafe_code)]`, 100% pure + `proptest`): 2-in/2-out UTXO coin
//!   selection & consolidation planner enforcing Privacy Cash's non-zero `ext_amount` law
//!   (`utils.rs:111`) and rent-exempt micro-merge guardrails.
//! - `merkle`, `utxo`, `encryption`, `protocol`, `sync`, `relayer`, `client`: leak-free native
//!   Rust Privacy Cash client with zero `/utxos/indices`, zero `/merkle/proofv2`, and zero
//!   per-user `getMultipleAccountsInfo` RPC clustering.

pub mod assets;
pub mod client;
pub mod encryption;
#[forbid(unsafe_code)]
pub mod gross_up;
pub mod merkle;
pub mod prewarm;
pub mod protocol;
pub mod relayer;
pub mod sweep;
pub mod sync;
pub mod token_ops;
pub mod utxo;
#[forbid(unsafe_code)]
pub mod utxo_select;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zk_wallet_core::{NetworkKind, SolanaPubkey};

pub use assets::{
    cache_rail_id, mint_address_to_circuit_decimal, mint_address_to_circuit_field,
    resolve_asset_by_mint, resolve_asset_by_symbol, PrivacyCashAssetSpec, PRIVACY_CASH_ASSETS,
    PRIVACY_CASH_SOL_MINT_STR,
};
pub use client::{
    compute_max_withdrawal_quote_from_schedule, MaxWithdrawalQuote, PrivacyCashClient,
    ProvenTransactBundle, SOL_SYSTEM_ACCOUNT_RENT_EXEMPT_LAMPORTS,
};
pub use encryption::{
    decrypt_raw_auto, encrypt_raw_v2, encrypt_raw_v3_asymmetric, encrypt_utxo_v2,
    encrypt_utxo_v3_asymmetric, try_decrypt_owned_utxo, ENCRYPTION_VERSION_V2,
    ENCRYPTION_VERSION_V3_ECIES,
};
pub use gross_up::{
    compute_gross_up, privacy_cash_relayer_expected_fee, validate_onchain_fee, FeeBasis,
    GrossUpError, GrossUpQuote, WithdrawalFeeSchedule, CLIENT_MAX_ALLOWED_FEE_BPS,
    PRIVACY_CASH_DEFAULT_FEE_BPS, PRIVACY_CASH_DEFAULT_FEE_ERROR_MARGIN_BPS,
    PRIVACY_CASH_MIN_SOL_WITHDRAW_LAMPORTS, PRIVACY_CASH_SOL_FLAT_FEE_LAMPORTS,
};
pub use merkle::{
    be_bytes_to_decimal, fr_from_be_bytes, fr_to_be_bytes, fr_to_decimal, poseidon_hash_bytes_be,
    poseidon_hash_fr, LocalMerkleProof, LocalPoseidonMerkleTree, PRIVACY_CASH_ROOT_HISTORY_SIZE,
};
pub use prewarm::{run_prewarm_cycle_once, PreWarmTickOutcome};
pub use protocol::{
    anchor_account_discriminator, anchor_event_discriminator, assemble_signed_v0_tx,
    build_compute_unit_limit_ix, build_compute_unit_price_ix, build_partially_signed_tx_for_sponsor,
    build_sol_transact_instruction,
    build_spl_transact_instruction, build_transact_witness_json, calculate_complete_ext_data_hash,
    check_public_amount, compile_and_sign_legacy_tx, compile_and_sign_v0_tx,
    compile_and_sign_v0_tx_multi, compile_and_sign_v1_tx, compile_and_sign_v1_tx_multi,
    compile_v0_message, compile_v1_signable, compute_public_amount_fr,
    cosign_partially_signed_tx_as_fee_payer, derive_associated_token_address,
    derive_global_config_pda, derive_nullifier_pdas, derive_sol_tree_pda, derive_spl_tree_pda,
    derive_tree_token_pda, find_program_address, inspect_partially_signed_tx,
    parse_and_verify_signed_tx, parse_commitment_events_from_logs, parse_transact_ix_data,
    serialize_transact_ix_data, sol_mint_pubkey, AddressLookupTableAccount, CompleteExtData,
    EmittedCommitmentEvent, ExtDataHashResult, ExtDataMinified, GlobalConfigState,
    MerkleTreeAccountState, NullifierPdaSet, OnChainProof, ParsedSignedTx, ParsedTransactIx,
    PartiallySignedWireTx, SolanaAccountMeta, SolanaInstruction, SolanaTxWireVersion, TxV1Config,
    INITIALIZE_IX_DISCRIMINATOR, LOOKUP_TABLE_MAX_ADDRESSES, LOOKUP_TABLE_META_SIZE,
    MAX_LEGACY_OR_V0_TX_BYTES, MAX_V1_TX_BYTES, PRIVACY_CASH_HOSTED_FEE_RECIPIENT,
    SIMD0385_TX_V1_VERSION_BYTE, TRANSACT_IX_DISCRIMINATOR, TRANSACT_SPL_IX_DISCRIMINATOR,
    V0_MESSAGE_VERSION_PREFIX,
};
pub use relayer::{
    verify_flash_sponsor_spl_tx, verify_flash_sponsor_spl_tx_with_expected_rent,
    HttpRelayerTransport, PrivateRelayerTransport, RelayerConfigResponse, RelayerEndpointConfig,
    RelayerFlashSponsorSplRequest, RelayerSignedDepositRequest, RelayerSolWithdrawRequest,
    RelayerSplWithdrawRequest, RelayerSubmitResponse, RelayerTransport, VerifiedFlashSponsorTx,
    MAX_FLASH_SPONSOR_COMPUTE_UNIT_LIMIT, MAX_FLASH_SPONSOR_PRIORITY_FEE_LAMPORTS,
};
pub use sweep::{
    auto_shield_stealth_receive, clean_sweep_and_retire_ghost, default_ghost_retirement_reason,
    default_stealth_retirement_reason, execute_wallet_clean_sweep_with_signer,
    preview_wallet_clean_sweep, CleanSweepExecutionOptions, CleanSweepExecutionReport,
    ExecutedWalletSweep, StealthAutoShieldReport, SweepPreview,
};
pub use sync::{
    apply_public_sync_chunk, apply_public_sync_snapshot, bootstrap_frontier_snapshot_sync,
    extract_program_instructions_from_rpc_tx, fetch_onchain_global_config,
    finalize_public_sync_root_verification, hydrate_local_merkle_tree,
    is_idempotent_read_only_rpc_method, is_valid_solana_signature, scan_local_unspent_utxos,
    sync_asset_tree_public, AssetSyncReport, PrivateSolanaRpcFeed, PublicChainFeed,
    PublicPoolTransaction, RpcRetryPolicy, SignatureConfirmationState, SolanaRpcPublicFeed,
    SyncChunkOutcome, SyncProgressUpdate, SyncStartPolicy, DEFAULT_SYNC_TX_CHUNK_SIZE,
    FRONTIER_ANCHOR_SIGNATURE_WINDOW, MAX_SYNC_PASS_SIGNATURES,
    PROACTIVE_SYNC_CIRCUIT_ROTATE_EVERY,
};
pub use token_ops::{
    build_spl_burn_checked_ix, build_spl_burn_ix, build_spl_close_account_ix,
    build_system_transfer_ix, build_token2022_apply_pending_balance_ix,
    build_token2022_empty_confidential_account_ix,
    build_token2022_harvest_confidential_withheld_to_mint_ix,
    build_token2022_harvest_withheld_tokens_to_mint_ix, derive_associated_token_address_for_program,
    encode_token_account_data, parse_token_account_data, parse_token_or_system_ix,
    spl_token_program_pubkey, system_program_pubkey, sysvar_instructions_pubkey,
    token_2022_program_pubkey, ConfidentialCleanupContext, ParsedTokenAccount,
    ParsedTokenOrSystemIx, SplTokenAccountState, Token2022MintSweepFlags,
    CONFIDENTIAL_TRANSFER_ACCOUNT_LEN, CONFIDENTIAL_TRANSFER_FEE_AMOUNT_LEN,
    CONFIDENTIAL_TRANSFER_FEE_IX_HARVEST_WITHHELD_TO_MINT, CONFIDENTIAL_TRANSFER_IX_APPLY_PENDING_BALANCE,
    CONFIDENTIAL_TRANSFER_IX_EMPTY_ACCOUNT, EXT_TYPE_CONFIDENTIAL_TRANSFER_ACCOUNT,
    EXT_TYPE_CONFIDENTIAL_TRANSFER_FEE_AMOUNT, EXT_TYPE_IMMUTABLE_OWNER, EXT_TYPE_PAUSABLE_ACCOUNT,
    EXT_TYPE_TRANSFER_FEE_AMOUNT, SPL_TOKEN_ACCOUNT_BASE_LEN, SYSVAR_INSTRUCTIONS_ID_STR,
    TOKEN_2022_PROGRAM_ID_STR, TOKEN_IX_BURN, TOKEN_IX_BURN_CHECKED, TOKEN_IX_CLOSE_ACCOUNT,
    TOKEN_IX_CONFIDENTIAL_TRANSFER_EXTENSION, TOKEN_IX_CONFIDENTIAL_TRANSFER_FEE_EXTENSION,
    TOKEN_IX_TRANSFER_FEE_EXTENSION, TRANSFER_FEE_IX_HARVEST_WITHHELD_TO_MINT,
    WRAPPED_SOL_MINT_STR,
};
pub use utxo::{
    parse_canonical_bn254_fr_be, parse_canonical_bn254_fr_be_hex, parse_x25519_pubkey_hex,
    PrivacyCashKeyBundle, PrivacyCashUtxoKeypair, ShieldedRecipientAddress, ShieldedUtxo,
    UtxoKeyVersion,
};
pub use utxo_select::{
    plan_deposit_with_consolidation, plan_merge_round, plan_shielded_transfer, plan_withdrawal,
    verify_plan_invariants, JoinSplitPlan, MergeOrder, MergeStrategy, SelectedInput,
    ShieldedNoteRef, UtxoSelectError, WithdrawalSelection,
};

/// Verified Privacy Cash Mainnet Program ID (`VERIFICATION_LOG.md` Step 1B).
pub const PRIVACY_CASH_MAINNET_PROGRAM_ID: &str = "9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD";

/// Verified Privacy Cash Devnet Program ID (`VERIFICATION_LOG.md` Step 1B).
pub const PRIVACY_CASH_DEVNET_PROGRAM_ID: &str = "ATZj4jZ4FFzkvAcvk27DW9GRkgSbFnHo49fKKPQXU7VS";

/// Verified Privacy Cash Address Lookup Table (Mainnet).
pub const PRIVACY_CASH_MAINNET_ALT: &str = "HEN49U2ySJ85Vc78qprSW9y6mFDhs1NczRxyppNHjofe";

/// Default Privacy Cash hosted relayer endpoint (custom/independent relayers are equally supported
/// because `lib.rs` enforces no on-chain relayer whitelist).
pub const PRIVACY_CASH_DEFAULT_RELAYER_URL: &str = "https://api3.privacycash.org";

/// Verified Poseidon Merkle tree height in Privacy Cash (`2^26` leaves, 100-root ring buffer).
pub const PRIVACY_CASH_MERKLE_HEIGHT: u8 = 26;

/// Verified permanent rent for `2 × NullifierAccount` PDAs (`1,907,040` lamports ≈ `0.001907 SOL`).
pub const PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS: u64 = 1_907_040;

/// Verified minimum self-funding SOL stealth-receive / Clean Sweep dust floor (`~0.00192 SOL`).
/// Balances at or below this floor MUST be abandoned in place and NEVER topped up from another wallet.
pub const STEALTH_SOL_DUST_FLOOR_LAMPORTS: u64 = 1_920_000;

/// Verified SPL Associated Token Account rent (`0.00203928 SOL`).
pub const SPL_ATA_RENT_LAMPORTS: u64 = 2_039_280;

/// Errors emitted by `PrivacyRail` implementations.
#[derive(Debug, Error)]
pub enum RailError {
    #[error("gross-up calculation failed: {0}")]
    GrossUp(#[from] GrossUpError),

    #[error("UTXO selection failed: {0}")]
    UtxoSelect(#[from] UtxoSelectError),

    #[error("unsupported asset symbol for this privacy rail: {0}")]
    UnsupportedAsset(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("protocol encoding or invariant error: {0}")]
    Protocol(String),

    #[error("local prover error: {0}")]
    Prover(String),

    #[error("public SQLite cache error: {0}")]
    Cache(String),

    #[error("privacy guardrail violation blocked: {0}")]
    PrivacyViolation(String),

    #[error(
        "non-sequential commitment sync gap on {rail_id}: expected leaf {expected_leaf}, observed {observed_leaf}"
    )]
    SyncGap {
        rail_id: String,
        expected_leaf: u64,
        observed_leaf: u64,
    },

    #[error(
        "local Poseidon Merkle root mismatch on {rail_id}: local={local_root_hex} (n={local_next_index}) vs on-chain={onchain_root_hex} (n={onchain_next_index})"
    )]
    MerkleRootMismatch {
        rail_id: String,
        local_root_hex: String,
        onchain_root_hex: String,
        local_next_index: u64,
        onchain_next_index: u64,
    },

    #[error(
        "shielded balance for {asset_symbol} is fragmented ({total_balance_units} total, max 2-note={max_two_input_units} < needed={needed_units}); {min_merge_rounds_needed} consolidation round(s) required"
    )]
    ConsolidationRequired {
        asset_symbol: String,
        total_balance_units: u64,
        max_two_input_units: u64,
        needed_units: u64,
        min_merge_rounds_needed: u32,
    },

    #[error("network or relayer error: {0}")]
    Transport(String),

    #[error("internal rail state error: {0}")]
    Internal(String),
}

/// Metadata for a Solana L1 asset natively supported by Privacy Cash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportedAsset {
    pub symbol: String,
    pub name: String,
    pub decimals: u8,
    pub yield_bearing: bool,
    pub notes: String,
}

/// Anonymity-set health and local sync telemetry for the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonymityMetrics {
    pub rail_id: String,
    pub program_id: String,
    pub merkle_height: u8,
    pub synced_commitments: u64,
    pub synced_nullifiers: u64,
    pub local_proving_enabled: bool,
    pub sdk_metadata_leaks_eliminated: bool,
}

/// Request to shield public SOL/SPL into the Master Shielded Vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldRequest {
    pub asset_symbol: String,
    pub amount_units: u64,
    pub source_pubkey: SolanaPubkey,
}

/// Request to withdraw an exact clean round denomination via a non-custodial relayer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnshieldRequest {
    pub asset_symbol: String,
    pub target_net_units: u64,
    pub destination_pubkey: SolanaPubkey,
    pub relayer_url: String,
}

/// Request for an asymmetric cross-party shielded transfer to another wallet's Privacy Cash
/// Poseidon UTXO public key + X25519 viewing public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedTransferRequest {
    pub asset_symbol: String,
    pub amount_units: u64,
    /// Exact 32-byte canonical big-endian BN254 `Fr` Poseidon UTXO public key (`< Fr::MODULUS`).
    pub recipient_utxo_pubkey_hex: String,
    /// Exact 32-byte X25519 viewing public key for V3 ECIES asymmetric note encryption.
    pub recipient_viewing_pubkey_hex: String,
}

/// Transaction receipt returned by a `PrivacyRail` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RailTxReceipt {
    pub signature: String,
    pub slot: Option<u64>,
}

/// Pluggable Solana L1 Privacy Rail trait (`docs/ROADMAP.md` Milestone 1.2).
#[async_trait]
pub trait PrivacyRail: Send + Sync {
    fn rail_id(&self) -> &'static str;

    fn program_id(&self, network: NetworkKind) -> &'static str;

    fn supported_assets(&self) -> Vec<SupportedAsset>;

    async fn sync(&self) -> Result<AnonymityMetrics, RailError>;

    async fn shield(&self, req: ShieldRequest) -> Result<RailTxReceipt, RailError>;

    async fn unshield_via_relayer(&self, req: UnshieldRequest) -> Result<RailTxReceipt, RailError>;

    async fn shielded_transfer(
        &self,
        req: ShieldedTransferRequest,
    ) -> Result<RailTxReceipt, RailError>;

    async fn merge_utxos(&self, asset_symbol: &str) -> Result<Option<RailTxReceipt>, RailError>;

    async fn anonymity_metrics(&self) -> Result<AnonymityMetrics, RailError>;
}

/// Returns the verified 9-asset Privacy Cash Solana L1 allowlist (`VERIFICATION_LOG.md` Step 1B).
pub fn privacy_cash_supported_assets() -> Vec<SupportedAsset> {
    PRIVACY_CASH_ASSETS
        .iter()
        .map(PrivacyCashAssetSpec::to_supported_asset)
        .collect()
}

/// Returns the verified Privacy Cash program ID for `network`.
pub const fn privacy_cash_program_id(network: NetworkKind) -> &'static str {
    match network {
        NetworkKind::Mainnet => PRIVACY_CASH_MAINNET_PROGRAM_ID,
        NetworkKind::Devnet => PRIVACY_CASH_DEVNET_PROGRAM_ID,
    }
}
