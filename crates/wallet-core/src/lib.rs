//! Core security, key hierarchy, encrypted storage, pure policy engine,
//! Ledger hardware wallet driver, Ghost compartment isolation, and desktop OPSEC
//! for the ZK Full-Privacy Solana Wallet OS.

#[forbid(unsafe_code)]
pub mod clean_sweep_plan;
pub mod clipboard;
pub mod dpapi;
pub mod error;
pub mod ghost;
pub mod keys;
pub mod ledger;
#[forbid(unsafe_code)]
pub mod policy;
pub mod public_cache;
pub mod signer;
pub mod types;
pub mod vault;

pub use clean_sweep_plan::{
    compute_deposit_fee_units, effective_sol_dust_floor, plan_clean_sweep,
    verify_clean_sweep_invariants, AccountAction, AccountSweepInput, CleanSweepPlan,
    CleanSweepPlanError, ReclaimedRentDestination, SkipReason, SolDisposition, SweepContext,
    TokenAccountCategory, TokenProgramKind, TrappedRentWarning,
    CLEAN_SWEEP_MAX_ALLOWED_DEPOSIT_FEE_BPS, FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS,
    PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS, SOLANA_BASE_SIG_FEE_LAMPORTS, SPL_ATA_RENT_LAMPORTS,
    STEALTH_SOL_DUST_FLOOR_LAMPORTS,
};
pub use clipboard::{ClipboardCopyReceipt, SecureClipboard, DEFAULT_CLIPBOARD_WIPE_SECS};
pub use dpapi::{default_os_key_protector, OsKeyProtector};
pub use error::WalletError;
pub use ghost::{
    ExportState, GhostCompartment, GhostExportRequest, GhostRiskBadge, GhostStatus,
    TERMINAL_SAME_ACCOUNT_WARNING,
};
pub use keys::{
    ShieldedPublicKeys, ShieldedVaultKeys, StealthReceiveRecord, StealthReceiveSecretKey,
    StealthReceiveStatus, StealthReceiveSummary,
};
pub use ledger::{
    ColdStorageGuardrails, HidLedgerTransport, LedgerAppConfig, LedgerColdAccount,
    LedgerDeviceInfo, LedgerSolanaClient, LedgerSolanaSigner, LedgerTransport,
    LEDGER_SOLANA_CLA, LEDGER_VENDOR_ID,
};
pub use policy::{
    check_stealth_sign, evaluate_and_apply_prewarm, retire_stealth_policy, ColdAccountProvenance,
    GhostLifecycle, GhostPolicyState, InflowSource, KeyScope, LedgerColdPolicyState,
    OutflowDestination, PolicyViolation, PreWarmBudgetState, PreWarmPolicyConfig, StealthLifecycle,
    TxWireVersion, LAMPORTS_PER_SOL,
};
pub use public_cache::{
    CommitmentRecord, MerkleFrontierSnapshot, PublicCacheStats, PublicSyncCache, SyncCheckpoint,
    PRIVACY_CASH_FRONTIER_HEIGHT, PRIVACY_CASH_FRONTIER_SUBTREES_BYTES,
};
pub use signer::{KeyProvider, LocalGhostSigner, LocalStealthSigner, SignerKind, WalletSigner};
pub use types::{NetworkKind, SolanaDerivationPath, SolanaPubkey, SolanaSignature};
pub use vault::{
    mask_mullvad_account_number, validate_mullvad_account_number, Argon2Params,
    MullvadAccountSummary, MullvadDeviceRegistration, MullvadSettingsUpdate, MullvadVaultConfig,
    UnlockedVault, VaultMetadataSummary, VaultStorage,
};
