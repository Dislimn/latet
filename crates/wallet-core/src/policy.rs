//! Pure, zero-I/O, zero-async, zero-`unsafe` safe-Rust security policy core.
//!
//! Designed explicitly for Vertical-Slice Formal Verification (AGENTS.md §4):
//! - Stage 1 (Windows MSVC): exhaustively tested via `proptest` and adversarial unit tests.
//! - Stage 2 (WSL2 / Linux CI): directly extractable to **Kani** and **Charon -> Aeneas -> Lean 4**
//!   with zero OS, I/O, allocator-heavy collection, or cryptographic FFI dependencies.
//!
//! Every Ghost Compartment and Ledger Cold-Storage guardrail in the wallet MUST delegate
//! its decision to this module as the single source of truth.

use core::fmt;

/// Exact number of lamports in 1 SOL (`10^9`).
pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;

/// BIP-32 hardened bit (`2^31`).
pub const HARDENED_BIT: u32 = 0x8000_0000;

/// BIP-44 hardened purpose (`44'`).
pub const BIP44_PURPOSE_HARDENED: u32 = 44 | HARDENED_BIT;

/// SLIP-0044 hardened Solana coin type (`501'`).
pub const SOLANA_COIN_TYPE_HARDENED: u32 = 501 | HARDENED_BIT;

/// Hardened change index `0'` for standard Solana Ledger paths `m/44'/501'/i'/0'`.
pub const SOLANA_CHANGE_ZERO_HARDENED: u32 = HARDENED_BIT;

/// Classification of key material for export-policy enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum KeyScope {
    /// Master 24-word BIP-39 mnemonic — NEVER exportable to browsers or trading terminals.
    MasterMnemonic,
    /// Shielded pool Groth16 spending key — NEVER exportable.
    ShieldedSpendingKey,
    /// Shielded pool X25519 viewing key — NEVER exportable via Ghost export flow.
    ShieldedViewingKey,
    /// Shielded pool nullifier key — NEVER exportable.
    ShieldedNullifierKey,
    /// Hardware Ledger cold-storage key — physically non-exportable and policy-forbidden.
    LedgerHardwareCold,
    /// One-time Stealth Receive Ed25519 key — NEVER exportable (used strictly to auto-shield into Master Vault).
    StealthReceive,
    /// Disposable, cryptographically isolated Ghost Compartment Ed25519 key.
    GhostCompartment,
}

/// Lifecycle state of an isolated one-time Stealth Receive address.
///
/// Monotonic invariant: once `Retired`, a stealth receive address can NEVER transition back to `Active`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum StealthLifecycle {
    Active,
    Retired,
}

/// Pure opt-in configuration for user-budgeted background Ghost pre-warming.
///
/// Default is strictly OFF (`enabled == false`) with `max_ready_ghosts == 1` so idle wallets
/// NEVER silently burn Privacy Cash's `0.35% + 0.006 SOL` withdrawal fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PreWarmPolicyConfig {
    /// Must be explicitly opted-in by the user (default: `false`).
    pub enabled: bool,
    /// Maximum number of pre-warmed ready Ghost Compartments allowed simultaneously (default: `1`).
    pub max_ready_ghosts: u32,
    /// Hard cumulative fee budget in lamports that background pre-warming may spend.
    pub max_fee_budget_lamports: u64,
    /// Target clean round SOL chunk funded into each pre-warmed Ghost Compartment.
    pub chunk_lamports: u64,
    /// Funding cap enforced on each created pre-warmed Ghost Compartment (must be `>= chunk_lamports`).
    pub per_ghost_funding_cap_lamports: u64,
}

impl PreWarmPolicyConfig {
    /// Safe default: opt-in OFF, cap 1 ready Ghost, 0 fee budget, 1 SOL clean chunk.
    pub const fn default_disabled() -> Self {
        Self {
            enabled: false,
            max_ready_ghosts: 1,
            max_fee_budget_lamports: 0,
            chunk_lamports: LAMPORTS_PER_SOL,
            per_ghost_funding_cap_lamports: LAMPORTS_PER_SOL,
        }
    }
}

impl Default for PreWarmPolicyConfig {
    fn default() -> Self {
        Self::default_disabled()
    }
}

/// Pure cumulative fee & ready-Ghost budget state for opt-in pre-warming.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PreWarmBudgetState {
    /// Cumulative Privacy Cash withdrawal fees already spent by pre-warming (in lamports).
    pub fee_spent_lamports: u64,
    /// Number of Ghost Compartments pre-warmed so far.
    pub total_prewarmed_count: u64,
}

/// Lifecycle state of an isolated Ghost Compartment.
///
/// Monotonic invariant: once `Retired`, a compartment can NEVER transition back to `Active`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum GhostLifecycle {
    Active,
    Retired,
}

/// Pure policy state snapshot for a Ghost Compartment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct GhostPolicyState {
    /// Active vs. permanently Retired.
    pub lifecycle: GhostLifecycle,
    /// Maximum cumulative funding allowed for this disposable compartment (in lamports).
    pub funding_cap_lamports: u64,
    /// Cumulative lamports funded into this compartment so far.
    pub total_funded_lamports: u64,
    /// Whether this compartment's private key has ever been exported (e.g., to a trading terminal).
    pub key_exported: bool,
    /// Optional SHA-256 hash of the canonical bound origin (`scheme://host[:port]`) for Chrome Bridge.
    pub bound_origin_hash: Option<[u8; 32]>,
}

/// Provenance classification of a Ledger Cold-Storage Solana account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ColdAccountProvenance {
    /// Fresh hardened Ledger account (`m/44'/501'/i'/0'`) reserved for private cold storage,
    /// with zero on-chain history yet.
    FreshPrivateCold,
    /// Privately funded exclusively via clean round chunks from the shielded pool.
    PrivatelyFundedFromShieldedPool,
}

/// Pure policy state snapshot for a Ledger Cold-Storage account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LedgerColdPolicyState {
    /// Hardened account index `i` in `m/44'/501'/i'/0'` (stored unmasked; hardened bit checked on path).
    pub account_index: u32,
    /// Current privacy provenance state.
    pub provenance: ColdAccountProvenance,
    /// Cumulative lamports received into this cold account from clean shielded exits.
    pub total_private_inflow_lamports: u64,
}

/// Origin of funds entering a Ledger Cold-Storage account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum InflowSource {
    /// Clean shielded withdrawal from Privacy Cash via non-custodial relayer.
    ShieldedPool,
    /// Centralized exchange, KYC account, or public personal wallet (FORBIDDEN on private cold accounts).
    PublicOrKyc,
    /// Any Ghost Compartment (FORBIDDEN directly — must sweep through shielded pool first).
    GhostWallet,
    /// Unclassified external public address (FORBIDDEN to avoid tainting cold savings).
    UnknownExternal,
}

/// Destination of funds leaving a privately funded Ledger Cold-Storage account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum OutflowDestination {
    /// Re-shielding back into Privacy Cash before spending elsewhere (REQUIRED).
    ReShieldIntoPrivacyCash,
    /// Direct public spend to a dApp, peer, Ghost Wallet, or exchange (BLOCKED by guardrail).
    DirectPublicSpend,
}

/// Solana transaction wire format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TxWireVersion {
    Legacy,
    V0,
    /// SIMD-0385 Transaction v1 (`VersionByte = 129`), unsupported on legacy Ledger Solana app parsers.
    V1Simd0385,
}

/// Structured policy violations returned by the pure verification core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PolicyViolation {
    /// Attempted to export Master Vault, Shielded Keys, or Ledger Hardware keys.
    MasterOrColdKeyExportForbidden,
    /// Attempted to sign, fund, bind, or export a permanently retired Ghost Compartment.
    GhostRetired,
    /// Ghost Compartment must declare a strictly positive funding cap (`> 0`).
    MissingFundingCap,
    /// Requested funding would exceed the Ghost Compartment's funding cap.
    GhostFundingCapExceeded {
        attempted_total: u64,
        cap: u64,
    },
    /// User did not explicitly acknowledge the off-chain same-account trading terminal linking warning.
    TerminalWarningNotAcknowledged,
    /// Requested dApp origin does not match the Ghost Compartment's strict per-origin binding.
    OriginBindingMismatch,
    /// Origin binding is required for Chrome Bridge requests (unbound compartments cannot cross-connect).
    OriginBindingRequired,
    /// Another active Ghost Compartment is already bound to the requested origin.
    OriginAlreadyBoundToAnotherGhost,
    /// Operation amount must be strictly greater than zero.
    ZeroAmount,
    /// Checked integer arithmetic overflow.
    ArithmeticOverflow,
    /// Derivation path does not satisfy strict hardened Solana format `m/44'/501'/i'/0'`.
    InvalidHardenedSolanaPath,
    /// Ledger Cold-Storage anti-mix guardrail blocked a public or KYC deposit into a private cold account.
    LedgerAntiMixPublicInflow,
    /// Ledger Cold-Storage anti-mix guardrail blocked a direct Ghost-to-Ledger transfer.
    LedgerAntiMixGhostInflow,
    /// Ledger Cold-Storage anti-mix guardrail blocked an unverified external deposit.
    LedgerAntiMixUnknownInflow,
    /// Cold-Storage shielded entry must be an exact clean round SOL chunk (whole integer SOL >= 1 SOL).
    NonRoundChunkAmount,
    /// Privately funded Ledger Cold-Storage accounts must re-shield into Privacy Cash before spending.
    LedgerRequiresReShieldBeforeSpend,
    /// SIMD-0385 Transaction v1 wire format is rejected for Ledger hardware signing until firmware support.
    LedgerUnsupportedTxV1,
    /// Attempted to sign or reuse a permanently retired one-time Stealth Receive address.
    StealthReceiveRetired,
    /// Background pre-warming is disabled by default until explicitly enabled by the user.
    PreWarmDisabled,
    /// Pre-warming configuration requires `max_ready_ghosts >= 1`.
    PreWarmReadyCapZero,
    /// Pre-warming ready Ghost count cap has been reached.
    PreWarmReadyCapReached {
        current_ready: u32,
        max_ready: u32,
    },
    /// Pre-warming fee spend would exceed the user-configured maximum fee budget.
    PreWarmFeeBudgetExceeded {
        attempted_fee_total: u64,
        max_fee_budget: u64,
    },
}

impl fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MasterOrColdKeyExportForbidden => {
                write!(f, "Master Vault, shielded, and Ledger cold keys can never be exported")
            }
            Self::GhostRetired => {
                write!(f, "Ghost Compartment is permanently retired and locked")
            }
            Self::MissingFundingCap => {
                write!(f, "Ghost Compartment requires a strictly positive funding cap")
            }
            Self::GhostFundingCapExceeded {
                attempted_total,
                cap,
            } => write!(
                f,
                "funding total ({attempted_total} lamports) exceeds Ghost cap ({cap} lamports)"
            ),
            Self::TerminalWarningNotAcknowledged => write!(
                f,
                "explicit acknowledgment of the same-account trading terminal linking warning is required"
            ),
            Self::OriginBindingMismatch => {
                write!(f, "dApp origin does not match this Ghost Compartment's bound origin")
            }
            Self::OriginBindingRequired => {
                write!(f, "Chrome Bridge requests require a strictly bound Ghost Compartment origin")
            }
            Self::OriginAlreadyBoundToAnotherGhost => {
                write!(f, "origin is already bound to another active Ghost Compartment")
            }
            Self::ZeroAmount => write!(f, "amount must be strictly greater than zero"),
            Self::ArithmeticOverflow => write!(f, "checked lamport arithmetic overflow"),
            Self::InvalidHardenedSolanaPath => {
                write!(f, "Ledger cold path must be strictly hardened m/44'/501'/i'/0'")
            }
            Self::LedgerAntiMixPublicInflow => write!(
                f,
                "blocked: never mix public/KYC deposits into a privately funded Ledger cold account"
            ),
            Self::LedgerAntiMixGhostInflow => write!(
                f,
                "blocked: never transfer directly from a Ghost Wallet to a Ledger cold account; shield first"
            ),
            Self::LedgerAntiMixUnknownInflow => write!(
                f,
                "blocked: external unverified deposits cannot mix into a private Ledger cold account"
            ),
            Self::NonRoundChunkAmount => write!(
                f,
                "blocked: cold-storage shielded entry must be an exact clean round whole-SOL chunk (>= 1 SOL)"
            ),
            Self::LedgerRequiresReShieldBeforeSpend => write!(
                f,
                "blocked: privately funded Ledger cold savings must re-shield into Privacy Cash before spending"
            ),
            Self::LedgerUnsupportedTxV1 => write!(
                f,
                "blocked: SIMD-0385 Transaction v1 wire format is incompatible with legacy Ledger Solana parsers; use Legacy or v0"
            ),
            Self::StealthReceiveRetired => {
                write!(f, "one-time Stealth Receive address is permanently retired and locked")
            }
            Self::PreWarmDisabled => {
                write!(f, "background pre-warming is disabled (opt-in required to avoid idle Privacy Cash fees)")
            }
            Self::PreWarmReadyCapZero => {
                write!(f, "pre-warming max_ready_ghosts cap must be at least 1")
            }
            Self::PreWarmReadyCapReached {
                current_ready,
                max_ready,
            } => write!(
                f,
                "pre-warming ready Ghost cap reached ({current_ready}/{max_ready})"
            ),
            Self::PreWarmFeeBudgetExceeded {
                attempted_fee_total,
                max_fee_budget,
            } => write!(
                f,
                "pre-warming cumulative fee ({attempted_fee_total} lamports) exceeds user budget ({max_fee_budget} lamports)"
            ),
        }
    }
}

impl std::error::Error for PolicyViolation {}

/// Constructs a validated initial active Ghost Compartment policy state.
pub fn new_active_ghost_policy(
    funding_cap_lamports: u64,
    bound_origin_hash: Option<[u8; 32]>,
) -> Result<GhostPolicyState, PolicyViolation> {
    if funding_cap_lamports == 0 {
        return Err(PolicyViolation::MissingFundingCap);
    }
    Ok(GhostPolicyState {
        lifecycle: GhostLifecycle::Active,
        funding_cap_lamports,
        total_funded_lamports: 0,
        key_exported: false,
        bound_origin_hash,
    })
}

/// Irreversibly retires a Ghost Compartment.
///
/// Invariant: the returned state ALWAYS has `lifecycle == GhostLifecycle::Retired`.
pub const fn retire_ghost_policy(state: GhostPolicyState) -> GhostPolicyState {
    GhostPolicyState {
        lifecycle: GhostLifecycle::Retired,
        funding_cap_lamports: state.funding_cap_lamports,
        total_funded_lamports: state.total_funded_lamports,
        key_exported: state.key_exported,
        bound_origin_hash: state.bound_origin_hash,
    }
}

/// Validates whether a Ghost Compartment is permitted to sign a transaction or message.
pub const fn check_ghost_sign(state: GhostPolicyState) -> Result<(), PolicyViolation> {
    match state.lifecycle {
        GhostLifecycle::Active => Ok(()),
        GhostLifecycle::Retired => Err(PolicyViolation::GhostRetired),
    }
}

/// Validates and applies a Ghost Compartment funding increment.
///
/// Guarantees:
/// - Retired compartments are always rejected.
/// - Zero-lamport funding is rejected.
/// - Cap `== 0` is rejected.
/// - `u64` overflow is rejected via `checked_add`.
/// - Returned `total_funded_lamports <= funding_cap_lamports`.
pub fn apply_ghost_funding(
    state: GhostPolicyState,
    additional_lamports: u64,
) -> Result<GhostPolicyState, PolicyViolation> {
    if state.lifecycle == GhostLifecycle::Retired {
        return Err(PolicyViolation::GhostRetired);
    }
    if state.funding_cap_lamports == 0 {
        return Err(PolicyViolation::MissingFundingCap);
    }
    if additional_lamports == 0 {
        return Err(PolicyViolation::ZeroAmount);
    }
    let next_total = state
        .total_funded_lamports
        .checked_add(additional_lamports)
        .ok_or(PolicyViolation::ArithmeticOverflow)?;
    if next_total > state.funding_cap_lamports {
        return Err(PolicyViolation::GhostFundingCapExceeded {
            attempted_total: next_total,
            cap: state.funding_cap_lamports,
        });
    }
    Ok(GhostPolicyState {
        lifecycle: GhostLifecycle::Active,
        funding_cap_lamports: state.funding_cap_lamports,
        total_funded_lamports: next_total,
        key_exported: state.key_exported,
        bound_origin_hash: state.bound_origin_hash,
    })
}

/// Enforces the non-export invariant for Master Vault / Shielded / Ledger keys,
/// and enforces terminal warning + active status + funding cap for Ghost exports.
pub fn check_key_export_policy(
    scope: KeyScope,
    ghost_state: Option<GhostPolicyState>,
    acknowledged_terminal_warning: bool,
) -> Result<GhostPolicyState, PolicyViolation> {
    match scope {
        KeyScope::MasterMnemonic
        | KeyScope::ShieldedSpendingKey
        | KeyScope::ShieldedViewingKey
        | KeyScope::ShieldedNullifierKey
        | KeyScope::LedgerHardwareCold
        | KeyScope::StealthReceive => Err(PolicyViolation::MasterOrColdKeyExportForbidden),
        KeyScope::GhostCompartment => {
            let state = ghost_state.ok_or(PolicyViolation::GhostRetired)?;
            if state.lifecycle == GhostLifecycle::Retired {
                return Err(PolicyViolation::GhostRetired);
            }
            if state.funding_cap_lamports == 0 {
                return Err(PolicyViolation::MissingFundingCap);
            }
            if !acknowledged_terminal_warning {
                return Err(PolicyViolation::TerminalWarningNotAcknowledged);
            }
            Ok(GhostPolicyState {
                lifecycle: GhostLifecycle::Active,
                funding_cap_lamports: state.funding_cap_lamports,
                total_funded_lamports: state.total_funded_lamports,
                key_exported: true,
                bound_origin_hash: state.bound_origin_hash,
            })
        }
    }
}

/// Validates strict per-origin (per-website) Ghost Compartment access for the Chrome Bridge.
pub fn check_origin_binding(
    state: GhostPolicyState,
    request_origin_hash: [u8; 32],
) -> Result<(), PolicyViolation> {
    if state.lifecycle == GhostLifecycle::Retired {
        return Err(PolicyViolation::GhostRetired);
    }
    match state.bound_origin_hash {
        None => Err(PolicyViolation::OriginBindingRequired),
        Some(bound) => {
            if bound == request_origin_hash {
                Ok(())
            } else {
                Err(PolicyViolation::OriginBindingMismatch)
            }
        }
    }
}

/// Ensures no two active Ghost Compartments share the same bound dApp origin.
pub fn check_origin_not_bound_elsewhere(
    existing_states: &[GhostPolicyState],
    candidate_origin_hash: [u8; 32],
) -> Result<(), PolicyViolation> {
    let mut idx = 0usize;
    while idx < existing_states.len() {
        let s = existing_states[idx];
        if s.lifecycle == GhostLifecycle::Active {
            if let Some(bound) = s.bound_origin_hash {
                if bound == candidate_origin_hash {
                    return Err(PolicyViolation::OriginAlreadyBoundToAnotherGhost);
                }
            }
        }
        idx += 1;
    }
    Ok(())
}

/// Validates a 4-component BIP-32 path strictly conforms to hardened Solana Ledger
/// format `m/44'/501'/i'/0'`.
pub const fn validate_hardened_solana_path(
    purpose: u32,
    coin_type: u32,
    account: u32,
    change: u32,
) -> Result<u32, PolicyViolation> {
    if purpose != BIP44_PURPOSE_HARDENED {
        return Err(PolicyViolation::InvalidHardenedSolanaPath);
    }
    if coin_type != SOLANA_COIN_TYPE_HARDENED {
        return Err(PolicyViolation::InvalidHardenedSolanaPath);
    }
    if (account & HARDENED_BIT) == 0 {
        return Err(PolicyViolation::InvalidHardenedSolanaPath);
    }
    if change != SOLANA_CHANGE_ZERO_HARDENED {
        return Err(PolicyViolation::InvalidHardenedSolanaPath);
    }
    Ok(account & !HARDENED_BIT)
}

/// Returns true iff `lamports` is a clean round whole-SOL chunk (`>= 1 SOL` and exact multiple of `1 SOL`).
#[allow(clippy::manual_is_multiple_of)] // Kept as primitive `%` for Stage 2 Charon -> Aeneas -> Lean 4 extraction.
pub const fn is_clean_round_sol_chunk(lamports: u64) -> bool {
    lamports >= LAMPORTS_PER_SOL && (lamports % LAMPORTS_PER_SOL) == 0
}

/// Constructs a fresh unused Ledger Cold-Storage policy state for hardened index `account_index`.
pub const fn new_ledger_cold_policy(account_index: u32) -> LedgerColdPolicyState {
    LedgerColdPolicyState {
        account_index,
        provenance: ColdAccountProvenance::FreshPrivateCold,
        total_private_inflow_lamports: 0,
    }
}

/// Enforces Ledger Cold-Storage anti-mix and clean-round-chunk entry guardrails.
///
/// Guarantees:
/// - Public/KYC, Ghost Wallet, and unknown external inflows are ALWAYS rejected.
/// - Shielded-pool inflows MUST be exact clean round whole-SOL chunks (`>= 1 SOL`).
/// - Checked overflow protection on cumulative inflow accounting.
pub fn apply_ledger_cold_inflow(
    state: LedgerColdPolicyState,
    source: InflowSource,
    amount_lamports: u64,
) -> Result<LedgerColdPolicyState, PolicyViolation> {
    if amount_lamports == 0 {
        return Err(PolicyViolation::ZeroAmount);
    }
    match source {
        InflowSource::PublicOrKyc => return Err(PolicyViolation::LedgerAntiMixPublicInflow),
        InflowSource::GhostWallet => return Err(PolicyViolation::LedgerAntiMixGhostInflow),
        InflowSource::UnknownExternal => return Err(PolicyViolation::LedgerAntiMixUnknownInflow),
        InflowSource::ShieldedPool => {}
    }
    if !is_clean_round_sol_chunk(amount_lamports) {
        return Err(PolicyViolation::NonRoundChunkAmount);
    }
    let next_total = state
        .total_private_inflow_lamports
        .checked_add(amount_lamports)
        .ok_or(PolicyViolation::ArithmeticOverflow)?;
    Ok(LedgerColdPolicyState {
        account_index: state.account_index,
        provenance: ColdAccountProvenance::PrivatelyFundedFromShieldedPool,
        total_private_inflow_lamports: next_total,
    })
}

/// Enforces the mandatory Ledger Cold-Storage re-shield-before-spend guardrail.
pub const fn check_ledger_cold_outflow(
    state: LedgerColdPolicyState,
    destination: OutflowDestination,
    amount_lamports: u64,
) -> Result<(), PolicyViolation> {
    if amount_lamports == 0 {
        return Err(PolicyViolation::ZeroAmount);
    }
    match (state.provenance, destination) {
        (_, OutflowDestination::ReShieldIntoPrivacyCash) => Ok(()),
        (
            ColdAccountProvenance::PrivatelyFundedFromShieldedPool
            | ColdAccountProvenance::FreshPrivateCold,
            OutflowDestination::DirectPublicSpend,
        ) => Err(PolicyViolation::LedgerRequiresReShieldBeforeSpend),
    }
}

/// Validates whether a Solana transaction wire format is supported by Ledger hardware parsers.
pub const fn check_ledger_tx_version(version: TxWireVersion) -> Result<(), PolicyViolation> {
    match version {
        TxWireVersion::Legacy | TxWireVersion::V0 => Ok(()),
        TxWireVersion::V1Simd0385 => Err(PolicyViolation::LedgerUnsupportedTxV1),
    }
}

/// Irreversibly retires a one-time Stealth Receive address.
pub const fn retire_stealth_policy(_lifecycle: StealthLifecycle) -> StealthLifecycle {
    StealthLifecycle::Retired
}

/// Validates whether a one-time Stealth Receive address is allowed to sign a sweep transaction.
pub const fn check_stealth_sign(lifecycle: StealthLifecycle) -> Result<(), PolicyViolation> {
    match lifecycle {
        StealthLifecycle::Active => Ok(()),
        StealthLifecycle::Retired => Err(PolicyViolation::StealthReceiveRetired),
    }
}

/// Pure guardrail validator for Opt-In / User-Budgeted background Ghost pre-warming.
///
/// Guarantees:
/// - Default-OFF: `config.enabled == false` ALWAYS returns `Err(PolicyViolation::PreWarmDisabled)`.
/// - Ready count cap: rejects if `config.max_ready_ghosts == 0` or `current_ready_ghosts >= config.max_ready_ghosts`.
/// - Clean round chunk & Ghost funding cap: delegates directly to `is_clean_round_sol_chunk`,
///   `new_active_ghost_policy`, and `apply_ghost_funding` so pre-warmed Ghosts obey 100% of
///   standard Ghost guardrails.
/// - Strict fee budget ceiling: `budget.fee_spent_lamports + estimated_fee_lamports <= config.max_fee_budget_lamports`
///   with checked arithmetic overflow protection.
pub fn evaluate_and_apply_prewarm(
    config: PreWarmPolicyConfig,
    budget: PreWarmBudgetState,
    current_ready_ghosts: u32,
    estimated_fee_lamports: u64,
) -> Result<(PreWarmBudgetState, GhostPolicyState), PolicyViolation> {
    if !config.enabled {
        return Err(PolicyViolation::PreWarmDisabled);
    }
    if config.max_ready_ghosts == 0 {
        return Err(PolicyViolation::PreWarmReadyCapZero);
    }
    if current_ready_ghosts >= config.max_ready_ghosts {
        return Err(PolicyViolation::PreWarmReadyCapReached {
            current_ready: current_ready_ghosts,
            max_ready: config.max_ready_ghosts,
        });
    }
    if !is_clean_round_sol_chunk(config.chunk_lamports) {
        return Err(PolicyViolation::NonRoundChunkAmount);
    }
    // Enforce all standard Ghost Compartment funding-cap guardrails via `policy.rs`.
    let fresh_ghost = new_active_ghost_policy(config.per_ghost_funding_cap_lamports, None)?;
    let funded_ghost = apply_ghost_funding(fresh_ghost, config.chunk_lamports)?;

    let next_fee_spent = budget
        .fee_spent_lamports
        .checked_add(estimated_fee_lamports)
        .ok_or(PolicyViolation::ArithmeticOverflow)?;
    if next_fee_spent > config.max_fee_budget_lamports {
        return Err(PolicyViolation::PreWarmFeeBudgetExceeded {
            attempted_fee_total: next_fee_spent,
            max_fee_budget: config.max_fee_budget_lamports,
        });
    }
    let next_count = budget
        .total_prewarmed_count
        .checked_add(1)
        .ok_or(PolicyViolation::ArithmeticOverflow)?;

    Ok((
        PreWarmBudgetState {
            fee_spent_lamports: next_fee_spent,
            total_prewarmed_count: next_count,
        },
        funded_ghost,
    ))
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    fn arb_key_scope_non_ghost() -> impl Strategy<Value = KeyScope> {
        prop_oneof![
            Just(KeyScope::MasterMnemonic),
            Just(KeyScope::ShieldedSpendingKey),
            Just(KeyScope::ShieldedViewingKey),
            Just(KeyScope::ShieldedNullifierKey),
            Just(KeyScope::LedgerHardwareCold),
            Just(KeyScope::StealthReceive),
        ]
    }

    fn arb_forbidden_inflow_source() -> impl Strategy<Value = InflowSource> {
        prop_oneof![
            Just(InflowSource::PublicOrKyc),
            Just(InflowSource::GhostWallet),
            Just(InflowSource::UnknownExternal),
        ]
    }

    proptest! {
        /// Property 1: Master Vault, Shielded, and Ledger cold keys can NEVER be exported
        /// under any combination of Ghost state or warning flags.
        #[test]
        fn prop_master_and_cold_keys_never_exportable(
            scope in arb_key_scope_non_ghost(),
            cap in any::<u64>(),
            funded in any::<u64>(),
            ack in any::<bool>(),
            origin in any::<Option<[u8; 32]>>(),
        ) {
            let fake_ghost = GhostPolicyState {
                lifecycle: GhostLifecycle::Active,
                funding_cap_lamports: cap,
                total_funded_lamports: funded,
                key_exported: false,
                bound_origin_hash: origin,
            };
            prop_assert_eq!(
                check_key_export_policy(scope, Some(fake_ghost), ack),
                Err(PolicyViolation::MasterOrColdKeyExportForbidden)
            );
            prop_assert_eq!(
                check_key_export_policy(scope, None, ack),
                Err(PolicyViolation::MasterOrColdKeyExportForbidden)
            );
        }

        /// Property 2: Once a Ghost Compartment is retired, it can NEVER sign, fund,
        /// export, or pass origin checks for any inputs.
        #[test]
        fn prop_retired_ghost_permanently_locked(
            cap in 1u64..=u64::MAX,
            funded in any::<u64>(),
            add_amount in any::<u64>(),
            origin in any::<[u8; 32]>(),
            ack in any::<bool>(),
        ) {
            let active = GhostPolicyState {
                lifecycle: GhostLifecycle::Active,
                funding_cap_lamports: cap,
                total_funded_lamports: funded.min(cap),
                key_exported: false,
                bound_origin_hash: Some(origin),
            };
            let retired = retire_ghost_policy(active);
            prop_assert_eq!(retired.lifecycle, GhostLifecycle::Retired);
            prop_assert_eq!(retire_ghost_policy(retired), retired);
            prop_assert_eq!(check_ghost_sign(retired), Err(PolicyViolation::GhostRetired));
            prop_assert_eq!(
                apply_ghost_funding(retired, add_amount),
                Err(PolicyViolation::GhostRetired)
            );
            prop_assert_eq!(
                check_key_export_policy(KeyScope::GhostCompartment, Some(retired), ack),
                Err(PolicyViolation::GhostRetired)
            );
            prop_assert_eq!(
                check_origin_binding(retired, origin),
                Err(PolicyViolation::GhostRetired)
            );
        }

        /// Property 3: Ghost funding is overflow-free, monotonic, and strictly bounded by cap.
        #[test]
        fn prop_ghost_funding_cap_and_overflow_invariant(
            cap in 1u64..=u64::MAX,
            initial in any::<u64>(),
            add in any::<u64>(),
        ) {
            let bounded_initial = initial % cap;
            let state = GhostPolicyState {
                lifecycle: GhostLifecycle::Active,
                funding_cap_lamports: cap,
                total_funded_lamports: bounded_initial,
                key_exported: false,
                bound_origin_hash: None,
            };
            match apply_ghost_funding(state, add) {
                Ok(next) => {
                    prop_assert!(add > 0);
                    prop_assert!(next.total_funded_lamports > state.total_funded_lamports);
                    prop_assert!(next.total_funded_lamports <= cap);
                    prop_assert_eq!(next.total_funded_lamports - state.total_funded_lamports, add);
                }
                Err(PolicyViolation::ZeroAmount) => prop_assert_eq!(add, 0),
                Err(PolicyViolation::ArithmeticOverflow) => {
                    prop_assert!(bounded_initial.checked_add(add).is_none());
                }
                Err(PolicyViolation::GhostFundingCapExceeded { attempted_total, cap: c }) => {
                    prop_assert_eq!(c, cap);
                    prop_assert_eq!(bounded_initial.checked_add(add), Some(attempted_total));
                    prop_assert!(attempted_total > cap);
                }
                Err(other) => prop_assert!(false, "unexpected violation: {:?}", other),
            }
        }

        /// Property 4: Ghost key export ALWAYS fails without explicit terminal warning acknowledgment.
        #[test]
        fn prop_ghost_export_requires_warning_ack(
            cap in 1u64..=u64::MAX,
            origin in any::<Option<[u8; 32]>>(),
        ) {
            let state = new_active_ghost_policy(cap, origin).expect("non-zero cap is valid");
            prop_assert_eq!(
                check_key_export_policy(KeyScope::GhostCompartment, Some(state), false),
                Err(PolicyViolation::TerminalWarningNotAcknowledged)
            );
            let exported = check_key_export_policy(KeyScope::GhostCompartment, Some(state), true)
                .expect("active ghost with cap and ack must allow export");
            prop_assert!(exported.key_exported);
            prop_assert_eq!(exported.lifecycle, GhostLifecycle::Active);
        }

        /// Property 5: Strict per-origin Chrome Bridge binding rejects every distinct origin hash.
        #[test]
        fn prop_strict_per_origin_binding(
            cap in 1u64..=u64::MAX,
            bound in any::<[u8; 32]>(),
            request in any::<[u8; 32]>(),
        ) {
            let bound_state = new_active_ghost_policy(cap, Some(bound)).expect("valid cap");
            if bound == request {
                prop_assert_eq!(check_origin_binding(bound_state, request), Ok(()));
            } else {
                prop_assert_eq!(
                    check_origin_binding(bound_state, request),
                    Err(PolicyViolation::OriginBindingMismatch)
                );
            }
            let unbound_state = new_active_ghost_policy(cap, None).expect("valid cap");
            prop_assert_eq!(
                check_origin_binding(unbound_state, request),
                Err(PolicyViolation::OriginBindingRequired)
            );
        }

        /// Property 6: Ledger Cold-Storage anti-mix guardrail rejects ALL non-shielded inflows
        /// and ALL non-round SOL amounts.
        #[test]
        fn prop_ledger_cold_anti_mix_and_round_chunks(
            account_idx in 0u32..1000,
            forbidden in arb_forbidden_inflow_source(),
            amount in 1u64..=1_000_000_000_000_000u64,
        ) {
            let cold = new_ledger_cold_policy(account_idx);
            prop_assert!(apply_ledger_cold_inflow(cold, forbidden, amount).is_err());

            let res = apply_ledger_cold_inflow(cold, InflowSource::ShieldedPool, amount);
            if is_clean_round_sol_chunk(amount) {
                let updated = res.expect("exact round whole-SOL shielded chunk must succeed");
                prop_assert_eq!(
                    updated.provenance,
                    ColdAccountProvenance::PrivatelyFundedFromShieldedPool
                );
                prop_assert_eq!(updated.total_private_inflow_lamports, amount);
            } else {
                prop_assert_eq!(res, Err(PolicyViolation::NonRoundChunkAmount));
            }
        }

        /// Property 7: Ledger Cold-Storage ALWAYS blocks direct public spends and allows re-shielding.
        #[test]
        fn prop_ledger_cold_requires_reshield(
            account_idx in 0u32..1000,
            whole_sol in 1u64..10_000u64,
            spend_amount in 1u64..=u64::MAX,
        ) {
            let cold = apply_ledger_cold_inflow(
                new_ledger_cold_policy(account_idx),
                InflowSource::ShieldedPool,
                whole_sol * LAMPORTS_PER_SOL,
            )
            .expect("valid shielded round chunk");

            prop_assert_eq!(
                check_ledger_cold_outflow(cold, OutflowDestination::DirectPublicSpend, spend_amount),
                Err(PolicyViolation::LedgerRequiresReShieldBeforeSpend)
            );
            prop_assert_eq!(
                check_ledger_cold_outflow(cold, OutflowDestination::ReShieldIntoPrivacyCash, spend_amount),
                Ok(())
            );
        }

        /// Property 8: Hardened Solana Ledger derivation path validation accepts ONLY m/44'/501'/i'/0'.
        #[test]
        fn prop_hardened_solana_path_validation(
            purpose in any::<u32>(),
            coin_type in any::<u32>(),
            account in any::<u32>(),
            change in any::<u32>(),
        ) {
            let res = validate_hardened_solana_path(purpose, coin_type, account, change);
            let expected_ok = purpose == BIP44_PURPOSE_HARDENED
                && coin_type == SOLANA_COIN_TYPE_HARDENED
                && (account & HARDENED_BIT) != 0
                && change == SOLANA_CHANGE_ZERO_HARDENED;
            prop_assert_eq!(res.is_ok(), expected_ok);
            if let Ok(unmasked) = res {
                prop_assert_eq!(unmasked, account & !HARDENED_BIT);
                prop_assert!(unmasked < HARDENED_BIT);
            }
        }

        /// Property 9: Opt-In Pre-Warming NEVER fires when disabled, NEVER exceeds ready-Ghost
        /// count cap, NEVER violates Ghost funding caps or clean-round-chunk rules, and NEVER
        /// exceeds the user-configured fee budget.
        #[test]
        fn prop_prewarm_opt_in_budget_and_cap_invariants(
            enabled in any::<bool>(),
            max_ready in 0u32..5u32,
            current_ready in 0u32..5u32,
            max_budget in 0u64..100_000_000u64,
            spent in 0u64..100_000_000u64,
            est_fee in 0u64..50_000_000u64,
            whole_sol in 0u64..10u64,
            cap_sol in 0u64..10u64,
        ) {
            let cfg = PreWarmPolicyConfig {
                enabled,
                max_ready_ghosts: max_ready,
                max_fee_budget_lamports: max_budget,
                chunk_lamports: whole_sol * LAMPORTS_PER_SOL,
                per_ghost_funding_cap_lamports: cap_sol * LAMPORTS_PER_SOL,
            };
            let budget = PreWarmBudgetState {
                fee_spent_lamports: spent,
                total_prewarmed_count: 0,
            };
            let res = evaluate_and_apply_prewarm(cfg, budget, current_ready, est_fee);
            if !enabled {
                prop_assert_eq!(res, Err(PolicyViolation::PreWarmDisabled));
            } else if max_ready == 0 {
                prop_assert_eq!(res, Err(PolicyViolation::PreWarmReadyCapZero));
            } else if current_ready >= max_ready {
                prop_assert_eq!(
                    res,
                    Err(PolicyViolation::PreWarmReadyCapReached {
                        current_ready,
                        max_ready,
                    })
                );
            } else if whole_sol == 0 {
                prop_assert_eq!(res, Err(PolicyViolation::NonRoundChunkAmount));
            } else if cap_sol == 0 {
                prop_assert_eq!(res, Err(PolicyViolation::MissingFundingCap));
            } else if whole_sol > cap_sol {
                let cap_err = matches!(res, Err(PolicyViolation::GhostFundingCapExceeded { .. }));
                prop_assert!(cap_err);
            } else if spent.saturating_add(est_fee) > max_budget {
                let budget_err = matches!(res, Err(PolicyViolation::PreWarmFeeBudgetExceeded { .. }));
                prop_assert!(budget_err);
            } else {
                let (next_budget, ghost) = res.expect("valid prewarm must succeed");
                prop_assert!(next_budget.fee_spent_lamports <= max_budget);
                prop_assert_eq!(next_budget.fee_spent_lamports, spent + est_fee);
                prop_assert_eq!(next_budget.total_prewarmed_count, 1);
                prop_assert_eq!(ghost.total_funded_lamports, whole_sol * LAMPORTS_PER_SOL);
                prop_assert!(ghost.total_funded_lamports <= ghost.funding_cap_lamports);
            }
        }
    }
}
