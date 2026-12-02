//! Pure, zero-I/O, zero-async, zero-`unsafe` safe-Rust Clean Sweep & Burn planning core.
//!
//! 4th Stage-1 Formal Verification Core (`AGENTS.md` §4):
//! - Stage 1 (Windows MSVC): exhaustively tested via `proptest` and adversarial unit tests.
//! - Stage 2 (WSL2 / Linux CI): directly extractable to **Kani** and **Charon -> Aeneas -> Lean 4**
//!   with zero OS, I/O, network, `tokio`, `ark-*`, or non-deterministic collection dependencies.
//!
//! Primary-source verified against:
//! - `solana-program/token-2022/program/src/processor.rs` (`process_burn`, `process_close_account`)
//! - `solana-program/token-2022/interface/src/extension/{transfer_fee,confidential_transfer,confidential_transfer_fee}`
//! - `Privacy-Cash/privacy-cash/anchor/programs/zkcash/src/lib.rs` (`Transact`, `TransactSpl`, `NullifierAccount`)
//!
//! Mathematical invariants enforced on every plan:
//! 1. **Complete Rent Conservation:**
//!    `reclaimed_rent_to_self + reclaimed_rent_to_sponsor + trapped_rent == sum(account.rent_lamports)`.
//! 2. **Zero-Leak SOL Disposition:**
//!    Remaining SOL + reclaimed ATA rent either sweeps into Privacy Cash leaving **exact `0 SOL`**
//!    (or `0 SOL` via 1-tx atomic flash-sponsor for `0 SOL` SPL stealth receives), OR abandons
//!    sub-dust (`<= dust_floor`) in place — **NEVER** sweeping dust to another user wallet and
//!    **NEVER** cross-funding rent from another user wallet.
//! 3. **Safe Edge-Case Handling (Never Abort Sweep):**
//!    Frozen non-zero scam ATAs, third-party close authorities, mint-blocked burns, and non-empty
//!    confidential accounts without proof context are skipped safely with structured trapped-rent
//!    warnings instead of aborting the sweep.
//! 4. **Mandatory Permanent Retirement:**
//!    Every planned sweep concludes with `retire_wallet_permanently == true`.

use core::fmt;

/// Verified permanent rent for `2 × NullifierAccount` PDAs (`2 × 953,520 = 1,907,040` lamports).
/// Derived directly from `NullifierAccount { bump: u8 }` (`8 + 1 = 9 B`, `(128 + 9) * 6,960`).
pub const PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS: u64 = 1_907_040;

/// Verified minimum self-funding SOL stealth-receive / Clean Sweep dust floor (`~0.00192 SOL`).
/// Balances at or below this floor MUST be abandoned in place and NEVER topped up from another wallet.
pub const STEALTH_SOL_DUST_FLOOR_LAMPORTS: u64 = 1_920_000;

/// Verified standard 165-byte SPL Associated Token Account rent (`(128 + 165) * 6,960 = 2,039,280`).
pub const SPL_ATA_RENT_LAMPORTS: u64 = 2_039_280;

/// Standard Solana base signature fee (`5,000` lamports per Ed25519 signature).
pub const SOLANA_BASE_SIG_FEE_LAMPORTS: u64 = 5_000;

/// Default 2-signature base transaction fee for 1-tx atomic flash-sponsor (`Sponsor` + `Stealth`).
pub const FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS: u64 = 2 * SOLANA_BASE_SIG_FEE_LAMPORTS;

/// Default maximum client-accepted Privacy Cash deposit fee rate in bps (500 bps = 5%).
pub const CLEAN_SWEEP_MAX_ALLOWED_DEPOSIT_FEE_BPS: u16 = 500;

/// Solana token program owning an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TokenProgramKind {
    /// Legacy SPL Token (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
    SplToken,
    /// SPL Token-2022 (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
    Token2022,
}

/// Economic & protocol classification of a token account on a Ghost or Stealth wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TokenAccountCategory {
    /// Depositable Privacy Cash SPL asset (USDC, USDT, ORE, stORE, ZEC, jlWSOL, jlUSDC).
    /// Must be owned by `TokenProgramKind::SplToken`.
    SupportedPrivacyCashSpl,
    /// Native Wrapped SOL (`is_native == Some(_)`): unwrap directly via `CloseAccount`, NEVER `Burn`.
    WrappedSolNative,
    /// Unwanted spam, dust, or unsupported SPL / Token-2022 token to clean up & close.
    SpamOrDustToken,
}

/// Pure, allocation-free snapshot of one token account on a Ghost or Stealth wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AccountSweepInput {
    /// Stable caller-assigned index identifying this account in the outer execution table.
    pub account_index: u32,
    /// Owning token program (SPL Token vs Token-2022).
    pub program: TokenProgramKind,
    /// Asset category (Privacy Cash supported SPL, native WSOL, or spam/dust).
    pub category: TokenAccountCategory,
    /// Public SPL/Token-2022 token balance (`base.amount`).
    pub token_balance: u64,
    /// Exact lamports held by this token account (rent reserve, or rent + wrapped SOL for WSOL).
    pub rent_lamports: u64,
    /// `true` iff `AccountState::Frozen` (`state == 2`).
    pub is_frozen: bool,
    /// `true` iff `close_authority` is `Some(other)` where `other != wallet_owner`.
    pub has_external_close_authority: bool,
    /// `true` iff the mint carries an extension blocking standard `Burn` (paused `Pausable`,
    /// `PermissionedBurn`, or `ConfidentialMintBurn`).
    pub burn_blocked_by_mint_extension: bool,
    /// Token-2022 `TransferFeeAmount.withheld_amount` (`ExtensionType = 2`).
    pub withheld_transfer_fee: u64,
    /// Token-2022 `ConfidentialTransferAccount` (`ExtensionType = 5`) has non-zero
    /// `pending_balance_lo` or `pending_balance_hi` ciphertext.
    pub confidential_pending_nonzero: bool,
    /// Token-2022 `ConfidentialTransferAccount` (`ExtensionType = 5`) has non-zero
    /// `available_balance` ciphertext.
    pub confidential_available_nonzero: bool,
    /// Token-2022 `ConfidentialTransferFeeAmount` (`ExtensionType = 17`) has non-zero
    /// encrypted `withheld_amount`.
    pub confidential_withheld_fee_nonzero: bool,
    /// Whether the Token-2022 mint has `ConfidentialTransferFeeConfig.harvest_to_mint_enabled == true`.
    pub confidential_harvest_to_mint_enabled: bool,
    /// Whether the caller has verified `zk_elgamal_proof` context ready to withdraw/empty
    /// any non-zero confidential balance on this account.
    pub confidential_proof_ready: bool,
}

/// Pure planning parameters for a Ghost Compartment or Stealth Receive Clean Sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SweepContext {
    /// Starting native SOL balance of the wallet being swept (in lamports).
    pub wallet_sol_lamports: u64,
    /// Single-signer Solana transaction fee per self-funded transaction (default `5,000` lamports).
    pub per_tx_fee_lamports: u64,
    /// On-chain Privacy Cash `GlobalConfig.deposit_fee_rate` in basis points (typically `0`).
    pub deposit_fee_bps: u16,
    /// Client safety guardrail cap on `deposit_fee_bps` (default `500` = 5%).
    pub max_allowed_deposit_fee_bps: u16,
    /// On-chain Privacy Cash SOL `MerkleTreeAccount.max_deposit_amount`.
    pub max_sol_deposit_lamports: u64,
    /// Minimum self-funding dust floor (`>= STEALTH_SOL_DUST_FLOOR_LAMPORTS`).
    pub dust_floor_lamports: u64,
    /// Permanent rent cost for `2 × NullifierAccount` PDAs (`1,907,040` lamports).
    pub nullifier_rent_lamports: u64,
    /// Enables 1-tx atomic flash-sponsor relayer for `0 SOL` (or under-funded) supported SPL receives.
    pub allow_flash_sponsor_for_zero_sol_spl: bool,
    /// 2-signature transaction fee paid by the flash-sponsor relayer (default `10,000` lamports).
    pub flash_sponsor_tx_fee_lamports: u64,
}

impl SweepContext {
    /// Standard mainnet/devnet Clean Sweep context for a Ghost or Stealth wallet.
    pub const fn standard(wallet_sol_lamports: u64, allow_flash_sponsor: bool) -> Self {
        Self {
            wallet_sol_lamports,
            per_tx_fee_lamports: SOLANA_BASE_SIG_FEE_LAMPORTS,
            deposit_fee_bps: 0,
            max_allowed_deposit_fee_bps: CLEAN_SWEEP_MAX_ALLOWED_DEPOSIT_FEE_BPS,
            max_sol_deposit_lamports: 1_000 * 1_000_000_000, // 1,000 SOL default cap
            dust_floor_lamports: STEALTH_SOL_DUST_FLOOR_LAMPORTS,
            nullifier_rent_lamports: PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS,
            allow_flash_sponsor_for_zero_sol_spl: allow_flash_sponsor,
            flash_sponsor_tx_fee_lamports: FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS,
        }
    }
}

/// Structured reason an individual token account was safely skipped without aborting the sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SkipReason {
    /// Account is `Frozen` with `token_balance > 0`: `Burn` fails with `AccountFrozen` and
    /// `CloseAccount` fails with `NonNativeHasBalance` (`0.00203928+ SOL` rent remains trapped).
    FrozenNonZeroAccount,
    /// Account has a third-party `close_authority != owner`, so the wallet cannot close it.
    ExternalCloseAuthority,
    /// Non-zero spam/dust Token-2022 mint blocks standard `Burn` (paused, permissioned burn, or
    /// confidential mint-burn).
    BurnBlockedByMintExtension,
    /// Token-2022 `ConfidentialTransferAccount` has non-zero pending/available ciphertext and no
    /// verified ZK ElGamal empty/withdraw proof context is available.
    NonEmptyConfidentialBalanceWithoutProof,
    /// Token-2022 `ConfidentialTransferFeeAmount` has non-zero withheld fees while the mint has
    /// disabled permissionless `harvest_to_mint_enabled`.
    ConfidentialWithheldFeeHarvestDisabled,
    /// Supported Privacy Cash SPL token cannot self-fund `1,907,040` nullifier rent (and
    /// flash-sponsor is disabled or rent cannot cover sponsor cost) — NEVER cross-funded!
    SupportedSplNeedsSolForNullifierRent,
    /// Wallet has insufficient native SOL to pay even a single cleanup transaction fee
    /// (and we NEVER cross-fund rent/fees from another user wallet).
    InsufficientSolForCleanupTx,
    /// Wallet balance + reclaimed rent remains at or below the sub-dust floor, so spending a
    /// cleanup tx fee would only leave abandoned dust behind; abandoned in place instead.
    AbandonedWithSubDustWallet,
}

/// Structured warning emitted for every skipped token account whose rent remains trapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TrappedRentWarning {
    pub account_index: u32,
    pub reason: SkipReason,
    pub trapped_rent_lamports: u64,
    pub stranded_token_balance: u64,
}

/// Deterministic destination for lamports reclaimed by closing a token account.
///
/// Notice there is intentionally NO `AnotherUserWallet` variant — encoding the anti-leak
/// invariant directly in the Rust type system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ReclaimedRentDestination {
    /// Refunded into the Ghost/Stealth wallet itself, then swept into Privacy Cash leaving `0 SOL`.
    SelfForPrivacyCashSweep,
    /// Refunded directly to the atomic 1-tx flash-sponsor relayer to repay its nullifier-rent advance.
    AtomicFlashSponsorRelayer,
}

/// Planned action for a single token account on the wallet being swept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AccountAction {
    /// Shield 100% of a supported Privacy Cash SPL token via `transact_spl`, then close the empty
    /// ATA (either self-funded or via 1-tx atomic flash-sponsor).
    ShieldSupportedSplThenClose {
        account_index: u32,
        token_amount: u64,
        deposit_fee_units: u64,
        reclaimed_rent_lamports: u64,
        rent_destination: ReclaimedRentDestination,
        via_flash_sponsor: bool,
    },
    /// Directly close a native Wrapped SOL (`is_native == Some(_)`) ATA, unwrapping both rent and
    /// wrapped SOL lamports into the wallet itself without calling `Burn`.
    UnwrapNativeWsolClose {
        account_index: u32,
        reclaimed_lamports: u64,
    },
    /// Execute exact Token-2022 / SPL cleanup prerequisites in strict on-chain order:
    /// 1. `TransferFee::HarvestWithheldTokensToMint` (if `harvest_transfer_fee`)
    /// 2. `ConfidentialTransferFee::HarvestWithheldTokensToMint` (if `harvest_confidential_fee`)
    /// 3. `ConfidentialTransfer::ApplyPendingBalance` (if `apply_confidential_pending`)
    /// 4. `ConfidentialTransfer::Withdraw` + `EmptyAccount` (if `empty_confidential_account`)
    /// 5. `Burn` (if `burn_amount > 0`)
    /// 6. `CloseAccount` into the wallet itself (`reclaimed_rent_lamports`).
    CleanupAndClose {
        account_index: u32,
        harvest_transfer_fee: bool,
        harvest_confidential_fee: bool,
        apply_confidential_pending: bool,
        empty_confidential_account: bool,
        burn_amount: u64,
        reclaimed_rent_lamports: u64,
    },
    /// Safely skip an uncloseable or unburnable account and emit a `TrappedRentWarning`
    /// without aborting the sweep.
    SkipWithTrappedRent {
        account_index: u32,
        reason: SkipReason,
        trapped_rent_lamports: u64,
        stranded_token_balance: u64,
    },
}

impl AccountAction {
    pub const fn account_index(&self) -> u32 {
        match *self {
            Self::ShieldSupportedSplThenClose { account_index, .. }
            | Self::UnwrapNativeWsolClose { account_index, .. }
            | Self::CleanupAndClose { account_index, .. }
            | Self::SkipWithTrappedRent { account_index, .. } => account_index,
        }
    }
}

/// Final native SOL disposition of the Ghost or Stealth wallet after token-account actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SolDisposition {
    /// Bundles remaining SOL + reclaimed rent into a Privacy Cash SOL `transact` deposit
    /// leaving **exact `0 SOL`** on the wallet.
    SweepExactZeroToPrivacyCash {
        deposit_lamports: u64,
        deposit_fee_lamports: u64,
        nullifier_rent_lamports: u64,
        total_wallet_tx_fees_lamports: u64,
        spl_self_funded_nullifier_rents_lamports: u64,
    },
    /// Wallet started at `0 SOL` and shielded 1+ supported SPL accounts via 1-tx atomic
    /// flash-sponsor; ends at **exact `0 SOL`** and **0 closeable ATAs**.
    FlashSponsoredZeroSolSplOnly {
        sponsored_spl_count: u32,
        sponsor_advance_lamports: u64,
        sponsor_reclaimed_rent_lamports: u64,
        sponsor_tx_fee_lamports: u64,
        sponsor_net_surplus_lamports: u64,
    },
    /// Wallet SOL (`<= dust_floor` or insufficient for deposit overhead) is abandoned permanently
    /// in place — NEVER swept to another user wallet and NEVER cross-funded.
    AbandonSubDustInPlace {
        abandoned_lamports: u64,
        effective_dust_floor_lamports: u64,
        total_wallet_tx_fees_lamports: u64,
        spl_self_funded_nullifier_rents_lamports: u64,
    },
    /// Wallet started at `0 SOL` with no flash-sponsored SPLs and ends at exact `0 SOL`.
    AlreadyExactZero,
}

/// Complete, verified Clean Sweep & Burn execution plan produced by the pure core.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CleanSweepPlan {
    pub account_actions: Vec<AccountAction>,
    pub warnings: Vec<TrappedRentWarning>,
    pub reclaimed_rent_to_self_lamports: u64,
    pub reclaimed_rent_to_sponsor_lamports: u64,
    pub trapped_rent_lamports: u64,
    pub sol_disposition: SolDisposition,
    /// Exact post-sweep native SOL balance on the Ghost/Stealth wallet.
    pub expected_post_sweep_sol_lamports: u64,
    /// Total lamports funded from any other user wallet (invariant: ALWAYS `0`).
    pub external_rent_topup_lamports: u64,
    /// Total dust lamports routed to any other user wallet (invariant: ALWAYS `0`).
    pub dust_sent_to_other_user_wallet_lamports: u64,
    /// Whether the wallet MUST be permanently locked/retired after executing this plan (ALWAYS `true`).
    pub retire_wallet_permanently: bool,
}

/// Errors emitted by `plan_clean_sweep` or `verify_clean_sweep_invariants`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CleanSweepPlanError {
    /// On-chain `deposit_fee_bps` exceeds client safety guardrail (`max_allowed_deposit_fee_bps`).
    DepositFeeRateExceedsGuardrail {
        deposit_fee_bps: u16,
        max_allowed_bps: u16,
    },
    /// Duplicate `account_index` in input slice.
    DuplicateAccountIndex(u32),
    /// Privacy Cash `transact_spl` only supports legacy SPL Token (`Tokenkeg...`), not Token-2022.
    UnsupportedToken2022ForPrivacyCashSpl(u32),
    /// Final SOL deposit exceeds Privacy Cash's on-chain `max_deposit_amount` (split deposit first).
    SolDepositExceedsPoolMax {
        deposit_lamports: u64,
        max_sol_deposit_lamports: u64,
    },
    /// Checked `u64` / `u128` integer arithmetic overflow.
    ArithmeticOverflow,
    /// Internal formal invariant check failed.
    InvariantViolation(&'static str),
}

impl fmt::Display for CleanSweepPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DepositFeeRateExceedsGuardrail {
                deposit_fee_bps,
                max_allowed_bps,
            } => write!(
                f,
                "Privacy Cash deposit_fee_rate ({deposit_fee_bps} bps) exceeds client guardrail ({max_allowed_bps} bps)"
            ),
            Self::DuplicateAccountIndex(idx) => {
                write!(f, "duplicate token account_index {idx} in sweep input")
            }
            Self::UnsupportedToken2022ForPrivacyCashSpl(idx) => write!(
                f,
                "account {idx} is Token-2022 and cannot be categorized as Privacy Cash SPL"
            ),
            Self::SolDepositExceedsPoolMax {
                deposit_lamports,
                max_sol_deposit_lamports,
            } => write!(
                f,
                "final SOL sweep deposit ({deposit_lamports} lamports) exceeds pool max_deposit_amount ({max_sol_deposit_lamports} lamports); split deposit first"
            ),
            Self::ArithmeticOverflow => write!(f, "checked lamport arithmetic overflow"),
            Self::InvariantViolation(msg) => write!(f, "clean sweep invariant violation: {msg}"),
        }
    }
}

impl std::error::Error for CleanSweepPlanError {}

/// Computes exact Privacy Cash on-chain deposit fee `floor(amount * fee_bps / 10_000)`.
///
/// Caps `deposit_fee_bps` at `10_000` (100%) so direct callers can never silently wrap `u128 -> u64`.
#[inline]
pub const fn compute_deposit_fee_units(amount: u64, deposit_fee_bps: u16) -> u64 {
    let bps = if deposit_fee_bps >= 10_000 {
        10_000u128
    } else {
        deposit_fee_bps as u128
    };
    (((amount as u128) * bps) / 10_000u128) as u64
}

/// Computes the effective self-funding SOL dust floor given `ctx`.
///
/// Never drops below `STEALTH_SOL_DUST_FLOOR_LAMPORTS` (`~0.00192 SOL`) or `tx_fee + nullifier_rent`.
pub fn effective_sol_dust_floor(ctx: SweepContext) -> Result<u64, CleanSweepPlanError> {
    let min_overhead = ctx
        .per_tx_fee_lamports
        .checked_add(ctx.nullifier_rent_lamports)
        .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
    let floor = if ctx.dust_floor_lamports > STEALTH_SOL_DUST_FLOOR_LAMPORTS {
        ctx.dust_floor_lamports
    } else {
        STEALTH_SOL_DUST_FLOOR_LAMPORTS
    };
    Ok(if floor > min_overhead {
        floor
    } else {
        min_overhead
    })
}

/// Internal pre-classification of a single account before SOL liquidity & flash-sponsor scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreClass {
    Skip(SkipReason),
    SupportedSplCandidate,
    UnwrapWsol,
    Cleanup {
        harvest_transfer_fee: bool,
        harvest_confidential_fee: bool,
        apply_confidential_pending: bool,
        empty_confidential_account: bool,
        burn_amount: u64,
    },
}

fn preclassify_account(acc: AccountSweepInput) -> Result<PreClass, CleanSweepPlanError> {
    if acc.category == TokenAccountCategory::SupportedPrivacyCashSpl
        && acc.program == TokenProgramKind::Token2022
    {
        return Err(CleanSweepPlanError::UnsupportedToken2022ForPrivacyCashSpl(
            acc.account_index,
        ));
    }

    // 1. Third-party close_authority prevents closing any account (`processor.rs:1363-1387`).
    if acc.has_external_close_authority {
        return Ok(PreClass::Skip(SkipReason::ExternalCloseAuthority));
    }

    // 2. Native Wrapped SOL (`is_native == Some(_)`): `CloseAccount` unwraps rent + WSOL directly
    //    without calling `Burn` (`processor.rs:1233, 1359`).
    if acc.category == TokenAccountCategory::WrappedSolNative {
        return Ok(PreClass::UnwrapWsol);
    }

    // 3. Frozen non-zero account (`state == Frozen && amount > 0`): `Burn` fails with
    //    `AccountFrozen` (`processor.rs:1230`) and `CloseAccount` fails with `NonNativeHasBalance`
    //    (`processor.rs:1359`). Skip safely and warn without aborting the sweep!
    if acc.is_frozen && acc.token_balance > 0 {
        return Ok(PreClass::Skip(SkipReason::FrozenNonZeroAccount));
    }

    // 4. Token-2022 extension closability gates (`processor.rs:1392-1406`):
    let is_t22 = acc.program == TokenProgramKind::Token2022;
    if is_t22 {
        if acc.confidential_withheld_fee_nonzero && !acc.confidential_harvest_to_mint_enabled {
            return Ok(PreClass::Skip(
                SkipReason::ConfidentialWithheldFeeHarvestDisabled,
            ));
        }
        let has_conf_balance = acc.confidential_pending_nonzero || acc.confidential_available_nonzero;
        if has_conf_balance && !acc.confidential_proof_ready {
            return Ok(PreClass::Skip(
                SkipReason::NonEmptyConfidentialBalanceWithoutProof,
            ));
        }
    }

    // 5. Supported Privacy Cash SPL with positive balance (`program == SplToken`, unfrozen).
    if acc.category == TokenAccountCategory::SupportedPrivacyCashSpl && acc.token_balance > 0 {
        return Ok(PreClass::SupportedSplCandidate);
    }

    // 6. Spam/dust (or empty supported SPL): check if non-zero burn is blocked by mint extension
    //    (`Pausable` paused, `PermissionedBurn`, `ConfidentialMintBurn` — `processor.rs:1199,1249,1254`).
    if acc.token_balance > 0 && acc.burn_blocked_by_mint_extension {
        return Ok(PreClass::Skip(SkipReason::BurnBlockedByMintExtension));
    }

    let harvest_transfer_fee = is_t22 && acc.withheld_transfer_fee > 0;
    let harvest_confidential_fee = is_t22 && acc.confidential_withheld_fee_nonzero;
    let apply_confidential_pending = is_t22 && acc.confidential_pending_nonzero;
    let empty_confidential_account =
        is_t22 && (acc.confidential_pending_nonzero || acc.confidential_available_nonzero);

    Ok(PreClass::Cleanup {
        harvest_transfer_fee,
        harvest_confidential_fee,
        apply_confidential_pending,
        empty_confidential_account,
        burn_amount: acc.token_balance,
    })
}

fn has_duplicate_index_after(
    accounts: &[AccountSweepInput],
    start: usize,
    target_index: u32,
) -> bool {
    let mut j = start;
    while j < accounts.len() {
        if accounts[j].account_index == target_index {
            return true;
        }
        j += 1;
    }
    false
}

fn check_no_duplicate_account_indices(
    accounts: &[AccountSweepInput],
) -> Result<(), CleanSweepPlanError> {
    let mut i = 0usize;
    while i < accounts.len() {
        let target = accounts[i].account_index;
        if has_duplicate_index_after(accounts, i + 1, target) {
            return Err(CleanSweepPlanError::DuplicateAccountIndex(target));
        }
        i += 1;
    }
    Ok(())
}

struct PreclassifySummary {
    pre: Vec<PreClass>,
    total_cleanup_rent: u64,
    has_cleanup_or_wsol: bool,
    supported_spl_count: usize,
}

fn preclassify_accounts(
    accounts: &[AccountSweepInput],
) -> Result<PreclassifySummary, CleanSweepPlanError> {
    let mut pre = Vec::with_capacity(accounts.len());
    let mut total_cleanup_rent: u64 = 0;
    let mut has_cleanup_or_wsol = false;
    let mut supported_spl_count: usize = 0;

    let mut idx = 0usize;
    while idx < accounts.len() {
        let acc = accounts[idx];
        let cls = preclassify_account(acc)?;
        match cls {
            PreClass::UnwrapWsol | PreClass::Cleanup { .. } => {
                has_cleanup_or_wsol = true;
                total_cleanup_rent = total_cleanup_rent
                    .checked_add(acc.rent_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
            }
            PreClass::SupportedSplCandidate => {
                supported_spl_count += 1;
            }
            PreClass::Skip(_) => {}
        }
        pre.push(cls);
        idx += 1;
    }

    Ok(PreclassifySummary {
        pre,
        total_cleanup_rent,
        has_cleanup_or_wsol,
        supported_spl_count,
    })
}

struct SweepScheduleState {
    actions: Vec<AccountAction>,
    warnings: Vec<TrappedRentWarning>,
    reclaimed_rent_to_self: u64,
    reclaimed_rent_to_sponsor: u64,
    trapped_rent: u64,
    liquid_sol: u64,
    cleanup_executed_count: u32,
    prior_tx_fees: u64,
    spl_self_funded_nullifier_rents: u64,
    spl_self_funded_count: u32,
    cleanup_paid_as_separate_tx: bool,
    flash_sponsored_spl_count: u32,
    sponsor_advance_total: u64,
    sponsor_tx_fee_total: u64,
}

fn schedule_non_spl_account(
    acc: AccountSweepInput,
    cls: PreClass,
    run_cleanup: bool,
    can_pay_cleanup_fee: bool,
    state: &mut SweepScheduleState,
) -> Result<(), CleanSweepPlanError> {
    match cls {
        PreClass::Skip(reason) => {
            state.trapped_rent = state
                .trapped_rent
                .checked_add(acc.rent_lamports)
                .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
            state.warnings.push(TrappedRentWarning {
                account_index: acc.account_index,
                reason,
                trapped_rent_lamports: acc.rent_lamports,
                stranded_token_balance: acc.token_balance,
            });
            state.actions.push(AccountAction::SkipWithTrappedRent {
                account_index: acc.account_index,
                reason,
                trapped_rent_lamports: acc.rent_lamports,
                stranded_token_balance: acc.token_balance,
            });
        }
        PreClass::UnwrapWsol => {
            if run_cleanup {
                state.reclaimed_rent_to_self = state
                    .reclaimed_rent_to_self
                    .checked_add(acc.rent_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                state.liquid_sol = state
                    .liquid_sol
                    .checked_add(acc.rent_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                state.cleanup_executed_count += 1;
                state.actions.push(AccountAction::UnwrapNativeWsolClose {
                    account_index: acc.account_index,
                    reclaimed_lamports: acc.rent_lamports,
                });
            } else {
                let reason = if !can_pay_cleanup_fee {
                    SkipReason::InsufficientSolForCleanupTx
                } else {
                    SkipReason::AbandonedWithSubDustWallet
                };
                state.trapped_rent = state
                    .trapped_rent
                    .checked_add(acc.rent_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                state.warnings.push(TrappedRentWarning {
                    account_index: acc.account_index,
                    reason,
                    trapped_rent_lamports: acc.rent_lamports,
                    stranded_token_balance: acc.token_balance,
                });
                state.actions.push(AccountAction::SkipWithTrappedRent {
                    account_index: acc.account_index,
                    reason,
                    trapped_rent_lamports: acc.rent_lamports,
                    stranded_token_balance: acc.token_balance,
                });
            }
        }
        PreClass::Cleanup {
            harvest_transfer_fee,
            harvest_confidential_fee,
            apply_confidential_pending,
            empty_confidential_account,
            burn_amount,
        } => {
            if run_cleanup {
                state.reclaimed_rent_to_self = state
                    .reclaimed_rent_to_self
                    .checked_add(acc.rent_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                state.liquid_sol = state
                    .liquid_sol
                    .checked_add(acc.rent_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                state.cleanup_executed_count += 1;
                state.actions.push(AccountAction::CleanupAndClose {
                    account_index: acc.account_index,
                    harvest_transfer_fee,
                    harvest_confidential_fee,
                    apply_confidential_pending,
                    empty_confidential_account,
                    burn_amount,
                    reclaimed_rent_lamports: acc.rent_lamports,
                });
            } else {
                let reason = if !can_pay_cleanup_fee {
                    SkipReason::InsufficientSolForCleanupTx
                } else {
                    SkipReason::AbandonedWithSubDustWallet
                };
                state.trapped_rent = state
                    .trapped_rent
                    .checked_add(acc.rent_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                state.warnings.push(TrappedRentWarning {
                    account_index: acc.account_index,
                    reason,
                    trapped_rent_lamports: acc.rent_lamports,
                    stranded_token_balance: acc.token_balance,
                });
                state.actions.push(AccountAction::SkipWithTrappedRent {
                    account_index: acc.account_index,
                    reason,
                    trapped_rent_lamports: acc.rent_lamports,
                    stranded_token_balance: acc.token_balance,
                });
            }
        }
        PreClass::SupportedSplCandidate => {
            state.actions.push(AccountAction::SkipWithTrappedRent {
                account_index: acc.account_index,
                reason: SkipReason::SupportedSplNeedsSolForNullifierRent,
                trapped_rent_lamports: 0,
                stranded_token_balance: 0,
            });
        }
    }
    Ok(())
}

fn schedule_non_spl_pass(
    ctx: SweepContext,
    accounts: &[AccountSweepInput],
    pre: &[PreClass],
    run_cleanup: bool,
    can_pay_cleanup_fee: bool,
) -> Result<SweepScheduleState, CleanSweepPlanError> {
    let mut state = SweepScheduleState {
        actions: Vec::with_capacity(accounts.len()),
        warnings: Vec::with_capacity(accounts.len()),
        reclaimed_rent_to_self: 0,
        reclaimed_rent_to_sponsor: 0,
        trapped_rent: 0,
        liquid_sol: ctx.wallet_sol_lamports,
        cleanup_executed_count: 0,
        prior_tx_fees: 0,
        spl_self_funded_nullifier_rents: 0,
        spl_self_funded_count: 0,
        cleanup_paid_as_separate_tx: false,
        flash_sponsored_spl_count: 0,
        sponsor_advance_total: 0,
        sponsor_tx_fee_total: 0,
    };

    let mut k = 0usize;
    while k < accounts.len() {
        schedule_non_spl_account(
            accounts[k],
            pre[k],
            run_cleanup,
            can_pay_cleanup_fee,
            &mut state,
        )?;
        k += 1;
    }
    Ok(state)
}

fn schedule_single_supported_spl(
    ctx: SweepContext,
    acc: AccountSweepInput,
    slot_idx: usize,
    self_fund_spl_overhead: u64,
    flash_min_ata_rent: u64,
    state: &mut SweepScheduleState,
) -> Result<(), CleanSweepPlanError> {
    let spl_deposit_fee = compute_deposit_fee_units(acc.token_balance, ctx.deposit_fee_bps);
    let valid_spl_deposit = acc.token_balance > spl_deposit_fee;

    let extra_cleanup_fee =
        if state.cleanup_executed_count > 0 && !state.cleanup_paid_as_separate_tx {
            ctx.per_tx_fee_lamports
        } else {
            0
        };
    let needed_for_self_fund = self_fund_spl_overhead
        .checked_add(extra_cleanup_fee)
        .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;

    if valid_spl_deposit && state.liquid_sol >= needed_for_self_fund {
        if extra_cleanup_fee > 0 {
            state.liquid_sol -= extra_cleanup_fee;
            state.prior_tx_fees = state
                .prior_tx_fees
                .checked_add(extra_cleanup_fee)
                .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
            state.cleanup_paid_as_separate_tx = true;
        }
        state.liquid_sol = state
            .liquid_sol
            .checked_sub(self_fund_spl_overhead)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
        state.liquid_sol = state
            .liquid_sol
            .checked_add(acc.rent_lamports)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;

        state.prior_tx_fees = state
            .prior_tx_fees
            .checked_add(ctx.per_tx_fee_lamports)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
        state.spl_self_funded_nullifier_rents = state
            .spl_self_funded_nullifier_rents
            .checked_add(ctx.nullifier_rent_lamports)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
        state.reclaimed_rent_to_self = state
            .reclaimed_rent_to_self
            .checked_add(acc.rent_lamports)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
        state.spl_self_funded_count += 1;

        state.actions[slot_idx] = AccountAction::ShieldSupportedSplThenClose {
            account_index: acc.account_index,
            token_amount: acc.token_balance,
            deposit_fee_units: spl_deposit_fee,
            reclaimed_rent_lamports: acc.rent_lamports,
            rent_destination: ReclaimedRentDestination::SelfForPrivacyCashSweep,
            via_flash_sponsor: false,
        };
    } else if valid_spl_deposit
        && ctx.allow_flash_sponsor_for_zero_sol_spl
        && acc.rent_lamports >= flash_min_ata_rent
    {
        state.reclaimed_rent_to_sponsor = state
            .reclaimed_rent_to_sponsor
            .checked_add(acc.rent_lamports)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
        state.sponsor_advance_total = state
            .sponsor_advance_total
            .checked_add(ctx.nullifier_rent_lamports)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
        state.sponsor_tx_fee_total = state
            .sponsor_tx_fee_total
            .checked_add(ctx.flash_sponsor_tx_fee_lamports)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
        state.flash_sponsored_spl_count = state
            .flash_sponsored_spl_count
            .checked_add(1)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;

        state.actions[slot_idx] = AccountAction::ShieldSupportedSplThenClose {
            account_index: acc.account_index,
            token_amount: acc.token_balance,
            deposit_fee_units: spl_deposit_fee,
            reclaimed_rent_lamports: acc.rent_lamports,
            rent_destination: ReclaimedRentDestination::AtomicFlashSponsorRelayer,
            via_flash_sponsor: true,
        };
    } else {
        state.trapped_rent = state
            .trapped_rent
            .checked_add(acc.rent_lamports)
            .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
        state.warnings.push(TrappedRentWarning {
            account_index: acc.account_index,
            reason: SkipReason::SupportedSplNeedsSolForNullifierRent,
            trapped_rent_lamports: acc.rent_lamports,
            stranded_token_balance: acc.token_balance,
        });
        state.actions[slot_idx] = AccountAction::SkipWithTrappedRent {
            account_index: acc.account_index,
            reason: SkipReason::SupportedSplNeedsSolForNullifierRent,
            trapped_rent_lamports: acc.rent_lamports,
            stranded_token_balance: acc.token_balance,
        };
    }
    Ok(())
}

fn schedule_supported_spl_pass(
    ctx: SweepContext,
    accounts: &[AccountSweepInput],
    pre: &[PreClass],
    self_fund_spl_overhead: u64,
    flash_min_ata_rent: u64,
    state: &mut SweepScheduleState,
) -> Result<(), CleanSweepPlanError> {
    let mut m = 0usize;
    while m < accounts.len() {
        if pre[m] == PreClass::SupportedSplCandidate {
            schedule_single_supported_spl(
                ctx,
                accounts[m],
                m,
                self_fund_spl_overhead,
                flash_min_ata_rent,
                state,
            )?;
        }
        m += 1;
    }
    Ok(())
}

fn finalize_sol_disposition(
    ctx: SweepContext,
    eff_dust_floor: u64,
    state: &SweepScheduleState,
) -> Result<(SolDisposition, u64), CleanSweepPlanError> {
    let final_sol_tx_fee = ctx.per_tx_fee_lamports;
    let final_sol_overhead = final_sol_tx_fee
        .checked_add(ctx.nullifier_rent_lamports)
        .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;

    if state.liquid_sol == 0 {
        if state.flash_sponsored_spl_count > 0
            && ctx.wallet_sol_lamports == 0
            && state.reclaimed_rent_to_self == 0
            && state.spl_self_funded_count == 0
        {
            let sponsor_cost = state
                .sponsor_advance_total
                .checked_add(state.sponsor_tx_fee_total)
                .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
            let surplus = state
                .reclaimed_rent_to_sponsor
                .checked_sub(sponsor_cost)
                .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
            Ok((
                SolDisposition::FlashSponsoredZeroSolSplOnly {
                    sponsored_spl_count: state.flash_sponsored_spl_count,
                    sponsor_advance_lamports: state.sponsor_advance_total,
                    sponsor_reclaimed_rent_lamports: state.reclaimed_rent_to_sponsor,
                    sponsor_tx_fee_lamports: state.sponsor_tx_fee_total,
                    sponsor_net_surplus_lamports: surplus,
                },
                0,
            ))
        } else if ctx.wallet_sol_lamports == 0
            && state.reclaimed_rent_to_self == 0
            && state.spl_self_funded_count == 0
            && state.flash_sponsored_spl_count == 0
        {
            Ok((SolDisposition::AlreadyExactZero, 0))
        } else {
            Ok((
                SolDisposition::AbandonSubDustInPlace {
                    abandoned_lamports: 0,
                    effective_dust_floor_lamports: eff_dust_floor,
                    total_wallet_tx_fees_lamports: state.prior_tx_fees,
                    spl_self_funded_nullifier_rents_lamports: state.spl_self_funded_nullifier_rents,
                },
                0,
            ))
        }
    } else if state.liquid_sol > eff_dust_floor && state.liquid_sol > final_sol_overhead {
        let deposit_lamports = state.liquid_sol - final_sol_overhead;
        let deposit_fee_lamports = compute_deposit_fee_units(deposit_lamports, ctx.deposit_fee_bps);
        if deposit_lamports <= deposit_fee_lamports {
            if state.cleanup_executed_count > 0 && !state.cleanup_paid_as_separate_tx {
                let abandoned = state
                    .liquid_sol
                    .checked_sub(ctx.per_tx_fee_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                let fees = state
                    .prior_tx_fees
                    .checked_add(ctx.per_tx_fee_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                Ok((
                    SolDisposition::AbandonSubDustInPlace {
                        abandoned_lamports: abandoned,
                        effective_dust_floor_lamports: eff_dust_floor,
                        total_wallet_tx_fees_lamports: fees,
                        spl_self_funded_nullifier_rents_lamports: state
                            .spl_self_funded_nullifier_rents,
                    },
                    abandoned,
                ))
            } else {
                Ok((
                    SolDisposition::AbandonSubDustInPlace {
                        abandoned_lamports: state.liquid_sol,
                        effective_dust_floor_lamports: eff_dust_floor,
                        total_wallet_tx_fees_lamports: state.prior_tx_fees,
                        spl_self_funded_nullifier_rents_lamports: state
                            .spl_self_funded_nullifier_rents,
                    },
                    state.liquid_sol,
                ))
            }
        } else if deposit_lamports > ctx.max_sol_deposit_lamports {
            Err(CleanSweepPlanError::SolDepositExceedsPoolMax {
                deposit_lamports,
                max_sol_deposit_lamports: ctx.max_sol_deposit_lamports,
            })
        } else {
            let total_wallet_tx_fees = state
                .prior_tx_fees
                .checked_add(final_sol_tx_fee)
                .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
            Ok((
                SolDisposition::SweepExactZeroToPrivacyCash {
                    deposit_lamports,
                    deposit_fee_lamports,
                    nullifier_rent_lamports: ctx.nullifier_rent_lamports,
                    total_wallet_tx_fees_lamports: total_wallet_tx_fees,
                    spl_self_funded_nullifier_rents_lamports: state.spl_self_funded_nullifier_rents,
                },
                0,
            ))
        }
    } else {
        let (abandoned, fees) =
            if state.spl_self_funded_count == 0 && state.cleanup_executed_count > 0 {
                let ab = state
                    .liquid_sol
                    .checked_sub(ctx.per_tx_fee_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                let f = state
                    .prior_tx_fees
                    .checked_add(ctx.per_tx_fee_lamports)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
                (ab, f)
            } else {
                (state.liquid_sol, state.prior_tx_fees)
            };
        Ok((
            SolDisposition::AbandonSubDustInPlace {
                abandoned_lamports: abandoned,
                effective_dust_floor_lamports: eff_dust_floor,
                total_wallet_tx_fees_lamports: fees,
                spl_self_funded_nullifier_rents_lamports: state.spl_self_funded_nullifier_rents,
            },
            abandoned,
        ))
    }
}

/// Produces a complete, formally invariant-checked `CleanSweepPlan` for a Ghost Compartment or
/// Stealth Receive wallet.
pub fn plan_clean_sweep(
    ctx: SweepContext,
    accounts: &[AccountSweepInput],
) -> Result<CleanSweepPlan, CleanSweepPlanError> {
    if ctx.deposit_fee_bps > ctx.max_allowed_deposit_fee_bps || ctx.deposit_fee_bps >= 10_000 {
        return Err(CleanSweepPlanError::DepositFeeRateExceedsGuardrail {
            deposit_fee_bps: ctx.deposit_fee_bps,
            max_allowed_bps: ctx.max_allowed_deposit_fee_bps,
        });
    }

    check_no_duplicate_account_indices(accounts)?;

    let eff_dust_floor = effective_sol_dust_floor(ctx)?;
    let summary = preclassify_accounts(accounts)?;

    let can_pay_cleanup_fee = ctx.wallet_sol_lamports >= ctx.per_tx_fee_lamports;
    let potential_sol_after_cleanup = ctx
        .wallet_sol_lamports
        .checked_add(summary.total_cleanup_rent)
        .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
    let cleanup_unlocks_sol_sweep = potential_sol_after_cleanup > eff_dust_floor;
    let self_fund_spl_overhead = ctx
        .nullifier_rent_lamports
        .checked_add(ctx.per_tx_fee_lamports)
        .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
    let cleanup_unlocks_spl_self_fund = summary.supported_spl_count > 0
        && potential_sol_after_cleanup
            >= self_fund_spl_overhead
                .checked_add(ctx.per_tx_fee_lamports)
                .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;

    let run_cleanup = summary.has_cleanup_or_wsol
        && can_pay_cleanup_fee
        && (cleanup_unlocks_sol_sweep || cleanup_unlocks_spl_self_fund);

    let mut state = schedule_non_spl_pass(
        ctx,
        accounts,
        &summary.pre,
        run_cleanup,
        can_pay_cleanup_fee,
    )?;

    let flash_min_ata_rent = ctx
        .nullifier_rent_lamports
        .checked_add(ctx.flash_sponsor_tx_fee_lamports)
        .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;

    schedule_supported_spl_pass(
        ctx,
        accounts,
        &summary.pre,
        self_fund_spl_overhead,
        flash_min_ata_rent,
        &mut state,
    )?;

    let (sol_disposition, expected_post_sweep_sol_lamports) =
        finalize_sol_disposition(ctx, eff_dust_floor, &state)?;

    let plan = CleanSweepPlan {
        account_actions: state.actions,
        warnings: state.warnings,
        reclaimed_rent_to_self_lamports: state.reclaimed_rent_to_self,
        reclaimed_rent_to_sponsor_lamports: state.reclaimed_rent_to_sponsor,
        trapped_rent_lamports: state.trapped_rent,
        sol_disposition,
        expected_post_sweep_sol_lamports,
        external_rent_topup_lamports: 0,
        dust_sent_to_other_user_wallet_lamports: 0,
        retire_wallet_permanently: true,
    };

    verify_clean_sweep_invariants(ctx, accounts, &plan)?;
    Ok(plan)
}

struct VerifyAccountTotals {
    sum_input_rent: u128,
    sum_self_rent: u128,
    sum_sponsor_rent: u128,
    sum_trapped_rent: u128,
    skipped_count: usize,
    self_spl_count: u64,
    flash_spl_count: u32,
}

fn verify_account_safety_guards(
    acc: AccountSweepInput,
    act: AccountAction,
) -> Result<(), CleanSweepPlanError> {
    if act.account_index() != acc.account_index {
        return Err(CleanSweepPlanError::InvariantViolation(
            "account_action index order mismatch",
        ));
    }

    // Frozen non-zero non-WSOL account MUST NEVER be burned or closed.
    if acc.is_frozen
        && acc.token_balance > 0
        && acc.category != TokenAccountCategory::WrappedSolNative
    {
        match act {
            AccountAction::SkipWithTrappedRent {
                reason: SkipReason::FrozenNonZeroAccount | SkipReason::ExternalCloseAuthority,
                ..
            } => {}
            _ => {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "frozen non-zero account must be skipped (FrozenNonZeroAccount or ExternalCloseAuthority)",
                ));
            }
        }
    }

    // External close authority MUST NEVER be closed.
    if acc.has_external_close_authority {
        match act {
            AccountAction::SkipWithTrappedRent {
                reason: SkipReason::ExternalCloseAuthority,
                ..
            } => {}
            _ => {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "account with external close_authority must be skipped",
                ));
            }
        }
    }

    // Wrapped SOL MUST NEVER be burned.
    if acc.category == TokenAccountCategory::WrappedSolNative {
        if let AccountAction::CleanupAndClose { burn_amount, .. } = act {
            if burn_amount > 0 {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "native WSOL must NEVER be burned",
                ));
            }
        }
    }

    Ok(())
}

fn verify_token2022_cleanup_flags(
    acc: AccountSweepInput,
    harvest_transfer_fee: bool,
    harvest_confidential_fee: bool,
    apply_confidential_pending: bool,
    empty_confidential_account: bool,
) -> Result<(), CleanSweepPlanError> {
    if acc.program != TokenProgramKind::Token2022 {
        return Ok(());
    }
    if acc.withheld_transfer_fee > 0 && !harvest_transfer_fee {
        return Err(CleanSweepPlanError::InvariantViolation(
            "Token-2022 withheld transfer fee must be harvested before CloseAccount",
        ));
    }
    if acc.confidential_withheld_fee_nonzero && !harvest_confidential_fee {
        return Err(CleanSweepPlanError::InvariantViolation(
            "Token-2022 confidential withheld fee must be harvested before CloseAccount",
        ));
    }
    if acc.confidential_pending_nonzero && !apply_confidential_pending {
        return Err(CleanSweepPlanError::InvariantViolation(
            "Token-2022 confidential pending balance must be applied before CloseAccount",
        ));
    }
    if (acc.confidential_pending_nonzero || acc.confidential_available_nonzero)
        && (!empty_confidential_account || !acc.confidential_proof_ready)
    {
        return Err(CleanSweepPlanError::InvariantViolation(
            "Token-2022 non-empty confidential account must be emptied with verified proof before CloseAccount",
        ));
    }
    Ok(())
}

fn verify_single_account_action(
    acc: AccountSweepInput,
    act: AccountAction,
    totals: &mut VerifyAccountTotals,
) -> Result<(), CleanSweepPlanError> {
    verify_account_safety_guards(acc, act)?;
    totals.sum_input_rent += acc.rent_lamports as u128;

    match act {
        AccountAction::ShieldSupportedSplThenClose {
            token_amount,
            deposit_fee_units,
            reclaimed_rent_lamports,
            rent_destination,
            via_flash_sponsor,
            ..
        } => {
            if acc.program != TokenProgramKind::SplToken
                || acc.category != TokenAccountCategory::SupportedPrivacyCashSpl
                || token_amount != acc.token_balance
                || token_amount <= deposit_fee_units
                || reclaimed_rent_lamports != acc.rent_lamports
            {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "invalid ShieldSupportedSplThenClose action",
                ));
            }
            if via_flash_sponsor {
                if rent_destination != ReclaimedRentDestination::AtomicFlashSponsorRelayer {
                    return Err(CleanSweepPlanError::InvariantViolation(
                        "flash-sponsored SPL rent must route to AtomicFlashSponsorRelayer",
                    ));
                }
                totals.sum_sponsor_rent += reclaimed_rent_lamports as u128;
                totals.flash_spl_count = totals
                    .flash_spl_count
                    .checked_add(1)
                    .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
            } else {
                if rent_destination != ReclaimedRentDestination::SelfForPrivacyCashSweep {
                    return Err(CleanSweepPlanError::InvariantViolation(
                        "self-funded SPL rent must route to SelfForPrivacyCashSweep",
                    ));
                }
                totals.sum_self_rent += reclaimed_rent_lamports as u128;
                totals.self_spl_count += 1;
            }
        }
        AccountAction::UnwrapNativeWsolClose {
            reclaimed_lamports, ..
        } => {
            if acc.category != TokenAccountCategory::WrappedSolNative
                || reclaimed_lamports != acc.rent_lamports
            {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "invalid UnwrapNativeWsolClose action",
                ));
            }
            totals.sum_self_rent += reclaimed_lamports as u128;
        }
        AccountAction::CleanupAndClose {
            harvest_transfer_fee,
            harvest_confidential_fee,
            apply_confidential_pending,
            empty_confidential_account,
            burn_amount,
            reclaimed_rent_lamports,
            ..
        } => {
            if reclaimed_rent_lamports != acc.rent_lamports || burn_amount != acc.token_balance {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "CleanupAndClose rent or burn amount mismatch",
                ));
            }
            verify_token2022_cleanup_flags(
                acc,
                harvest_transfer_fee,
                harvest_confidential_fee,
                apply_confidential_pending,
                empty_confidential_account,
            )?;
            totals.sum_self_rent += reclaimed_rent_lamports as u128;
        }
        AccountAction::SkipWithTrappedRent {
            trapped_rent_lamports,
            stranded_token_balance,
            ..
        } => {
            if trapped_rent_lamports != acc.rent_lamports
                || stranded_token_balance != acc.token_balance
            {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "SkipWithTrappedRent accounting mismatch",
                ));
            }
            totals.sum_trapped_rent += trapped_rent_lamports as u128;
            totals.skipped_count += 1;
        }
    }
    Ok(())
}

fn verify_sol_disposition_invariants(
    ctx: SweepContext,
    plan: &CleanSweepPlan,
    eff_dust_floor: u64,
    self_spl_count: u64,
    flash_spl_count: u32,
) -> Result<(), CleanSweepPlanError> {
    if ctx.deposit_fee_bps >= 10_000 {
        return Err(CleanSweepPlanError::DepositFeeRateExceedsGuardrail {
            deposit_fee_bps: ctx.deposit_fee_bps,
            max_allowed_bps: ctx.max_allowed_deposit_fee_bps,
        });
    }
    match plan.sol_disposition {
        SolDisposition::SweepExactZeroToPrivacyCash {
            deposit_lamports,
            deposit_fee_lamports,
            nullifier_rent_lamports,
            total_wallet_tx_fees_lamports,
            spl_self_funded_nullifier_rents_lamports,
        } => {
            if plan.expected_post_sweep_sol_lamports != 0 {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "SweepExactZeroToPrivacyCash must leave exact 0 SOL",
                ));
            }
            if deposit_lamports <= deposit_fee_lamports
                || deposit_lamports > ctx.max_sol_deposit_lamports
            {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "SOL deposit bounds violated",
                ));
            }
            let expected_spl_nullifier_rents = self_spl_count
                .checked_mul(ctx.nullifier_rent_lamports)
                .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
            if spl_self_funded_nullifier_rents_lamports != expected_spl_nullifier_rents {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "self-funded SPL nullifier rent total mismatch",
                ));
            }
            let total_in = (ctx.wallet_sol_lamports as u128)
                + (plan.reclaimed_rent_to_self_lamports as u128);
            let total_out = (deposit_lamports as u128)
                + (nullifier_rent_lamports as u128)
                + (total_wallet_tx_fees_lamports as u128)
                + (spl_self_funded_nullifier_rents_lamports as u128);
            if total_in != total_out {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "SOL exact-zero conservation equation violated",
                ));
            }
        }
        SolDisposition::FlashSponsoredZeroSolSplOnly {
            sponsored_spl_count,
            sponsor_advance_lamports,
            sponsor_reclaimed_rent_lamports,
            sponsor_tx_fee_lamports,
            sponsor_net_surplus_lamports,
        } => {
            if ctx.wallet_sol_lamports != 0
                || plan.expected_post_sweep_sol_lamports != 0
                || plan.reclaimed_rent_to_self_lamports != 0
                || self_spl_count != 0
                || sponsored_spl_count != flash_spl_count
                || sponsored_spl_count == 0
            {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "FlashSponsoredZeroSolSplOnly preconditions violated",
                ));
            }
            let lhs = sponsor_reclaimed_rent_lamports as u128;
            let rhs = (sponsor_advance_lamports as u128)
                + (sponsor_tx_fee_lamports as u128)
                + (sponsor_net_surplus_lamports as u128);
            if lhs != rhs
                || sponsor_reclaimed_rent_lamports != plan.reclaimed_rent_to_sponsor_lamports
            {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "flash-sponsor rent repayment equation violated",
                ));
            }
        }
        SolDisposition::AbandonSubDustInPlace {
            abandoned_lamports,
            effective_dust_floor_lamports,
            total_wallet_tx_fees_lamports,
            spl_self_funded_nullifier_rents_lamports,
        } => {
            let expected_spl_nullifier_rents = self_spl_count
                .checked_mul(ctx.nullifier_rent_lamports)
                .ok_or(CleanSweepPlanError::ArithmeticOverflow)?;
            if plan.expected_post_sweep_sol_lamports != abandoned_lamports
                || effective_dust_floor_lamports != eff_dust_floor
                || spl_self_funded_nullifier_rents_lamports != expected_spl_nullifier_rents
            {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "AbandonSubDustInPlace accounting mismatch",
                ));
            }
            let total_in = (ctx.wallet_sol_lamports as u128)
                + (plan.reclaimed_rent_to_self_lamports as u128);
            let total_out = (abandoned_lamports as u128)
                + (total_wallet_tx_fees_lamports as u128)
                + (spl_self_funded_nullifier_rents_lamports as u128);
            if total_in != total_out {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "AbandonSubDustInPlace SOL conservation equation violated",
                ));
            }
            let overhead = ctx
                .per_tx_fee_lamports
                .saturating_add(ctx.nullifier_rent_lamports);
            let deposit_if_attempted = abandoned_lamports.saturating_sub(overhead);
            let fee_if_attempted =
                compute_deposit_fee_units(deposit_if_attempted, ctx.deposit_fee_bps);
            if abandoned_lamports > eff_dust_floor && deposit_if_attempted > fee_if_attempted {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "balance above dust floor must be swept into Privacy Cash, not abandoned",
                ));
            }
        }
        SolDisposition::AlreadyExactZero => {
            if ctx.wallet_sol_lamports != 0
                || plan.expected_post_sweep_sol_lamports != 0
                || plan.reclaimed_rent_to_self_lamports != 0
                || self_spl_count != 0
                || flash_spl_count != 0
            {
                return Err(CleanSweepPlanError::InvariantViolation(
                    "AlreadyExactZero requires 0 SOL, 0 reclaimed self rent, and 0 SPL sweeps",
                ));
            }
        }
    }
    Ok(())
}

/// Formally verifies every accounting, SPL/Token-2022 edge-case, rent-conservation, and
/// zero-cross-wallet-leak invariant on `plan`.
pub fn verify_clean_sweep_invariants(
    ctx: SweepContext,
    accounts: &[AccountSweepInput],
    plan: &CleanSweepPlan,
) -> Result<(), CleanSweepPlanError> {
    if ctx.deposit_fee_bps > ctx.max_allowed_deposit_fee_bps || ctx.deposit_fee_bps >= 10_000 {
        return Err(CleanSweepPlanError::DepositFeeRateExceedsGuardrail {
            deposit_fee_bps: ctx.deposit_fee_bps,
            max_allowed_bps: ctx.max_allowed_deposit_fee_bps,
        });
    }
    if plan.external_rent_topup_lamports != 0 {
        return Err(CleanSweepPlanError::InvariantViolation(
            "external_rent_topup_lamports must ALWAYS be 0 (never cross-fund rent from another user wallet)",
        ));
    }
    if plan.dust_sent_to_other_user_wallet_lamports != 0 {
        return Err(CleanSweepPlanError::InvariantViolation(
            "dust_sent_to_other_user_wallet_lamports must ALWAYS be 0 (never sweep dust to another user wallet)",
        ));
    }
    if !plan.retire_wallet_permanently {
        return Err(CleanSweepPlanError::InvariantViolation(
            "retire_wallet_permanently must ALWAYS be true",
        ));
    }
    if plan.account_actions.len() != accounts.len() {
        return Err(CleanSweepPlanError::InvariantViolation(
            "account_actions length mismatch",
        ));
    }

    let mut totals = VerifyAccountTotals {
        sum_input_rent: 0,
        sum_self_rent: 0,
        sum_sponsor_rent: 0,
        sum_trapped_rent: 0,
        skipped_count: 0,
        self_spl_count: 0,
        flash_spl_count: 0,
    };

    let mut i = 0usize;
    while i < accounts.len() {
        verify_single_account_action(accounts[i], plan.account_actions[i], &mut totals)?;
        i += 1;
    }

    if totals.sum_self_rent != plan.reclaimed_rent_to_self_lamports as u128
        || totals.sum_sponsor_rent != plan.reclaimed_rent_to_sponsor_lamports as u128
        || totals.sum_trapped_rent != plan.trapped_rent_lamports as u128
        || totals.sum_self_rent + totals.sum_sponsor_rent + totals.sum_trapped_rent
            != totals.sum_input_rent
    {
        return Err(CleanSweepPlanError::InvariantViolation(
            "token account rent conservation violated",
        ));
    }

    if plan.warnings.len() != totals.skipped_count {
        return Err(CleanSweepPlanError::InvariantViolation(
            "warnings count does not match skipped account count",
        ));
    }

    let eff_dust_floor = effective_sol_dust_floor(ctx)?;
    verify_sol_disposition_invariants(
        ctx,
        plan,
        eff_dust_floor,
        totals.self_spl_count,
        totals.flash_spl_count,
    )?;

    Ok(())
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    fn arb_token_program() -> impl Strategy<Value = TokenProgramKind> {
        prop_oneof![
            Just(TokenProgramKind::SplToken),
            Just(TokenProgramKind::Token2022),
        ]
    }

    fn arb_account_input(idx: u32) -> impl Strategy<Value = AccountSweepInput> {
        let base_strat = (
            arb_token_program(),
            0u8..3u8,
            0u64..10_000_000_000u64,
            prop_oneof![
                Just(SPL_ATA_RENT_LAMPORTS),
                Just(2_129_760u64), // Token-2022 with TransferFeeAmount
                Just(3_500_000u64), // Token-2022 with ConfidentialTransferAccount
                Just(500_000_000u64 + SPL_ATA_RENT_LAMPORTS), // WSOL with 0.5 SOL
                0u64..5_000_000u64,
            ],
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
        );
        let ext_strat = (
            prop_oneof![Just(0u64), 1u64..1_000_000u64],
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
        );
        (base_strat, ext_strat).prop_map(
            move |(
                (
                    program,
                    cat_tag,
                    token_balance,
                    rent_lamports,
                    is_frozen,
                    has_external_close_authority,
                    burn_blocked_by_mint_extension,
                ),
                (
                    withheld_transfer_fee,
                    confidential_pending_nonzero,
                    confidential_available_nonzero,
                    confidential_withheld_fee_nonzero,
                    confidential_harvest_to_mint_enabled,
                    confidential_proof_ready,
                ),
            )| {
                let category = match (program, cat_tag) {
                    (TokenProgramKind::SplToken, 0) => {
                        TokenAccountCategory::SupportedPrivacyCashSpl
                    }
                    (TokenProgramKind::SplToken, 1) => TokenAccountCategory::WrappedSolNative,
                    _ => TokenAccountCategory::SpamOrDustToken,
                };
                AccountSweepInput {
                    account_index: idx,
                    program,
                    category,
                    token_balance,
                    rent_lamports,
                    is_frozen,
                    has_external_close_authority,
                    burn_blocked_by_mint_extension,
                    withheld_transfer_fee: if program == TokenProgramKind::Token2022 {
                        withheld_transfer_fee
                    } else {
                        0
                    },
                    confidential_pending_nonzero: program == TokenProgramKind::Token2022
                        && confidential_pending_nonzero,
                    confidential_available_nonzero: program == TokenProgramKind::Token2022
                        && confidential_available_nonzero,
                    confidential_withheld_fee_nonzero: program == TokenProgramKind::Token2022
                        && confidential_withheld_fee_nonzero,
                    confidential_harvest_to_mint_enabled,
                    confidential_proof_ready,
                }
            },
        )
    }

    fn arb_accounts_vec() -> impl Strategy<Value = Vec<AccountSweepInput>> {
        (0usize..=8usize).prop_flat_map(|len| {
            let mut strats = Vec::with_capacity(len);
            for i in 0..len {
                strats.push(arb_account_input(i as u32));
            }
            strats
        })
    }

    proptest! {
        /// Property 1: For ANY randomized portfolio of SOL, supported SPL, WSOL, spam SPL, and
        /// Token-2022 (transfer-fee, confidential, frozen, external-close-authority, mint-blocked)
        /// accounts, `plan_clean_sweep` NEVER panics, ALWAYS satisfies complete rent + SOL
        /// conservation, NEVER cross-funds rent, NEVER sweeps dust to another user wallet, and
        /// ALWAYS retires the wallet permanently.
        #[test]
        fn prop_universal_conservation_zero_cross_wallet_leak_and_retirement(
            wallet_sol in prop_oneof![
                Just(0u64),
                1u64..=STEALTH_SOL_DUST_FLOOR_LAMPORTS,
                (STEALTH_SOL_DUST_FLOOR_LAMPORTS + 1)..=50_000_000_000u64,
            ],
            deposit_fee_bps in 0u16..=500u16,
            allow_flash_sponsor in any::<bool>(),
            accounts in arb_accounts_vec(),
        ) {
            let mut ctx = SweepContext::standard(wallet_sol, allow_flash_sponsor);
            ctx.deposit_fee_bps = deposit_fee_bps;

            let plan = plan_clean_sweep(ctx, &accounts).expect("valid bounded inputs must plan cleanly");
            prop_assert!(verify_clean_sweep_invariants(ctx, &accounts, &plan).is_ok());
            prop_assert_eq!(plan.external_rent_topup_lamports, 0);
            prop_assert_eq!(plan.dust_sent_to_other_user_wallet_lamports, 0);
            prop_assert!(plan.retire_wallet_permanently);

            match plan.sol_disposition {
                SolDisposition::SweepExactZeroToPrivacyCash { .. }
                | SolDisposition::FlashSponsoredZeroSolSplOnly { .. }
                | SolDisposition::AlreadyExactZero => {
                    prop_assert_eq!(plan.expected_post_sweep_sol_lamports, 0);
                }
                SolDisposition::AbandonSubDustInPlace {
                    abandoned_lamports,
                    effective_dust_floor_lamports,
                    ..
                } => {
                    prop_assert_eq!(plan.expected_post_sweep_sol_lamports, abandoned_lamports);
                    prop_assert!(abandoned_lamports <= effective_dust_floor_lamports);
                }
            }
        }

        /// Property 2: Frozen non-zero scam ATAs NEVER abort a Ghost sweep, are ALWAYS skipped
        /// with `SkipReason::FrozenNonZeroAccount` + a matching `TrappedRentWarning`, while all
        /// remaining SOL sweeps cleanly to exact `0 SOL`.
        #[test]
        fn prop_frozen_nonzero_scam_ata_skipped_never_aborts_sweep(
            wallet_sol in (STEALTH_SOL_DUST_FLOOR_LAMPORTS + 10_000)..=100_000_000_000u64,
            scam_amount in 1u64..=u64::MAX,
            scam_program in arb_token_program(),
            scam_rent in SPL_ATA_RENT_LAMPORTS..=4_000_000u64,
        ) {
            let scam = AccountSweepInput {
                account_index: 0,
                program: scam_program,
                category: TokenAccountCategory::SpamOrDustToken,
                token_balance: scam_amount,
                rent_lamports: scam_rent,
                is_frozen: true,
                has_external_close_authority: false,
                burn_blocked_by_mint_extension: false,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_withheld_fee_nonzero: false,
                confidential_harvest_to_mint_enabled: true,
                confidential_proof_ready: false,
            };
            let ctx = SweepContext::standard(wallet_sol, false);
            let plan = plan_clean_sweep(ctx, &[scam]).expect("frozen scam ATA must not abort sweep");

            prop_assert_eq!(plan.expected_post_sweep_sol_lamports, 0);
            prop_assert_eq!(plan.trapped_rent_lamports, scam_rent);
            prop_assert_eq!(plan.warnings.len(), 1);
            prop_assert_eq!(plan.warnings[0].reason, SkipReason::FrozenNonZeroAccount);
            prop_assert_eq!(plan.warnings[0].trapped_rent_lamports, scam_rent);
            prop_assert_eq!(plan.warnings[0].stranded_token_balance, scam_amount);
            let is_exact_zero_sweep = matches!(
                plan.sol_disposition,
                SolDisposition::SweepExactZeroToPrivacyCash { .. }
            );
            prop_assert!(is_exact_zero_sweep);
        }

        /// Property 3: 0-SOL USDC/USDT/SPL stealth receives with flash-sponsor enabled ALWAYS
        /// shield 100% of tokens, repay the sponsor with exact net surplus
        /// `ata_rent - nullifier_rent - sponsor_tx_fee`, and leave exact `0 SOL`.
        #[test]
        fn prop_zero_sol_spl_flash_sponsor_leaves_exact_zero_sol(
            usdc_amount in 1u64..=100_000_000_000_000u64,
            ata_rent in (PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS + FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS)..=5_000_000u64,
        ) {
            let usdc_ata = AccountSweepInput {
                account_index: 0,
                program: TokenProgramKind::SplToken,
                category: TokenAccountCategory::SupportedPrivacyCashSpl,
                token_balance: usdc_amount,
                rent_lamports: ata_rent,
                is_frozen: false,
                has_external_close_authority: false,
                burn_blocked_by_mint_extension: false,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_withheld_fee_nonzero: false,
                confidential_harvest_to_mint_enabled: true,
                confidential_proof_ready: false,
            };
            let ctx = SweepContext::standard(0, true);
            let plan = plan_clean_sweep(ctx, &[usdc_ata]).expect("0-SOL flash-sponsor must plan");

            prop_assert_eq!(plan.expected_post_sweep_sol_lamports, 0);
            prop_assert_eq!(plan.trapped_rent_lamports, 0);
            prop_assert!(plan.warnings.is_empty());
            prop_assert_eq!(plan.reclaimed_rent_to_sponsor_lamports, ata_rent);
            prop_assert_eq!(plan.reclaimed_rent_to_self_lamports, 0);
            prop_assert_eq!(
                plan.sol_disposition,
                SolDisposition::FlashSponsoredZeroSolSplOnly {
                    sponsored_spl_count: 1,
                    sponsor_advance_lamports: PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS,
                    sponsor_reclaimed_rent_lamports: ata_rent,
                    sponsor_tx_fee_lamports: FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS,
                    sponsor_net_surplus_lamports: ata_rent
                        - PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS
                        - FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS,
                }
            );
        }

        /// Property 4: Any SOL-only wallet at or below `STEALTH_SOL_DUST_FLOOR_LAMPORTS`
        /// (`~0.00192 SOL`) is ALWAYS abandoned in place — NEVER cross-funded and NEVER swept
        /// to another wallet.
        #[test]
        fn prop_sub_dust_sol_only_always_abandoned_in_place(
            dust_sol in 1u64..=STEALTH_SOL_DUST_FLOOR_LAMPORTS,
        ) {
            let ctx = SweepContext::standard(dust_sol, true);
            let plan = plan_clean_sweep(ctx, &[]).expect("sub-dust plan");

            prop_assert_eq!(plan.external_rent_topup_lamports, 0);
            prop_assert_eq!(plan.dust_sent_to_other_user_wallet_lamports, 0);
            prop_assert_eq!(plan.expected_post_sweep_sol_lamports, dust_sol);
            prop_assert!(plan.retire_wallet_permanently);
            prop_assert_eq!(
                plan.sol_disposition,
                SolDisposition::AbandonSubDustInPlace {
                    abandoned_lamports: dust_sol,
                    effective_dust_floor_lamports: STEALTH_SOL_DUST_FLOOR_LAMPORTS,
                    total_wallet_tx_fees_lamports: 0,
                    spl_self_funded_nullifier_rents_lamports: 0,
                }
            );
        }

        /// Property 5: Token-2022 accounts with withheld transfer fees ALWAYS schedule
        /// `harvest_transfer_fee = true` before `CloseAccount`, and reclaimed rent pushes even
        /// a small-SOL wallet (`>= 5,000` lamports) above the dust floor to sweep exact `0 SOL`!
        #[test]
        fn prop_token2022_transfer_fee_harvest_reclaims_rent_to_exact_zero(
            wallet_sol in SOLANA_BASE_SIG_FEE_LAMPORTS..=STEALTH_SOL_DUST_FLOOR_LAMPORTS,
            spam_tokens in 0u64..=1_000_000_000u64,
            withheld_fee in 1u64..=1_000_000u64,
        ) {
            let t22 = AccountSweepInput {
                account_index: 0,
                program: TokenProgramKind::Token2022,
                category: TokenAccountCategory::SpamOrDustToken,
                token_balance: spam_tokens,
                rent_lamports: 2_129_760,
                is_frozen: false,
                has_external_close_authority: false,
                burn_blocked_by_mint_extension: false,
                withheld_transfer_fee: withheld_fee,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_withheld_fee_nonzero: false,
                confidential_harvest_to_mint_enabled: true,
                confidential_proof_ready: false,
            };
            let ctx = SweepContext::standard(wallet_sol, false);
            let plan = plan_clean_sweep(ctx, &[t22]).expect("t22 harvest+close+sweep");

            prop_assert_eq!(plan.expected_post_sweep_sol_lamports, 0);
            prop_assert_eq!(
                plan.account_actions[0],
                AccountAction::CleanupAndClose {
                    account_index: 0,
                    harvest_transfer_fee: true,
                    harvest_confidential_fee: false,
                    apply_confidential_pending: false,
                    empty_confidential_account: false,
                    burn_amount: spam_tokens,
                    reclaimed_rent_lamports: 2_129_760,
                }
            );
            match plan.sol_disposition {
                SolDisposition::SweepExactZeroToPrivacyCash { deposit_lamports, .. } => {
                    prop_assert_eq!(
                        deposit_lamports,
                        wallet_sol + 2_129_760
                            - SOLANA_BASE_SIG_FEE_LAMPORTS
                            - PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS
                    );
                }
                other => prop_assert!(false, "expected exact-zero SOL sweep, got {:?}", other),
            }
        }

        /// Property 6: Token-2022 accounts with non-zero confidential balances NEVER close without
        /// `confidential_proof_ready == true`, and when `confidential_proof_ready == true`, ALWAYS
        /// emit `apply_confidential_pending` (if pending) and `empty_confidential_account` before closing.
        #[test]
        fn prop_token2022_confidential_balance_guardrail(
            wallet_sol in (STEALTH_SOL_DUST_FLOOR_LAMPORTS + 100_000)..=10_000_000_000u64,
            pending_nz in any::<bool>(),
            avail_nz in any::<bool>(),
            proof_ready in any::<bool>(),
        ) {
            prop_assume!(pending_nz || avail_nz);
            let t22 = AccountSweepInput {
                account_index: 0,
                program: TokenProgramKind::Token2022,
                category: TokenAccountCategory::SpamOrDustToken,
                token_balance: 0,
                rent_lamports: 3_500_000,
                is_frozen: false,
                has_external_close_authority: false,
                burn_blocked_by_mint_extension: false,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: pending_nz,
                confidential_available_nonzero: avail_nz,
                confidential_withheld_fee_nonzero: false,
                confidential_harvest_to_mint_enabled: true,
                confidential_proof_ready: proof_ready,
            };
            let ctx = SweepContext::standard(wallet_sol, false);
            let plan = plan_clean_sweep(ctx, &[t22]).expect("confidential t22 plan");
            prop_assert_eq!(plan.expected_post_sweep_sol_lamports, 0);

            if proof_ready {
                prop_assert!(plan.warnings.is_empty());
                prop_assert_eq!(
                    plan.account_actions[0],
                    AccountAction::CleanupAndClose {
                        account_index: 0,
                        harvest_transfer_fee: false,
                        harvest_confidential_fee: false,
                        apply_confidential_pending: pending_nz,
                        empty_confidential_account: true,
                        burn_amount: 0,
                        reclaimed_rent_lamports: 3_500_000,
                    }
                );
            } else {
                prop_assert_eq!(plan.warnings.len(), 1);
                prop_assert_eq!(
                    plan.warnings[0].reason,
                    SkipReason::NonEmptyConfidentialBalanceWithoutProof
                );
                prop_assert_eq!(plan.trapped_rent_lamports, 3_500_000);
            }
        }
    }

    #[test]
    fn rejects_hostile_deposit_fee_rate_and_token2022_as_privacy_cash_spl() {
        let mut ctx = SweepContext::standard(5_000_000_000, false);
        ctx.deposit_fee_bps = 1_500; // 15% hostile admin fee hike > 5% guardrail
        assert_eq!(
            plan_clean_sweep(ctx, &[]),
            Err(CleanSweepPlanError::DepositFeeRateExceedsGuardrail {
                deposit_fee_bps: 1_500,
                max_allowed_bps: 500,
            })
        );

        let bad_t22 = AccountSweepInput {
            account_index: 7,
            program: TokenProgramKind::Token2022,
            category: TokenAccountCategory::SupportedPrivacyCashSpl,
            token_balance: 1_000,
            rent_lamports: SPL_ATA_RENT_LAMPORTS,
            is_frozen: false,
            has_external_close_authority: false,
            burn_blocked_by_mint_extension: false,
            withheld_transfer_fee: 0,
            confidential_pending_nonzero: false,
            confidential_available_nonzero: false,
            confidential_withheld_fee_nonzero: false,
            confidential_harvest_to_mint_enabled: true,
            confidential_proof_ready: false,
        };
        assert_eq!(
            plan_clean_sweep(SweepContext::standard(1_000_000_000, false), &[bad_t22]),
            Err(CleanSweepPlanError::UnsupportedToken2022ForPrivacyCashSpl(7))
        );
    }

    #[test]
    fn frozen_zero_balance_token2022_with_withheld_fee_still_harvests_and_closes() {
        // Primary-source verified (`processor.rs:1359`, `transfer_fee/instruction.rs:126`):
        // HarvestWithheldTokensToMint succeeds for frozen accounts, and CloseAccount succeeds
        // when `amount == 0` even if `state == Frozen`!
        let frozen_empty = AccountSweepInput {
            account_index: 0,
            program: TokenProgramKind::Token2022,
            category: TokenAccountCategory::SpamOrDustToken,
            token_balance: 0,
            rent_lamports: 2_129_760,
            is_frozen: true,
            has_external_close_authority: false,
            burn_blocked_by_mint_extension: false,
            withheld_transfer_fee: 500,
            confidential_pending_nonzero: false,
            confidential_available_nonzero: false,
            confidential_withheld_fee_nonzero: false,
            confidential_harvest_to_mint_enabled: true,
            confidential_proof_ready: false,
        };
        let plan = plan_clean_sweep(SweepContext::standard(10_000, false), &[frozen_empty])
            .expect("frozen zero-balance account is closeable after harvest");
        assert_eq!(plan.expected_post_sweep_sol_lamports, 0);
        assert!(plan.warnings.is_empty());
        assert_eq!(
            plan.account_actions[0],
            AccountAction::CleanupAndClose {
                account_index: 0,
                harvest_transfer_fee: true,
                harvest_confidential_fee: false,
                apply_confidential_pending: false,
                empty_confidential_account: false,
                burn_amount: 0,
                reclaimed_rent_lamports: 2_129_760,
            }
        );
    }

    #[test]
    fn verify_clean_sweep_invariants_rejects_overflow_hostile_bps_and_forged_already_zero() {
        // 1. Overflowing `self_spl_count * ctx.nullifier_rent_lamports` MUST return
        //    `Err(ArithmeticOverflow)` rather than panicking or wrapping!
        let spl = |idx: u32| AccountSweepInput {
            account_index: idx,
            program: TokenProgramKind::SplToken,
            category: TokenAccountCategory::SupportedPrivacyCashSpl,
            token_balance: 1_000,
            rent_lamports: 100,
            is_frozen: false,
            has_external_close_authority: false,
            burn_blocked_by_mint_extension: false,
            withheld_transfer_fee: 0,
            confidential_pending_nonzero: false,
            confidential_available_nonzero: false,
            confidential_withheld_fee_nonzero: false,
            confidential_harvest_to_mint_enabled: true,
            confidential_proof_ready: false,
        };
        let spl_action = |idx: u32| AccountAction::ShieldSupportedSplThenClose {
            account_index: idx,
            token_amount: 1_000,
            deposit_fee_units: 0,
            reclaimed_rent_lamports: 100,
            rent_destination: ReclaimedRentDestination::SelfForPrivacyCashSweep,
            via_flash_sponsor: false,
        };
        let mut overflow_ctx = SweepContext::standard(10_000_000_000, false);
        overflow_ctx.nullifier_rent_lamports = (u64::MAX / 2) + 1;
        overflow_ctx.per_tx_fee_lamports = 0;
        let overflow_plan = CleanSweepPlan {
            account_actions: vec![spl_action(0), spl_action(1)],
            warnings: vec![],
            reclaimed_rent_to_self_lamports: 200,
            reclaimed_rent_to_sponsor_lamports: 0,
            trapped_rent_lamports: 0,
            sol_disposition: SolDisposition::AbandonSubDustInPlace {
                abandoned_lamports: 0,
                effective_dust_floor_lamports: effective_sol_dust_floor(overflow_ctx).unwrap(),
                total_wallet_tx_fees_lamports: 0,
                spl_self_funded_nullifier_rents_lamports: 0,
            },
            expected_post_sweep_sol_lamports: 0,
            external_rent_topup_lamports: 0,
            dust_sent_to_other_user_wallet_lamports: 0,
            retire_wallet_permanently: true,
        };
        assert_eq!(
            verify_clean_sweep_invariants(overflow_ctx, &[spl(0), spl(1)], &overflow_plan),
            Err(CleanSweepPlanError::ArithmeticOverflow)
        );

        // 2. Hostile `deposit_fee_bps >= 10_000` MUST be rejected directly by `verify_clean_sweep_invariants`,
        //    and `compute_deposit_fee_units` caps at 100% without u128->u64 truncation wrap.
        let mut hostile_ctx = SweepContext::standard(0, false);
        hostile_ctx.deposit_fee_bps = 20_000;
        hostile_ctx.max_allowed_deposit_fee_bps = u16::MAX;
        let empty_plan = CleanSweepPlan {
            account_actions: vec![],
            warnings: vec![],
            reclaimed_rent_to_self_lamports: 0,
            reclaimed_rent_to_sponsor_lamports: 0,
            trapped_rent_lamports: 0,
            sol_disposition: SolDisposition::AlreadyExactZero,
            expected_post_sweep_sol_lamports: 0,
            external_rent_topup_lamports: 0,
            dust_sent_to_other_user_wallet_lamports: 0,
            retire_wallet_permanently: true,
        };
        assert_eq!(
            verify_clean_sweep_invariants(hostile_ctx, &[], &empty_plan),
            Err(CleanSweepPlanError::DepositFeeRateExceedsGuardrail {
                deposit_fee_bps: 20_000,
                max_allowed_bps: u16::MAX,
            })
        );
        assert_eq!(compute_deposit_fee_units(u64::MAX, u16::MAX), u64::MAX);

        // 3. Forged `AlreadyExactZero` claiming non-zero reclaimed_rent_to_self MUST be rejected!
        let mut zero_ctx = SweepContext::standard(0, false);
        zero_ctx.per_tx_fee_lamports = 0;
        let forged_already_zero = CleanSweepPlan {
            account_actions: vec![AccountAction::UnwrapNativeWsolClose {
                account_index: 0,
                reclaimed_lamports: 500,
            }],
            warnings: vec![],
            reclaimed_rent_to_self_lamports: 500,
            reclaimed_rent_to_sponsor_lamports: 0,
            trapped_rent_lamports: 0,
            sol_disposition: SolDisposition::AlreadyExactZero,
            expected_post_sweep_sol_lamports: 0,
            external_rent_topup_lamports: 0,
            dust_sent_to_other_user_wallet_lamports: 0,
            retire_wallet_permanently: true,
        };
        let wsol_acc = AccountSweepInput {
            account_index: 0,
            program: TokenProgramKind::SplToken,
            category: TokenAccountCategory::WrappedSolNative,
            token_balance: 0,
            rent_lamports: 500,
            is_frozen: false,
            has_external_close_authority: false,
            burn_blocked_by_mint_extension: false,
            withheld_transfer_fee: 0,
            confidential_pending_nonzero: false,
            confidential_available_nonzero: false,
            confidential_withheld_fee_nonzero: false,
            confidential_harvest_to_mint_enabled: true,
            confidential_proof_ready: false,
        };
        assert!(matches!(
            verify_clean_sweep_invariants(zero_ctx, &[wsol_acc], &forged_already_zero),
            Err(CleanSweepPlanError::InvariantViolation(_))
        ));
    }
}
