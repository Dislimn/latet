//! Pure, zero-I/O, zero-async, zero-`unsafe` exact round-denomination gross-up arithmetic
//! and Privacy Cash on-chain `validate_fee` verification.
//!
//! Designed for Vertical-Slice Formal Verification (`AGENTS.md` §4):
//! - Stage 1 (Windows MSVC): verified with `proptest` across random fees, margins, and amounts.
//! - Stage 2 (WSL2 / Linux CI): extractable to **Kani** and **Charon -> Aeneas -> Lean 4**.
//!
//! Eliminates `privacy-cash-sdk` Leak #4 (odd-amount fingerprinting, `VERIFICATION_LOG.md` Step 2A):
//! instead of subtracting `0.35% + 0.006 SOL` from a requested withdrawal (producing telltale odd
//! outputs like `9.959000 SOL`), we gross up the shielded input spend so the public `ext_amount`
//! delivered to the recipient / Ghost Wallet / Ledger is an exact clean denomination (`target_net`),
//! while all percentage and rent fees absorb into encrypted shielded change.
//!
//! Primary-source verified against:
//! - `Privacy-Cash/privacy-cash/anchor/programs/zkcash/src/utils.rs:148-212` (`validate_fee`)
//! - `Privacy-Cash/privacy-cash-sdk/src/withdraw.ts:33-34` & `withdrawSPL.ts:66-67` (hosted relayer gross formula)

use core::fmt;

/// Basis-points denominator (`100.00% = 10_000 bps`).
pub const BPS_DENOMINATOR: u64 = 10_000;

/// Verified Privacy Cash default withdrawal percentage fee (`0.35% = 35 bps`).
pub const PRIVACY_CASH_DEFAULT_FEE_BPS: u16 = 35;

/// Verified Privacy Cash default on-chain `fee_error_margin` (`5% = 500 bps`, `utils.rs`).
pub const PRIVACY_CASH_DEFAULT_FEE_ERROR_MARGIN_BPS: u16 = 500;

/// Verified Privacy Cash default SOL withdrawal flat rent/relayer fee (`0.006 SOL = 6,000,000 lamports`).
pub const PRIVACY_CASH_SOL_FLAT_FEE_LAMPORTS: u64 = 6_000_000;

/// Verified Privacy Cash minimum SOL withdrawal (`0.01 SOL = 10,000,000 lamports`).
pub const PRIVACY_CASH_MIN_SOL_WITHDRAW_LAMPORTS: u64 = 10_000_000;

/// Verified Privacy Cash maximum safe fee cap for user protection (default client guardrail: 5% = 500 bps,
/// guarding against Privacy Cash's uncapped on-chain `withdrawal_fee_rate <= 10_000` admin parameter).
pub const CLIENT_MAX_ALLOWED_FEE_BPS: u16 = 500;

/// Basis against which the relayer/protocol applies the percentage withdrawal fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FeeBasis {
    /// Hosted `api3.privacycash.org` relayer basis (`withdraw.ts:33`, `withdrawSPL.ts:66`):
    /// `relayer_fee = floor(gross_debit * fee_bps / 10_000) + flat_fee`, where
    /// `gross_debit = recipient_net + fee`. Satisfies BOTH the hosted relayer AND on-chain
    /// `validate_fee` while delivering exact clean `recipient_net`.
    GrossDebit,
    /// On-chain `validate_fee` (`utils.rs:185`) / independent custom-relayer net basis:
    /// `variable_fee = ceil(recipient_net * fee_bps / 10_000)`.
    NetOutput,
}

/// Fee configuration for a Privacy Cash withdrawal quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct WithdrawalFeeSchedule {
    /// Percentage fee in basis points (`0..=10_000`, typically `35` = 0.35%).
    pub fee_bps: u16,
    /// Flat rent/relayer fee in base units (e.g. `6_000_000` lamports for SOL).
    pub flat_fee_units: u64,
    /// Minimum allowed public withdrawal amount in base units.
    pub min_withdrawal_units: u64,
    /// Client-side maximum fee bps guardrail protecting users if on-chain admin raises fees unexpectedly.
    pub max_allowed_fee_bps: u16,
    /// Fee calculation basis (`GrossDebit` default for hosted relayer compatibility).
    pub fee_basis: FeeBasis,
}

impl WithdrawalFeeSchedule {
    /// Default SOL withdrawal schedule compatible with both hosted `api3.privacycash.org`
    /// and on-chain `validate_fee`.
    pub const fn privacy_cash_sol_default() -> Self {
        Self {
            fee_bps: PRIVACY_CASH_DEFAULT_FEE_BPS,
            flat_fee_units: PRIVACY_CASH_SOL_FLAT_FEE_LAMPORTS,
            min_withdrawal_units: PRIVACY_CASH_MIN_SOL_WITHDRAW_LAMPORTS,
            max_allowed_fee_bps: CLIENT_MAX_ALLOWED_FEE_BPS,
            fee_basis: FeeBasis::GrossDebit,
        }
    }

    /// Net-output basis schedule for independent/custom relayers that charge strictly against
    /// `abs(ext_amount)` matching on-chain `validate_fee`.
    pub const fn custom_relayer_net_basis(
        fee_bps: u16,
        flat_fee_units: u64,
        min_withdrawal_units: u64,
    ) -> Self {
        Self {
            fee_bps,
            flat_fee_units,
            min_withdrawal_units,
            max_allowed_fee_bps: CLIENT_MAX_ALLOWED_FEE_BPS,
            fee_basis: FeeBasis::NetOutput,
        }
    }

    /// Generic Privacy Cash schedule for any of the 9 supported assets.
    pub const fn for_asset(
        fee_bps: u16,
        flat_fee_units: u64,
        min_withdrawal_units: u64,
        fee_basis: FeeBasis,
    ) -> Self {
        Self {
            fee_bps,
            flat_fee_units,
            min_withdrawal_units,
            max_allowed_fee_bps: CLIENT_MAX_ALLOWED_FEE_BPS,
            fee_basis,
        }
    }
}

/// Exact integer breakdown for a grossed-up withdrawal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct GrossUpQuote {
    /// Exact clean public amount delivered to recipient / Ghost / Ledger (`abs(ext_amount)`).
    pub recipient_net_units: u64,
    /// Percentage fee component.
    pub variable_fee_units: u64,
    /// Flat relayer / permanent nullifier-rent component.
    pub flat_fee_units: u64,
    /// Total fee (`variable_fee_units + flat_fee_units`).
    pub total_fee_units: u64,
    /// Total shielded balance debited (`recipient_net_units + total_fee_units`).
    pub total_shielded_debit_units: u64,
    /// Fee basis used to compute this quote.
    pub fee_basis: FeeBasis,
}

/// Errors returned by pure gross-up and fee-validation computations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum GrossUpError {
    ZeroTargetAmount,
    TargetExceedsSignedI64Max,
    BelowMinimumWithdrawal {
        target: u64,
        minimum: u64,
    },
    FeeRateExceedsClientGuardrail {
        fee_bps: u16,
        max_allowed_bps: u16,
    },
    InvalidFeeBps(u16),
    GrossBasisRateCannotBe100Percent,
    OnChainFeeBelowMinimum {
        provided: u64,
        minimum_required: u64,
    },
    InvalidExtAmountI64Min,
    ArithmeticOverflow,
}

impl fmt::Display for GrossUpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTargetAmount => write!(f, "target withdrawal amount must be greater than zero"),
            Self::TargetExceedsSignedI64Max => {
                write!(f, "target withdrawal amount exceeds Solana Privacy Cash i64::MAX")
            }
            Self::BelowMinimumWithdrawal { target, minimum } => write!(
                f,
                "target withdrawal ({target}) is below pool minimum ({minimum})"
            ),
            Self::FeeRateExceedsClientGuardrail {
                fee_bps,
                max_allowed_bps,
            } => write!(
                f,
                "relayer/pool fee rate ({fee_bps} bps) exceeds client safety guardrail ({max_allowed_bps} bps)"
            ),
            Self::InvalidFeeBps(bps) => write!(f, "fee bps ({bps}) exceeds 10,000"),
            Self::GrossBasisRateCannotBe100Percent => {
                write!(f, "gross-debit fee rate cannot be 100% (10,000 bps)")
            }
            Self::OnChainFeeBelowMinimum {
                provided,
                minimum_required,
            } => write!(
                f,
                "provided fee ({provided}) is below on-chain validate_fee minimum ({minimum_required})"
            ),
            Self::InvalidExtAmountI64Min => {
                write!(f, "ext_amount cannot be i64::MIN")
            }
            Self::ArithmeticOverflow => write!(f, "checked integer overflow in gross-up math"),
        }
    }
}

impl std::error::Error for GrossUpError {}

/// Computes Privacy Cash's exact hosted relayer fee formula (`withdraw.ts:33`, `withdrawSPL.ts:66`):
/// `floor(gross_units * fee_bps / 10_000) + flat_fee_units`.
pub fn privacy_cash_relayer_expected_fee(
    gross_units: u64,
    fee_bps: u16,
    flat_fee_units: u64,
) -> Result<u64, GrossUpError> {
    if fee_bps > BPS_DENOMINATOR as u16 {
        return Err(GrossUpError::InvalidFeeBps(fee_bps));
    }
    let pct_u128 = ((gross_units as u128) * (fee_bps as u128)) / (BPS_DENOMINATOR as u128);
    let pct = u64::try_from(pct_u128).map_err(|_| GrossUpError::ArithmeticOverflow)?;
    pct.checked_add(flat_fee_units)
        .ok_or(GrossUpError::ArithmeticOverflow)
}

/// Pure mirror of Privacy Cash's on-chain `utils::validate_fee`
/// (`Privacy-Cash/privacy-cash/anchor/programs/zkcash/src/utils.rs:148-212`).
pub fn validate_onchain_fee(
    ext_amount: i64,
    provided_fee: u64,
    deposit_fee_rate: u16,
    withdrawal_fee_rate: u16,
    fee_error_margin: u16,
) -> Result<(), GrossUpError> {
    if deposit_fee_rate > BPS_DENOMINATOR as u16 {
        return Err(GrossUpError::InvalidFeeBps(deposit_fee_rate));
    }
    if withdrawal_fee_rate > BPS_DENOMINATOR as u16 {
        return Err(GrossUpError::InvalidFeeBps(withdrawal_fee_rate));
    }
    if fee_error_margin > BPS_DENOMINATOR as u16 {
        return Err(GrossUpError::InvalidFeeBps(fee_error_margin));
    }

    if ext_amount == i64::MIN {
        return Err(GrossUpError::InvalidExtAmountI64Min);
    }

    let (abs_amount, rate) = if ext_amount > 0 {
        (ext_amount as u64, deposit_fee_rate)
    } else if ext_amount < 0 {
        let neg = ext_amount
            .checked_neg()
            .ok_or(GrossUpError::ArithmeticOverflow)?;
        (neg as u64, withdrawal_fee_rate)
    } else {
        // Matches utils.rs:209 ("For ext_amount == 0, no fee validation needed").
        // Note: on-chain check_public_amount independently rejects ext_amount == 0.
        return Ok(());
    };

    let expected_fee_u128 = ((abs_amount as u128) * (rate as u128)) / (BPS_DENOMINATOR as u128);
    let expected_fee =
        u64::try_from(expected_fee_u128).map_err(|_| GrossUpError::ArithmeticOverflow)?;

    let min_acceptable_fee = if expected_fee > 0 {
        let error_multiplier = BPS_DENOMINATOR as u128 - (fee_error_margin as u128);
        let min_u128 =
            ((expected_fee as u128) * error_multiplier) / (BPS_DENOMINATOR as u128);
        u64::try_from(min_u128).map_err(|_| GrossUpError::ArithmeticOverflow)?
    } else {
        0
    };

    if provided_fee < min_acceptable_fee {
        return Err(GrossUpError::OnChainFeeBelowMinimum {
            provided: provided_fee,
            minimum_required: min_acceptable_fee,
        });
    }

    Ok(())
}

/// Computes an overflow-free, exact integer gross-up quote so the recipient receives
/// `target_net_units` down to the exact base unit while fees absorb into shielded change.
///
/// Mathematical invariants (targets for Stage 2 Kani & Lean 4 proofs):
/// 1. `quote.recipient_net_units == target_net_units`
/// 2. `quote.total_fee_units == quote.variable_fee_units + quote.flat_fee_units`
/// 3. `quote.total_shielded_debit_units == quote.recipient_net_units + quote.total_fee_units`
/// 4. Under `FeeBasis::GrossDebit`:
///    - `quote.variable_fee_units * 10_000 >= quote.total_shielded_debit_units * fee_bps`
///    - `quote.total_fee_units >= floor(quote.total_shielded_debit_units * fee_bps / 10_000) + flat_fee`
///    - `quote.total_shielded_debit_units - quote.total_fee_units == quote.recipient_net_units`
///    - If `variable_fee_units > 0`: `(variable_fee_units - 1) * 10_000 < (gross - 1) * fee_bps` (tight ceiling)
/// 5. Under `FeeBasis::NetOutput`:
///    - `quote.variable_fee_units * 10_000 >= target_net_units * fee_bps`
///    - If `variable_fee_units > 0`: `(variable_fee_units - 1) * 10_000 < target_net_units * fee_bps`
/// 6. Under BOTH bases: `validate_onchain_fee(-(target_net as i64), total_fee, 0, fee_bps, margin)` passes.
pub fn compute_gross_up(
    target_net_units: u64,
    schedule: WithdrawalFeeSchedule,
) -> Result<GrossUpQuote, GrossUpError> {
    if target_net_units == 0 {
        return Err(GrossUpError::ZeroTargetAmount);
    }
    if target_net_units > i64::MAX as u64 {
        return Err(GrossUpError::TargetExceedsSignedI64Max);
    }
    if schedule.fee_bps > BPS_DENOMINATOR as u16 {
        return Err(GrossUpError::InvalidFeeBps(schedule.fee_bps));
    }
    if schedule.fee_bps > schedule.max_allowed_fee_bps {
        return Err(GrossUpError::FeeRateExceedsClientGuardrail {
            fee_bps: schedule.fee_bps,
            max_allowed_bps: schedule.max_allowed_fee_bps,
        });
    }
    if target_net_units < schedule.min_withdrawal_units {
        return Err(GrossUpError::BelowMinimumWithdrawal {
            target: target_net_units,
            minimum: schedule.min_withdrawal_units,
        });
    }

    let rate = schedule.fee_bps as u128;
    let denom = BPS_DENOMINATOR as u128;

    let variable_fee_u128 = match schedule.fee_basis {
        FeeBasis::NetOutput => {
            // ceil(target_net * rate / 10_000)
            let numerator = (target_net_units as u128) * rate;
            if numerator == 0 {
                0u128
            } else {
                #[allow(clippy::manual_div_ceil)]
                {
                    (numerator + (denom - 1)) / denom
                }
            }
        }
        FeeBasis::GrossDebit => {
            if schedule.fee_bps == BPS_DENOMINATOR as u16 {
                return Err(GrossUpError::GrossBasisRateCannotBe100Percent);
            }
            // Solve 10_000 * variable_fee >= (target_net + flat_fee + variable_fee) * rate
            // <=> (10_000 - rate) * variable_fee >= (target_net + flat_fee) * rate
            // <=> variable_fee = ceil((target_net + flat_fee) * rate / (10_000 - rate))
            let net_plus_flat = (target_net_units as u128) + (schedule.flat_fee_units as u128);
            let numerator = net_plus_flat * rate;
            let effective_denom = denom - rate;
            if numerator == 0 {
                0u128
            } else {
                #[allow(clippy::manual_div_ceil)]
                {
                    (numerator + (effective_denom - 1)) / effective_denom
                }
            }
        }
    };

    let variable_fee_units =
        u64::try_from(variable_fee_u128).map_err(|_| GrossUpError::ArithmeticOverflow)?;

    let total_fee_units = variable_fee_units
        .checked_add(schedule.flat_fee_units)
        .ok_or(GrossUpError::ArithmeticOverflow)?;
    let total_shielded_debit_units = target_net_units
        .checked_add(total_fee_units)
        .ok_or(GrossUpError::ArithmeticOverflow)?;

    Ok(GrossUpQuote {
        recipient_net_units: target_net_units,
        variable_fee_units,
        flat_fee_units: schedule.flat_fee_units,
        total_fee_units,
        total_shielded_debit_units,
        fee_basis: schedule.fee_basis,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn exact_10_sol_gross_debit_satisfies_hosted_relayer_and_onchain_validate_fee() {
        let schedule = WithdrawalFeeSchedule::privacy_cash_sol_default();
        assert_eq!(schedule.fee_basis, FeeBasis::GrossDebit);
        let target = 10_000_000_000u64; // exact 10.000000000 SOL
        let quote = compute_gross_up(target, schedule).expect("10 SOL quote");
        assert_eq!(quote.recipient_net_units, 10_000_000_000);
        // ceil((10_000_000_000 + 6_000_000) * 35 / 9_965) = 35_144_005
        assert_eq!(quote.variable_fee_units, 35_144_005);
        assert_eq!(quote.flat_fee_units, 6_000_000);
        assert_eq!(quote.total_fee_units, 41_144_005);
        assert_eq!(quote.total_shielded_debit_units, 10_041_144_005);

        // Plug gross back into hosted relayer formula: floor(gross * 35 / 10_000) + 6_000_000.
        let relayer_expected = privacy_cash_relayer_expected_fee(
            quote.total_shielded_debit_units,
            schedule.fee_bps,
            schedule.flat_fee_units,
        )
        .expect("relayer formula");
        assert!(quote.total_fee_units >= relayer_expected);
        assert_eq!(
            quote.total_shielded_debit_units - quote.total_fee_units,
            quote.recipient_net_units
        );

        // On-chain validate_fee passes even with 0% error margin.
        validate_onchain_fee(
            -(quote.recipient_net_units as i64),
            quote.total_fee_units,
            0,
            schedule.fee_bps,
            0,
        )
        .expect("on-chain validate_fee must pass");
    }

    #[test]
    fn exact_10_sol_net_output_basis_matches_custom_relayer_schedule() {
        let schedule = WithdrawalFeeSchedule::custom_relayer_net_basis(
            PRIVACY_CASH_DEFAULT_FEE_BPS,
            PRIVACY_CASH_SOL_FLAT_FEE_LAMPORTS,
            PRIVACY_CASH_MIN_SOL_WITHDRAW_LAMPORTS,
        );
        let target = 10_000_000_000u64;
        let quote = compute_gross_up(target, schedule).expect("10 SOL net-basis quote");
        assert_eq!(quote.recipient_net_units, 10_000_000_000);
        assert_eq!(quote.variable_fee_units, 35_000_000);
        assert_eq!(quote.flat_fee_units, 6_000_000);
        assert_eq!(quote.total_fee_units, 41_000_000);
        assert_eq!(quote.total_shielded_debit_units, 10_041_000_000);
        validate_onchain_fee(
            -(quote.recipient_net_units as i64),
            quote.total_fee_units,
            0,
            schedule.fee_bps,
            0,
        )
        .expect("on-chain validate_fee must pass");
    }

    #[test]
    fn guards_against_admin_fee_hike_attack_and_underpaid_onchain_fee() {
        let hostile = WithdrawalFeeSchedule {
            fee_bps: 2_500, // hostile 25% fee hike (possible in uncapped on-chain config)
            flat_fee_units: 6_000_000,
            min_withdrawal_units: 10_000_000,
            max_allowed_fee_bps: CLIENT_MAX_ALLOWED_FEE_BPS,
            fee_basis: FeeBasis::GrossDebit,
        };
        assert_eq!(
            compute_gross_up(10_000_000_000, hostile),
            Err(GrossUpError::FeeRateExceedsClientGuardrail {
                fee_bps: 2_500,
                max_allowed_bps: 500
            })
        );

        // Mirrors Privacy Cash `utils_test.rs:756`: -1000 at 100 bps, 500 bps margin => min 9; 8 fails.
        assert_eq!(
            validate_onchain_fee(-1000, 8, 0, 100, 500),
            Err(GrossUpError::OnChainFeeBelowMinimum {
                provided: 8,
                minimum_required: 9
            })
        );
        assert!(validate_onchain_fee(-1000, 9, 0, 100, 500).is_ok());
        assert_eq!(
            validate_onchain_fee(i64::MIN, 0, 0, 35, 500),
            Err(GrossUpError::InvalidExtAmountI64Min)
        );
    }

    proptest! {
        /// Verifies GrossDebit back-substitution against Privacy Cash's exact hosted relayer
        /// `floor(gross * fee_bps / 10_000) + flat_fee` formula, exact `gross - fee == recipient_net`,
        /// tight ceiling optimality, and on-chain `validate_onchain_fee` acceptance.
        #[test]
        fn prop_gross_debit_satisfies_hosted_relayer_formula_and_onchain_validate_fee(
            target in 1u64..=10_000_000_000_000_000u64,
            fee_bps in 0u16..=500u16,
            flat_fee in 0u64..=1_000_000_000u64,
            margin_bps in 0u16..=1_000u16,
        ) {
            let schedule = WithdrawalFeeSchedule {
                fee_bps,
                flat_fee_units: flat_fee,
                min_withdrawal_units: 1,
                max_allowed_fee_bps: 500,
                fee_basis: FeeBasis::GrossDebit,
            };
            let q = compute_gross_up(target, schedule).expect("bounded inputs cannot overflow");
            prop_assert_eq!(q.recipient_net_units, target);
            prop_assert_eq!(q.total_fee_units, q.variable_fee_units + q.flat_fee_units);
            prop_assert_eq!(q.total_shielded_debit_units, q.recipient_net_units + q.total_fee_units);

            // Guardrail #2: plug gross = recipient_net + fee back into Privacy Cash's exact
            // floor(gross * fee_bps / 10_000) + flat_fee formula.
            let gross = q.recipient_net_units + q.total_fee_units;
            prop_assert_eq!(gross, q.total_shielded_debit_units);
            let relayer_expected_fee =
                privacy_cash_relayer_expected_fee(gross, fee_bps, flat_fee).expect("relayer fee");
            prop_assert!(
                q.total_fee_units >= relayer_expected_fee,
                "fee {} < relayer_expected_fee {} for gross {}",
                q.total_fee_units,
                relayer_expected_fee,
                gross
            );
            prop_assert_eq!(gross - q.total_fee_units, q.recipient_net_units);

            // Strict ceiling inequality on gross debit: variable_fee * 10_000 >= gross * fee_bps.
            let lhs = (q.variable_fee_units as u128) * (BPS_DENOMINATOR as u128);
            let rhs = (gross as u128) * (fee_bps as u128);
            prop_assert!(lhs >= rhs);
            if q.variable_fee_units > 0 {
                let prev_var = q.variable_fee_units - 1;
                let prev_gross = gross - 1;
                let prev_lhs = (prev_var as u128) * (BPS_DENOMINATOR as u128);
                let prev_rhs = (prev_gross as u128) * (fee_bps as u128);
                prop_assert!(prev_lhs < prev_rhs);
            } else {
                prop_assert_eq!(rhs, 0);
            }

            // Always passes Privacy Cash on-chain validate_fee.
            prop_assert!(validate_onchain_fee(
                -(q.recipient_net_units as i64),
                q.total_fee_units,
                0,
                fee_bps,
                margin_bps
            ).is_ok());
        }

        #[test]
        fn prop_net_output_conservation_and_tight_ceiling(
            target in 1u64..=10_000_000_000_000_000u64,
            fee_bps in 0u16..=500u16,
            flat_fee in 0u64..=1_000_000_000u64,
        ) {
            let schedule = WithdrawalFeeSchedule {
                fee_bps,
                flat_fee_units: flat_fee,
                min_withdrawal_units: 1,
                max_allowed_fee_bps: 500,
                fee_basis: FeeBasis::NetOutput,
            };
            let q = compute_gross_up(target, schedule).expect("bounded inputs cannot overflow");
            prop_assert_eq!(q.recipient_net_units, target);
            prop_assert_eq!(q.total_fee_units, q.variable_fee_units + q.flat_fee_units);
            prop_assert_eq!(q.total_shielded_debit_units, q.recipient_net_units + q.total_fee_units);

            let rhs = (target as u128) * (fee_bps as u128);
            let lhs = (q.variable_fee_units as u128) * (BPS_DENOMINATOR as u128);
            prop_assert!(lhs >= rhs);
            if q.variable_fee_units > 0 {
                let prev_lhs = ((q.variable_fee_units - 1) as u128) * (BPS_DENOMINATOR as u128);
                prop_assert!(prev_lhs < rhs);
            } else {
                prop_assert_eq!(rhs, 0);
            }

            prop_assert!(validate_onchain_fee(
                -(q.recipient_net_units as i64),
                q.total_fee_units,
                0,
                fee_bps,
                PRIVACY_CASH_DEFAULT_FEE_ERROR_MARGIN_BPS
            ).is_ok());
        }
    }
}
