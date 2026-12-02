//! Pure, zero-I/O, zero-async, zero-`unsafe` 2-in/2-out UTXO coin selection, change math,
//! and consolidation planner for Privacy Cash (`transaction2.circom`).
//!
//! Designed for Vertical-Slice Formal Verification (`AGENTS.md` §4):
//! - Stage 1 (Windows MSVC): verified with `proptest` across random note sets, deposits,
//!   withdrawals, and consolidation rounds.
//! - Stage 2 (WSL2 / Linux CI): extractable to **Kani** and **Charon -> Aeneas -> Lean 4**.
//!
//! Enforces verified primary-source Privacy Cash invariants (`anchor/programs/zkcash/src/utils.rs:111`):
//! 1. **Never emit `ext_amount == 0`:** Deployed `check_public_amount` rejects `ext_amount == 0`
//!    (`if ext_amount >= 0 && ext_amount_fr <= fee_fr { return false; }`).
//! 2. **Default opportunistic consolidation:** Merging fragmented notes defaults to bundling
//!    with real user deposits (`ext_amount > 0, fee = 0`) to avoid unusual 1-lamport Solscan
//!    fingerprints.
//! 3. **Safe permissionless micro-merge guardrail:** Standalone relayed merges (`ext_amount = -1`)
//!    STRICTLY require `recipient_is_rent_exempt == true` (e.g., the relayer's already-funded
//!    `fee_recipient_account` or existing `fee_recipient_ata`) so Solana never rejects with
//!    `InsufficientFundsForRent`.
//! 4. **No silent odd-amount partial withdrawals:** If total balance suffices but no 2-note pair
//!    covers `gross_debit`, returns `WithdrawalSelection::RequiresConsolidation` instead of
//!    silently truncating `recipient_net` into a fingerprintable odd amount.

use crate::gross_up::GrossUpQuote;
use core::fmt;

/// Lightweight reference to an unspent shielded UTXO note (zero secrets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ShieldedNoteRef {
    pub leaf_index: u64,
    pub amount_units: u64,
}

/// One of the 2 circuit inputs in a Privacy Cash 2-in/2-out JoinSplit transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SelectedInput {
    /// Real unspent note in the Merkle tree (`amount_units > 0`).
    Real(ShieldedNoteRef),
    /// Zero-value dummy input (Merkle root check disabled in `transaction.circom:83-86`).
    Dummy,
}

impl SelectedInput {
    pub const fn amount_units(self) -> u64 {
        match self {
            Self::Real(note) => note.amount_units,
            Self::Dummy => 0,
        }
    }

    pub const fn leaf_index(self) -> Option<u64> {
        match self {
            Self::Real(note) => Some(note.leaf_index),
            Self::Dummy => None,
        }
    }
}

/// Ordering heuristic when choosing 2 notes to consolidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MergeOrder {
    /// Merge the 2 smallest notes first (best for sweeping dust fragmentation).
    SmallestFirst,
    /// Merge the 2 largest notes first (fastest way to reach a target withdrawal threshold).
    LargestFirst,
}

/// Strategy for consolidating 2 shielded UTXOs or executing a shielded transfer under
/// Privacy Cash's `utils.rs:111` (`ext_amount != 0`) constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MergeStrategy {
    /// **Default:** Bundle consolidation opportunistically into the next real user deposit
    /// (`ext_amount > 0, fee = 0`). Avoids 1-lamport Solscan fingerprints.
    #[default]
    OpportunisticOnDeposit,
    /// Explicit user-signed minimal deposit top-up (`ext_amount >= 1`, `fee = 0`).
    MinimalDepositTopUp { deposit_units: u64 },
    /// Explicit standalone relayed micro-withdrawal (`ext_amount = -1`) via a permissionless
    /// relayer. Requires `recipient_is_rent_exempt == true` (e.g., relayer's own funded
    /// `fee_recipient_account` / existing `fee_recipient_ata`).
    PermissionlessRelayerMicroWithdraw {
        relayer_fee_units: u64,
        recipient_is_rent_exempt: bool,
    },
}

/// Exact verified 2-in/2-out JoinSplit plan ready for witness construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct JoinSplitPlan {
    pub inputs: [SelectedInput; 2],
    /// Output amounts `[out0, out1]` (for withdrawals/deposits/merges: `[change_or_merged, 0]`;
    /// for shielded transfers: `[recipient_amount, sender_change]`).
    pub outputs: [u64; 2],
    /// Public external delta (`> 0` deposit, `< 0` withdrawal; NEVER `0`).
    pub ext_amount: i64,
    /// Protocol/relayer fee in base units.
    pub fee_units: u64,
    pub sum_inputs_units: u64,
    pub sum_outputs_units: u64,
}

/// Outcome of planning a grossed-up withdrawal or shielded transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum WithdrawalSelection {
    /// Ready to prove in a single 2-in/2-out transaction without breaking round denominations.
    Ready(JoinSplitPlan),
    /// Total shielded balance is sufficient, but fragmented across 3+ notes such that no 2-note
    /// pair covers `needed_units`. Consolidate notes first rather than emitting an odd partial amount.
    RequiresConsolidation {
        total_balance_units: u64,
        max_two_input_units: u64,
        needed_units: u64,
        min_merge_rounds_needed: u32,
    },
}

/// Errors emitted by the pure UTXO selection and consolidation core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum UtxoSelectError {
    ZeroDepositAmount,
    DepositMustExceedFee {
        deposit_units: u64,
        fee_units: u64,
    },
    DepositExceedsPoolLimit {
        deposit_units: u64,
        max_deposit_units: u64,
    },
    AmountExceedsI64Max,
    ZeroWithdrawalTarget,
    ZeroTransferAmount,
    DuplicateLeafIndex(u64),
    InsufficientShieldedBalance {
        available: u64,
        required: u64,
    },
    OpportunisticMergeRequiresDeposit,
    MicroMergeRecipientNotRentExempt,
    InsufficientNotesForMicroMerge {
        selected_sum: u64,
        required_units: u64,
    },
    IllegalZeroExtAmount,
    BalanceConservationViolated,
    ArithmeticOverflow,
}

impl fmt::Display for UtxoSelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroDepositAmount => write!(f, "deposit amount must be greater than zero"),
            Self::DepositMustExceedFee {
                deposit_units,
                fee_units,
            } => write!(
                f,
                "deposit amount ({deposit_units}) must strictly exceed fee ({fee_units}) per Privacy Cash check_public_amount"
            ),
            Self::DepositExceedsPoolLimit {
                deposit_units,
                max_deposit_units,
            } => write!(
                f,
                "deposit ({deposit_units}) exceeds pool max_deposit_amount ({max_deposit_units})"
            ),
            Self::AmountExceedsI64Max => write!(f, "amount exceeds Privacy Cash i64::MAX"),
            Self::ZeroWithdrawalTarget => write!(f, "withdrawal target must be greater than zero"),
            Self::ZeroTransferAmount => write!(f, "shielded transfer amount must be greater than zero"),
            Self::DuplicateLeafIndex(idx) => {
                write!(f, "duplicate UTXO leaf_index ({idx}) detected in unspent set")
            }
            Self::InsufficientShieldedBalance {
                available,
                required,
            } => write!(
                f,
                "insufficient shielded balance: available {available}, required {required}"
            ),
            Self::OpportunisticMergeRequiresDeposit => write!(
                f,
                "default MergeStrategy::OpportunisticOnDeposit consolidates during real deposits (avoiding 1-lamport fingerprints)"
            ),
            Self::MicroMergeRecipientNotRentExempt => write!(
                f,
                "permissionless micro-merge (ext_amount = -1) rejected: recipient must be an already-rent-exempt account (e.g., relayer fee_recipient)"
            ),
            Self::InsufficientNotesForMicroMerge {
                selected_sum,
                required_units,
            } => write!(
                f,
                "selected notes ({selected_sum}) cannot cover micro-merge 1 unit + relayer fee ({required_units})"
            ),
            Self::IllegalZeroExtAmount => {
                write!(f, "Privacy Cash on-chain check_public_amount rejects ext_amount == 0")
            }
            Self::BalanceConservationViolated => {
                write!(f, "2-in/2-out JoinSplit balance conservation invariant violated")
            }
            Self::ArithmeticOverflow => write!(f, "checked arithmetic overflow in UTXO selection"),
        }
    }
}

impl std::error::Error for UtxoSelectError {}

fn contains_leaf_index(active: &[ShieldedNoteRef], leaf_index: u64) -> bool {
    let mut i = 0usize;
    while i < active.len() {
        if active[i].leaf_index == leaf_index {
            return true;
        }
        i += 1;
    }
    false
}

/// Validates that no two non-zero notes share a `leaf_index` and collects non-zero notes.
fn sanitize_unspent_notes(unspent: &[ShieldedNoteRef]) -> Result<Vec<ShieldedNoteRef>, UtxoSelectError> {
    let mut active: Vec<ShieldedNoteRef> = Vec::with_capacity(unspent.len());
    let mut i = 0usize;
    while i < unspent.len() {
        let note = unspent[i];
        if note.amount_units != 0 {
            if contains_leaf_index(&active, note.leaf_index) {
                return Err(UtxoSelectError::DuplicateLeafIndex(note.leaf_index));
            }
            active.push(note);
        }
        i += 1;
    }
    Ok(active)
}

fn note_less_asc(a: ShieldedNoteRef, b: ShieldedNoteRef) -> bool {
    a.amount_units < b.amount_units
        || (a.amount_units == b.amount_units && a.leaf_index < b.leaf_index)
}

fn note_less_desc(a: ShieldedNoteRef, b: ShieldedNoteRef) -> bool {
    a.amount_units > b.amount_units
        || (a.amount_units == b.amount_units && a.leaf_index < b.leaf_index)
}

fn sift_note_asc(notes: &mut [ShieldedNoteRef], mut j: usize) {
    while j > 0 {
        let prev = notes[j - 1];
        let cur = notes[j];
        if note_less_asc(cur, prev) {
            notes[j - 1] = cur;
            notes[j] = prev;
            j -= 1;
        } else {
            return;
        }
    }
}

fn sift_note_desc(notes: &mut [ShieldedNoteRef], mut j: usize) {
    while j > 0 {
        let prev = notes[j - 1];
        let cur = notes[j];
        if note_less_desc(cur, prev) {
            notes[j - 1] = cur;
            notes[j] = prev;
            j -= 1;
        } else {
            return;
        }
    }
}

/// Pure safe-Rust insertion sort ascending by `(amount_units, leaf_index)` (zero closures / zero unsafe).
fn sort_notes_asc(notes: &mut [ShieldedNoteRef]) {
    let mut i = 1usize;
    while i < notes.len() {
        sift_note_asc(notes, i);
        i += 1;
    }
}

/// Pure safe-Rust insertion sort descending by `amount_units`, tie-break ascending `leaf_index`.
fn sort_notes_desc(notes: &mut [ShieldedNoteRef]) {
    let mut i = 1usize;
    while i < notes.len() {
        sift_note_desc(notes, i);
        i += 1;
    }
}

/// Plans a shielded deposit (`ext_amount > 0`) that opportunistically consolidates up to 2
/// smallest existing unspent UTXOs in the same transaction (default anti-fingerprint merge).
pub fn plan_deposit_with_consolidation(
    unspent: &[ShieldedNoteRef],
    deposit_units: u64,
    deposit_fee_units: u64,
    max_deposit_units: u64,
) -> Result<JoinSplitPlan, UtxoSelectError> {
    if deposit_units == 0 {
        return Err(UtxoSelectError::ZeroDepositAmount);
    }
    if deposit_units > i64::MAX as u64 {
        return Err(UtxoSelectError::AmountExceedsI64Max);
    }
    if deposit_units > max_deposit_units {
        return Err(UtxoSelectError::DepositExceedsPoolLimit {
            deposit_units,
            max_deposit_units,
        });
    }
    if deposit_units <= deposit_fee_units {
        return Err(UtxoSelectError::DepositMustExceedFee {
            deposit_units,
            fee_units: deposit_fee_units,
        });
    }

    let mut active = sanitize_unspent_notes(unspent)?;
    // Sort ascending by amount (tie-break by leaf_index) to consolidate smallest notes first.
    sort_notes_asc(&mut active);

    let in0 = if !active.is_empty() {
        SelectedInput::Real(active[0])
    } else {
        SelectedInput::Dummy
    };
    let in1 = if active.len() >= 2 {
        SelectedInput::Real(active[1])
    } else {
        SelectedInput::Dummy
    };

    let sum_inputs = in0
        .amount_units()
        .checked_add(in1.amount_units())
        .ok_or(UtxoSelectError::ArithmeticOverflow)?;
    let net_deposit = deposit_units - deposit_fee_units;
    let out0 = sum_inputs
        .checked_add(net_deposit)
        .ok_or(UtxoSelectError::ArithmeticOverflow)?;

    let plan = JoinSplitPlan {
        inputs: [in0, in1],
        outputs: [out0, 0],
        ext_amount: deposit_units as i64,
        fee_units: deposit_fee_units,
        sum_inputs_units: sum_inputs,
        sum_outputs_units: out0,
    };
    verify_plan_invariants(&plan)?;
    Ok(plan)
}

fn validate_withdrawal_quote(quote: GrossUpQuote) -> Result<u64, UtxoSelectError> {
    if quote.recipient_net_units == 0 {
        return Err(UtxoSelectError::ZeroWithdrawalTarget);
    }
    if quote.recipient_net_units > i64::MAX as u64 {
        return Err(UtxoSelectError::AmountExceedsI64Max);
    }
    let expected_debit = quote
        .recipient_net_units
        .checked_add(quote.total_fee_units)
        .ok_or(UtxoSelectError::ArithmeticOverflow)?;
    if expected_debit != quote.total_shielded_debit_units {
        return Err(UtxoSelectError::BalanceConservationViolated);
    }
    Ok(expected_debit)
}

/// Core 2-in/2-out withdrawal planner operating in-place on a pre-sanitized slice of
/// distinct-leaf notes (zero heap allocation; called directly by `plan_withdrawal` after
/// `sanitize_unspent_notes` and verified directly at 3+ notes under Stage-2 Kani).
pub(crate) fn plan_withdrawal_from_sanitized(
    active: &mut [ShieldedNoteRef],
    quote: GrossUpQuote,
) -> Result<WithdrawalSelection, UtxoSelectError> {
    let expected_debit = validate_withdrawal_quote(quote)?;
    let total_balance = checked_total(active)?;
    if total_balance < expected_debit {
        return Err(UtxoSelectError::InsufficientShieldedBalance {
            available: total_balance,
            required: expected_debit,
        });
    }

    // Sort descending by amount (tie-break by leaf_index) to measure 2-input capacity.
    sort_notes_desc(active);

    if let Some((in0, in1, sum_in)) = select_best_two_inputs(active, expected_debit)? {
        let change = sum_in
            .checked_sub(expected_debit)
            .ok_or(UtxoSelectError::BalanceConservationViolated)?;
        let plan = JoinSplitPlan {
            inputs: [in0, in1],
            outputs: [change, 0],
            ext_amount: -(quote.recipient_net_units as i64),
            fee_units: quote.total_fee_units,
            sum_inputs_units: sum_in,
            sum_outputs_units: change,
        };
        verify_plan_invariants(&plan)?;
        return Ok(WithdrawalSelection::Ready(plan));
    }

    let max_two = max_two_sum(active)?;
    let min_merge_rounds_needed = estimate_min_merge_rounds(active, expected_debit)?;
    Ok(WithdrawalSelection::RequiresConsolidation {
        total_balance_units: total_balance,
        max_two_input_units: max_two,
        needed_units: expected_debit,
        min_merge_rounds_needed,
    })
}

/// Plans a grossed-up withdrawal delivering exact `quote.recipient_net_units` on-chain
/// (`ext_amount = -(recipient_net_units as i64)`), absorbing fees into encrypted shielded change.
///
/// Never truncates into an odd partial withdrawal; if fragmented across 3+ notes, returns
/// `WithdrawalSelection::RequiresConsolidation`.
pub fn plan_withdrawal(
    unspent: &[ShieldedNoteRef],
    quote: GrossUpQuote,
) -> Result<WithdrawalSelection, UtxoSelectError> {
    let _expected_debit = validate_withdrawal_quote(quote)?;
    let mut active = sanitize_unspent_notes(unspent)?;
    plan_withdrawal_from_sanitized(&mut active, quote)
}

/// Plans a standalone 2-in -> 1-out UTXO consolidation round.
///
/// Enforces:
/// - Default `OpportunisticOnDeposit` refuses standalone dust-fingerprint merges.
/// - `PermissionlessRelayerMicroWithdraw` strictly requires `recipient_is_rent_exempt == true`.
pub fn plan_merge_round(
    unspent: &[ShieldedNoteRef],
    order: MergeOrder,
    strategy: MergeStrategy,
) -> Result<Option<JoinSplitPlan>, UtxoSelectError> {
    let mut active = sanitize_unspent_notes(unspent)?;
    if active.len() < 2 {
        return Ok(None);
    }

    match order {
        MergeOrder::SmallestFirst => {
            sort_notes_asc(&mut active);
        }
        MergeOrder::LargestFirst => {
            sort_notes_desc(&mut active);
        }
    }

    let in0 = SelectedInput::Real(active[0]);
    let in1 = SelectedInput::Real(active[1]);
    let sum_in = active[0]
        .amount_units
        .checked_add(active[1].amount_units)
        .ok_or(UtxoSelectError::ArithmeticOverflow)?;

    match strategy {
        MergeStrategy::OpportunisticOnDeposit => {
            Err(UtxoSelectError::OpportunisticMergeRequiresDeposit)
        }
        MergeStrategy::MinimalDepositTopUp { deposit_units } => {
            if deposit_units == 0 {
                return Err(UtxoSelectError::ZeroDepositAmount);
            }
            if deposit_units > i64::MAX as u64 {
                return Err(UtxoSelectError::AmountExceedsI64Max);
            }
            let out0 = sum_in
                .checked_add(deposit_units)
                .ok_or(UtxoSelectError::ArithmeticOverflow)?;
            let plan = JoinSplitPlan {
                inputs: [in0, in1],
                outputs: [out0, 0],
                ext_amount: deposit_units as i64,
                fee_units: 0,
                sum_inputs_units: sum_in,
                sum_outputs_units: out0,
            };
            verify_plan_invariants(&plan)?;
            Ok(Some(plan))
        }
        MergeStrategy::PermissionlessRelayerMicroWithdraw {
            relayer_fee_units,
            recipient_is_rent_exempt,
        } => {
            if !recipient_is_rent_exempt {
                return Err(UtxoSelectError::MicroMergeRecipientNotRentExempt);
            }
            let required = 1u64
                .checked_add(relayer_fee_units)
                .ok_or(UtxoSelectError::ArithmeticOverflow)?;
            if sum_in < required {
                return Err(UtxoSelectError::InsufficientNotesForMicroMerge {
                    selected_sum: sum_in,
                    required_units: required,
                });
            }
            let out0 = sum_in - required;
            let plan = JoinSplitPlan {
                inputs: [in0, in1],
                outputs: [out0, 0],
                ext_amount: -1,
                fee_units: relayer_fee_units,
                sum_inputs_units: sum_in,
                sum_outputs_units: out0,
            };
            verify_plan_invariants(&plan)?;
            Ok(Some(plan))
        }
    }
}

/// Plans a shielded transfer (`output[0] = recipient_amount`, `output[1] = sender_change`)
/// respecting Privacy Cash's non-zero `ext_amount` rule (`utils.rs:111`).
pub fn plan_shielded_transfer(
    unspent: &[ShieldedNoteRef],
    transfer_units: u64,
    strategy: MergeStrategy,
) -> Result<WithdrawalSelection, UtxoSelectError> {
    if transfer_units == 0 {
        return Err(UtxoSelectError::ZeroTransferAmount);
    }

    let (ext_amount, fee_units, extra_debit_from_notes) = match strategy {
        MergeStrategy::OpportunisticOnDeposit => {
            return Err(UtxoSelectError::OpportunisticMergeRequiresDeposit);
        }
        MergeStrategy::MinimalDepositTopUp { deposit_units } => {
            if deposit_units == 0 {
                return Err(UtxoSelectError::ZeroDepositAmount);
            }
            if deposit_units > i64::MAX as u64 {
                return Err(UtxoSelectError::AmountExceedsI64Max);
            }
            (deposit_units as i64, 0u64, 0u64)
        }
        MergeStrategy::PermissionlessRelayerMicroWithdraw {
            relayer_fee_units,
            recipient_is_rent_exempt,
        } => {
            if !recipient_is_rent_exempt {
                return Err(UtxoSelectError::MicroMergeRecipientNotRentExempt);
            }
            let extra = 1u64
                .checked_add(relayer_fee_units)
                .ok_or(UtxoSelectError::ArithmeticOverflow)?;
            (-1i64, relayer_fee_units, extra)
        }
    };

    let needed_from_notes = if ext_amount > 0 {
        transfer_units.saturating_sub(ext_amount as u64)
    } else {
        transfer_units
            .checked_add(extra_debit_from_notes)
            .ok_or(UtxoSelectError::ArithmeticOverflow)?
    };

    let mut active = sanitize_unspent_notes(unspent)?;
    let total_balance = checked_total(&active)?;
    if total_balance < needed_from_notes {
        return Err(UtxoSelectError::InsufficientShieldedBalance {
            available: total_balance,
            required: needed_from_notes,
        });
    }

    sort_notes_desc(&mut active);

    if needed_from_notes == 0 {
        // Deposit alone covers `transfer_units`.
        let deposit_u = ext_amount as u64;
        let change = deposit_u - transfer_units;
        let plan = JoinSplitPlan {
            inputs: [SelectedInput::Dummy, SelectedInput::Dummy],
            outputs: [transfer_units, change],
            ext_amount,
            fee_units: 0,
            sum_inputs_units: 0,
            sum_outputs_units: deposit_u,
        };
        verify_plan_invariants(&plan)?;
        return Ok(WithdrawalSelection::Ready(plan));
    }

    if let Some((in0, in1, sum_in)) = select_best_two_inputs(&active, needed_from_notes)? {
        let total_out = if ext_amount > 0 {
            sum_in
                .checked_add(ext_amount as u64)
                .ok_or(UtxoSelectError::ArithmeticOverflow)?
        } else {
            sum_in
                .checked_sub(extra_debit_from_notes)
                .ok_or(UtxoSelectError::BalanceConservationViolated)?
        };
        let change = total_out
            .checked_sub(transfer_units)
            .ok_or(UtxoSelectError::BalanceConservationViolated)?;
        let plan = JoinSplitPlan {
            inputs: [in0, in1],
            outputs: [transfer_units, change],
            ext_amount,
            fee_units,
            sum_inputs_units: sum_in,
            sum_outputs_units: total_out,
        };
        verify_plan_invariants(&plan)?;
        return Ok(WithdrawalSelection::Ready(plan));
    }

    let max_two = max_two_sum(&active)?;
    let min_merge_rounds_needed = estimate_min_merge_rounds(&active, needed_from_notes)?;
    Ok(WithdrawalSelection::RequiresConsolidation {
        total_balance_units: total_balance,
        max_two_input_units: max_two,
        needed_units: needed_from_notes,
        min_merge_rounds_needed,
    })
}

/// Pure mathematical verifier asserting all 2-in/2-out circuit and on-chain Privacy Cash
/// invariants on a `JoinSplitPlan`.
pub fn verify_plan_invariants(plan: &JoinSplitPlan) -> Result<(), UtxoSelectError> {
    // 1. Privacy Cash on-chain `utils.rs:111`: ext_amount == 0 is ALWAYS rejected.
    if plan.ext_amount == 0 {
        return Err(UtxoSelectError::IllegalZeroExtAmount);
    }
    if plan.ext_amount == i64::MIN {
        return Err(UtxoSelectError::AmountExceedsI64Max);
    }
    // 2. For deposits (ext_amount > 0), utils.rs:111 requires ext_amount > fee.
    if plan.ext_amount > 0 && (plan.ext_amount as u64) <= plan.fee_units {
        return Err(UtxoSelectError::DepositMustExceedFee {
            deposit_units: plan.ext_amount as u64,
            fee_units: plan.fee_units,
        });
    }
    // 3. No duplicate real leaf_index among the 2 inputs.
    if let (Some(idx0), Some(idx1)) = (plan.inputs[0].leaf_index(), plan.inputs[1].leaf_index()) {
        if idx0 == idx1 {
            return Err(UtxoSelectError::DuplicateLeafIndex(idx0));
        }
    }
    // 4. Exact sum_inputs & sum_outputs integrity.
    let computed_in = plan.inputs[0]
        .amount_units()
        .checked_add(plan.inputs[1].amount_units())
        .ok_or(UtxoSelectError::ArithmeticOverflow)?;
    let computed_out = plan.outputs[0]
        .checked_add(plan.outputs[1])
        .ok_or(UtxoSelectError::ArithmeticOverflow)?;
    if computed_in != plan.sum_inputs_units || computed_out != plan.sum_outputs_units {
        return Err(UtxoSelectError::BalanceConservationViolated);
    }
    // 5. Exact circuit conservation in i128: sum_in + ext_amount - fee == sum_out.
    let lhs = (computed_in as i128) + (plan.ext_amount as i128) - (plan.fee_units as i128);
    let rhs = computed_out as i128;
    if lhs != rhs {
        return Err(UtxoSelectError::BalanceConservationViolated);
    }
    Ok(())
}

fn checked_total(notes: &[ShieldedNoteRef]) -> Result<u64, UtxoSelectError> {
    let mut sum = 0u64;
    let mut i = 0usize;
    while i < notes.len() {
        sum = sum
            .checked_add(notes[i].amount_units)
            .ok_or(UtxoSelectError::ArithmeticOverflow)?;
        i += 1;
    }
    Ok(sum)
}

fn max_two_sum(sorted_desc: &[ShieldedNoteRef]) -> Result<u64, UtxoSelectError> {
    if sorted_desc.is_empty() {
        Ok(0)
    } else if sorted_desc.len() == 1 {
        Ok(sorted_desc[0].amount_units)
    } else {
        sorted_desc[0]
            .amount_units
            .checked_add(sorted_desc[1].amount_units)
            .ok_or(UtxoSelectError::ArithmeticOverflow)
    }
}

/// Moves `right` inward (toward larger notes in `sorted_desc`) until `left + right >= target`
/// or `right == left + 1`. Isolated as a single loop for Stage-2 Aeneas/Lean 4 extraction.
fn shrink_right_for_pair(
    sorted_desc: &[ShieldedNoteRef],
    left: usize,
    mut right: usize,
    target: u64,
) -> Result<usize, UtxoSelectError> {
    while right > left + 1 {
        let sum_pair = sorted_desc[left]
            .amount_units
            .checked_add(sorted_desc[right].amount_units)
            .ok_or(UtxoSelectError::ArithmeticOverflow)?;
        if sum_pair >= target {
            return Ok(right);
        }
        right -= 1;
    }
    Ok(right)
}

fn scan_two_input_pairs(
    sorted_desc: &[ShieldedNoteRef],
    target: u64,
    mut best: Option<(SelectedInput, SelectedInput, u64, u8)>,
) -> Result<Option<(SelectedInput, SelectedInput, u64, u8)>, UtxoSelectError> {
    let len = sorted_desc.len();
    if len < 2 {
        return Ok(best);
    }
    let mut right = len - 1;
    let mut left = 0usize;
    while left + 1 < len && left < right {
        right = shrink_right_for_pair(sorted_desc, left, right, target)?;
        let sum_pair = sorted_desc[left]
            .amount_units
            .checked_add(sorted_desc[right].amount_units)
            .ok_or(UtxoSelectError::ArithmeticOverflow)?;
        if sum_pair >= target {
            let candidate = (
                SelectedInput::Real(sorted_desc[left]),
                SelectedInput::Real(sorted_desc[right]),
                sum_pair,
                2u8,
            );
            best = pick_better(best, candidate);
        }
        left += 1;
    }
    Ok(best)
}

/// Selects the tightest 1-note or 2-note combination covering `target` (minimizing overshoot/change).
/// Assumes `sorted_desc` is sorted descending by `amount_units`.
fn select_best_two_inputs(
    sorted_desc: &[ShieldedNoteRef],
    target: u64,
) -> Result<Option<(SelectedInput, SelectedInput, u64)>, UtxoSelectError> {
    let mut best: Option<(SelectedInput, SelectedInput, u64, u8)> = None;

    // Candidate 1-input spends (smallest note >= target).
    let mut i = 0usize;
    while i < sorted_desc.len() {
        let note = sorted_desc[i];
        if note.amount_units >= target {
            let candidate = (
                SelectedInput::Real(note),
                SelectedInput::Dummy,
                note.amount_units,
                1u8,
            );
            best = pick_better(best, candidate);
        }
        i += 1;
    }

    // Candidate 2-input spends using two-pointer window on sorted_desc.
    best = scan_two_input_pairs(sorted_desc, target, best)?;

    match best {
        Some((a, b, sum, _)) => Ok(Some((a, b, sum))),
        None => Ok(None),
    }
}

fn pick_better(
    current: Option<(SelectedInput, SelectedInput, u64, u8)>,
    candidate: (SelectedInput, SelectedInput, u64, u8),
) -> Option<(SelectedInput, SelectedInput, u64, u8)> {
    match current {
        None => Some(candidate),
        Some(cur) => {
            // Prefer strictly smaller sum (tightest fit -> least excess change).
            // On exact sum tie, prefer 2 inputs over 1 to gently reduce fragmentation.
            if candidate.2 < cur.2 || (candidate.2 == cur.2 && candidate.3 > cur.3) {
                Some(candidate)
            } else {
                Some(cur)
            }
        }
    }
}

/// Estimates minimum number of 2-in -> 1-out merge rounds needed so the top 2 notes cover `target`.
fn estimate_min_merge_rounds(
    sorted_desc: &[ShieldedNoteRef],
    target: u64,
) -> Result<u32, UtxoSelectError> {
    let mut running = 0u64;
    let mut count = 0u32;
    let mut i = 0usize;
    while i < sorted_desc.len() {
        running = running
            .checked_add(sorted_desc[i].amount_units)
            .ok_or(UtxoSelectError::ArithmeticOverflow)?;
        count += 1;
        if running >= target {
            // Combining `k` notes into <= 2 inputs takes `k - 2` merge rounds.
            return Ok(count.saturating_sub(2));
        }
        i += 1;
    }
    Err(UtxoSelectError::InsufficientShieldedBalance {
        available: running,
        required: target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gross_up::{compute_gross_up, WithdrawalFeeSchedule};
    use proptest::prelude::*;

    #[test]
    fn default_opportunistic_merge_refuses_standalone_micro_fingerprint() {
        let notes = vec![
            ShieldedNoteRef {
                leaf_index: 0,
                amount_units: 5_000_000_000,
            },
            ShieldedNoteRef {
                leaf_index: 1,
                amount_units: 5_000_000_000,
            },
        ];
        assert_eq!(
            plan_merge_round(&notes, MergeOrder::SmallestFirst, MergeStrategy::default()),
            Err(UtxoSelectError::OpportunisticMergeRequiresDeposit)
        );
    }

    #[test]
    fn micro_merge_rejects_unfunded_non_rent_exempt_recipient_and_accepts_rent_exempt() {
        let notes = vec![
            ShieldedNoteRef {
                leaf_index: 2,
                amount_units: 3_000_000_000,
            },
            ShieldedNoteRef {
                leaf_index: 5,
                amount_units: 4_000_000_000,
            },
        ];

        // Guardrail #1: fresh 0-lamport recipient MUST be rejected.
        assert_eq!(
            plan_merge_round(
                &notes,
                MergeOrder::SmallestFirst,
                MergeStrategy::PermissionlessRelayerMicroWithdraw {
                    relayer_fee_units: 2_000_000,
                    recipient_is_rent_exempt: false,
                }
            ),
            Err(UtxoSelectError::MicroMergeRecipientNotRentExempt)
        );

        // Already-rent-exempt recipient (e.g. relayer's funded fee_recipient_account) succeeds.
        let plan = plan_merge_round(
            &notes,
            MergeOrder::SmallestFirst,
            MergeStrategy::PermissionlessRelayerMicroWithdraw {
                relayer_fee_units: 2_000_000,
                recipient_is_rent_exempt: true,
            },
        )
        .expect("valid micro-merge")
        .expect("plan present");
        assert_eq!(plan.ext_amount, -1);
        assert_eq!(plan.fee_units, 2_000_000);
        assert_eq!(plan.outputs, [7_000_000_000 - 2_000_001, 0]);
        assert!(verify_plan_invariants(&plan).is_ok());
    }

    #[test]
    fn fragmented_three_notes_requests_consolidation_instead_of_odd_partial_withdrawal() {
        let notes = vec![
            ShieldedNoteRef {
                leaf_index: 0,
                amount_units: 4_000_000_000,
            },
            ShieldedNoteRef {
                leaf_index: 1,
                amount_units: 4_000_000_000,
            },
            ShieldedNoteRef {
                leaf_index: 2,
                amount_units: 4_000_000_000,
            },
        ];
        let quote = compute_gross_up(
            10_000_000_000,
            WithdrawalFeeSchedule::privacy_cash_sol_default(),
        )
        .expect("quote");

        match plan_withdrawal(&notes, quote).expect("selection") {
            WithdrawalSelection::RequiresConsolidation {
                total_balance_units,
                max_two_input_units,
                needed_units,
                min_merge_rounds_needed,
            } => {
                assert_eq!(total_balance_units, 12_000_000_000);
                assert_eq!(max_two_input_units, 8_000_000_000);
                assert_eq!(needed_units, quote.total_shielded_debit_units);
                assert_eq!(min_merge_rounds_needed, 1);
            }
            WithdrawalSelection::Ready(_) => panic!("cannot cover 10.041 SOL with 2×4 SOL notes"),
        }
    }

    #[test]
    fn verify_plan_invariants_rejects_illegal_zero_ext_amount_and_duplicate_inputs() {
        let bad_zero = JoinSplitPlan {
            inputs: [SelectedInput::Dummy, SelectedInput::Dummy],
            outputs: [0, 0],
            ext_amount: 0,
            fee_units: 0,
            sum_inputs_units: 0,
            sum_outputs_units: 0,
        };
        assert_eq!(
            verify_plan_invariants(&bad_zero),
            Err(UtxoSelectError::IllegalZeroExtAmount)
        );

        let dup = ShieldedNoteRef {
            leaf_index: 7,
            amount_units: 1_000_000,
        };
        let bad_dup = JoinSplitPlan {
            inputs: [SelectedInput::Real(dup), SelectedInput::Real(dup)],
            outputs: [2_000_001, 0],
            ext_amount: 1,
            fee_units: 0,
            sum_inputs_units: 2_000_000,
            sum_outputs_units: 2_000_001,
        };
        assert_eq!(
            verify_plan_invariants(&bad_dup),
            Err(UtxoSelectError::DuplicateLeafIndex(7))
        );
    }

    proptest! {
        #[test]
        fn prop_deposit_plan_always_conserves_value_and_never_emits_zero_ext_amount(
            amounts in prop::collection::vec(1u64..=100_000_000_000u64, 0..=12),
            deposit in 1u64..=100_000_000_000u64,
        ) {
            let notes: Vec<ShieldedNoteRef> = amounts
                .into_iter()
                .enumerate()
                .map(|(i, a)| ShieldedNoteRef {
                    leaf_index: i as u64,
                    amount_units: a,
                })
                .collect();
            let plan = plan_deposit_with_consolidation(&notes, deposit, 0, u64::MAX)
                .expect("bounded deposit succeeds");
            prop_assert!(plan.ext_amount > 0);
            prop_assert_eq!(plan.ext_amount as u64, deposit);
            prop_assert_eq!(plan.sum_inputs_units + deposit, plan.sum_outputs_units);
            prop_assert!(verify_plan_invariants(&plan).is_ok());
        }

        #[test]
        fn prop_withdrawal_plan_preserves_exact_round_output_and_conservation(
            amounts in prop::collection::vec(1_000_000u64..=50_000_000_000u64, 1..=16),
            target_sol in 1u64..=20u64,
        ) {
            let notes: Vec<ShieldedNoteRef> = amounts
                .into_iter()
                .enumerate()
                .map(|(i, a)| ShieldedNoteRef {
                    leaf_index: (i as u64) * 2,
                    amount_units: a,
                })
                .collect();
            let target_lamports = target_sol * 1_000_000_000;
            let quote = compute_gross_up(
                target_lamports,
                WithdrawalFeeSchedule::privacy_cash_sol_default(),
            )
            .expect("valid quote");

            let total: u64 = notes.iter().map(|n| n.amount_units).sum();
            let res = plan_withdrawal(&notes, quote);
            if total < quote.total_shielded_debit_units {
                let is_insufficient = matches!(
                    res,
                    Err(UtxoSelectError::InsufficientShieldedBalance { .. })
                );
                prop_assert!(is_insufficient);
            } else {
                match res.expect("sufficient total balance") {
                    WithdrawalSelection::Ready(plan) => {
                        prop_assert_eq!(plan.ext_amount, -(target_lamports as i64));
                        prop_assert_eq!(plan.fee_units, quote.total_fee_units);
                        prop_assert_eq!(
                            plan.sum_inputs_units - quote.total_shielded_debit_units,
                            plan.sum_outputs_units
                        );
                        prop_assert!(verify_plan_invariants(&plan).is_ok());
                    }
                    WithdrawalSelection::RequiresConsolidation {
                        total_balance_units,
                        max_two_input_units,
                        needed_units,
                        min_merge_rounds_needed,
                    } => {
                        prop_assert_eq!(total_balance_units, total);
                        prop_assert!(max_two_input_units < needed_units);
                        prop_assert!(min_merge_rounds_needed >= 1);
                    }
                }
            }
        }
    }
}
