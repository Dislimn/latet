//! Solana wire transaction parser, inspector, and Ed25519 Ghost signer (Legacy, v0, SIMD-0385 v1).
//!
//! Designed specifically for Wallet Standard dApp signing (`solana:signTransaction`,
//! `solana:signAllTransactions`, `solana:signAndSendTransaction`):
//! - Parses Legacy, Versioned v0 (including transactions referencing on-chain ALTs WITHOUT
//!   needing to fetch ALTs first, because Solana always places required signers in static keys),
//!   and SIMD-0385 Transaction v1 (`0x81`).
//! - Enforces exact Solana wire size ceilings (`<= 1,232 B` for Legacy/v0; `<= 4,096 B` for v1).
//! - Produces a human-readable `TxInspectionSummary` for the mandatory Desktop Approval UI BEFORE
//!   any key touches the transaction.
//! - Signs strictly with the bound active Ghost Compartment keypair and cryptographically verifies
//!   the resulting Ed25519 signature before returning the signed wire bytes.

use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;
use zk_privacy_rails::{
    TxV1Config, MAX_LEGACY_OR_V0_TX_BYTES, MAX_V1_TX_BYTES, SIMD0385_TX_V1_VERSION_BYTE,
    V0_MESSAGE_VERSION_PREFIX,
};
use zk_wallet_core::{SolanaPubkey, SolanaSignature, TxWireVersion};

/// Standard Solana Compute Budget Program ID (`ComputeBudget111111111111111111111111111111`).
const COMPUTE_BUDGET_PROGRAM_ID_STR: &str = "ComputeBudget111111111111111111111111111111";

/// Maximum total accounts (static + ALT-loaded) permitted in a Solana Legacy/v0 transaction.
const MAX_SOLANA_V0_TOTAL_ACCOUNTS: usize = 256;

#[derive(Debug, Error)]
pub enum TxSignError {
    #[error("invalid Solana transaction wire bytes: {0}")]
    InvalidWire(String),

    #[error("bound Ghost pubkey {ghost} is not a required signer of this transaction")]
    GhostNotRequiredSigner { ghost: String },

    #[error("transaction lists duplicate account pubkey {0}")]
    DuplicateSigner(String),

    #[error("signing callback failed: {0}")]
    SignFailed(String),

    #[error("post-sign Ed25519 self-verification failed: {0}")]
    VerifyFailed(String),
}

/// Safe public summary presented in the Desktop Approval UI before signing a dApp transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInspectionSummary {
    pub version: TxWireVersion,
    pub wire_len: usize,
    pub fee_payer: String,
    pub required_signers: Vec<String>,
    pub ghost_signer_index: usize,
    pub instruction_count: usize,
    pub static_program_ids: Vec<String>,
    pub address_lookup_table_count: usize,
    pub recent_blockhash: String,
    /// Explicit or estimated upper-bound priority fee in lamports (from ComputeBudget or SIMD-0385 v1 header).
    pub estimated_max_priority_fee_lamports: Option<u64>,
    /// Explicit requested compute unit limit (if specified in ComputeBudget or SIMD-0385 v1 header).
    pub compute_unit_limit: Option<u32>,
}

/// Parsed layout of an unsigned or partially signed Solana transaction ready for slot signing.
#[derive(Debug, Clone)]
pub struct ParsedSignableTx {
    pub summary: TxInspectionSummary,
    /// Exact message/signable bytes signed by Ed25519.
    pub signable_bytes: Vec<u8>,
    /// Exact byte offset inside `tx_bytes` where the bound Ghost's 64-byte signature slot lives.
    pub ghost_sig_offset: usize,
}

/// Decoded top-level static instruction from a Solana Legacy/v0 wire transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStaticInstruction {
    pub program_id: SolanaPubkey,
    pub account_indices: Vec<u8>,
    pub data: Vec<u8>,
}

/// Complete instruction-level inspection of a Solana Legacy/v0 transaction for pre-sign safety checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyOrV0InstructionInspection {
    /// Raw 64-byte fee-payer signature slot (`signatures[0]`, the authoritative Solana tx ID).
    pub fee_payer_signature: [u8; 64],
    pub static_keys: Vec<SolanaPubkey>,
    pub instructions: Vec<ParsedStaticInstruction>,
}

/// Extracts `signatures[0]`, all static account keys, and all top-level instructions from a
/// validated Legacy or Versioned v0 Solana wire transaction (for strict pre-sign instruction audits).
pub fn inspect_legacy_or_v0_instructions(
    tx_bytes: &[u8],
) -> Result<LegacyOrV0InstructionInspection, TxSignError> {
    if tx_bytes.is_empty() || tx_bytes[0] == SIMD0385_TX_V1_VERSION_BYTE {
        return Err(TxSignError::InvalidWire(
            "expected Legacy or Versioned v0 transaction".to_string(),
        ));
    }
    if tx_bytes.len() > MAX_LEGACY_OR_V0_TX_BYTES {
        return Err(TxSignError::InvalidWire(format!(
            "Legacy/v0 tx size {} exceeds {} byte MTU",
            tx_bytes.len(),
            MAX_LEGACY_OR_V0_TX_BYTES
        )));
    }

    let mut cur = tx_bytes;
    let sig_count = decode_short_u16(&mut cur)?;
    if sig_count == 0 || sig_count > 12 || cur.len() < sig_count * 64 + 4 {
        return Err(TxSignError::InvalidWire(
            "invalid Legacy/v0 signature array".to_string(),
        ));
    }
    let fee_payer_signature: [u8; 64] = cur[..64].try_into().expect("64B");
    cur = &cur[sig_count * 64..];

    let is_v0 = if (cur[0] & 0x80) != 0 {
        if cur[0] != V0_MESSAGE_VERSION_PREFIX {
            return Err(TxSignError::InvalidWire(format!(
                "unsupported message version prefix 0x{:02x}",
                cur[0]
            )));
        }
        cur = &cur[1..];
        true
    } else {
        false
    };

    if cur.len() < 3 {
        return Err(TxSignError::InvalidWire(
            "truncated message header".to_string(),
        ));
    }
    let num_req_sigs = cur[0] as usize;
    let num_ro_signed = cur[1] as usize;
    let num_ro_unsigned = cur[2] as usize;
    cur = &cur[3..];
    if num_req_sigs != sig_count || num_ro_signed >= num_req_sigs {
        return Err(TxSignError::InvalidWire(
            "message header signature counts invalid".to_string(),
        ));
    }

    let num_static_keys = decode_short_u16(&mut cur)?;
    if num_static_keys < num_req_sigs + num_ro_unsigned || cur.len() < num_static_keys * 32 + 32 {
        return Err(TxSignError::InvalidWire(
            "truncated static account keys".to_string(),
        ));
    }
    let mut static_keys = Vec::with_capacity(num_static_keys);
    let mut seen_static = BTreeSet::new();
    for _ in 0..num_static_keys {
        let arr: [u8; 32] = cur[..32].try_into().expect("32B");
        let pk = SolanaPubkey::new(arr);
        if !seen_static.insert(pk) {
            return Err(TxSignError::DuplicateSigner(pk.to_base58()));
        }
        static_keys.push(pk);
        cur = &cur[32..];
    }
    // Skip recent blockhash (32B)
    cur = &cur[32..];

    let num_ixs = decode_short_u16(&mut cur)?;
    let mut instructions = Vec::with_capacity(num_ixs);
    for _ in 0..num_ixs {
        if cur.is_empty() {
            return Err(TxSignError::InvalidWire("truncated instruction".to_string()));
        }
        let prog_idx = cur[0] as usize;
        cur = &cur[1..];
        if prog_idx == 0 || prog_idx >= num_static_keys {
            return Err(TxSignError::InvalidWire(
                "instruction program index out of bounds".to_string(),
            ));
        }
        let acc_len = decode_short_u16(&mut cur)?;
        if cur.len() < acc_len {
            return Err(TxSignError::InvalidWire(
                "truncated instruction account indexes".to_string(),
            ));
        }
        let account_indices = cur[..acc_len].to_vec();
        cur = &cur[acc_len..];
        let data_len = decode_short_u16(&mut cur)?;
        if cur.len() < data_len {
            return Err(TxSignError::InvalidWire(
                "truncated instruction data".to_string(),
            ));
        }
        let data = cur[..data_len].to_vec();
        cur = &cur[data_len..];
        instructions.push(ParsedStaticInstruction {
            program_id: static_keys[prog_idx],
            account_indices,
            data,
        });
    }

    let mut total_alt_loaded = 0usize;
    if is_v0 {
        let alt_count = decode_short_u16(&mut cur)?;
        for _ in 0..alt_count {
            if cur.len() < 32 {
                return Err(TxSignError::InvalidWire("truncated v0 ALT pubkey".to_string()));
            }
            cur = &cur[32..];
            let w_len = decode_short_u16(&mut cur)?;
            if cur.len() < w_len {
                return Err(TxSignError::InvalidWire("truncated v0 ALT writable".to_string()));
            }
            cur = &cur[w_len..];
            let r_len = decode_short_u16(&mut cur)?;
            if cur.len() < r_len {
                return Err(TxSignError::InvalidWire("truncated v0 ALT readonly".to_string()));
            }
            cur = &cur[r_len..];
            let entry_loaded = w_len.saturating_add(r_len);
            if entry_loaded == 0 {
                return Err(TxSignError::InvalidWire(
                    "v0 ALT lookup entry must reference at least one account".to_string(),
                ));
            }
            total_alt_loaded = total_alt_loaded.saturating_add(entry_loaded);
        }
    }
    if !cur.is_empty() {
        return Err(TxSignError::InvalidWire("trailing unparsed bytes".to_string()));
    }
    let total_accounts = num_static_keys.saturating_add(total_alt_loaded);
    if total_accounts > MAX_SOLANA_V0_TOTAL_ACCOUNTS {
        return Err(TxSignError::InvalidWire(
            "total transaction accounts exceeds Solana limit".to_string(),
        ));
    }
    for ix in &instructions {
        for &acc_idx in &ix.account_indices {
            if (acc_idx as usize) >= total_accounts {
                return Err(TxSignError::InvalidWire(
                    "instruction account index out of bounds".to_string(),
                ));
            }
        }
    }

    Ok(LegacyOrV0InstructionInspection {
        fee_payer_signature,
        static_keys,
        instructions,
    })
}

/// Inspects a raw Solana wire transaction (Legacy, Versioned v0, or SIMD-0385 v1) and locates the
/// exact Ed25519 signature slot for `expected_ghost_signer`.
pub fn inspect_tx_for_ghost_signing(
    tx_bytes: &[u8],
    expected_ghost_signer: SolanaPubkey,
) -> Result<ParsedSignableTx, TxSignError> {
    if tx_bytes.is_empty() {
        return Err(TxSignError::InvalidWire("empty transaction".to_string()));
    }
    if tx_bytes[0] == SIMD0385_TX_V1_VERSION_BYTE {
        inspect_v1_tx(tx_bytes, expected_ghost_signer)
    } else {
        inspect_legacy_or_v0_tx(tx_bytes, expected_ghost_signer)
    }
}

/// Signs an incoming Solana wire transaction for `expected_ghost_signer` using `sign_fn`,
/// writing the 64-byte Ed25519 signature into the Ghost's exact slot and self-verifying it.
pub fn sign_solana_wire_tx<F>(
    tx_bytes: &[u8],
    expected_ghost_signer: SolanaPubkey,
    sign_fn: F,
) -> Result<(Vec<u8>, String, TxInspectionSummary), TxSignError>
where
    F: FnOnce(&[u8], TxWireVersion) -> Result<SolanaSignature, String>,
{
    let parsed = inspect_tx_for_ghost_signing(tx_bytes, expected_ghost_signer)?;
    let sig = sign_fn(&parsed.signable_bytes, parsed.summary.version)
        .map_err(TxSignError::SignFailed)?;
    let sig_bytes = sig.to_bytes();

    // Cryptographically self-verify the signature against `expected_ghost_signer` before returning.
    let vk = VerifyingKey::from_bytes(&expected_ghost_signer.to_bytes())
        .map_err(|e| TxSignError::VerifyFailed(e.to_string()))?;
    vk.verify(
        &parsed.signable_bytes,
        &Ed25519Signature::from_bytes(&sig_bytes),
    )
    .map_err(|e| TxSignError::VerifyFailed(e.to_string()))?;

    let mut signed = tx_bytes.to_vec();
    let end = parsed
        .ghost_sig_offset
        .checked_add(64)
        .ok_or_else(|| TxSignError::InvalidWire("signature offset overflow".to_string()))?;
    if end > signed.len() {
        return Err(TxSignError::InvalidWire(
            "signature slot out of bounds".to_string(),
        ));
    }
    signed[parsed.ghost_sig_offset..end].copy_from_slice(&sig_bytes);
    let sig_b58 = bs58::encode(sig_bytes).into_string();
    Ok((signed, sig_b58, parsed.summary))
}

fn inspect_legacy_or_v0_tx(
    tx_bytes: &[u8],
    expected_ghost: SolanaPubkey,
) -> Result<ParsedSignableTx, TxSignError> {
    if tx_bytes.len() > MAX_LEGACY_OR_V0_TX_BYTES {
        return Err(TxSignError::InvalidWire(format!(
            "Legacy/v0 tx size {} exceeds {} byte MTU",
            tx_bytes.len(),
            MAX_LEGACY_OR_V0_TX_BYTES
        )));
    }

    let mut cur = tx_bytes;
    let sig_count = decode_short_u16(&mut cur)?;
    let sig_array_offset = tx_bytes.len() - cur.len();
    if sig_count == 0 || sig_count > 12 || cur.len() < sig_count * 64 + 4 {
        return Err(TxSignError::InvalidWire(
            "invalid Legacy/v0 signature array".to_string(),
        ));
    }
    cur = &cur[sig_count * 64..];
    let message_bytes = cur;

    let (version, is_v0) = if (cur[0] & 0x80) != 0 {
        if cur[0] != V0_MESSAGE_VERSION_PREFIX {
            return Err(TxSignError::InvalidWire(format!(
                "unsupported message version prefix 0x{:02x}",
                cur[0]
            )));
        }
        cur = &cur[1..];
        (TxWireVersion::V0, true)
    } else {
        (TxWireVersion::Legacy, false)
    };

    if cur.len() < 3 {
        return Err(TxSignError::InvalidWire(
            "truncated message header".to_string(),
        ));
    }
    let num_req_sigs = cur[0] as usize;
    let num_ro_signed = cur[1] as usize;
    let num_ro_unsigned = cur[2] as usize;
    cur = &cur[3..];
    if num_req_sigs != sig_count || num_ro_signed >= num_req_sigs {
        return Err(TxSignError::InvalidWire(
            "message header signature counts invalid".to_string(),
        ));
    }

    let num_static_keys = decode_short_u16(&mut cur)?;
    if num_static_keys < num_req_sigs + num_ro_unsigned || cur.len() < num_static_keys * 32 + 32 {
        return Err(TxSignError::InvalidWire(
            "truncated static account keys".to_string(),
        ));
    }
    let mut static_keys = Vec::with_capacity(num_static_keys);
    let mut seen_static = BTreeSet::new();
    for _ in 0..num_static_keys {
        let arr: [u8; 32] = cur[..32].try_into().expect("32B");
        let pk = SolanaPubkey::new(arr);
        if !seen_static.insert(pk) {
            return Err(TxSignError::DuplicateSigner(pk.to_base58()));
        }
        static_keys.push(pk);
        cur = &cur[32..];
    }

    let recent_blockhash = bs58::encode(&cur[..32]).into_string();
    cur = &cur[32..];

    let num_ixs = decode_short_u16(&mut cur)?;
    let mut program_ids = Vec::new();
    let mut parsed_ix_acc_slices: Vec<&[u8]> = Vec::with_capacity(num_ixs);
    let mut cu_limit: Option<u32> = None;
    let mut cu_price_micro_lamports: Option<u64> = None;
    let mut non_cb_ix_count: usize = 0;

    for _ in 0..num_ixs {
        if cur.is_empty() {
            return Err(TxSignError::InvalidWire("truncated instruction".to_string()));
        }
        let prog_idx = cur[0] as usize;
        cur = &cur[1..];
        if prog_idx == 0 {
            return Err(TxSignError::InvalidWire(
                "fee payer (index 0) cannot be invoked as a program".to_string(),
            ));
        }
        if prog_idx >= num_static_keys {
            return Err(TxSignError::InvalidWire(
                "instruction program index out of bounds".to_string(),
            ));
        }
        let prog_b58 = static_keys[prog_idx].to_base58();
        if !program_ids.contains(&prog_b58) {
            program_ids.push(prog_b58.clone());
        }
        let acc_len = decode_short_u16(&mut cur)?;
        if cur.len() < acc_len {
            return Err(TxSignError::InvalidWire(
                "truncated instruction account indexes".to_string(),
            ));
        }
        parsed_ix_acc_slices.push(&cur[..acc_len]);
        cur = &cur[acc_len..];
        let data_len = decode_short_u16(&mut cur)?;
        if cur.len() < data_len {
            return Err(TxSignError::InvalidWire(
                "truncated instruction data".to_string(),
            ));
        }
        let ix_data = &cur[..data_len];
        if prog_b58 == COMPUTE_BUDGET_PROGRAM_ID_STR {
            parse_compute_budget_ix(ix_data, &mut cu_limit, &mut cu_price_micro_lamports)?;
        } else {
            non_cb_ix_count += 1;
        }
        cur = &cur[data_len..];
    }

    let mut alt_count = 0usize;
    let mut total_alt_loaded = 0usize;
    if is_v0 {
        alt_count = decode_short_u16(&mut cur)?;
        for _ in 0..alt_count {
            if cur.len() < 32 {
                return Err(TxSignError::InvalidWire(
                    "truncated v0 ALT pubkey".to_string(),
                ));
            }
            cur = &cur[32..];
            let w_len = decode_short_u16(&mut cur)?;
            if cur.len() < w_len {
                return Err(TxSignError::InvalidWire(
                    "truncated v0 ALT writable indices".to_string(),
                ));
            }
            cur = &cur[w_len..];
            let r_len = decode_short_u16(&mut cur)?;
            if cur.len() < r_len {
                return Err(TxSignError::InvalidWire(
                    "truncated v0 ALT readonly indices".to_string(),
                ));
            }
            cur = &cur[r_len..];
            let entry_loaded = w_len.saturating_add(r_len);
            if entry_loaded == 0 {
                return Err(TxSignError::InvalidWire(
                    "v0 ALT lookup entry must reference at least one account".to_string(),
                ));
            }
            total_alt_loaded = total_alt_loaded.saturating_add(entry_loaded);
        }
    }

    if !cur.is_empty() {
        return Err(TxSignError::InvalidWire(format!(
            "trailing {} unparsed bytes in Legacy/v0 tx",
            cur.len()
        )));
    }

    let total_accounts = num_static_keys.saturating_add(total_alt_loaded);
    if total_accounts > MAX_SOLANA_V0_TOTAL_ACCOUNTS {
        return Err(TxSignError::InvalidWire(format!(
            "total transaction accounts ({total_accounts}) exceeds Solana limit ({MAX_SOLANA_V0_TOTAL_ACCOUNTS})"
        )));
    }
    for acc_slice in parsed_ix_acc_slices {
        for &acc_idx in acc_slice {
            if (acc_idx as usize) >= total_accounts {
                return Err(TxSignError::InvalidWire(format!(
                    "instruction account index {acc_idx} out of bounds (total accounts: {total_accounts})"
                )));
            }
        }
    }

    let estimated_max_priority_fee_lamports = cu_price_micro_lamports.map(|price| {
        let effective_cu = cu_limit.unwrap_or_else(|| {
            (non_cb_ix_count.max(1) as u32)
                .saturating_mul(200_000)
                .min(1_400_000)
        });
        (((effective_cu as u128) * (price as u128)).div_ceil(1_000_000)).min(u64::MAX as u128) as u64
    });

    let (required_signers, ghost_signer_index) =
        find_unique_ghost_signer(&static_keys[..num_req_sigs], expected_ghost)?;

    Ok(ParsedSignableTx {
        summary: TxInspectionSummary {
            version,
            wire_len: tx_bytes.len(),
            fee_payer: static_keys[0].to_base58(),
            required_signers,
            ghost_signer_index,
            instruction_count: num_ixs,
            static_program_ids: program_ids,
            address_lookup_table_count: alt_count,
            recent_blockhash,
            estimated_max_priority_fee_lamports,
            compute_unit_limit: cu_limit,
        },
        signable_bytes: message_bytes.to_vec(),
        ghost_sig_offset: sig_array_offset + ghost_signer_index * 64,
    })
}

fn parse_compute_budget_ix(
    data: &[u8],
    cu_limit: &mut Option<u32>,
    cu_price_micro_lamports: &mut Option<u64>,
) -> Result<(), TxSignError> {
    let Some(&tag) = data.first() else {
        return Err(TxSignError::InvalidWire(
            "empty ComputeBudget instruction data".to_string(),
        ));
    };
    match tag {
        2 => {
            if data.len() != 5 {
                return Err(TxSignError::InvalidWire(
                    "invalid ComputeBudget::SetComputeUnitLimit length".to_string(),
                ));
            }
            if cu_limit.is_some() {
                return Err(TxSignError::InvalidWire(
                    "duplicate ComputeBudget::SetComputeUnitLimit instruction".to_string(),
                ));
            }
            *cu_limit = Some(u32::from_le_bytes(data[1..5].try_into().expect("4B")));
        }
        3 => {
            if data.len() != 9 {
                return Err(TxSignError::InvalidWire(
                    "invalid ComputeBudget::SetComputeUnitPrice length".to_string(),
                ));
            }
            if cu_price_micro_lamports.is_some() {
                return Err(TxSignError::InvalidWire(
                    "duplicate ComputeBudget::SetComputeUnitPrice instruction".to_string(),
                ));
            }
            *cu_price_micro_lamports = Some(u64::from_le_bytes(data[1..9].try_into().expect("8B")));
        }
        _ => {}
    }
    Ok(())
}

fn inspect_v1_tx(
    tx_bytes: &[u8],
    expected_ghost: SolanaPubkey,
) -> Result<ParsedSignableTx, TxSignError> {
    if tx_bytes.len() > MAX_V1_TX_BYTES {
        return Err(TxSignError::InvalidWire(format!(
            "SIMD-0385 v1 tx size {} exceeds {} byte limit",
            tx_bytes.len(),
            MAX_V1_TX_BYTES
        )));
    }
    if tx_bytes.len() < 42 {
        return Err(TxSignError::InvalidWire("v1 tx truncated".to_string()));
    }
    let num_req_sigs = tx_bytes[1] as usize;
    let num_ro_signed = tx_bytes[2] as usize;
    let num_ro_unsigned = tx_bytes[3] as usize;
    if num_req_sigs == 0 || num_req_sigs > 12 || num_ro_signed >= num_req_sigs {
        return Err(TxSignError::InvalidWire(
            "invalid v1 header signer counts".to_string(),
        ));
    }
    let config_mask = u32::from_le_bytes(tx_bytes[4..8].try_into().expect("4B"));
    let recent_blockhash = bs58::encode(&tx_bytes[8..40]).into_string();
    let num_ixs = tx_bytes[40] as usize;
    let num_addrs = tx_bytes[41] as usize;
    if num_ixs > 64 || num_addrs > 64 || num_addrs < num_req_sigs + num_ro_unsigned {
        return Err(TxSignError::InvalidWire(
            "v1 violates SIMD-0385 account/instruction count bounds".to_string(),
        ));
    }

    let mut cur = 42usize;
    if cur + num_addrs * 32 > tx_bytes.len() {
        return Err(TxSignError::InvalidWire("v1 addresses truncated".to_string()));
    }
    let mut addresses = Vec::with_capacity(num_addrs);
    let mut seen_addrs = BTreeSet::new();
    for _ in 0..num_addrs {
        let arr: [u8; 32] = tx_bytes[cur..cur + 32].try_into().expect("32B");
        let pk = SolanaPubkey::new(arr);
        if !seen_addrs.insert(pk) {
            return Err(TxSignError::DuplicateSigner(pk.to_base58()));
        }
        addresses.push(pk);
        cur += 32;
    }

    let num_cfg = config_mask.count_ones() as usize;
    if cur + num_cfg * 4 > tx_bytes.len() {
        return Err(TxSignError::InvalidWire(
            "v1 ConfigValues truncated".to_string(),
        ));
    }
    let mut raw_cfg_values = Vec::with_capacity(num_cfg);
    for _ in 0..num_cfg {
        raw_cfg_values.push(tx_bytes[cur..cur + 4].try_into().expect("4B"));
        cur += 4;
    }
    let v1_cfg = TxV1Config::decode(config_mask, &raw_cfg_values)
        .map_err(|e| TxSignError::InvalidWire(e.to_string()))?;

    if cur + num_ixs * 4 > tx_bytes.len() {
        return Err(TxSignError::InvalidWire(
            "v1 InstructionHeaders truncated".to_string(),
        ));
    }
    let mut ix_headers = Vec::with_capacity(num_ixs);
    let mut program_ids = Vec::new();
    for _ in 0..num_ixs {
        let prog_idx = tx_bytes[cur] as usize;
        let n_accs = tx_bytes[cur + 1] as usize;
        let n_data = u16::from_le_bytes(tx_bytes[cur + 2..cur + 4].try_into().expect("2B")) as usize;
        if prog_idx == 0 {
            return Err(TxSignError::InvalidWire(
                "v1 fee payer (index 0) cannot be invoked as a program".to_string(),
            ));
        }
        if prog_idx >= num_addrs {
            return Err(TxSignError::InvalidWire(
                "v1 instruction program index out of bounds".to_string(),
            ));
        }
        let prog_b58 = addresses[prog_idx].to_base58();
        if !program_ids.contains(&prog_b58) {
            program_ids.push(prog_b58);
        }
        ix_headers.push((n_accs, n_data));
        cur += 4;
    }

    for (n_accs, n_data) in ix_headers {
        if cur + n_accs + n_data > tx_bytes.len() {
            return Err(TxSignError::InvalidWire(
                "v1 InstructionPayloads truncated".to_string(),
            ));
        }
        for &acc_idx in &tx_bytes[cur..cur + n_accs] {
            if (acc_idx as usize) >= num_addrs {
                return Err(TxSignError::InvalidWire(
                    "v1 account index out of bounds".to_string(),
                ));
            }
        }
        cur += n_accs + n_data;
    }

    let signable_end = cur;
    if signable_end + num_req_sigs * 64 != tx_bytes.len() {
        return Err(TxSignError::InvalidWire(
            "v1 signature tail length mismatch".to_string(),
        ));
    }

    let (required_signers, ghost_signer_index) =
        find_unique_ghost_signer(&addresses[..num_req_sigs], expected_ghost)?;

    Ok(ParsedSignableTx {
        summary: TxInspectionSummary {
            version: TxWireVersion::V1Simd0385,
            wire_len: tx_bytes.len(),
            fee_payer: addresses[0].to_base58(),
            required_signers,
            ghost_signer_index,
            instruction_count: num_ixs,
            static_program_ids: program_ids,
            address_lookup_table_count: 0,
            recent_blockhash,
            estimated_max_priority_fee_lamports: v1_cfg.priority_fee_lamports,
            compute_unit_limit: v1_cfg.compute_unit_limit,
        },
        signable_bytes: tx_bytes[..signable_end].to_vec(),
        ghost_sig_offset: signable_end + ghost_signer_index * 64,
    })
}

fn find_unique_ghost_signer(
    signers: &[SolanaPubkey],
    expected_ghost: SolanaPubkey,
) -> Result<(Vec<String>, usize), TxSignError> {
    let mut seen = BTreeSet::new();
    let mut found_idx = None;
    let mut out = Vec::with_capacity(signers.len());
    for (idx, pk) in signers.iter().enumerate() {
        if !seen.insert(*pk) {
            return Err(TxSignError::DuplicateSigner(pk.to_base58()));
        }
        if *pk == expected_ghost {
            found_idx = Some(idx);
        }
        out.push(pk.to_base58());
    }
    let ghost_idx = found_idx.ok_or_else(|| TxSignError::GhostNotRequiredSigner {
        ghost: expected_ghost.to_base58(),
    })?;
    Ok((out, ghost_idx))
}

fn decode_short_u16(input: &mut &[u8]) -> Result<usize, TxSignError> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for i in 0..3 {
        let Some(&b) = input.first() else {
            return Err(TxSignError::InvalidWire("truncated short_u16".to_string()));
        };
        *input = &input[1..];
        let low = (b & 0x7f) as usize;
        if i == 2 && (b & 0xfc) != 0 {
            return Err(TxSignError::InvalidWire(
                "short_u16 overflows u16".to_string(),
            ));
        }
        val |= low << shift;
        if (b & 0x80) == 0 {
            if i > 0 && low == 0 {
                return Err(TxSignError::InvalidWire(
                    "non-canonical short_u16 encoding".to_string(),
                ));
            }
            return Ok(val);
        }
        shift += 7;
    }
    Err(TxSignError::InvalidWire(
        "unterminated short_u16".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use zk_privacy_rails::{
        build_system_transfer_ix, compile_and_sign_legacy_tx, compile_and_sign_v0_tx,
        compile_and_sign_v1_tx, parse_and_verify_signed_tx, TxV1Config,
    };

    #[test]
    fn signs_legacy_v0_and_v1_transactions_and_rejects_unrelated_signer() {
        let ghost = SigningKey::from_bytes(&[11u8; 32]);
        let ghost_pk = SolanaPubkey::new(ghost.verifying_key().to_bytes());
        let other = SigningKey::from_bytes(&[22u8; 32]);
        let other_pk = SolanaPubkey::new(other.verifying_key().to_bytes());
        let dest = SolanaPubkey::new([33u8; 32]);
        let bh = [0xABu8; 32];
        let ix = build_system_transfer_ix(&ghost_pk, &dest, 1_000_000);

        // Construct unsigned templates (zeroed signature slots) for Legacy, v0, and v1.
        let (mut legacy_tx, _) =
            compile_and_sign_legacy_tx(&ghost, &bh, std::slice::from_ref(&ix)).expect("legacy");
        legacy_tx[1..65].fill(0);

        let (mut v0_tx, _) =
            compile_and_sign_v0_tx(&ghost, &bh, std::slice::from_ref(&ix), &[]).expect("v0");
        v0_tx[1..65].fill(0);

        let (mut v1_tx, _) = compile_and_sign_v1_tx(
            &ghost,
            &bh,
            std::slice::from_ref(&ix),
            TxV1Config::privacy_cash_default(),
        )
        .expect("v1");
        let v1_len = v1_tx.len();
        v1_tx[v1_len - 64..].fill(0);

        for (label, raw) in [("legacy", legacy_tx), ("v0", v0_tx), ("v1", v1_tx)] {
            // Unrelated Ghost key MUST be rejected before signing!
            assert!(
                matches!(
                    inspect_tx_for_ghost_signing(&raw, other_pk),
                    Err(TxSignError::GhostNotRequiredSigner { .. })
                ),
                "{label}: wrong ghost must fail"
            );

            let (signed, _sig_b58, summary) =
                sign_solana_wire_tx(&raw, ghost_pk, |msg, _ver| {
                    Ok(SolanaSignature::new(ghost.sign(msg).to_bytes()))
                })
                .expect("sign ok");
            assert_eq!(summary.fee_payer, ghost_pk.to_base58());
            assert_eq!(summary.ghost_signer_index, 0);
            assert_eq!(summary.instruction_count, 1);

            let verified = parse_and_verify_signed_tx(&signed, &[]).expect("full wire verify");
            assert_eq!(verified.signers, vec![ghost_pk]);
        }
    }

    #[test]
    fn tx_inspector_rejects_oob_accounts_prog0_dupes_bad_v1_config_and_decodes_priority_fees() {
        use zk_privacy_rails::{build_compute_unit_limit_ix, build_compute_unit_price_ix};

        let ghost = SigningKey::from_bytes(&[15u8; 32]);
        let ghost_pk = SolanaPubkey::new(ghost.verifying_key().to_bytes());
        let dest = SolanaPubkey::new([44u8; 32]);
        let bh = [0xCDu8; 32];

        // 1. Legacy ComputeBudget priority fee calculation: 300_000 CU * 50_000 micro-lamports/CU = 15_000 lamports!
        let ixs = vec![
            build_compute_unit_limit_ix(300_000),
            build_compute_unit_price_ix(50_000),
            build_system_transfer_ix(&ghost_pk, &dest, 1_000),
        ];
        let (legacy_with_fee, _) =
            compile_and_sign_legacy_tx(&ghost, &bh, &ixs).expect("legacy with fee");
        let parsed = inspect_tx_for_ghost_signing(&legacy_with_fee, ghost_pk).expect("inspect ok");
        assert_eq!(parsed.summary.compute_unit_limit, Some(300_000));
        assert_eq!(parsed.summary.estimated_max_priority_fee_lamports, Some(15_000));

        // 2. SIMD-0385 v1 native priority fee header extraction
        let mut v1_cfg = TxV1Config::privacy_cash_default();
        v1_cfg.priority_fee_lamports = Some(25_000);
        let (v1_with_fee, _) = compile_and_sign_v1_tx(
            &ghost,
            &bh,
            std::slice::from_ref(&ixs[2]),
            v1_cfg,
        )
        .expect("v1 with fee");
        let parsed_v1 = inspect_tx_for_ghost_signing(&v1_with_fee, ghost_pk).expect("v1 ok");
        assert_eq!(parsed_v1.summary.estimated_max_priority_fee_lamports, Some(25_000));
        assert_eq!(parsed_v1.summary.compute_unit_limit, Some(400_000));

        // 3. Reject malformed SIMD-0385 v1 with invalid config mask bit (bit 31 set + 4B extra value)
        let mut bad_v1 = v1_with_fee.clone();
        bad_v1[7] |= 0x80; // unsupported high bit in config_mask
        assert!(inspect_tx_for_ghost_signing(&bad_v1, ghost_pk).is_err());

        // 4. Reject Legacy tx with OOB instruction account index (e.g. index 99 >= num_static_keys)
        let (mut bad_oob, _) =
            compile_and_sign_legacy_tx(&ghost, &bh, std::slice::from_ref(&ixs[2])).expect("base");
        // Layout: 1B sig_count + 64B sig + 3B header + 1B key_count(3) + 96B keys + 32B bh + 1B ix_count(1) + 1B prog_idx + 1B acc_len(2) + [acc0, acc1]
        let acc0_offset = 1 + 64 + 3 + 1 + 96 + 32 + 1 + 1 + 1;
        bad_oob[acc0_offset] = 99;
        assert!(inspect_tx_for_ghost_signing(&bad_oob, ghost_pk).is_err());

        // 5. Reject Legacy tx invoking fee payer (prog_idx == 0)
        let (mut bad_prog0, _) =
            compile_and_sign_legacy_tx(&ghost, &bh, std::slice::from_ref(&ixs[2])).expect("base");
        let prog_idx_offset = 1 + 64 + 3 + 1 + 96 + 32 + 1;
        bad_prog0[prog_idx_offset] = 0;
        assert!(inspect_tx_for_ghost_signing(&bad_prog0, ghost_pk).is_err());

        // 6. Reject Legacy tx containing duplicate static address keys
        let (mut bad_dup, _) =
            compile_and_sign_legacy_tx(&ghost, &bh, std::slice::from_ref(&ixs[2])).expect("base");
        let key0_offset = 1 + 64 + 3 + 1;
        let key1_offset = key0_offset + 32;
        let key0: [u8; 32] = bad_dup[key0_offset..key0_offset + 32].try_into().expect("32B");
        bad_dup[key1_offset..key1_offset + 32].copy_from_slice(&key0);
        assert!(matches!(
            inspect_tx_for_ghost_signing(&bad_dup, ghost_pk),
            Err(TxSignError::DuplicateSigner(_))
        ));
    }
}
