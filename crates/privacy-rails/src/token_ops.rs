//! Primary-source verified Solana System, SPL Token (`Tokenkeg...`), and Token-2022 (`TokenzQd...`)
//! binary account parsers, TLV extension decoders, and instruction builders for Stealth Receive and
//! Clean Sweep & Burn.
//!
//! Verified directly against:
//! - `solana-program/token-2022/interface/src/instruction.rs` (`Burn = 8`, `CloseAccount = 9`,
//!   `BurnChecked = 15`, `TransferFeeExtension = 26`, `ConfidentialTransferExtension = 27`,
//!   `ConfidentialTransferFeeExtension = 37`)
//! - `solana-program/token-2022/interface/src/extension/mod.rs` (`AccountType::Account = 2`,
//!   `ExtensionType::TransferFeeAmount = 2`, `ConfidentialTransferAccount = 5`,
//!   `ConfidentialTransferFeeAmount = 17`, `PausableAccount = 27`)
//! - `solana-program/token-2022/interface/src/extension/transfer_fee/instruction.rs`
//!   (`HarvestWithheldTokensToMint = 4`, data `[26, 4]`, accounts `[mint(w), source_0(w), ...]`)
//! - `solana-program/token-2022/interface/src/extension/confidential_transfer/instruction.rs`
//!   (`EmptyAccount = 4`, `ApplyPendingBalance = 8`)
//! - `solana-program/token-2022/interface/src/extension/confidential_transfer_fee/instruction.rs`
//!   (`HarvestWithheldTokensToMint = 3`, data `[37, 3]`, accounts `[mint(w), source_0(w), ...]`)
//! - `solana-program/token-2022/program/src/processor.rs` (`process_burn`, `process_close_account`)

use crate::assets::{
    resolve_asset_by_mint, SPL_ASSOCIATED_TOKEN_PROGRAM_ID_STR, SPL_TOKEN_PROGRAM_ID_STR,
    SYSTEM_PROGRAM_ID_STR,
};
use crate::protocol::{find_program_address, SolanaAccountMeta, SolanaInstruction};
use crate::RailError;
use serde::{Deserialize, Serialize};
use zk_wallet_core::clean_sweep_plan::{
    AccountSweepInput, TokenAccountCategory, TokenProgramKind,
};
use zk_wallet_core::{NetworkKind, SolanaPubkey};

/// SPL Token-2022 Program ID (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub const TOKEN_2022_PROGRAM_ID_STR: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

/// Native Wrapped SOL (WSOL) mint address (`So11111111111111111111111111111111111111112`).
pub const WRAPPED_SOL_MINT_STR: &str = "So11111111111111111111111111111111111111112";

/// Solana Instructions Sysvar address (`Sysvar1nstructions1111111111111111111111111`).
pub const SYSVAR_INSTRUCTIONS_ID_STR: &str = "Sysvar1nstructions1111111111111111111111111";

/// Base byte length of an SPL Token / Token-2022 Account (`state::Account::LEN`).
pub const SPL_TOKEN_ACCOUNT_BASE_LEN: usize = 165;

/// Multisig length (`state::Multisig::LEN`), which Token-2022 reserves to disambiguate accounts.
pub const SPL_MULTISIG_LEN: usize = 355;

/// Token-2022 `AccountType::Account` byte at offset 165.
pub const TOKEN_2022_ACCOUNT_TYPE_ACCOUNT: u8 = 2;

/// Verified Token-2022 `ExtensionType` TLV `u16` discriminants (`extension/mod.rs:1074-1142`).
pub const EXT_TYPE_UNINITIALIZED: u16 = 0;
pub const EXT_TYPE_TRANSFER_FEE_AMOUNT: u16 = 2;
pub const EXT_TYPE_CONFIDENTIAL_TRANSFER_ACCOUNT: u16 = 5;
pub const EXT_TYPE_IMMUTABLE_OWNER: u16 = 7;
pub const EXT_TYPE_CONFIDENTIAL_TRANSFER_FEE_AMOUNT: u16 = 17;
pub const EXT_TYPE_PAUSABLE_ACCOUNT: u16 = 27;

/// Verified SPL Token / Token-2022 instruction discriminants (`instruction.rs:832-1135`).
pub const TOKEN_IX_BURN: u8 = 8;
pub const TOKEN_IX_CLOSE_ACCOUNT: u8 = 9;
pub const TOKEN_IX_BURN_CHECKED: u8 = 15;
pub const TOKEN_IX_TRANSFER_FEE_EXTENSION: u8 = 26;
pub const TOKEN_IX_CONFIDENTIAL_TRANSFER_EXTENSION: u8 = 27;
pub const TOKEN_IX_CONFIDENTIAL_TRANSFER_FEE_EXTENSION: u8 = 37;

/// Verified inner extension discriminants.
pub const TRANSFER_FEE_IX_HARVEST_WITHHELD_TO_MINT: u8 = 4;
pub const CONFIDENTIAL_TRANSFER_IX_EMPTY_ACCOUNT: u8 = 4;
pub const CONFIDENTIAL_TRANSFER_IX_APPLY_PENDING_BALANCE: u8 = 8;
pub const CONFIDENTIAL_TRANSFER_FEE_IX_HARVEST_WITHHELD_TO_MINT: u8 = 3;

/// Verified Solana System Program `Transfer` instruction discriminant (`2u32` LE).
pub const SYSTEM_IX_TRANSFER: u32 = 2;

/// Byte length of `ConfidentialTransferAccount` extension value (`confidential_transfer/mod.rs:101`).
pub const CONFIDENTIAL_TRANSFER_ACCOUNT_LEN: usize = 295;

/// Byte length of `ConfidentialTransferFeeAmount` extension value (`confidential_transfer_fee/mod.rs:53`).
pub const CONFIDENTIAL_TRANSFER_FEE_AMOUNT_LEN: usize = 64;

/// Token account lifecycle state (`state::AccountState` at byte offset 108).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplTokenAccountState {
    Uninitialized,
    Initialized,
    Frozen,
}

/// Mint-level extension flags relevant to Token-2022 Clean Sweep eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Token2022MintSweepFlags {
    /// True if mint is currently paused (`PausableConfig.paused`), requires `PermissionedBurn`,
    /// or uses `ConfidentialMintBurn` (blocking standard `Burn` per `processor.rs:1199,1249,1254`).
    pub burn_blocked_by_mint_extension: bool,
    /// Value of `ConfidentialTransferFeeConfig.harvest_to_mint_enabled` (defaults to `true` when
    /// no `ConfidentialTransferFeeConfig` extension exists).
    pub confidential_harvest_to_mint_enabled: bool,
}

impl Token2022MintSweepFlags {
    pub const fn permissive_default() -> Self {
        Self {
            burn_blocked_by_mint_extension: false,
            confidential_harvest_to_mint_enabled: true,
        }
    }
}

/// Optional pre-verified confidential-balance cleanup payload supplied by a caller when closing
/// a Token-2022 account that carries a non-zero `ConfidentialTransferAccount` balance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfidentialCleanupContext {
    /// New AES decryptable balance passed to `ApplyPendingBalance` (36 bytes).
    pub new_decryptable_available_balance: [u8; 36],
    /// Optional pre-verified `Withdraw` instructions (e.g., `zk_elgamal_proof` + `ConfidentialTransfer::Withdraw`)
    /// executed between `ApplyPendingBalance` and `EmptyAccount` if confidential balance > 0.
    pub withdraw_instructions: Vec<SolanaInstruction>,
    /// Context state account (when `empty_proof_instruction_offset == 0`) or `Sysvar1nstructions...`
    /// (when accompanied by an inline `VerifyZeroCiphertext` instruction).
    pub empty_proof_account: SolanaPubkey,
    /// Relative instruction offset for `VerifyZeroCiphertext` (`0` for pre-verified context state).
    pub empty_proof_instruction_offset: i8,
    /// Optional inline `VerifyZeroCiphertext` instruction appended immediately after `EmptyAccount`.
    pub inline_verify_zero_ciphertext_ix: Option<SolanaInstruction>,
}

/// Fully parsed SPL Token or Token-2022 account including Token-2022 TLV extensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedTokenAccount {
    pub address: SolanaPubkey,
    pub program_id: SolanaPubkey,
    pub program_kind: TokenProgramKind,
    pub lamports: u64,
    pub mint: SolanaPubkey,
    pub owner: SolanaPubkey,
    pub amount: u64,
    pub delegate: Option<SolanaPubkey>,
    pub state: SplTokenAccountState,
    pub is_native: Option<u64>,
    pub delegated_amount: u64,
    pub close_authority: Option<SolanaPubkey>,
    pub withheld_transfer_fee: u64,
    pub confidential_pending_nonzero: bool,
    pub confidential_available_nonzero: bool,
    pub confidential_pending_credit_counter: u64,
    pub confidential_withheld_fee_nonzero: bool,
    pub has_pausable_account_extension: bool,
}

impl ParsedTokenAccount {
    /// Converts this parsed on-chain account into the pure `AccountSweepInput` consumed by
    /// `zk_wallet_core::clean_sweep_plan::plan_clean_sweep`.
    pub fn to_sweep_input(
        &self,
        account_index: u32,
        network: NetworkKind,
        mint_flags: Token2022MintSweepFlags,
        confidential_proof_ready: bool,
    ) -> AccountSweepInput {
        let category = if self.is_native.is_some()
            || self.mint.to_base58() == WRAPPED_SOL_MINT_STR
        {
            TokenAccountCategory::WrappedSolNative
        } else if self.program_kind == TokenProgramKind::SplToken {
            match resolve_asset_by_mint(&self.mint, network) {
                Ok(spec) if !spec.is_native_sol && spec.deposits_enabled => {
                    TokenAccountCategory::SupportedPrivacyCashSpl
                }
                _ => TokenAccountCategory::SpamOrDustToken,
            }
        } else {
            TokenAccountCategory::SpamOrDustToken
        };

        let has_external_close_authority = self
            .close_authority
            .is_some_and(|close_auth| close_auth != self.owner);

        AccountSweepInput {
            account_index,
            program: self.program_kind,
            category,
            token_balance: self.amount,
            rent_lamports: self.lamports,
            is_frozen: self.state == SplTokenAccountState::Frozen,
            has_external_close_authority,
            burn_blocked_by_mint_extension: mint_flags.burn_blocked_by_mint_extension,
            withheld_transfer_fee: self.withheld_transfer_fee,
            confidential_pending_nonzero: self.confidential_pending_nonzero,
            confidential_available_nonzero: self.confidential_available_nonzero,
            confidential_withheld_fee_nonzero: self.confidential_withheld_fee_nonzero,
            confidential_harvest_to_mint_enabled: mint_flags.confidential_harvest_to_mint_enabled,
            confidential_proof_ready,
        }
    }
}

/// Returns the static SPL Token-2022 Program ID pubkey.
pub fn token_2022_program_pubkey() -> SolanaPubkey {
    SolanaPubkey::from_base58(TOKEN_2022_PROGRAM_ID_STR).expect("static Token-2022 program ID")
}

/// Returns the static legacy SPL Token Program ID pubkey.
pub fn spl_token_program_pubkey() -> SolanaPubkey {
    SolanaPubkey::from_base58(SPL_TOKEN_PROGRAM_ID_STR).expect("static SPL Token program ID")
}

/// Returns the static System Program ID pubkey.
pub fn system_program_pubkey() -> SolanaPubkey {
    SolanaPubkey::from_base58(SYSTEM_PROGRAM_ID_STR).expect("static System program ID")
}

/// Returns the static Solana Instructions Sysvar pubkey.
pub fn sysvar_instructions_pubkey() -> SolanaPubkey {
    SolanaPubkey::from_base58(SYSVAR_INSTRUCTIONS_ID_STR).expect("static Sysvar instructions ID")
}

/// Derives an Associated Token Account PDA for EITHER legacy SPL Token (`Tokenkeg...`) OR
/// Token-2022 (`TokenzQd...`).
pub fn derive_associated_token_address_for_program(
    owner: &SolanaPubkey,
    mint: &SolanaPubkey,
    token_program: &SolanaPubkey,
) -> Result<SolanaPubkey, RailError> {
    let ata_prog = SolanaPubkey::from_base58(SPL_ASSOCIATED_TOKEN_PROGRAM_ID_STR)
        .expect("static SPL ATA Program ID");
    let owner_bytes = owner.to_bytes();
    let token_bytes = token_program.to_bytes();
    let mint_bytes = mint.to_bytes();
    let (ata, _) = find_program_address(&[&owner_bytes, &token_bytes, &mint_bytes], &ata_prog)?;
    Ok(ata)
}

/// Parses raw on-chain SPL Token or Token-2022 account bytes (including TLV extensions).
pub fn parse_token_account_data(
    address: SolanaPubkey,
    program_id: SolanaPubkey,
    lamports: u64,
    data: &[u8],
) -> Result<ParsedTokenAccount, RailError> {
    let program_b58 = program_id.to_base58();
    let program_kind = if program_b58 == SPL_TOKEN_PROGRAM_ID_STR {
        TokenProgramKind::SplToken
    } else if program_b58 == TOKEN_2022_PROGRAM_ID_STR {
        TokenProgramKind::Token2022
    } else {
        return Err(RailError::Protocol(format!(
            "unsupported token program owner {program_b58} for account {address}"
        )));
    };

    if data.len() < SPL_TOKEN_ACCOUNT_BASE_LEN || data.len() == SPL_MULTISIG_LEN {
        return Err(RailError::Protocol(format!(
            "invalid token account data length {} for {}",
            data.len(),
            address
        )));
    }

    let mint = SolanaPubkey::new(data[0..32].try_into().expect("32B"));
    let owner = SolanaPubkey::new(data[32..64].try_into().expect("32B"));
    let amount = u64::from_le_bytes(data[64..72].try_into().expect("8B"));
    let delegate = parse_coption_pubkey(&data[72..108])?;
    let state = match data[108] {
        0 => SplTokenAccountState::Uninitialized,
        1 => SplTokenAccountState::Initialized,
        2 => SplTokenAccountState::Frozen,
        other => {
            return Err(RailError::Protocol(format!(
                "invalid SPL token account state tag {other} on {address}"
            )));
        }
    };
    let is_native = parse_coption_u64(&data[109..121])?;
    let delegated_amount = u64::from_le_bytes(data[121..129].try_into().expect("8B"));
    let close_authority = parse_coption_pubkey(&data[129..165])?;

    let mut withheld_transfer_fee = 0u64;
    let mut confidential_pending_nonzero = false;
    let mut confidential_available_nonzero = false;
    let mut confidential_pending_credit_counter = 0u64;
    let mut confidential_withheld_fee_nonzero = false;
    let mut has_pausable_account_extension = false;

    if program_kind == TokenProgramKind::Token2022 && data.len() > SPL_TOKEN_ACCOUNT_BASE_LEN {
        let acct_type = data[SPL_TOKEN_ACCOUNT_BASE_LEN];
        if acct_type != TOKEN_2022_ACCOUNT_TYPE_ACCOUNT {
            return Err(RailError::Protocol(format!(
                "unexpected Token-2022 AccountType byte {acct_type} on {address} (expected 2 = Account)"
            )));
        }
        let tlv = &data[SPL_TOKEN_ACCOUNT_BASE_LEN + 1..];
        let mut cur = 0usize;
        while cur + 4 <= tlv.len() {
            let ext_type = u16::from_le_bytes(tlv[cur..cur + 2].try_into().expect("2B"));
            if ext_type == EXT_TYPE_UNINITIALIZED {
                break;
            }
            let ext_len = u16::from_le_bytes(tlv[cur + 2..cur + 4].try_into().expect("2B")) as usize;
            let val_start = cur + 4;
            let val_end = val_start + ext_len;
            if val_end > tlv.len() {
                return Err(RailError::Protocol(format!(
                    "truncated Token-2022 TLV extension type={ext_type} len={ext_len} on {address}"
                )));
            }
            let val = &tlv[val_start..val_end];
            match ext_type {
                EXT_TYPE_TRANSFER_FEE_AMOUNT => {
                    if val.len() < 8 {
                        return Err(RailError::Protocol(
                            "TransferFeeAmount TLV shorter than 8 bytes".to_string(),
                        ));
                    }
                    withheld_transfer_fee = u64::from_le_bytes(val[0..8].try_into().expect("8B"));
                }
                EXT_TYPE_CONFIDENTIAL_TRANSFER_ACCOUNT => {
                    if val.len() < CONFIDENTIAL_TRANSFER_ACCOUNT_LEN {
                        return Err(RailError::Protocol(format!(
                            "ConfidentialTransferAccount TLV too short: {} < {}",
                            val.len(),
                            CONFIDENTIAL_TRANSFER_ACCOUNT_LEN
                        )));
                    }
                    // Verified layout (`confidential_transfer/mod.rs:101-157`):
                    // [0] approved (1)
                    // [1..33] elgamal_pubkey (32)
                    // [33..97] pending_balance_lo (64)
                    // [97..161] pending_balance_hi (64)
                    // [161..225] available_balance (64)
                    // [225..261] decryptable_available_balance (36)
                    // [261] allow_confidential_credits (1)
                    // [262] allow_non_confidential_credits (1)
                    // [263..271] pending_balance_credit_counter (8)
                    let pending_lo = &val[33..97];
                    let pending_hi = &val[97..161];
                    let available = &val[161..225];
                    confidential_pending_nonzero =
                        pending_lo.iter().any(|&b| b != 0) || pending_hi.iter().any(|&b| b != 0);
                    confidential_available_nonzero = available.iter().any(|&b| b != 0);
                    confidential_pending_credit_counter =
                        u64::from_le_bytes(val[263..271].try_into().expect("8B"));
                }
                EXT_TYPE_CONFIDENTIAL_TRANSFER_FEE_AMOUNT => {
                    if val.len() < CONFIDENTIAL_TRANSFER_FEE_AMOUNT_LEN {
                        return Err(RailError::Protocol(
                            "ConfidentialTransferFeeAmount TLV shorter than 64 bytes".to_string(),
                        ));
                    }
                    confidential_withheld_fee_nonzero = val[0..64].iter().any(|&b| b != 0);
                }
                EXT_TYPE_PAUSABLE_ACCOUNT => {
                    has_pausable_account_extension = true;
                }
                _ => {}
            }
            cur = val_end;
        }
    }

    Ok(ParsedTokenAccount {
        address,
        program_id,
        program_kind,
        lamports,
        mint,
        owner,
        amount,
        delegate,
        state,
        is_native,
        delegated_amount,
        close_authority,
        withheld_transfer_fee,
        confidential_pending_nonzero,
        confidential_available_nonzero,
        confidential_pending_credit_counter,
        confidential_withheld_fee_nonzero,
        has_pausable_account_extension,
    })
}

/// Serializes a `ParsedTokenAccount` back into exact Solana SPL Token / Token-2022 binary layout
/// (165-byte base account + optional byte-165 `AccountType::Account` + TLV entries).
pub fn encode_token_account_data(acct: &ParsedTokenAccount) -> Vec<u8> {
    let mut out = vec![0u8; SPL_TOKEN_ACCOUNT_BASE_LEN];
    out[0..32].copy_from_slice(&acct.mint.to_bytes());
    out[32..64].copy_from_slice(&acct.owner.to_bytes());
    out[64..72].copy_from_slice(&acct.amount.to_le_bytes());
    write_coption_pubkey(&mut out[72..108], acct.delegate);
    out[108] = match acct.state {
        SplTokenAccountState::Uninitialized => 0,
        SplTokenAccountState::Initialized => 1,
        SplTokenAccountState::Frozen => 2,
    };
    write_coption_u64(&mut out[109..121], acct.is_native);
    out[121..129].copy_from_slice(&acct.delegated_amount.to_le_bytes());
    write_coption_pubkey(&mut out[129..165], acct.close_authority);

    if acct.program_kind == TokenProgramKind::Token2022 {
        let mut tlv = Vec::new();
        if acct.withheld_transfer_fee > 0 {
            tlv.extend_from_slice(&EXT_TYPE_TRANSFER_FEE_AMOUNT.to_le_bytes());
            tlv.extend_from_slice(&8u16.to_le_bytes());
            tlv.extend_from_slice(&acct.withheld_transfer_fee.to_le_bytes());
        }
        if acct.confidential_pending_nonzero
            || acct.confidential_available_nonzero
            || acct.confidential_pending_credit_counter > 0
        {
            let mut val = vec![0u8; CONFIDENTIAL_TRANSFER_ACCOUNT_LEN];
            val[0] = 1; // approved
            if acct.confidential_pending_nonzero {
                val[33] = 0xAA; // non-zero pending_balance_lo ciphertext marker
            }
            if acct.confidential_available_nonzero {
                val[161] = 0xBB; // non-zero available_balance ciphertext marker
            }
            val[261] = 1; // allow_confidential_credits
            val[262] = 1; // allow_non_confidential_credits
            val[263..271]
                .copy_from_slice(&acct.confidential_pending_credit_counter.to_le_bytes());
            tlv.extend_from_slice(&EXT_TYPE_CONFIDENTIAL_TRANSFER_ACCOUNT.to_le_bytes());
            tlv.extend_from_slice(&(CONFIDENTIAL_TRANSFER_ACCOUNT_LEN as u16).to_le_bytes());
            tlv.extend_from_slice(&val);
        }
        if acct.confidential_withheld_fee_nonzero {
            let mut val = [0u8; CONFIDENTIAL_TRANSFER_FEE_AMOUNT_LEN];
            val[0] = 0xCC; // non-zero encrypted withheld fee ciphertext marker
            tlv.extend_from_slice(&EXT_TYPE_CONFIDENTIAL_TRANSFER_FEE_AMOUNT.to_le_bytes());
            tlv.extend_from_slice(&(CONFIDENTIAL_TRANSFER_FEE_AMOUNT_LEN as u16).to_le_bytes());
            tlv.extend_from_slice(&val);
        }
        if acct.has_pausable_account_extension {
            tlv.extend_from_slice(&EXT_TYPE_PAUSABLE_ACCOUNT.to_le_bytes());
            tlv.extend_from_slice(&0u16.to_le_bytes());
        }
        if !tlv.is_empty() {
            out.push(TOKEN_2022_ACCOUNT_TYPE_ACCOUNT);
            out.extend_from_slice(&tlv);
            // Guard against exact 355-byte Multisig collision per `extension/mod.rs:128`.
            if out.len() == SPL_MULTISIG_LEN {
                out.extend_from_slice(&EXT_TYPE_UNINITIALIZED.to_le_bytes());
            }
        }
    }

    out
}

fn parse_coption_pubkey(slice: &[u8]) -> Result<Option<SolanaPubkey>, RailError> {
    let tag = u32::from_le_bytes(slice[0..4].try_into().expect("4B"));
    match tag {
        0 => Ok(None),
        1 => Ok(Some(SolanaPubkey::new(
            slice[4..36].try_into().expect("32B"),
        ))),
        other => Err(RailError::Protocol(format!(
            "invalid COption<Pubkey> tag {other}"
        ))),
    }
}

fn write_coption_pubkey(slice: &mut [u8], value: Option<SolanaPubkey>) {
    match value {
        None => {
            slice[0..4].copy_from_slice(&0u32.to_le_bytes());
            slice[4..36].fill(0);
        }
        Some(pk) => {
            slice[0..4].copy_from_slice(&1u32.to_le_bytes());
            slice[4..36].copy_from_slice(&pk.to_bytes());
        }
    }
}

fn parse_coption_u64(slice: &[u8]) -> Result<Option<u64>, RailError> {
    let tag = u32::from_le_bytes(slice[0..4].try_into().expect("4B"));
    match tag {
        0 => Ok(None),
        1 => Ok(Some(u64::from_le_bytes(
            slice[4..12].try_into().expect("8B"),
        ))),
        other => Err(RailError::Protocol(format!(
            "invalid COption<u64> tag {other}"
        ))),
    }
}

fn write_coption_u64(slice: &mut [u8], value: Option<u64>) {
    match value {
        None => {
            slice[0..4].copy_from_slice(&0u32.to_le_bytes());
            slice[4..12].fill(0);
        }
        Some(v) => {
            slice[0..4].copy_from_slice(&1u32.to_le_bytes());
            slice[4..12].copy_from_slice(&v.to_le_bytes());
        }
    }
}

// ---------------------------------------------------------------------------
// Verified Solana System, SPL Token, and Token-2022 Instruction Builders
// ---------------------------------------------------------------------------

/// Builds a Solana `SystemProgram::Transfer` instruction (`[2u32 LE, lamports u64 LE]`).
pub fn build_system_transfer_ix(
    from: &SolanaPubkey,
    to: &SolanaPubkey,
    lamports: u64,
) -> SolanaInstruction {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&SYSTEM_IX_TRANSFER.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    SolanaInstruction {
        program_id: system_program_pubkey(),
        accounts: vec![
            SolanaAccountMeta {
                pubkey: *from,
                is_signer: true,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: *to,
                is_signer: false,
                is_writable: true,
            },
        ],
        data,
    }
}

/// Builds an SPL Token / Token-2022 `Burn` instruction (`[8u8, amount u64 LE]`,
/// accounts `[account (w), mint (w), authority (s)]`, verified in `instruction.rs:1676-1703`).
pub fn build_spl_burn_ix(
    token_program: &SolanaPubkey,
    account: &SolanaPubkey,
    mint: &SolanaPubkey,
    authority: &SolanaPubkey,
    amount: u64,
) -> SolanaInstruction {
    let mut data = Vec::with_capacity(9);
    data.push(TOKEN_IX_BURN);
    data.extend_from_slice(&amount.to_le_bytes());
    SolanaInstruction {
        program_id: *token_program,
        accounts: vec![
            SolanaAccountMeta {
                pubkey: *account,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: *mint,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: *authority,
                is_signer: true,
                is_writable: false,
            },
        ],
        data,
    }
}

/// Builds an SPL Token / Token-2022 `BurnChecked` instruction (`[15u8, amount u64 LE, decimals]`,
/// verified in `instruction.rs:1892-1920`).
pub fn build_spl_burn_checked_ix(
    token_program: &SolanaPubkey,
    account: &SolanaPubkey,
    mint: &SolanaPubkey,
    authority: &SolanaPubkey,
    amount: u64,
    decimals: u8,
) -> SolanaInstruction {
    let mut data = Vec::with_capacity(10);
    data.push(TOKEN_IX_BURN_CHECKED);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    SolanaInstruction {
        program_id: *token_program,
        accounts: vec![
            SolanaAccountMeta {
                pubkey: *account,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: *mint,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: *authority,
                is_signer: true,
                is_writable: false,
            },
        ],
        data,
    }
}

/// Builds an SPL Token / Token-2022 `CloseAccount` instruction (`[9u8]`,
/// accounts `[account (w), destination (w), authority (s)]`, verified in `instruction.rs:1706-1732`).
pub fn build_spl_close_account_ix(
    token_program: &SolanaPubkey,
    account: &SolanaPubkey,
    destination: &SolanaPubkey,
    authority: &SolanaPubkey,
) -> SolanaInstruction {
    SolanaInstruction {
        program_id: *token_program,
        accounts: vec![
            SolanaAccountMeta {
                pubkey: *account,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: *destination,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: *authority,
                is_signer: true,
                is_writable: false,
            },
        ],
        data: vec![TOKEN_IX_CLOSE_ACCOUNT],
    }
}

/// Builds a permissionless Token-2022 `TransferFeeInstruction::HarvestWithheldTokensToMint`
/// instruction (`data = [26, 4]`, accounts `[mint (w), source_0 (w), ...]`,
/// verified in `extension/transfer_fee/instruction.rs:237-256, 377-393`).
pub fn build_token2022_harvest_withheld_tokens_to_mint_ix(
    mint: &SolanaPubkey,
    sources: &[SolanaPubkey],
) -> SolanaInstruction {
    let mut accounts = Vec::with_capacity(1 + sources.len());
    accounts.push(SolanaAccountMeta {
        pubkey: *mint,
        is_signer: false,
        is_writable: true,
    });
    for src in sources {
        accounts.push(SolanaAccountMeta {
            pubkey: *src,
            is_signer: false,
            is_writable: true,
        });
    }
    SolanaInstruction {
        program_id: token_2022_program_pubkey(),
        accounts,
        data: vec![
            TOKEN_IX_TRANSFER_FEE_EXTENSION,
            TRANSFER_FEE_IX_HARVEST_WITHHELD_TO_MINT,
        ],
    }
}

/// Builds a permissionless Token-2022 `ConfidentialTransferFeeInstruction::HarvestWithheldTokensToMint`
/// instruction (`data = [37, 3]`, accounts `[mint (w), source_0 (w), ...]`,
/// verified in `extension/confidential_transfer_fee/instruction.rs:172`).
pub fn build_token2022_harvest_confidential_withheld_to_mint_ix(
    mint: &SolanaPubkey,
    sources: &[SolanaPubkey],
) -> SolanaInstruction {
    let mut accounts = Vec::with_capacity(1 + sources.len());
    accounts.push(SolanaAccountMeta {
        pubkey: *mint,
        is_signer: false,
        is_writable: true,
    });
    for src in sources {
        accounts.push(SolanaAccountMeta {
            pubkey: *src,
            is_signer: false,
            is_writable: true,
        });
    }
    SolanaInstruction {
        program_id: token_2022_program_pubkey(),
        accounts,
        data: vec![
            TOKEN_IX_CONFIDENTIAL_TRANSFER_FEE_EXTENSION,
            CONFIDENTIAL_TRANSFER_FEE_IX_HARVEST_WITHHELD_TO_MINT,
        ],
    }
}

/// Builds a Token-2022 `ConfidentialTransferInstruction::ApplyPendingBalance` instruction
/// (`data = [27, 8, expected_counter_le_u64 (8B), new_decryptable_available_balance (36B)]`,
/// accounts `[token_account (w), owner (s)]`, verified in `extension/confidential_transfer/instruction.rs:316, 627`).
pub fn build_token2022_apply_pending_balance_ix(
    token_account: &SolanaPubkey,
    owner: &SolanaPubkey,
    expected_pending_balance_credit_counter: u64,
    new_decryptable_available_balance: &[u8; 36],
) -> SolanaInstruction {
    let mut data = Vec::with_capacity(2 + 8 + 36);
    data.push(TOKEN_IX_CONFIDENTIAL_TRANSFER_EXTENSION);
    data.push(CONFIDENTIAL_TRANSFER_IX_APPLY_PENDING_BALANCE);
    data.extend_from_slice(&expected_pending_balance_credit_counter.to_le_bytes());
    data.extend_from_slice(new_decryptable_available_balance);
    SolanaInstruction {
        program_id: token_2022_program_pubkey(),
        accounts: vec![
            SolanaAccountMeta {
                pubkey: *token_account,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: *owner,
                is_signer: true,
                is_writable: false,
            },
        ],
        data,
    }
}

/// Builds a Token-2022 `ConfidentialTransferInstruction::EmptyAccount` instruction
/// (`data = [27, 4, proof_instruction_offset_i8]`,
/// accounts `[token_account (w), instructions_sysvar_or_proof_context (r), owner (s)]`,
/// verified in `extension/confidential_transfer/instruction.rs:170, 867-906`).
pub fn build_token2022_empty_confidential_account_ix(
    token_account: &SolanaPubkey,
    proof_context_or_sysvar: &SolanaPubkey,
    owner: &SolanaPubkey,
    proof_instruction_offset: i8,
) -> SolanaInstruction {
    SolanaInstruction {
        program_id: token_2022_program_pubkey(),
        accounts: vec![
            SolanaAccountMeta {
                pubkey: *token_account,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: *proof_context_or_sysvar,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: *owner,
                is_signer: true,
                is_writable: false,
            },
        ],
        data: vec![
            TOKEN_IX_CONFIDENTIAL_TRANSFER_EXTENSION,
            CONFIDENTIAL_TRANSFER_IX_EMPTY_ACCOUNT,
            proof_instruction_offset as u8,
        ],
    }
}

/// Parsed System / SPL Token / Token-2022 instruction (used for flash-sponsor verification and
/// exact in-process Solana runtime trace simulation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedTokenOrSystemIx {
    SystemTransfer {
        from: SolanaPubkey,
        to: SolanaPubkey,
        lamports: u64,
    },
    SplBurn {
        program_id: SolanaPubkey,
        account: SolanaPubkey,
        mint: SolanaPubkey,
        authority: SolanaPubkey,
        amount: u64,
        checked_decimals: Option<u8>,
    },
    SplCloseAccount {
        program_id: SolanaPubkey,
        account: SolanaPubkey,
        destination: SolanaPubkey,
        authority: SolanaPubkey,
    },
    Token2022HarvestWithheldTokensToMint {
        mint: SolanaPubkey,
        sources: Vec<SolanaPubkey>,
    },
    Token2022HarvestConfidentialWithheldToMint {
        mint: SolanaPubkey,
        sources: Vec<SolanaPubkey>,
    },
    Token2022ApplyPendingBalance {
        account: SolanaPubkey,
        owner: SolanaPubkey,
        expected_counter: u64,
    },
    Token2022EmptyConfidentialAccount {
        account: SolanaPubkey,
        proof_account: SolanaPubkey,
        owner: SolanaPubkey,
        proof_offset: i8,
    },
}

/// Decodes a `SolanaInstruction` targeting System Program, SPL Token, or Token-2022.
pub fn parse_token_or_system_ix(
    ix: &SolanaInstruction,
) -> Result<Option<ParsedTokenOrSystemIx>, RailError> {
    let prog = ix.program_id.to_base58();
    if prog == SYSTEM_PROGRAM_ID_STR {
        if ix.data.len() == 12
            && u32::from_le_bytes(ix.data[0..4].try_into().expect("4B")) == SYSTEM_IX_TRANSFER
            && ix.accounts.len() >= 2
        {
            let lamports = u64::from_le_bytes(ix.data[4..12].try_into().expect("8B"));
            return Ok(Some(ParsedTokenOrSystemIx::SystemTransfer {
                from: ix.accounts[0].pubkey,
                to: ix.accounts[1].pubkey,
                lamports,
            }));
        }
        return Ok(None);
    }

    if prog != SPL_TOKEN_PROGRAM_ID_STR && prog != TOKEN_2022_PROGRAM_ID_STR {
        return Ok(None);
    }
    let Some(&tag) = ix.data.first() else {
        return Ok(None);
    };

    match tag {
        TOKEN_IX_BURN if ix.data.len() == 9 && ix.accounts.len() >= 3 => {
            let amount = u64::from_le_bytes(ix.data[1..9].try_into().expect("8B"));
            Ok(Some(ParsedTokenOrSystemIx::SplBurn {
                program_id: ix.program_id,
                account: ix.accounts[0].pubkey,
                mint: ix.accounts[1].pubkey,
                authority: ix.accounts[2].pubkey,
                amount,
                checked_decimals: None,
            }))
        }
        TOKEN_IX_BURN_CHECKED if ix.data.len() == 10 && ix.accounts.len() >= 3 => {
            let amount = u64::from_le_bytes(ix.data[1..9].try_into().expect("8B"));
            let decimals = ix.data[9];
            Ok(Some(ParsedTokenOrSystemIx::SplBurn {
                program_id: ix.program_id,
                account: ix.accounts[0].pubkey,
                mint: ix.accounts[1].pubkey,
                authority: ix.accounts[2].pubkey,
                amount,
                checked_decimals: Some(decimals),
            }))
        }
        TOKEN_IX_CLOSE_ACCOUNT if ix.data.len() == 1 && ix.accounts.len() >= 3 => {
            Ok(Some(ParsedTokenOrSystemIx::SplCloseAccount {
                program_id: ix.program_id,
                account: ix.accounts[0].pubkey,
                destination: ix.accounts[1].pubkey,
                authority: ix.accounts[2].pubkey,
            }))
        }
        TOKEN_IX_TRANSFER_FEE_EXTENSION
            if prog == TOKEN_2022_PROGRAM_ID_STR
                && ix.data.len() == 2
                && ix.data[1] == TRANSFER_FEE_IX_HARVEST_WITHHELD_TO_MINT
                && ix.accounts.len() >= 2 =>
        {
            Ok(Some(
                ParsedTokenOrSystemIx::Token2022HarvestWithheldTokensToMint {
                    mint: ix.accounts[0].pubkey,
                    sources: ix.accounts[1..].iter().map(|a| a.pubkey).collect(),
                },
            ))
        }
        TOKEN_IX_CONFIDENTIAL_TRANSFER_FEE_EXTENSION
            if prog == TOKEN_2022_PROGRAM_ID_STR
                && ix.data.len() == 2
                && ix.data[1] == CONFIDENTIAL_TRANSFER_FEE_IX_HARVEST_WITHHELD_TO_MINT
                && ix.accounts.len() >= 2 =>
        {
            Ok(Some(
                ParsedTokenOrSystemIx::Token2022HarvestConfidentialWithheldToMint {
                    mint: ix.accounts[0].pubkey,
                    sources: ix.accounts[1..].iter().map(|a| a.pubkey).collect(),
                },
            ))
        }
        TOKEN_IX_CONFIDENTIAL_TRANSFER_EXTENSION
            if prog == TOKEN_2022_PROGRAM_ID_STR
                && ix.data.len() == 46
                && ix.data[1] == CONFIDENTIAL_TRANSFER_IX_APPLY_PENDING_BALANCE
                && ix.accounts.len() >= 2 =>
        {
            let expected_counter = u64::from_le_bytes(ix.data[2..10].try_into().expect("8B"));
            Ok(Some(
                ParsedTokenOrSystemIx::Token2022ApplyPendingBalance {
                    account: ix.accounts[0].pubkey,
                    owner: ix.accounts[1].pubkey,
                    expected_counter,
                },
            ))
        }
        TOKEN_IX_CONFIDENTIAL_TRANSFER_EXTENSION
            if prog == TOKEN_2022_PROGRAM_ID_STR
                && ix.data.len() == 3
                && ix.data[1] == CONFIDENTIAL_TRANSFER_IX_EMPTY_ACCOUNT
                && ix.accounts.len() >= 3 =>
        {
            Ok(Some(
                ParsedTokenOrSystemIx::Token2022EmptyConfidentialAccount {
                    account: ix.accounts[0].pubkey,
                    proof_account: ix.accounts[1].pubkey,
                    owner: ix.accounts[2].pubkey,
                    proof_offset: ix.data[2] as i8,
                },
            ))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token2022_tlv_roundtrip_and_instruction_discriminants_match_primary_source() {
        let addr = SolanaPubkey::new([1u8; 32]);
        let mint = SolanaPubkey::new([2u8; 32]);
        let owner = SolanaPubkey::new([3u8; 32]);
        let acct = ParsedTokenAccount {
            address: addr,
            program_id: token_2022_program_pubkey(),
            program_kind: TokenProgramKind::Token2022,
            lamports: 3_500_000,
            mint,
            owner,
            amount: 42,
            delegate: None,
            state: SplTokenAccountState::Initialized,
            is_native: None,
            delegated_amount: 0,
            close_authority: None,
            withheld_transfer_fee: 999,
            confidential_pending_nonzero: true,
            confidential_available_nonzero: true,
            confidential_pending_credit_counter: 3,
            confidential_withheld_fee_nonzero: true,
            has_pausable_account_extension: false,
        };
        let raw = encode_token_account_data(&acct);
        assert_ne!(raw.len(), SPL_MULTISIG_LEN);
        let decoded =
            parse_token_account_data(addr, token_2022_program_pubkey(), 3_500_000, &raw)
                .expect("decode");
        assert_eq!(decoded, acct);

        // Verify exact instruction byte layouts against solana-program/token-2022.
        let burn_ix = build_spl_burn_ix(&token_2022_program_pubkey(), &addr, &mint, &owner, 42);
        assert_eq!(burn_ix.data[0], 8);
        assert_eq!(u64::from_le_bytes(burn_ix.data[1..9].try_into().expect("8B")), 42);

        let harvest_ix = build_token2022_harvest_withheld_tokens_to_mint_ix(&mint, &[addr]);
        assert_eq!(harvest_ix.data, vec![26, 4]);
        assert_eq!(harvest_ix.accounts.len(), 2);
        assert!(!harvest_ix.accounts[0].is_signer);
        assert!(harvest_ix.accounts[0].is_writable);

        let conf_harvest_ix =
            build_token2022_harvest_confidential_withheld_to_mint_ix(&mint, &[addr]);
        assert_eq!(conf_harvest_ix.data, vec![37, 3]);

        let apply_ix =
            build_token2022_apply_pending_balance_ix(&addr, &owner, 3, &[0x11u8; 36]);
        assert_eq!(apply_ix.data.len(), 46);
        assert_eq!(&apply_ix.data[0..2], &[27, 8]);

        let empty_ix = build_token2022_empty_confidential_account_ix(
            &addr,
            &sysvar_instructions_pubkey(),
            &owner,
            1,
        );
        assert_eq!(empty_ix.data, vec![27, 4, 1]);

        let close_ix = build_spl_close_account_ix(&token_2022_program_pubkey(), &addr, &owner, &owner);
        assert_eq!(close_ix.data, vec![9]);

        let xfer_ix = build_system_transfer_ix(&owner, &addr, 1_907_040);
        assert_eq!(xfer_ix.data.len(), 12);
        assert_eq!(&xfer_ix.data[0..4], &2u32.to_le_bytes());
        assert_eq!(
            u64::from_le_bytes(xfer_ix.data[4..12].try_into().expect("8B")),
            1_907_040
        );
    }
}
