//! End-to-End Balance-Delta, Zero-Link Trace, and Adversarial Verification Suite for Milestone 1.3:
//! - Zero-Leak Stealth Receive (independent `.vault` keys, SOL auto-shield to exact 0 SOL, permanent retirement)
//! - 1-tx Atomic Flash-Sponsor Relayer for `0 SOL` USDC/USDT/SPL stealth receives (exact wire sizing,
//!   sponsor co-sign verification, tamper & rent-griefing rejection, exact `0 SOL` & `0 ATAs`, `+122,240` sponsor surplus)
//! - Clean Sweep & Burn (SPL + Token-2022 `HarvestWithheldTokensToMint`, `ApplyPendingBalance` + `EmptyAccount`,
//!   WSOL direct unwrap without `Burn`, spam `Burn` + `CloseAccount`, safe frozen scam ATA skip + trapped-rent warning,
//!   exact `0 SOL` sweep & sub-dust `<= 0.00192 SOL` abandonment in place, permanent Ghost retirement)
//! - Opt-In / User-Budgeted Pre-Warming (default OFF, max ready cap 1, strict fee budget ceiling, policy.rs funding cap)

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use borsh::BorshSerialize;
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use zeroize::Zeroizing;
use zk_privacy_rails::{
    anchor_event_discriminator, auto_shield_stealth_receive, build_sol_transact_instruction,
    build_spl_transact_instruction, calculate_complete_ext_data_hash, check_public_amount,
    clean_sweep_and_retire_ghost, cosign_partially_signed_tx_as_fee_payer,
    derive_associated_token_address, derive_associated_token_address_for_program,
    derive_global_config_pda, derive_nullifier_pdas, derive_sol_tree_pda, derive_spl_tree_pda,
    derive_tree_token_pda, encode_token_account_data, parse_and_verify_signed_tx,
    parse_token_account_data, parse_token_or_system_ix, parse_transact_ix_data,
    privacy_cash_program_id, resolve_asset_by_symbol, run_prewarm_cycle_once, sol_mint_pubkey,
    spl_token_program_pubkey, sysvar_instructions_pubkey, token_2022_program_pubkey,
    validate_onchain_fee, verify_flash_sponsor_spl_tx, AddressLookupTableAccount,
    CleanSweepExecutionOptions, ConfidentialCleanupContext, FeeBasis, GlobalConfigState,
    LocalPoseidonMerkleTree, MerkleTreeAccountState, ParsedTokenAccount, ParsedTokenOrSystemIx,
    PreWarmTickOutcome, PrivacyCashClient, PublicChainFeed, PublicPoolTransaction, RailError,
    RelayerConfigResponse, RelayerEndpointConfig, RelayerFlashSponsorSplRequest,
    RelayerSignedDepositRequest, RelayerSolWithdrawRequest, RelayerSplWithdrawRequest,
    RelayerTransport, SolanaInstruction, SolanaTxWireVersion, SplTokenAccountState,
    UnshieldRequest, MAX_LEGACY_OR_V0_TX_BYTES, MAX_V1_TX_BYTES, PRIVACY_CASH_MAINNET_ALT,
    PRIVACY_CASH_MERKLE_HEIGHT, PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS,
    SOL_SYSTEM_ACCOUNT_RENT_EXEMPT_LAMPORTS, SPL_ATA_RENT_LAMPORTS, STEALTH_SOL_DUST_FLOOR_LAMPORTS,
    WRAPPED_SOL_MINT_STR,
};
use zk_prover_client::{Groth16ProofBundle, LocalGroth16Prover, ProverError};
use zk_wallet_core::clean_sweep_plan::{
    SkipReason, SolDisposition, TokenProgramKind, FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS,
    SOLANA_BASE_SIG_FEE_LAMPORTS,
};
use zk_wallet_core::dpapi::default_os_key_protector;
use zk_wallet_core::ghost::GhostRiskBadge;
use zk_wallet_core::policy::{PolicyViolation, PreWarmPolicyConfig, LAMPORTS_PER_SOL};
use zk_wallet_core::vault::{Argon2Params, VaultStorage};
use zk_wallet_core::{NetworkKind, PublicSyncCache, SolanaPubkey, WalletError};

/// Fast deterministic test prover matching Privacy Cash's exact 7 public inputs.
struct DeterministicTestProver;

impl LocalGroth16Prover for DeterministicTestProver {
    fn verify_artifacts(&self) -> Result<(), ProverError> {
        Ok(())
    }

    fn prove_transact_2in2out(
        &self,
        witness_json: Zeroizing<Vec<u8>>,
    ) -> Result<Groth16ProofBundle, ProverError> {
        let v: serde_json::Value = serde_json::from_slice(&witness_json)
            .map_err(|e| ProverError::InvalidWitnessInput(e.to_string()))?;
        let dec_to_32 = |s: &str| -> Result<[u8; 32], ProverError> {
            use num_bigint::BigUint;
            use num_traits::Num;
            let n = BigUint::from_str_radix(s, 10)
                .map_err(|e| ProverError::InvalidWitnessInput(e.to_string()))?;
            let be = n.to_bytes_be();
            if be.len() > 32 {
                return Err(ProverError::InvalidWitnessInput("scalar > 32B".to_string()));
            }
            let mut out = [0u8; 32];
            out[32 - be.len()..].copy_from_slice(&be);
            Ok(out)
        };
        let get_str = |ptr: &str| -> Result<[u8; 32], ProverError> {
            let s = v
                .pointer(ptr)
                .and_then(|x| x.as_str())
                .ok_or_else(|| ProverError::InvalidWitnessInput(format!("missing {ptr}")))?;
            dec_to_32(s)
        };
        Ok(Groth16ProofBundle {
            proof_a: vec![0xA1u8; 64],
            proof_b: vec![0xB2u8; 128],
            proof_c: vec![0xC3u8; 64],
            public_inputs: vec![
                get_str("/root")?,
                get_str("/publicAmount")?,
                get_str("/extDataHash")?,
                get_str("/inputNullifier/0")?,
                get_str("/inputNullifier/1")?,
                get_str("/outputCommitment/0")?,
                get_str("/outputCommitment/1")?,
            ],
        })
    }
}

/// Full Solana L1 System + SPL Token + Token-2022 + Privacy Cash runtime simulator.
///
/// Faithfully enforces every verified primary-source on-chain check:
/// - Exact Solana transaction signature fee (`5,000 * num_signers`) deducted from `signers[0]`
/// - Exact Privacy Cash `2 × NullifierAccount` rent (`1,907,040` lamports) deducted from `signer`
/// - Real SPL Token & Token-2022 `Burn` (`AccountFrozen`, `NativeNotSupported`, `MintMismatch`)
/// - Real Token-2022 `HarvestWithheldTokensToMint` (`[26, 4]`), `ConfidentialTransferFee::Harvest`
///   (`[37, 3]`), `ApplyPendingBalance` (`[27, 8]`), `EmptyAccount` (`[27, 4]`)
/// - Real SPL Token & Token-2022 `CloseAccount` (`NonNativeHasBalance`, `AccountHasWithheldTransferFees (0x23)`,
///   `ConfidentialTransferAccountHasBalance`, `ConfidentialTransferFeeAccountHasWithheldFee`,
///   `OwnerMismatch`, WSOL full lamport unwrap)
/// - Atomic transaction rollback on any instruction failure (mirrors Solana L1 atomicity!)
#[derive(Clone)]
struct FullSolanaL1Simulator {
    program_id: SolanaPubkey,
    global_config: GlobalConfigState,
    trees: BTreeMap<SolanaPubkey, (LocalPoseidonMerkleTree, u64)>,
    tree_txs: BTreeMap<SolanaPubkey, Vec<PublicPoolTransaction>>,
    nullifier_pdas_created: BTreeSet<SolanaPubkey>,
    sol_balances: BTreeMap<SolanaPubkey, u64>,
    /// Live on-chain SPL Token & Token-2022 accounts keyed by ATA pubkey.
    token_accounts: BTreeMap<SolanaPubkey, ParsedTokenAccount>,
    /// Total harvested transfer fees accumulated on each mint (proves Harvest executed!).
    mint_harvested_fees: BTreeMap<SolanaPubkey, u64>,
    lookup_tables: BTreeMap<SolanaPubkey, AddressLookupTableAccount>,
    slot: u64,
    recorded_rpc_methods: Vec<String>,
    recorded_relayer_paths: Vec<String>,
    executed_tx_traces: Vec<(SolanaTxWireVersion, usize, Vec<SolanaPubkey>, Vec<SolanaInstruction>)>,
}

impl FullSolanaL1Simulator {
    fn new(network: NetworkKind) -> Self {
        let program_id =
            SolanaPubkey::from_base58(privacy_cash_program_id(network)).expect("program id");
        let sol_tree_pda = derive_sol_tree_pda(&program_id).expect("sol tree").0;
        let tree_token_pda = derive_tree_token_pda(&program_id).expect("tree token").0;
        let global_config_pda = derive_global_config_pda(&program_id).expect("gc").0;

        let mut trees = BTreeMap::new();
        trees.insert(
            sol_tree_pda,
            (
                LocalPoseidonMerkleTree::new_privacy_cash().expect("sol tree init"),
                1_000 * LAMPORTS_PER_SOL,
            ),
        );

        let mut sol_balances = BTreeMap::new();
        sol_balances.insert(tree_token_pda, 50 * LAMPORTS_PER_SOL);

        let usdc_mint = resolve_asset_by_symbol("USDC")
            .expect("usdc")
            .mint_pubkey(network);
        let usdc_tree_pda = derive_spl_tree_pda(&program_id, &usdc_mint)
            .expect("usdc tree")
            .0;
        trees.insert(
            usdc_tree_pda,
            (
                LocalPoseidonMerkleTree::new_privacy_cash().expect("usdc tree init"),
                1_000_000_000_000,
            ),
        );
        let usdc_tree_ata =
            derive_associated_token_address(&global_config_pda, &usdc_mint).expect("tree ata");

        let mut token_accounts = BTreeMap::new();
        token_accounts.insert(
            usdc_tree_ata,
            ParsedTokenAccount {
                address: usdc_tree_ata,
                program_id: spl_token_program_pubkey(),
                program_kind: TokenProgramKind::SplToken,
                lamports: SPL_ATA_RENT_LAMPORTS,
                mint: usdc_mint,
                owner: global_config_pda,
                amount: 0,
                delegate: None,
                state: SplTokenAccountState::Initialized,
                is_native: None,
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_pending_credit_counter: 0,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            },
        );

        Self {
            program_id,
            global_config: GlobalConfigState {
                authority: SolanaPubkey::new([1u8; 32]),
                deposit_fee_rate: 0,
                withdrawal_fee_rate: 35,
                fee_error_margin: 500,
                bump: 255,
            },
            trees,
            tree_txs: BTreeMap::new(),
            nullifier_pdas_created: BTreeSet::new(),
            sol_balances,
            token_accounts,
            mint_harvested_fees: BTreeMap::new(),
            lookup_tables: BTreeMap::new(),
            slot: 200,
            recorded_rpc_methods: Vec::new(),
            recorded_relayer_paths: Vec::new(),
            executed_tx_traces: Vec::new(),
        }
    }

    fn register_protocol_alt(
        &mut self,
        network: NetworkKind,
        alt_key: SolanaPubkey,
        fee_recipient: SolanaPubkey,
    ) {
        let sol_tree = derive_sol_tree_pda(&self.program_id).expect("sol tree").0;
        let tree_token = derive_tree_token_pda(&self.program_id).expect("tree token").0;
        let global_config = derive_global_config_pda(&self.program_id).expect("gc").0;
        let usdc_mint = resolve_asset_by_symbol("USDC")
            .expect("usdc")
            .mint_pubkey(network);
        let usdc_tree = derive_spl_tree_pda(&self.program_id, &usdc_mint)
            .expect("usdc tree")
            .0;
        let usdc_tree_ata =
            derive_associated_token_address(&global_config, &usdc_mint).expect("tree ata");
        let usdc_fee_ata =
            derive_associated_token_address(&fee_recipient, &usdc_mint).expect("fee ata");

        let alt = AddressLookupTableAccount {
            key: alt_key,
            deactivation_slot: u64::MAX,
            last_extended_slot: self.slot,
            last_extended_slot_start_index: 0,
            authority: Some(fee_recipient),
            addresses: vec![
                self.program_id,
                sol_tree,
                usdc_tree,
                tree_token,
                global_config,
                fee_recipient,
                SolanaPubkey::from_base58("11111111111111111111111111111111").expect("sys"),
                SolanaPubkey::from_base58("ComputeBudget111111111111111111111111111111")
                    .expect("cb"),
                spl_token_program_pubkey(),
                token_2022_program_pubkey(),
                SolanaPubkey::from_base58("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
                    .expect("atap"),
                usdc_mint,
                usdc_tree_ata,
                usdc_fee_ata,
            ],
        };
        self.lookup_tables.insert(alt_key, alt);
    }

    fn execute_atomic_tx(&mut self, tx_bytes: &[u8]) -> Result<String, RailError> {
        let alts: Vec<AddressLookupTableAccount> = self.lookup_tables.values().cloned().collect();
        let parsed = parse_and_verify_signed_tx(tx_bytes, &alts)?;
        let fee_payer = parsed.signers[0];
        let tx_fee = (parsed.signers.len() as u64) * SOLANA_BASE_SIG_FEE_LAMPORTS;

        // Snapshot state for atomic rollback if ANY instruction fails!
        let mut next = self.clone();
        let payer_bal = next.sol_balances.entry(fee_payer).or_insert(0);
        if *payer_bal < tx_fee {
            return Err(RailError::Protocol(format!(
                "fee payer {} has {} lamports < {} tx fee",
                fee_payer, *payer_bal, tx_fee
            )));
        }
        *payer_bal -= tx_fee;

        let signers_set: BTreeSet<SolanaPubkey> = parsed.signers.iter().copied().collect();
        let cb_prog =
            SolanaPubkey::from_base58("ComputeBudget111111111111111111111111111111").expect("cb");
        let mut last_sig = format!("sim_tx_slot_{}", next.slot + 1);

        for ix in &parsed.instructions {
            if ix.program_id == cb_prog {
                continue;
            }
            if ix.program_id == next.program_id {
                last_sig = next.execute_privacy_cash_ix(ix, &signers_set)?;
                continue;
            }
            if let Some(parsed_ix) = parse_token_or_system_ix(ix)? {
                next.execute_token_or_system_ix(&parsed_ix, &signers_set)?;
            } else {
                return Err(RailError::Protocol(format!(
                    "unsupported program instruction in simulator: {}",
                    ix.program_id
                )));
            }
        }

        next.executed_tx_traces.push((
            parsed.version,
            parsed.wire_len,
            parsed.signers,
            parsed.instructions,
        ));
        *self = next;
        Ok(last_sig)
    }

    fn execute_token_or_system_ix(
        &mut self,
        ix: &ParsedTokenOrSystemIx,
        signers: &BTreeSet<SolanaPubkey>,
    ) -> Result<(), RailError> {
        match ix {
            ParsedTokenOrSystemIx::SystemTransfer { from, to, lamports } => {
                if !signers.contains(from) {
                    return Err(RailError::Protocol("SystemTransfer missing signer".to_string()));
                }
                let src = self.sol_balances.entry(*from).or_insert(0);
                if *src < *lamports {
                    return Err(RailError::Protocol("SystemTransfer insufficient SOL".to_string()));
                }
                *src -= *lamports;
                *self.sol_balances.entry(*to).or_insert(0) += *lamports;
                Ok(())
            }
            ParsedTokenOrSystemIx::SplBurn {
                program_id,
                account,
                mint,
                authority,
                amount,
                ..
            } => {
                if !signers.contains(authority) {
                    return Err(RailError::Protocol("Burn missing authority signer".to_string()));
                }
                let acct = self.token_accounts.get_mut(account).ok_or_else(|| {
                    RailError::Protocol(format!("Burn account {account} not found"))
                })?;
                if acct.program_id != *program_id || acct.mint != *mint {
                    return Err(RailError::Protocol("Burn program or mint mismatch".to_string()));
                }
                if acct.owner != *authority {
                    return Err(RailError::Protocol("Burn OwnerMismatch".to_string()));
                }
                if acct.state == SplTokenAccountState::Frozen {
                    return Err(RailError::Protocol("TokenError::AccountFrozen".to_string()));
                }
                if acct.is_native.is_some() {
                    return Err(RailError::Protocol("TokenError::NativeNotSupported".to_string()));
                }
                if acct.amount < *amount {
                    return Err(RailError::Protocol("TokenError::InsufficientFunds".to_string()));
                }
                acct.amount -= *amount;
                Ok(())
            }
            ParsedTokenOrSystemIx::Token2022HarvestWithheldTokensToMint { mint, sources } => {
                for src_pk in sources {
                    if let Some(acct) = self.token_accounts.get_mut(src_pk) {
                        if acct.program_kind == TokenProgramKind::Token2022 && acct.mint == *mint {
                            let harvested = acct.withheld_transfer_fee;
                            acct.withheld_transfer_fee = 0;
                            *self.mint_harvested_fees.entry(*mint).or_insert(0) += harvested;
                        }
                    }
                }
                Ok(())
            }
            ParsedTokenOrSystemIx::Token2022HarvestConfidentialWithheldToMint { mint, sources } => {
                for src_pk in sources {
                    if let Some(acct) = self.token_accounts.get_mut(src_pk) {
                        if acct.program_kind == TokenProgramKind::Token2022 && acct.mint == *mint {
                            acct.confidential_withheld_fee_nonzero = false;
                        }
                    }
                }
                Ok(())
            }
            ParsedTokenOrSystemIx::Token2022ApplyPendingBalance { account, owner, .. } => {
                if !signers.contains(owner) {
                    return Err(RailError::Protocol("ApplyPendingBalance missing signer".to_string()));
                }
                let acct = self.token_accounts.get_mut(account).ok_or_else(|| {
                    RailError::Protocol("ApplyPendingBalance account not found".to_string())
                })?;
                if acct.owner != *owner {
                    return Err(RailError::Protocol("ApplyPendingBalance OwnerMismatch".to_string()));
                }
                acct.confidential_pending_nonzero = false;
                acct.confidential_pending_credit_counter = 0;
                Ok(())
            }
            ParsedTokenOrSystemIx::Token2022EmptyConfidentialAccount {
                account, owner, ..
            } => {
                if !signers.contains(owner) {
                    return Err(RailError::Protocol("EmptyAccount missing signer".to_string()));
                }
                let acct = self.token_accounts.get_mut(account).ok_or_else(|| {
                    RailError::Protocol("EmptyAccount account not found".to_string())
                })?;
                if acct.owner != *owner {
                    return Err(RailError::Protocol("EmptyAccount OwnerMismatch".to_string()));
                }
                if acct.confidential_pending_nonzero {
                    return Err(RailError::Protocol(
                        "EmptyAccount requires pending balance to be applied first".to_string(),
                    ));
                }
                acct.confidential_available_nonzero = false;
                Ok(())
            }
            ParsedTokenOrSystemIx::SplCloseAccount {
                program_id,
                account,
                destination,
                authority,
            } => {
                if !signers.contains(authority) {
                    return Err(RailError::Protocol("CloseAccount missing signer".to_string()));
                }
                let acct = self.token_accounts.get(account).ok_or_else(|| {
                    RailError::Protocol(format!("CloseAccount account {account} not found"))
                })?;
                if acct.program_id != *program_id {
                    return Err(RailError::Protocol("CloseAccount program mismatch".to_string()));
                }
                // Exact `processor.rs:1359`: non-native accounts must have `amount == 0`.
                if acct.is_native.is_none() && acct.amount != 0 {
                    return Err(RailError::Protocol(
                        "TokenError::NonNativeHasBalance".to_string(),
                    ));
                }
                // Exact `processor.rs:1363-1387`: close_authority overrides owner.
                let expected_auth = acct.close_authority.unwrap_or(acct.owner);
                if expected_auth != *authority {
                    return Err(RailError::Protocol("TokenError::OwnerMismatch".to_string()));
                }
                // Exact `processor.rs:1392-1406`: Token-2022 extension closability checks!
                if acct.program_kind == TokenProgramKind::Token2022 {
                    if acct.withheld_transfer_fee != 0 {
                        return Err(RailError::Protocol(
                            "TokenError::AccountHasWithheldTransferFees (0x23)".to_string(),
                        ));
                    }
                    if acct.confidential_pending_nonzero || acct.confidential_available_nonzero {
                        return Err(RailError::Protocol(
                            "TokenError::ConfidentialTransferAccountHasBalance".to_string(),
                        ));
                    }
                    if acct.confidential_withheld_fee_nonzero {
                        return Err(RailError::Protocol(
                            "TokenError::ConfidentialTransferFeeAccountHasWithheldFee".to_string(),
                        ));
                    }
                }
                let lamports_to_refund = acct.lamports;
                self.token_accounts.remove(account);
                *self.sol_balances.entry(*destination).or_insert(0) += lamports_to_refund;
                Ok(())
            }
        }
    }

    fn execute_privacy_cash_ix(
        &mut self,
        ix: &SolanaInstruction,
        signers: &BTreeSet<SolanaPubkey>,
    ) -> Result<String, RailError> {
        let parsed = parse_transact_ix_data(&ix.data)?
            .ok_or_else(|| RailError::Protocol("not a transact instruction".to_string()))?;
        let proof = &parsed.proof;
        let ext = parsed.ext_data;
        let is_spl = parsed.is_spl;

        let nfs = derive_nullifier_pdas(
            &self.program_id,
            &proof.input_nullifiers[0],
            &proof.input_nullifiers[1],
        )?;
        for pda in [
            nfs.nullifier0,
            nfs.nullifier1,
            nfs.nullifier2_crosscheck,
            nfs.nullifier3_crosscheck,
        ] {
            if self.nullifier_pdas_created.contains(&pda) {
                return Err(RailError::Protocol("nullifier double-spend".to_string()));
            }
        }

        let tree_pda = ix.accounts[0].pubkey;
        let (recipient_ext, fee_recipient_ext, mint, signer) = if !is_spl {
            (
                ix.accounts[7].pubkey,
                ix.accounts[8].pubkey,
                sol_mint_pubkey(),
                ix.accounts[9].pubkey,
            )
        } else {
            (
                ix.accounts[10].pubkey,
                ix.accounts[12].pubkey,
                ix.accounts[7].pubkey,
                ix.accounts[6].pubkey,
            )
        };

        if !signers.contains(&signer) {
            return Err(RailError::Protocol(
                "PrivacyCash transact missing signer".to_string(),
            ));
        }

        // Exact Anchor `#[account(init, payer = signer, space = 8 + 1)]` for nullifier0 & nullifier1!
        let signer_bal = self.sol_balances.entry(signer).or_insert(0);
        if *signer_bal < PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS {
            return Err(RailError::Protocol(format!(
                "signer {} has {} lamports < {} required for 2x NullifierAccount rent",
                signer, *signer_bal, PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS
            )));
        }
        *signer_bal -= PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS;

        let (tree, max_deposit) = self
            .trees
            .get(&tree_pda)
            .ok_or_else(|| RailError::Protocol("unknown tree_account PDA".to_string()))?;
        if !tree.is_known_root(&proof.root) {
            return Err(RailError::Protocol("ErrorCode::UnknownRoot".to_string()));
        }
        let max_deposit_limit = *max_deposit;

        let ext_hash = calculate_complete_ext_data_hash(
            &recipient_ext,
            ext.ext_amount,
            &parsed.encrypted_output1,
            &parsed.encrypted_output2,
            ext.fee,
            &fee_recipient_ext,
            &mint,
        )?;
        if ext_hash.proof_be_bytes != proof.ext_data_hash {
            return Err(RailError::Protocol("ErrorCode::ExtDataHashMismatch".to_string()));
        }
        if !check_public_amount(ext.ext_amount, ext.fee, &proof.public_amount) {
            return Err(RailError::Protocol(
                "ErrorCode::InvalidPublicAmountData".to_string(),
            ));
        }
        validate_onchain_fee(
            ext.ext_amount,
            ext.fee,
            self.global_config.deposit_fee_rate,
            self.global_config.withdrawal_fee_rate,
            self.global_config.fee_error_margin,
        )?;

        if !is_spl {
            let tree_token_pda = ix.accounts[5].pubkey;
            if ext.ext_amount > 0 {
                let dep = ext.ext_amount as u64;
                if dep > max_deposit_limit {
                    return Err(RailError::Protocol("DepositLimitExceeded".to_string()));
                }
                let src = self.sol_balances.entry(signer).or_insert(0);
                if *src < dep {
                    return Err(RailError::Protocol(format!(
                        "signer insufficient SOL for deposit: have {}, need {}",
                        *src, dep
                    )));
                }
                *src -= dep;
                *self.sol_balances.entry(tree_token_pda).or_insert(0) += dep;
            } else if ext.ext_amount < 0 {
                let out = (-ext.ext_amount) as u64;
                let vault_bal = self.sol_balances.get(&tree_token_pda).copied().unwrap_or(0);
                if vault_bal < out + ext.fee + SOL_SYSTEM_ACCOUNT_RENT_EXEMPT_LAMPORTS {
                    return Err(RailError::Protocol(
                        "InsufficientFundsForWithdrawal".to_string(),
                    ));
                }
                *self.sol_balances.entry(tree_token_pda).or_insert(0) -= out;
                *self.sol_balances.entry(recipient_ext).or_insert(0) += out;
            }
            if ext.fee > 0 {
                *self.sol_balances.entry(tree_token_pda).or_insert(0) -= ext.fee;
                *self.sol_balances.entry(fee_recipient_ext).or_insert(0) += ext.fee;
            }
        } else {
            let signer_ata = ix.accounts[8].pubkey;
            let tree_ata = ix.accounts[11].pubkey;
            if ext.ext_amount > 0 {
                let dep = ext.ext_amount as u64;
                if dep > max_deposit_limit {
                    return Err(RailError::Protocol("DepositLimitExceeded".to_string()));
                }
                let src = self.token_accounts.get_mut(&signer_ata).ok_or_else(|| {
                    RailError::Protocol("signer_token_account not found".to_string())
                })?;
                if src.owner != signer || src.mint != mint || src.amount < dep {
                    return Err(RailError::Protocol("invalid signer SPL deposit".to_string()));
                }
                src.amount -= dep;
                let dst = self.token_accounts.get_mut(&tree_ata).ok_or_else(|| {
                    RailError::Protocol("tree_ata not found".to_string())
                })?;
                dst.amount += dep;
            } else if ext.ext_amount < 0 {
                let out = (-ext.ext_amount) as u64;
                let src = self.token_accounts.get_mut(&tree_ata).ok_or_else(|| {
                    RailError::Protocol("tree_ata not found".to_string())
                })?;
                if src.amount < out + ext.fee {
                    return Err(RailError::Protocol("pool insufficient SPL".to_string()));
                }
                src.amount -= out + ext.fee;
                if let Some(dst) = self.token_accounts.get_mut(&recipient_ext) {
                    dst.amount += out;
                }
            }
        }

        self.nullifier_pdas_created.insert(nfs.nullifier0);
        self.nullifier_pdas_created.insert(nfs.nullifier1);

        let (tree_mut, _) = self.trees.get_mut(&tree_pda).expect("tree");
        let idx0 = tree_mut.append(proof.output_commitments[0])?;
        let idx1 = tree_mut.append(proof.output_commitments[1])?;

        let log0 = encode_anchor_event_log(
            is_spl,
            idx0,
            mint,
            proof.output_commitments[0],
            &parsed.encrypted_output1,
        );
        let log1 = encode_anchor_event_log(
            is_spl,
            idx1,
            mint,
            proof.output_commitments[1],
            &parsed.encrypted_output2,
        );
        self.slot += 1;
        let sig = format!("sim_m13_slot_{}_idx_{idx0}", self.slot);
        self.tree_txs
            .entry(tree_pda)
            .or_default()
            .push(PublicPoolTransaction {
                signature: sig.clone(),
                slot: self.slot,
                log_messages: vec![log0, log1],
                program_instructions: vec![ix.data.clone()],
            });
        Ok(sig)
    }
}

fn encode_anchor_event_log(
    is_spl: bool,
    index: u64,
    mint: SolanaPubkey,
    commitment: [u8; 32],
    encrypted_output: &[u8],
) -> String {
    let mut raw = if is_spl {
        anchor_event_discriminator("SplCommitmentData").to_vec()
    } else {
        anchor_event_discriminator("CommitmentData").to_vec()
    };
    index.serialize(&mut raw).expect("u64");
    if is_spl {
        mint.to_bytes().serialize(&mut raw).expect("mint");
    }
    commitment.serialize(&mut raw).expect("comm");
    encrypted_output.to_vec().serialize(&mut raw).expect("enc");
    format!("Program data: {}", BASE64.encode(&raw))
}

struct MockFlashSponsorBackend {
    sim: Arc<Mutex<FullSolanaL1Simulator>>,
    relayer_key: SigningKey,
    sponsor_key: SigningKey,
}

#[async_trait]
impl PublicChainFeed for MockFlashSponsorBackend {
    async fn fetch_tree_account(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<MerkleTreeAccountState, RailError> {
        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push(format!("getAccountInfo:tree:{}", tree_pda.to_base58()));
        let (tree, max_deposit) = guard
            .trees
            .get(tree_pda)
            .ok_or_else(|| RailError::Protocol("tree not found".to_string()))?;
        Ok(MerkleTreeAccountState {
            authority: SolanaPubkey::new([1u8; 32]),
            next_index: tree.next_index(),
            subtrees: [[0u8; 32]; PRIVACY_CASH_MERKLE_HEIGHT as usize],
            root: tree.root(),
            root_history: vec![tree.root(); 100],
            root_index: tree.root_index() as u64,
            max_deposit_amount: *max_deposit,
            height: PRIVACY_CASH_MERKLE_HEIGHT,
            root_history_size: 100,
            bump: 255,
        })
    }

    async fn fetch_global_config(
        &self,
        _global_config_pda: &SolanaPubkey,
    ) -> Result<GlobalConfigState, RailError> {
        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push("getAccountInfo:global_config".to_string());
        Ok(guard.global_config.clone())
    }

    async fn fetch_public_pool_txs(
        &self,
        tree_pda: &SolanaPubkey,
        _program_id: &SolanaPubkey,
        after_slot: u64,
    ) -> Result<Vec<PublicPoolTransaction>, RailError> {
        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push(format!("getSignaturesForAddress:{}", tree_pda.to_base58()));
        Ok(guard
            .tree_txs
            .get(tree_pda)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|t| t.slot >= after_slot)
            .collect())
    }

    async fn fetch_latest_blockhash(&self) -> Result<[u8; 32], RailError> {
        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push("getLatestBlockhash".to_string());
        Ok([0x42u8; 32])
    }

    async fn fetch_account_lamports(&self, pubkey: &SolanaPubkey) -> Result<u64, RailError> {
        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push(format!("getAccountInfo:lamports:{}", pubkey.to_base58()));
        Ok(guard.sol_balances.get(pubkey).copied().unwrap_or(0))
    }

    async fn fetch_owner_token_accounts(
        &self,
        owner: &SolanaPubkey,
    ) -> Result<Vec<ParsedTokenAccount>, RailError> {
        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push(format!("getTokenAccountsByOwner:{}", owner.to_base58()));
        let mut out = Vec::new();
        for acct in guard.token_accounts.values() {
            if acct.owner == *owner {
                // Round-trip through exact binary SPL/Token-2022 TLV parser on every fetch!
                let raw = encode_token_account_data(acct);
                let reparsed =
                    parse_token_account_data(acct.address, acct.program_id, acct.lamports, &raw)?;
                out.push(reparsed);
            }
        }
        Ok(out)
    }

    async fn fetch_address_lookup_table(
        &self,
        alt_address: &SolanaPubkey,
    ) -> Result<AddressLookupTableAccount, RailError> {
        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push(format!("getAccountInfo:alt:{}", alt_address.to_base58()));
        let alt = guard
            .lookup_tables
            .get(alt_address)
            .cloned()
            .ok_or_else(|| RailError::Protocol("ALT not registered".to_string()))?;
        let raw = alt.to_account_data()?;
        AddressLookupTableAccount::from_account_data(*alt_address, &raw)
    }

    async fn send_raw_transaction(&self, tx_bytes: &[u8]) -> Result<String, RailError> {
        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push("sendTransaction".to_string());
        guard.execute_atomic_tx(tx_bytes)
    }
}

#[async_trait]
impl RelayerTransport for MockFlashSponsorBackend {
    async fn fetch_config(
        &self,
        _relayer: &RelayerEndpointConfig,
    ) -> Result<RelayerConfigResponse, RailError> {
        let mut guard = self.sim.lock().expect("lock");
        guard.recorded_relayer_paths.push("/config".to_string());
        Ok(RelayerConfigResponse::default_static())
    }

    async fn submit_sol_withdraw(
        &self,
        _relayer: &RelayerEndpointConfig,
        req: &RelayerSolWithdrawRequest,
    ) -> Result<String, RailError> {
        let ix_data = BASE64
            .decode(&req.serialized_proof)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let parsed = parse_transact_ix_data(&ix_data)?
            .ok_or_else(|| RailError::Protocol("invalid sol withdraw ix".to_string()))?;
        let recipient = SolanaPubkey::from_base58(&req.recipient)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let fee_recipient = SolanaPubkey::from_base58(&req.fee_recipient_account)
            .map_err(|e| RailError::Protocol(e.to_string()))?;

        let relayer_pk = SolanaPubkey::new(self.relayer_key.verifying_key().to_bytes());
        let mut guard = self.sim.lock().expect("lock");
        guard.recorded_relayer_paths.push("/withdraw".to_string());
        let ix = build_sol_transact_instruction(
            &guard.program_id,
            &parsed.proof,
            parsed.ext_data,
            &parsed.encrypted_output1,
            &parsed.encrypted_output2,
            &recipient,
            &fee_recipient,
            &relayer_pk,
        )?;
        let mut signers = BTreeSet::new();
        signers.insert(relayer_pk);
        let sig = guard.execute_privacy_cash_ix(&ix, &signers)?;
        guard.executed_tx_traces.push((
            SolanaTxWireVersion::V0,
            1_150,
            vec![relayer_pk],
            vec![ix],
        ));
        Ok(sig)
    }

    async fn submit_spl_withdraw(
        &self,
        _relayer: &RelayerEndpointConfig,
        req: &RelayerSplWithdrawRequest,
    ) -> Result<String, RailError> {
        let ix_data = BASE64
            .decode(&req.serialized_proof)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let parsed = parse_transact_ix_data(&ix_data)?
            .ok_or_else(|| RailError::Protocol("invalid spl withdraw ix".to_string()))?;
        let mint = SolanaPubkey::from_base58(&req.mint_address)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let recipient = SolanaPubkey::from_base58(&req.recipient)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let recipient_ata = SolanaPubkey::from_base58(&req.recipient_ata)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let fee_ata = SolanaPubkey::from_base58(&req.fee_recipient_token_account)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let relayer_pk = SolanaPubkey::new(self.relayer_key.verifying_key().to_bytes());
        let signer_ata = derive_associated_token_address(&relayer_pk, &mint)?;

        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_relayer_paths
            .push("/withdraw/spl".to_string());
        let ix = build_spl_transact_instruction(
            &guard.program_id,
            &mint,
            &parsed.proof,
            parsed.ext_data,
            &parsed.encrypted_output1,
            &parsed.encrypted_output2,
            &relayer_pk,
            &signer_ata,
            &recipient,
            &recipient_ata,
            &fee_ata,
        )?;
        let mut signers = BTreeSet::new();
        signers.insert(relayer_pk);
        guard.execute_privacy_cash_ix(&ix, &signers)
    }

    async fn submit_signed_deposit(
        &self,
        _relayer: &RelayerEndpointConfig,
        is_spl: bool,
        req: &RelayerSignedDepositRequest,
    ) -> Result<String, RailError> {
        let tx_bytes = BASE64
            .decode(&req.signed_transaction)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        if tx_bytes.len() > MAX_LEGACY_OR_V0_TX_BYTES {
            return Err(RailError::Protocol("relayed deposit exceeds 1232 B".to_string()));
        }
        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_relayer_paths
            .push(if is_spl { "/deposit/spl" } else { "/deposit" }.to_string());
        guard.execute_atomic_tx(&tx_bytes)
    }

    async fn submit_flash_sponsor_spl(
        &self,
        _relayer: &RelayerEndpointConfig,
        req: &RelayerFlashSponsorSplRequest,
    ) -> Result<String, RailError> {
        let partial_bytes = BASE64
            .decode(&req.partially_signed_transaction)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let sponsor_pk = SolanaPubkey::new(self.sponsor_key.verifying_key().to_bytes());
        let (program_id, alts): (SolanaPubkey, Vec<AddressLookupTableAccount>) = {
            let guard = self.sim.lock().expect("lock");
            (guard.program_id, guard.lookup_tables.values().cloned().collect())
        };

        // Non-custodial sponsor verifies all 3 instructions + stealth signature BEFORE co-signing!
        let verified =
            verify_flash_sponsor_spl_tx(&partial_bytes, sponsor_pk, program_id, &alts)?;
        assert_eq!(
            verified.sponsor_advance_lamports,
            PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS
        );

        let (finalized_tx, _sponsor_sig, full_parsed) =
            cosign_partially_signed_tx_as_fee_payer(&partial_bytes, &self.sponsor_key, &alts)?;
        match full_parsed.version {
            SolanaTxWireVersion::V0 | SolanaTxWireVersion::Legacy => {
                assert!(full_parsed.wire_len <= MAX_LEGACY_OR_V0_TX_BYTES);
            }
            SolanaTxWireVersion::V1 => {
                assert!(full_parsed.wire_len <= MAX_V1_TX_BYTES);
            }
        }

        let mut guard = self.sim.lock().expect("lock");
        guard
            .recorded_relayer_paths
            .push("/flash-sponsor/spl".to_string());
        guard.execute_atomic_tx(&finalized_tx)
    }
}

fn assert_zero_sdk_leaks(sim: &FullSolanaL1Simulator) {
    for path in &sim.recorded_relayer_paths {
        assert!(!path.contains("/utxos/indices"), "LEAK #1: {path}");
        assert!(!path.contains("/merkle/proofv2"), "LEAK #2: {path}");
        assert!(!path.contains("/utxos/check"), "LEAK #3: {path}");
    }
    for method in &sim.recorded_rpc_methods {
        assert!(
            !method.contains("getMultipleAccounts"),
            "LEAK #3 (getMultipleAccounts): {method}"
        );
    }
}

fn setup_harness(
    network: NetworkKind,
) -> (
    tempfile::TempDir,
    VaultStorage,
    zk_wallet_core::UnlockedVault,
    PrivacyCashClient,
    Arc<Mutex<FullSolanaL1Simulator>>,
    RelayerEndpointConfig,
    SolanaPubkey,
) {
    let dir = tempdir().expect("tempdir");
    let storage = VaultStorage::with_config(
        dir.path().join("m13_test.vault"),
        Argon2Params::fast_for_tests(),
        default_os_key_protector(),
    );
    let (vault, _mnemonic) = storage
        .create_new("Milestone-1-3-Verification-Pass-2026!", network)
        .expect("create vault");

    let sim = Arc::new(Mutex::new(FullSolanaL1Simulator::new(network)));
    let relayer_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let sponsor_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let relayer_pk = SolanaPubkey::new(relayer_key.verifying_key().to_bytes());
    let sponsor_pk = SolanaPubkey::new(sponsor_key.verifying_key().to_bytes());
    let alt_key = SolanaPubkey::from_base58(PRIVACY_CASH_MAINNET_ALT).expect("alt");

    {
        let mut guard = sim.lock().expect("lock");
        guard.sol_balances.insert(relayer_pk, 10 * LAMPORTS_PER_SOL);
        guard.sol_balances.insert(sponsor_pk, 10 * LAMPORTS_PER_SOL);
        guard.register_protocol_alt(network, alt_key, relayer_pk);
    }

    let backend = Arc::new(MockFlashSponsorBackend {
        sim: sim.clone(),
        relayer_key,
        sponsor_key,
    });
    let cache = Arc::new(Mutex::new(
        PublicSyncCache::open_in_memory().expect("sqlite"),
    ));
    let relayer_cfg = RelayerEndpointConfig::custom_independent(
        "M1.3 Test Relayer + Flash-Sponsor",
        "https://relayer.zk-local.test",
        relayer_pk,
        FeeBasis::GrossDebit,
        Some(alt_key),
        true,
    )
    .with_flash_sponsor(sponsor_pk);

    let keys = zk_privacy_rails::PrivacyCashKeyBundle::derive_from_vault_keys(vault.shielded_keys())
        .expect("keys");
    let client = PrivacyCashClient::with_key_bundle(
        network,
        keys,
        Arc::new(DeterministicTestProver),
        backend.clone(),
        backend,
        cache,
        relayer_cfg.clone(),
    )
    .expect("client");

    (dir, storage, vault, client, sim, relayer_cfg, sponsor_pk)
}

#[tokio::test]
async fn e2e_stealth_receive_sol_auto_shield_exact_zero_and_zero_link_withdrawal() {
    let (_dir, storage, mut vault, client, sim, relayer_cfg, _sponsor_pk) =
        setup_harness(NetworkKind::Mainnet);

    // 1. Issue fresh one-time independent Stealth Receive address.
    let stealth = vault
        .generate_stealth_receive_address("CEX Withdrawal #1".to_string())
        .expect("gen stealth");
    let stealth_pk = SolanaPubkey::from_base58(&stealth.address).expect("pk");
    assert!(!stealth.used);

    // 2. External CEX sends 3.0 SOL to one-time stealth address `S`.
    let incoming_sol = 3 * LAMPORTS_PER_SOL;
    sim.lock()
        .expect("lock")
        .sol_balances
        .insert(stealth_pk, incoming_sol);

    // 3. Auto-shield directly into Master Vault's shielded UTXO pubkey!
    let report = auto_shield_stealth_receive(
        &client,
        &mut vault,
        stealth.index,
        CleanSweepExecutionOptions::default(),
    )
    .await
    .expect("auto-shield SOL");

    let expected_deposit =
        incoming_sol - SOLANA_BASE_SIG_FEE_LAMPORTS - PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS;
    assert_eq!(report.shielded_sol_deposit_lamports, expected_deposit);
    assert_eq!(report.post_sweep_sol_lamports, 0, "Stealth must end at EXACT 0 SOL");
    assert!(report.retired_permanently);
    assert!(report.warnings.is_empty());
    assert_eq!(
        sim.lock()
            .expect("lock")
            .sol_balances
            .get(&stealth_pk)
            .copied()
            .unwrap_or(0),
        0
    );

    // 4. Verify permanent retirement & secret key wipe (persists across vault reload!).
    assert!(matches!(
        vault.sign_with_stealth(stealth.index, b"cannot-reuse"),
        Err(WalletError::StealthAddressRetired)
    ));
    let reopened = storage
        .unlock("Milestone-1-3-Verification-Pass-2026!")
        .expect("reopen");
    assert!(reopened.list_stealth_receive_addresses()[0].used);
    assert!(matches!(
        reopened.sign_with_stealth(stealth.index, b"cannot-reuse-after-reload"),
        Err(WalletError::StealthAddressRetired)
    ));

    // 5. Sync locally & verify Master Vault owns the exact shielded note, then withdraw exact 1.0 SOL
    //    to an isolated Ghost Wallet confirming ZERO on-chain link to `stealth_pk`!
    client.sync_asset("SOL").await.expect("sync");
    assert_eq!(
        client.shielded_balance_units("SOL").expect("bal"),
        expected_deposit
    );

    let ghost = vault
        .create_ghost_compartment("DeFi Session".to_string(), 5 * LAMPORTS_PER_SOL, None)
        .expect("ghost");
    let (_receipt, quote, _bundle) = client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: "SOL".to_string(),
            target_net_units: LAMPORTS_PER_SOL,
            destination_pubkey: ghost.pubkey,
            relayer_url: relayer_cfg.base_url.clone(),
        })
        .await
        .expect("unshield exact 1 SOL");
    assert_eq!(quote.recipient_net_units, LAMPORTS_PER_SOL);
    assert_eq!(
        sim.lock()
            .expect("lock")
            .sol_balances
            .get(&ghost.pubkey)
            .copied()
            .unwrap_or(0),
        LAMPORTS_PER_SOL
    );

    // Zero-link trace verification: `stealth_pk` NEVER appears in Ghost's withdrawal tx accounts!
    let guard = sim.lock().expect("lock");
    let (_, _, withdraw_signers, withdraw_ixs) =
        guard.executed_tx_traces.last().expect("withdraw trace");
    assert!(!withdraw_signers.contains(&stealth_pk));
    for ix in withdraw_ixs {
        assert!(!ix.accounts.iter().any(|a| a.pubkey == stealth_pk));
    }
    assert_zero_sdk_leaks(&guard);
}

#[tokio::test]
async fn e2e_zero_sol_usdc_stealth_receive_1tx_atomic_flash_sponsor_and_tamper_rejection() {
    let (_dir, _storage, mut vault, client, sim, relayer_cfg, sponsor_pk) =
        setup_harness(NetworkKind::Mainnet);

    let usdc_mint = resolve_asset_by_symbol("USDC")
        .expect("usdc")
        .mint_pubkey(NetworkKind::Mainnet);
    let stealth = vault
        .generate_stealth_receive_address("0-SOL USDC Payment".to_string())
        .expect("gen stealth");
    let stealth_pk = SolanaPubkey::from_base58(&stealth.address).expect("pk");
    let stealth_ata = derive_associated_token_address(&stealth_pk, &usdc_mint).expect("ata");
    let usdc_amount = 250_000_000u64; // 250.000000 USDC

    let sponsor_sol_before = sim
        .lock()
        .expect("lock")
        .sol_balances
        .get(&sponsor_pk)
        .copied()
        .unwrap_or(0);

    // Setup exact 0 SOL on stealth wallet + 1 funded USDC ATA (`2,039,280` lamports rent).
    {
        let mut guard = sim.lock().expect("lock");
        guard.sol_balances.insert(stealth_pk, 0);
        guard.token_accounts.insert(
            stealth_ata,
            ParsedTokenAccount {
                address: stealth_ata,
                program_id: spl_token_program_pubkey(),
                program_kind: TokenProgramKind::SplToken,
                lamports: SPL_ATA_RENT_LAMPORTS,
                mint: usdc_mint,
                owner: stealth_pk,
                amount: usdc_amount,
                delegate: None,
                state: SplTokenAccountState::Initialized,
                is_native: None,
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_pending_credit_counter: 0,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            },
        );
    }

    // Execute 1-tx atomic flash-sponsor auto-shield!
    let report = auto_shield_stealth_receive(
        &client,
        &mut vault,
        stealth.index,
        CleanSweepExecutionOptions {
            flash_sponsor_relayer: Some(relayer_cfg.clone()),
            ..Default::default()
        },
    )
    .await
    .expect("0-SOL USDC flash-sponsor must succeed");

    assert_eq!(report.executed_tx_signatures.len(), 1, "must execute in EXACTLY 1 atomic tx");
    assert_eq!(report.post_sweep_sol_lamports, 0, "Stealth must end at EXACT 0 SOL");
    assert_eq!(report.shielded_spl_deposits.len(), 1);
    assert_eq!(report.shielded_spl_deposits[0].0, "USDC");
    assert_eq!(report.shielded_spl_deposits[0].1, usdc_amount);
    assert!(report.retired_permanently);
    assert!(report.warnings.is_empty());

    // Verify wire version & wire size strictly within Solana MTU!
    let (wire_ver, wire_len) = report.tx_wire_versions[0];
    println!(
        "[VERIFIED] 0-SOL USDC 1-tx atomic flash-sponsor wire format: {:?}, {} bytes",
        wire_ver, wire_len
    );
    match wire_ver {
        SolanaTxWireVersion::V0 | SolanaTxWireVersion::Legacy => {
            assert!(wire_len <= MAX_LEGACY_OR_V0_TX_BYTES);
        }
        SolanaTxWireVersion::V1 => {
            assert!(wire_len <= MAX_V1_TX_BYTES);
        }
    }

    // Verify exact on-chain balance deltas!
    {
        let guard = sim.lock().expect("lock");
        assert_eq!(guard.sol_balances.get(&stealth_pk).copied().unwrap_or(0), 0);
        assert!(
            !guard.token_accounts.contains_key(&stealth_ata),
            "Stealth USDC ATA must be CLOSED (0 ATAs remaining)"
        );
        let sponsor_sol_after = guard.sol_balances.get(&sponsor_pk).copied().unwrap_or(0);
        let expected_surplus = SPL_ATA_RENT_LAMPORTS
            - PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS
            - FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS;
        assert_eq!(
            expected_surplus, 122_240,
            "2,039,280 - 1,907,040 - 10,000 = +122,240 lamports exact sponsor surplus"
        );
        assert_eq!(
            sponsor_sol_after,
            sponsor_sol_before + expected_surplus,
            "Sponsor net SOL delta must equal +122,240 lamports"
        );
        assert_zero_sdk_leaks(&guard);
    }

    // Verify Master Vault locally decrypts the exact 250 USDC shielded UTXO!
    client.sync_asset("USDC").await.expect("sync USDC");
    assert_eq!(
        client.shielded_balance_units("USDC").expect("usdc bal"),
        usdc_amount
    );

    // Adversarial check 1: rent-theft / griefing attack where rogue stealth signs a 2-signer tx
    // transferring sponsor's 1,907,040 lamports AND closing ATA back to `rogue_pk` (NOT `sponsor_pk`)!
    let rogue_stealth = SigningKey::from_bytes(&[0x99u8; 32]);
    let rogue_pk = SolanaPubkey::new(rogue_stealth.verifying_key().to_bytes());
    let rogue_ata = derive_associated_token_address(&rogue_pk, &usdc_mint).expect("rogue ata");
    let ix_transfer = zk_privacy_rails::build_system_transfer_ix(
        &sponsor_pk,
        &rogue_pk,
        PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS,
    );
    let ix_steal_rent = zk_privacy_rails::build_spl_close_account_ix(
        &spl_token_program_pubkey(),
        &rogue_ata,
        &rogue_pk, // Malicious: tries to keep ATA rent instead of refunding sponsor!
        &rogue_pk,
    );
    let partial_grief = zk_privacy_rails::build_partially_signed_tx_for_sponsor(
        sponsor_pk,
        &rogue_stealth,
        &[0x11u8; 32],
        &[ix_transfer, ix_steal_rent],
        &[],
        zk_privacy_rails::TxV1Config::privacy_cash_default(),
    )
    .expect("build 2-signer griefing partial tx");
    let program_id = client.program_pubkey();
    assert!(
        verify_flash_sponsor_spl_tx(&partial_grief.tx_bytes, sponsor_pk, program_id, &[]).is_err(),
        "sponsor must reject rent-griefing tx missing TransactSpl or redirecting CloseAccount rent"
    );

    // Adversarial check 2: 1-bit tamper of a partially-signed flash-sponsor tx (simulating a
    // malicious sponsor altering any byte before co-signing) MUST fail stealth Ed25519 verification!
    let mut tampered = partial_grief.tx_bytes.clone();
    tampered[20] ^= 0x01; // flip 1 bit inside signed message header/blockhash
    assert!(
        zk_privacy_rails::inspect_partially_signed_tx(&tampered, &[]).is_err(),
        "1-bit tamper of partially-signed flash-sponsor tx must fail Ed25519 verification"
    );
}

#[tokio::test]
async fn e2e_clean_sweep_and_burn_spl_token2022_harvest_confidential_wsol_frozen_skip_and_retire() {
    let (_dir, storage, mut vault, client, sim, _relayer_cfg, _sponsor_pk) =
        setup_harness(NetworkKind::Mainnet);

    let ghost = vault
        .create_ghost_compartment("Trading Burner".to_string(), 10 * LAMPORTS_PER_SOL, None)
        .expect("create ghost");
    let ghost_pk = ghost.pubkey;

    let usdc_mint = resolve_asset_by_symbol("USDC")
        .expect("usdc")
        .mint_pubkey(NetworkKind::Mainnet);
    let wsol_mint = SolanaPubkey::from_base58(WRAPPED_SOL_MINT_STR).expect("wsol");
    let spam_spl_mint = SolanaPubkey::new([0xA1u8; 32]);
    let t22_fee_mint = SolanaPubkey::new([0xB2u8; 32]);
    let t22_conf_proved_mint = SolanaPubkey::new([0xC3u8; 32]);
    let t22_conf_unproved_mint = SolanaPubkey::new([0xD4u8; 32]);
    let frozen_scam_mint = SolanaPubkey::new([0xE5u8; 32]);

    let ata_usdc = derive_associated_token_address(&ghost_pk, &usdc_mint).expect("ata");
    let ata_wsol = derive_associated_token_address(&ghost_pk, &wsol_mint).expect("ata");
    let ata_spam = derive_associated_token_address(&ghost_pk, &spam_spl_mint).expect("ata");
    let ata_t22_fee = derive_associated_token_address_for_program(
        &ghost_pk,
        &t22_fee_mint,
        &token_2022_program_pubkey(),
    )
    .expect("ata");
    let ata_t22_conf_ok = derive_associated_token_address_for_program(
        &ghost_pk,
        &t22_conf_proved_mint,
        &token_2022_program_pubkey(),
    )
    .expect("ata");
    let ata_t22_conf_skip = derive_associated_token_address_for_program(
        &ghost_pk,
        &t22_conf_unproved_mint,
        &token_2022_program_pubkey(),
    )
    .expect("ata");
    let ata_frozen_scam = derive_associated_token_address(&ghost_pk, &frozen_scam_mint).expect("ata");

    let initial_sol = 1_500_000_000u64; // 1.5 SOL
    let usdc_amount = 50_000_000u64; // 50 USDC
    let wsol_lamports = 250_000_000u64 + SPL_ATA_RENT_LAMPORTS; // 0.25 WSOL + rent
    let t22_fee_rent = 2_129_760u64;
    let t22_conf_rent = 3_500_000u64;

    {
        let mut guard = sim.lock().expect("lock");
        guard.sol_balances.insert(ghost_pk, initial_sol);

        // 0. Supported Privacy Cash SPL (50 USDC) -> self-funded shield + close
        guard.token_accounts.insert(
            ata_usdc,
            ParsedTokenAccount {
                address: ata_usdc,
                program_id: spl_token_program_pubkey(),
                program_kind: TokenProgramKind::SplToken,
                lamports: SPL_ATA_RENT_LAMPORTS,
                mint: usdc_mint,
                owner: ghost_pk,
                amount: usdc_amount,
                delegate: None,
                state: SplTokenAccountState::Initialized,
                is_native: None,
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_pending_credit_counter: 0,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            },
        );
        // 1. Native WSOL -> direct CloseAccount unwrap (NO Burn!)
        guard.token_accounts.insert(
            ata_wsol,
            ParsedTokenAccount {
                address: ata_wsol,
                program_id: spl_token_program_pubkey(),
                program_kind: TokenProgramKind::SplToken,
                lamports: wsol_lamports,
                mint: wsol_mint,
                owner: ghost_pk,
                amount: 250_000_000,
                delegate: None,
                state: SplTokenAccountState::Initialized,
                is_native: Some(SPL_ATA_RENT_LAMPORTS),
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_pending_credit_counter: 0,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            },
        );
        // 2. Spam legacy SPL token -> Burn + CloseAccount
        guard.token_accounts.insert(
            ata_spam,
            ParsedTokenAccount {
                address: ata_spam,
                program_id: spl_token_program_pubkey(),
                program_kind: TokenProgramKind::SplToken,
                lamports: SPL_ATA_RENT_LAMPORTS,
                mint: spam_spl_mint,
                owner: ghost_pk,
                amount: 999_999,
                delegate: None,
                state: SplTokenAccountState::Initialized,
                is_native: None,
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_pending_credit_counter: 0,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            },
        );
        // 3. Token-2022 Transfer-Fee account (777 withheld fee + 50,000 spam) -> Harvest + Burn + Close!
        guard.token_accounts.insert(
            ata_t22_fee,
            ParsedTokenAccount {
                address: ata_t22_fee,
                program_id: token_2022_program_pubkey(),
                program_kind: TokenProgramKind::Token2022,
                lamports: t22_fee_rent,
                mint: t22_fee_mint,
                owner: ghost_pk,
                amount: 50_000,
                delegate: None,
                state: SplTokenAccountState::Initialized,
                is_native: None,
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 777,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_pending_credit_counter: 0,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            },
        );
        // 4. Token-2022 Confidential Transfer with proof context -> ApplyPending + EmptyAccount + Close!
        guard.token_accounts.insert(
            ata_t22_conf_ok,
            ParsedTokenAccount {
                address: ata_t22_conf_ok,
                program_id: token_2022_program_pubkey(),
                program_kind: TokenProgramKind::Token2022,
                lamports: t22_conf_rent,
                mint: t22_conf_proved_mint,
                owner: ghost_pk,
                amount: 0,
                delegate: None,
                state: SplTokenAccountState::Initialized,
                is_native: None,
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: true,
                confidential_available_nonzero: true,
                confidential_pending_credit_counter: 2,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            },
        );
        // 5. Token-2022 Confidential Transfer WITHOUT proof context -> safely skip with warning!
        guard.token_accounts.insert(
            ata_t22_conf_skip,
            ParsedTokenAccount {
                address: ata_t22_conf_skip,
                program_id: token_2022_program_pubkey(),
                program_kind: TokenProgramKind::Token2022,
                lamports: t22_conf_rent,
                mint: t22_conf_unproved_mint,
                owner: ghost_pk,
                amount: 0,
                delegate: None,
                state: SplTokenAccountState::Initialized,
                is_native: None,
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: true,
                confidential_pending_credit_counter: 0,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            },
        );
        // 6. Frozen non-zero scam ATA -> MUST safely skip + emit trapped-rent warning without aborting!
        guard.token_accounts.insert(
            ata_frozen_scam,
            ParsedTokenAccount {
                address: ata_frozen_scam,
                program_id: spl_token_program_pubkey(),
                program_kind: TokenProgramKind::SplToken,
                lamports: SPL_ATA_RENT_LAMPORTS,
                mint: frozen_scam_mint,
                owner: ghost_pk,
                amount: 1_000_000,
                delegate: None,
                state: SplTokenAccountState::Frozen,
                is_native: None,
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_pending_credit_counter: 0,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            },
        );
    }

    let mut options = CleanSweepExecutionOptions::default();
    options.confidential_contexts.insert(
        ata_t22_conf_ok,
        ConfidentialCleanupContext {
            new_decryptable_available_balance: [0x22u8; 36],
            withdraw_instructions: Vec::new(),
            empty_proof_account: sysvar_instructions_pubkey(),
            empty_proof_instruction_offset: 0,
            inline_verify_zero_ciphertext_ix: None,
        },
    );

    let report = clean_sweep_and_retire_ghost(&client, &mut vault, ghost.id, options)
        .await
        .expect("Clean Sweep & Burn must succeed despite frozen scam ATA and unproved confidential ATA");

    // 1. Exact `0 SOL` post-sweep balance!
    assert_eq!(report.post_sweep_sol_lamports, 0, "Ghost must end at EXACT 0 SOL");
    assert_eq!(report.plan.external_rent_topup_lamports, 0);
    assert_eq!(report.plan.dust_sent_to_other_user_wallet_lamports, 0);
    assert!(report.retired_permanently);

    // 2. Exactly 2 warnings: frozen non-zero scam ATA + unproved confidential ATA.
    assert_eq!(report.warnings.len(), 2);
    assert!(report.warnings.iter().any(|w| {
        w.reason == SkipReason::FrozenNonZeroAccount
            && w.trapped_rent_lamports == SPL_ATA_RENT_LAMPORTS
            && w.stranded_token_balance == 1_000_000
    }));
    assert!(report.warnings.iter().any(|w| {
        w.reason == SkipReason::NonEmptyConfidentialBalanceWithoutProof
            && w.trapped_rent_lamports == t22_conf_rent
    }));
    assert_eq!(
        report.plan.trapped_rent_lamports,
        SPL_ATA_RENT_LAMPORTS + t22_conf_rent
    );

    // 3. Verify all 5 closeable ATAs were deleted on-chain, Token-2022 withheld fees harvested,
    //    and ONLY the 2 skipped accounts remain!
    {
        let guard = sim.lock().expect("lock");
        assert_eq!(guard.sol_balances.get(&ghost_pk).copied().unwrap_or(0), 0);
        assert!(!guard.token_accounts.contains_key(&ata_usdc));
        assert!(!guard.token_accounts.contains_key(&ata_wsol));
        assert!(!guard.token_accounts.contains_key(&ata_spam));
        assert!(!guard.token_accounts.contains_key(&ata_t22_fee));
        assert!(!guard.token_accounts.contains_key(&ata_t22_conf_ok));
        assert!(guard.token_accounts.contains_key(&ata_frozen_scam));
        assert!(guard.token_accounts.contains_key(&ata_t22_conf_skip));
        assert_eq!(
            guard.mint_harvested_fees.get(&t22_fee_mint).copied(),
            Some(777),
            "Token-2022 HarvestWithheldTokensToMint must have moved 777 withheld fee units to mint"
        );
        assert_zero_sdk_leaks(&guard);
    }

    // 4. Verify Master Vault received exact shielded 50 USDC AND exact reclaimed+remaining SOL!
    client.sync_asset("USDC").await.expect("sync USDC");
    client.sync_asset("SOL").await.expect("sync SOL");
    assert_eq!(
        client.shielded_balance_units("USDC").expect("usdc bal"),
        usdc_amount
    );
    let expected_reclaimed_self =
        SPL_ATA_RENT_LAMPORTS + wsol_lamports + SPL_ATA_RENT_LAMPORTS + t22_fee_rent + t22_conf_rent;
    let expected_sol_deposit = initial_sol + expected_reclaimed_self
        - 2 * PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS // 1 for USDC transact_spl + 1 for SOL transact
        - 3 * SOLANA_BASE_SIG_FEE_LAMPORTS; // 1 cleanup tx + 1 USDC tx + 1 SOL tx
    assert_eq!(report.shielded_sol_deposit_lamports, expected_sol_deposit);
    assert_eq!(
        client.shielded_balance_units("SOL").expect("sol bal"),
        expected_sol_deposit
    );

    // 5. Verify Ghost Compartment is permanently retired & secret key destroyed across reload!
    let ghost_after = vault.get_ghost_compartment(ghost.id).expect("exists");
    assert_eq!(ghost_after.risk_badge(), GhostRiskBadge::RetiredLocked);
    assert!(matches!(
        vault.sign_with_ghost(ghost.id, b"post-retire-sign"),
        Err(WalletError::GhostRetired)
    ));
    let reopened = storage
        .unlock("Milestone-1-3-Verification-Pass-2026!")
        .expect("reopen");
    assert!(matches!(
        reopened.sign_with_ghost(ghost.id, b"post-reload-sign"),
        Err(WalletError::GhostRetired)
    ));
}

#[tokio::test]
async fn e2e_sub_dust_sol_abandoned_in_place_never_cross_funded_and_permanently_retired() {
    let (_dir, _storage, mut vault, client, sim, _relayer_cfg, _sponsor_pk) =
        setup_harness(NetworkKind::Mainnet);

    // Case A: Stealth Receive with 0.0015 SOL (< 0.00192 SOL dust floor)
    let stealth = vault
        .generate_stealth_receive_address("Sub-Dust Stealth".to_string())
        .expect("stealth");
    let stealth_pk = SolanaPubkey::from_base58(&stealth.address).expect("pk");
    sim.lock()
        .expect("lock")
        .sol_balances
        .insert(stealth_pk, 1_500_000);

    let stealth_report = auto_shield_stealth_receive(
        &client,
        &mut vault,
        stealth.index,
        CleanSweepExecutionOptions::default(),
    )
    .await
    .expect("sub-dust stealth");
    assert!(stealth_report.executed_tx_signatures.is_empty());
    assert_eq!(stealth_report.post_sweep_sol_lamports, 1_500_000);
    assert_eq!(stealth_report.plan.external_rent_topup_lamports, 0);
    assert_eq!(stealth_report.plan.dust_sent_to_other_user_wallet_lamports, 0);
    assert!(matches!(
        stealth_report.plan.sol_disposition,
        SolDisposition::AbandonSubDustInPlace {
            abandoned_lamports: 1_500_000,
            ..
        }
    ));
    assert!(stealth_report.retired_permanently);
    assert!(matches!(
        vault.sign_with_stealth(stealth.index, b"retired"),
        Err(WalletError::StealthAddressRetired)
    ));

    // Case B: Ghost Wallet at exact boundary `STEALTH_SOL_DUST_FLOOR_LAMPORTS` (`1,920,000` lamports)
    let ghost = vault
        .create_ghost_compartment("Sub-Dust Ghost".to_string(), LAMPORTS_PER_SOL, None)
        .expect("ghost");
    sim.lock()
        .expect("lock")
        .sol_balances
        .insert(ghost.pubkey, STEALTH_SOL_DUST_FLOOR_LAMPORTS);

    let ghost_report = clean_sweep_and_retire_ghost(
        &client,
        &mut vault,
        ghost.id,
        CleanSweepExecutionOptions::default(),
    )
    .await
    .expect("sub-dust ghost");
    assert!(ghost_report.executed_tx_signatures.is_empty());
    assert_eq!(
        ghost_report.post_sweep_sol_lamports,
        STEALTH_SOL_DUST_FLOOR_LAMPORTS
    );
    assert!(ghost_report.retired_permanently);
    assert!(matches!(
        vault.sign_with_ghost(ghost.id, b"retired"),
        Err(WalletError::GhostRetired)
    ));
    assert!(
        sim.lock().expect("lock").executed_tx_traces.is_empty(),
        "zero on-chain transactions may be broadcast for abandoned sub-dust wallets"
    );
}

#[tokio::test]
async fn e2e_opt_in_user_budgeted_prewarming_default_off_enforces_cap_and_fee_budget() {
    let (_dir, _storage, mut vault, client, sim, relayer_cfg, _sponsor_pk) =
        setup_harness(NetworkKind::Mainnet);

    // Seed Master Vault with 10 SOL shielded balance via one-time stealth receive.
    let seed_stealth = vault
        .generate_stealth_receive_address("Initial Funding".to_string())
        .expect("stealth");
    let seed_pk = SolanaPubkey::from_base58(&seed_stealth.address).expect("pk");
    sim.lock()
        .expect("lock")
        .sol_balances
        .insert(seed_pk, 10 * LAMPORTS_PER_SOL);
    auto_shield_stealth_receive(
        &client,
        &mut vault,
        seed_stealth.index,
        CleanSweepExecutionOptions::default(),
    )
    .await
    .expect("seed shield");

    let rpc_count_before = sim.lock().expect("lock").recorded_rpc_methods.len();
    let relayer_count_before = sim.lock().expect("lock").recorded_relayer_paths.len();

    // 1. Default OFF: MUST skip immediately with ZERO RPC/relayer calls and ZERO fees burned!
    assert!(!vault.prewarm_config().enabled);
    assert_eq!(vault.prewarm_config().max_ready_ghosts, 1);
    let off_outcome = run_prewarm_cycle_once(&client, &mut vault, &relayer_cfg.base_url)
        .await
        .expect("prewarm off");
    assert!(matches!(
        off_outcome,
        PreWarmTickOutcome::Skipped {
            violation: PolicyViolation::PreWarmDisabled
        }
    ));
    assert_eq!(
        sim.lock().expect("lock").recorded_rpc_methods.len(),
        rpc_count_before,
        "default-OFF pre-warming must make ZERO RPC calls"
    );
    assert_eq!(
        sim.lock().expect("lock").recorded_relayer_paths.len(),
        relayer_count_before,
        "default-OFF pre-warming must make ZERO relayer calls"
    );

    // 2. Explicitly opt-in with max_ready_ghosts = 1, 1 SOL clean chunk, 1 SOL cap,
    //    and 0.015 SOL (15,000,000 lamports) fee budget — enough for ONE 1-SOL withdrawal
    //    (`~0.009534 SOL` fee), NOT two!
    vault
        .update_prewarm_config(PreWarmPolicyConfig {
            enabled: true,
            max_ready_ghosts: 1,
            max_fee_budget_lamports: 15_000_000,
            chunk_lamports: LAMPORTS_PER_SOL,
            per_ghost_funding_cap_lamports: LAMPORTS_PER_SOL,
        })
        .expect("enable opt-in pre-warming");

    // Cycle 1: Pre-warms 1 isolated Ghost with exact 1.000000000 SOL clean round chunk!
    let cycle1 = run_prewarm_cycle_once(&client, &mut vault, &relayer_cfg.base_url)
        .await
        .expect("cycle 1");
    let (prewarmed_ghost, fee_spent_1) = match cycle1 {
        PreWarmTickOutcome::PreWarmed {
            ghost,
            quote,
            updated_budget,
            ..
        } => {
            assert!(ghost.prewarmed);
            assert_eq!(ghost.total_funded_lamports, LAMPORTS_PER_SOL);
            assert_eq!(ghost.funding_cap_lamports, LAMPORTS_PER_SOL);
            assert_eq!(quote.recipient_net_units, LAMPORTS_PER_SOL);
            assert!(quote.total_fee_units > 9_000_000 && quote.total_fee_units < 10_000_000);
            assert_eq!(updated_budget.fee_spent_lamports, quote.total_fee_units);
            assert_eq!(updated_budget.total_prewarmed_count, 1);
            assert_eq!(
                sim.lock()
                    .expect("lock")
                    .sol_balances
                    .get(&ghost.pubkey)
                    .copied()
                    .unwrap_or(0),
                LAMPORTS_PER_SOL
            );
            (*ghost, quote.total_fee_units)
        }
        other => panic!("expected PreWarmed on cycle 1, got {:?}", other),
    };
    assert_eq!(vault.count_ready_prewarmed_ghosts(), 1);
    // Ghost funding cap from policy.rs is enforced on the pre-warmed Ghost!
    assert!(matches!(
        vault.record_ghost_funding(prewarmed_ghost.id, 1),
        Err(WalletError::PolicyViolation(
            PolicyViolation::GhostFundingCapExceeded { .. }
        ))
    ));

    // Cycle 2 while ready Ghost is still active: MUST skip at max_ready_ghosts = 1 with ZERO calls!
    let rpc_before_c2 = sim.lock().expect("lock").recorded_rpc_methods.len();
    let cycle2 = run_prewarm_cycle_once(&client, &mut vault, &relayer_cfg.base_url)
        .await
        .expect("cycle 2");
    assert!(matches!(
        cycle2,
        PreWarmTickOutcome::Skipped {
            violation: PolicyViolation::PreWarmReadyCapReached {
                current_ready: 1,
                max_ready: 1
            }
        }
    ));
    assert_eq!(
        sim.lock().expect("lock").recorded_rpc_methods.len(),
        rpc_before_c2
    );

    // Retire the pre-warmed Ghost via Clean Sweep so `current_ready == 0`.
    clean_sweep_and_retire_ghost(
        &client,
        &mut vault,
        prewarmed_ghost.id,
        CleanSweepExecutionOptions::default(),
    )
    .await
    .expect("retire prewarmed ghost");
    assert_eq!(vault.count_ready_prewarmed_ghosts(), 0);

    // Cycle 3: Fee budget ceiling (`~9.53M + ~9.53M > 15M`) MUST block without burning a single lamport!
    let cycle3 = run_prewarm_cycle_once(&client, &mut vault, &relayer_cfg.base_url)
        .await
        .expect("cycle 3");
    assert!(matches!(
        cycle3,
        PreWarmTickOutcome::Skipped {
            violation: PolicyViolation::PreWarmFeeBudgetExceeded { .. }
        }
    ));
    assert_eq!(vault.prewarm_budget().fee_spent_lamports, fee_spent_1);
    assert_eq!(vault.count_ready_prewarmed_ghosts(), 0);
    assert_zero_sdk_leaks(&sim.lock().expect("lock"));
}

#[tokio::test]
async fn adversarial_flash_sponsor_rejects_v1_priority_fee_drain_v0_cu_price_drain_and_writable_sponsor() {
    let (_dir, _storage, mut vault, client, sim, relayer_cfg, sponsor_pk) =
        setup_harness(NetworkKind::Mainnet);

    let usdc_mint = resolve_asset_by_symbol("USDC")
        .expect("usdc")
        .mint_pubkey(NetworkKind::Mainnet);
    let stealth = vault
        .generate_stealth_receive_address("Adversarial Priority Fee Target".to_string())
        .expect("stealth");
    let stealth_pk = SolanaPubkey::from_base58(&stealth.address).expect("pk");
    let stealth_key = vault
        .stealth_signing_key_for_sweep(stealth.index)
        .expect("stealth key");
    let stealth_ata = derive_associated_token_address(&stealth_pk, &usdc_mint).expect("ata");

    // Prepare a real proven `transact_spl` instruction.
    let (_proven, transact_spl_ix) = client
        .prepare_deposit_instruction("USDC", 100_000_000, &stealth_pk, &relayer_cfg)
        .await
        .expect("prepare deposit");
    let ix0_transfer = zk_privacy_rails::build_system_transfer_ix(
        &sponsor_pk,
        &stealth_pk,
        PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS,
    );
    let ix2_close = zk_privacy_rails::build_spl_close_account_ix(
        &spl_token_program_pubkey(),
        &stealth_ata,
        &sponsor_pk,
        &stealth_pk,
    );
    let program_id = client.program_pubkey();
    let bh = [0x77u8; 32];

    // Attack 1 (HIGH): SIMD-0385 v1 10 SOL priority_fee_lamports drain against sponsor fee payer!
    let mut drain_v1_cfg = zk_privacy_rails::TxV1Config::privacy_cash_default();
    drain_v1_cfg.priority_fee_lamports = Some(10 * LAMPORTS_PER_SOL);
    let partial_v1_drain = zk_privacy_rails::build_partially_signed_tx_for_sponsor(
        sponsor_pk,
        &stealth_key,
        &bh,
        &[ix0_transfer.clone(), transact_spl_ix.clone(), ix2_close.clone()],
        &[],
        drain_v1_cfg,
    )
    .expect("build v1 drain");
    assert_eq!(partial_v1_drain.version, SolanaTxWireVersion::V1);
    let err = verify_flash_sponsor_spl_tx(&partial_v1_drain.tx_bytes, sponsor_pk, program_id, &[])
        .expect_err("10 SOL v1 priority_fee_lamports drain MUST be rejected");
    assert!(
        err.to_string().contains("priority_fee_lamports"),
        "unexpected error: {err}"
    );

    // Attack 2: SIMD-0385 v1 excessive compute_unit_limit (> 600_000) rejected.
    let mut big_cu_cfg = zk_privacy_rails::TxV1Config::privacy_cash_default();
    big_cu_cfg.compute_unit_limit = Some(1_000_000);
    let partial_v1_big_cu = zk_privacy_rails::build_partially_signed_tx_for_sponsor(
        sponsor_pk,
        &stealth_key,
        &bh,
        &[ix0_transfer.clone(), transact_spl_ix.clone(), ix2_close.clone()],
        &[],
        big_cu_cfg,
    )
    .expect("build v1 big cu");
    assert!(
        verify_flash_sponsor_spl_tx(&partial_v1_big_cu.tx_bytes, sponsor_pk, program_id, &[])
            .is_err(),
        "v1 compute_unit_limit > 600_000 MUST be rejected"
    );

    // Positive control on v1: exact cap priority_fee_lamports == 50_000 succeeds!
    let mut ok_v1_cfg = zk_privacy_rails::TxV1Config::privacy_cash_default();
    ok_v1_cfg.priority_fee_lamports = Some(zk_privacy_rails::MAX_FLASH_SPONSOR_PRIORITY_FEE_LAMPORTS);
    let partial_v1_ok = zk_privacy_rails::build_partially_signed_tx_for_sponsor(
        sponsor_pk,
        &stealth_key,
        &bh,
        &[ix0_transfer.clone(), transact_spl_ix.clone(), ix2_close.clone()],
        &[],
        ok_v1_cfg,
    )
    .expect("build ok v1");
    verify_flash_sponsor_spl_tx(&partial_v1_ok.tx_bytes, sponsor_pk, program_id, &[])
        .expect("bounded v1 priority fee <= 50,000 lamports must succeed");

    // Helper to compile a compact v0+ALT partially-signed tx (<= 1,232 B) with custom ComputeBudget ixs
    // using a compact dummy encrypted_output pair so the v0 wire format itself is directly exercised.
    let alt = sim
        .lock()
        .expect("lock")
        .lookup_tables
        .values()
        .next()
        .cloned()
        .expect("alt");
    let mut compact_spl_ix = transact_spl_ix.clone();
    let parsed_spl = parse_transact_ix_data(&compact_spl_ix.data)
        .expect("parse")
        .expect("some");
    compact_spl_ix.data = zk_privacy_rails::serialize_transact_ix_data(
        &parsed_spl.proof,
        parsed_spl.ext_data,
        &[1u8; 8],
        &[2u8; 8],
        true,
    )
    .expect("compact ser");

    let build_v0_partial = |ixs: &[SolanaInstruction]| -> Vec<u8> {
        let (msg, signers) =
            zk_privacy_rails::compile_v0_message(sponsor_pk, &bh, ixs, std::slice::from_ref(&alt))
                .expect("compile v0");
        assert_eq!(signers, vec![sponsor_pk, stealth_pk]);
        let mut tx = vec![2u8]; // short_u16(2)
        tx.extend_from_slice(&[0u8; 64]); // sponsor slot 0
        use ed25519_dalek::Signer as _;
        tx.extend_from_slice(&stealth_key.sign(&msg).to_bytes()); // stealth slot 1
        tx.extend_from_slice(&msg);
        assert!(
            tx.len() <= MAX_LEGACY_OR_V0_TX_BYTES,
            "v0 test tx must fit <= 1232 B, got {}",
            tx.len()
        );
        tx
    };

    // Attack 3 (HIGH): v0 SetComputeUnitPrice 10 SOL drain (400_000 CU * 25_000_000 micro-lamports/CU = 10 SOL)!
    let v0_drain_tx = build_v0_partial(&[
        zk_privacy_rails::build_compute_unit_limit_ix(400_000),
        zk_privacy_rails::build_compute_unit_price_ix(25_000_000),
        ix0_transfer.clone(),
        compact_spl_ix.clone(),
        ix2_close.clone(),
    ]);
    let err = verify_flash_sponsor_spl_tx(
        &v0_drain_tx,
        sponsor_pk,
        program_id,
        std::slice::from_ref(&alt),
    )
    .expect_err("v0 10 SOL SetComputeUnitPrice drain MUST be rejected");
    assert!(
        err.to_string().contains("SetComputeUnitPrice"),
        "unexpected error: {err}"
    );

    // Attack 4: v0 omitted SetComputeUnitLimit (defaults to 3 * 200_000 = 600_000 CU) +
    // SetComputeUnitPrice(100_000) -> 60_000 lamports > 50_000 cap MUST be rejected!
    let v0_default_cu_drain = build_v0_partial(&[
        zk_privacy_rails::build_compute_unit_price_ix(100_000),
        ix0_transfer.clone(),
        compact_spl_ix.clone(),
        ix2_close.clone(),
    ]);
    assert!(
        verify_flash_sponsor_spl_tx(
            &v0_default_cu_drain,
            sponsor_pk,
            program_id,
            std::slice::from_ref(&alt),
        )
        .is_err(),
        "v0 omitted CU limit defaults to 600k CU -> 60,000 lamports > 50,000 cap MUST be rejected"
    );

    // Attack 5: v0 disallowed/unknown ComputeBudget tag (tag == 1 RequestHeapFrame) rejected!
    let bad_cb_ix = SolanaInstruction {
        program_id: SolanaPubkey::from_base58("ComputeBudget111111111111111111111111111111")
            .expect("cb"),
        accounts: Vec::new(),
        data: vec![1u8, 0, 0, 1, 0],
    };
    let v0_bad_cb = build_v0_partial(&[
        bad_cb_ix,
        ix0_transfer.clone(),
        compact_spl_ix.clone(),
        ix2_close.clone(),
    ]);
    assert!(
        verify_flash_sponsor_spl_tx(
            &v0_bad_cb,
            sponsor_pk,
            program_id,
            std::slice::from_ref(&alt),
        )
        .is_err(),
        "disallowed ComputeBudget tag MUST be rejected"
    );

    // Positive control on v0: bounded SetComputeUnitLimit(400_000) + SetComputeUnitPrice(100_000)
    // = 40,000 lamports <= 50,000 cap succeeds!
    let v0_ok_tx = build_v0_partial(&[
        zk_privacy_rails::build_compute_unit_limit_ix(400_000),
        zk_privacy_rails::build_compute_unit_price_ix(100_000),
        ix0_transfer.clone(),
        compact_spl_ix.clone(),
        ix2_close.clone(),
    ]);
    verify_flash_sponsor_spl_tx(
        &v0_ok_tx,
        sponsor_pk,
        program_id,
        std::slice::from_ref(&alt),
    )
    .expect("bounded v0 CU limit + price (40,000 lamports <= 50,000) must succeed");

    // Attack 6: sponsor_pubkey passed as writable account in ops[1] (transact_spl) MUST be rejected!
    let mut writable_sponsor_spl_ix = transact_spl_ix.clone();
    writable_sponsor_spl_ix.accounts[12].pubkey = sponsor_pk;
    writable_sponsor_spl_ix.accounts[12].is_writable = true;
    let partial_writable_sponsor = zk_privacy_rails::build_partially_signed_tx_for_sponsor(
        sponsor_pk,
        &stealth_key,
        &bh,
        &[ix0_transfer, writable_sponsor_spl_ix, ix2_close],
        &[],
        zk_privacy_rails::TxV1Config::privacy_cash_default(),
    )
    .expect("build writable sponsor");
    let err = verify_flash_sponsor_spl_tx(
        &partial_writable_sponsor.tx_bytes,
        sponsor_pk,
        program_id,
        &[],
    )
    .expect_err("writable sponsor_pubkey inside transact_spl MUST be rejected");
    assert!(
        err.to_string().contains("writable account"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn e2e_prewarm_failed_withdrawal_recovers_without_deadlock_or_duplicates_and_uses_relayer_url() {
    let (_dir, _storage, mut vault, client, sim, relayer_cfg, _sponsor_pk) =
        setup_harness(NetworkKind::Mainnet);

    // Register a SECOND custom relayer with `FeeBasis::NetOutput` (NOT active!) so we verify
    // `run_prewarm_cycle_once` resolves `relayer_url` consistently for both quote AND withdraw.
    let secondary_url = "https://secondary-net-basis.zk-local.test";
    let secondary_relayer = RelayerEndpointConfig::custom_independent(
        "Secondary NetOutput Relayer",
        secondary_url,
        relayer_cfg.fee_recipient,
        FeeBasis::NetOutput,
        relayer_cfg.lookup_table_address,
        true,
    );
    client
        .add_relayer(secondary_relayer.clone(), false)
        .expect("add secondary relayer");
    assert_ne!(
        client.active_relayer().expect("active").base_url,
        secondary_url
    );

    vault
        .update_prewarm_config(PreWarmPolicyConfig {
            enabled: true,
            max_ready_ghosts: 1,
            max_fee_budget_lamports: 15_000_000,
            chunk_lamports: LAMPORTS_PER_SOL,
            per_ghost_funding_cap_lamports: LAMPORTS_PER_SOL,
        })
        .expect("enable pre-warming");

    // Attempt 1: Master Vault has 0 shielded SOL -> withdrawal FAILS AFTER reserving Ghost #1!
    let failed = run_prewarm_cycle_once(&client, &mut vault, secondary_url).await;
    assert!(
        failed.is_err(),
        "pre-warming with 0 shielded balance must fail during withdrawal"
    );
    assert_eq!(
        vault.count_ready_prewarmed_ghosts(),
        0,
        "unfunded reserved pre-warmed ghost must NOT count as ready (prevents deadlock!)"
    );
    assert_eq!(vault.prewarm_budget().fee_spent_lamports, 0);
    assert_eq!(vault.list_ghost_compartments().len(), 1);
    let reserved_ghost_id = vault.list_ghost_compartments()[0].id;
    let reserved_ghost_pk = vault.list_ghost_compartments()[0].pubkey;
    assert_eq!(vault.list_ghost_compartments()[0].total_funded_lamports, 0);

    // Now fund Master Vault with 5 SOL via one-time Stealth Receive and retry pre-warming!
    let stealth = vault
        .generate_stealth_receive_address("Top-up Before Retry".to_string())
        .expect("stealth");
    let stealth_pk = SolanaPubkey::from_base58(&stealth.address).expect("pk");
    sim.lock()
        .expect("lock")
        .sol_balances
        .insert(stealth_pk, 5 * LAMPORTS_PER_SOL);
    auto_shield_stealth_receive(
        &client,
        &mut vault,
        stealth.index,
        CleanSweepExecutionOptions::default(),
    )
    .await
    .expect("shield 5 SOL");

    // Attempt 2: Retry MUST succeed, reuse the EXACT same unfunded reserved ghost (no duplicate!),
    // and use `secondary_url`'s `FeeBasis::NetOutput` schedule consistently!
    let retry_outcome = run_prewarm_cycle_once(&client, &mut vault, secondary_url)
        .await
        .expect("retry after funding must succeed without deadlock");
    match retry_outcome {
        PreWarmTickOutcome::PreWarmed {
            ghost,
            quote,
            updated_budget,
            ..
        } => {
            assert_eq!(
                ghost.id, reserved_ghost_id,
                "retry must reuse the existing unfunded reserved ghost instead of creating duplicates"
            );
            assert_eq!(ghost.pubkey, reserved_ghost_pk);
            assert_eq!(ghost.total_funded_lamports, LAMPORTS_PER_SOL);
            assert_eq!(
                quote.fee_basis,
                FeeBasis::NetOutput,
                "pre-warming must resolve relayer_url consistently for quoting & withdrawal"
            );
            assert_eq!(updated_budget.fee_spent_lamports, quote.total_fee_units);
        }
        other => panic!("expected PreWarmed on retry, got {:?}", other),
    }

    assert_eq!(
        vault.list_ghost_compartments().len(),
        1,
        "must NOT leave duplicate unfunded ghosts after failed attempt + retry"
    );
    assert_eq!(vault.count_ready_prewarmed_ghosts(), 1);
}

#[tokio::test]
async fn e2e_stealth_sol_auto_shield_honors_submit_self_funded_via_relayer_deposit_endpoint() {
    let (_dir, _storage, mut vault, client, sim, _relayer_cfg, _sponsor_pk) =
        setup_harness(NetworkKind::Mainnet);

    let stealth = vault
        .generate_stealth_receive_address("Relayed SOL Deposit".to_string())
        .expect("stealth");
    let stealth_pk = SolanaPubkey::from_base58(&stealth.address).expect("pk");
    sim.lock()
        .expect("lock")
        .sol_balances
        .insert(stealth_pk, 2 * LAMPORTS_PER_SOL);

    let report = auto_shield_stealth_receive(
        &client,
        &mut vault,
        stealth.index,
        CleanSweepExecutionOptions {
            submit_self_funded_via_relayer: true,
            ..Default::default()
        },
    )
    .await
    .expect("relayed /deposit auto-shield must succeed");

    assert_eq!(report.post_sweep_sol_lamports, 0);
    assert!(report.retired_permanently);
    assert_eq!(report.tx_wire_versions.len(), 1);
    let (wire_ver, wire_len) = report.tx_wire_versions[0];
    assert_eq!(wire_ver, SolanaTxWireVersion::V0);
    assert!(wire_len <= MAX_LEGACY_OR_V0_TX_BYTES);

    let guard = sim.lock().expect("lock");
    assert!(
        guard.recorded_relayer_paths.iter().any(|p| p == "/deposit"),
        "submit_self_funded_via_relayer == true must submit via relayer POST /deposit, got {:?}",
        guard.recorded_relayer_paths
    );
    assert!(
        !guard
            .recorded_rpc_methods
            .iter()
            .any(|m| m == "sendTransaction"),
        "submit_self_funded_via_relayer == true must NOT bypass relayer via direct sendTransaction"
    );
    assert_zero_sdk_leaks(&guard);
}
