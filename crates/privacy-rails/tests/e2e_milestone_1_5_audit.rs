//! Milestone 1.5 Comprehensive End-to-End Adversarial & On-Chain Trace Audit Suite.
//!
//! Exercises the FULL production privacy wallet stack end-to-end over real RFC 9458 OHTTP
//! (`OhttpTransport` -> `DuplexGatewayRelaySender` -> `OhttpGatewayServer`) + production
//! `PrivateSolanaRpcFeed` + production `PrivateRelayerTransport` + on-disk `VaultStorage`
//! + on-disk `PublicSyncCache` + `PrivacyCashClient` + `LocalPoseidonMerkleTree`:
//!
//! 1. Stealth Receive #0 (20 SOL -> auto-shield to exact 0 SOL, permanently retired)
//! 2. Stealth Receive #1 (0 SOL + 500 USDC -> 1-tx atomic flash-sponsor to exact 0 SOL & 0 ATAs,
//!    sponsor surplus `+122,240` lamports, permanently retired)
//! 3. Stealth Receive #2 (0.0015 SOL sub-dust -> abandoned in place with 0 txs, permanently retired)
//! 4. Shielded Vault -> Ledger Cold #0 (exact clean round `10.000000000 SOL` gross-up,
//!    anti-mix rejection of public/KYC & Ghost inflows, mandatory re-shield before spend,
//!    SIMD-0385 tx v1 rejection)
//! 5. Shielded Vault -> Ghost #1 (`https://jup.ag`, exact clean round `5.000000000 SOL` gross-up,
//!    per-origin enforcement, funding cap enforcement, full DeFi/spam/Token-2022/frozen-scam-ATA
//!    Clean Sweep & Burn leaving exact `0 SOL` + permanent retirement across vault reload)
//! 6. Local SQLite + Poseidon Merkle Sync -> Ghost #2 (`https://raydium.io`, exact clean round
//!    `3.000000000 SOL` gross-up, cross-origin isolation)
//! 7. Forensic Audit across EVERY executed tx, EVERY decapsulated OHTTP gateway request,
//!    on-disk `public_sync_cache.sqlite`, on-disk encrypted `.vault`, and fail-closed OHTTP offline:
//!    - Zero pairwise pubkey co-appearance across all 6 user compartments in ANY executed tx
//!    - Zero cross-wallet rent transfers
//!    - Exact global lamport conservation across every executed tx
//!    - Zero Privacy Cash leaky SDK endpoints (`/utxos/indices`, `/merkle/proofv2`, `getMultipleAccounts`)
//!    - Zero identifying HTTP headers (`cookie`, `user-agent`, `x-forwarded-for`, `referer`, `origin`)
//!    - Zero plaintext secrets (mnemonic words, shielded keys, Ghost/Stealth secret bytes) in SQLite,
//!      encrypted `.vault` ciphertext, or `Debug` logs.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use borsh::BorshSerialize;
use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use zeroize::Zeroizing;
use zk_net_privacy::ohttp_transport::{
    DecapsulatedInnerRequest, DuplexGatewayRelaySender, GatewayForwarder, GatewayInnerResponse,
    OhttpClientConfig, OhttpGatewayServer, OhttpKeyConfigStore, OhttpTransport,
};
use zk_net_privacy::{
    CompartmentIsolationKey, HybridPrivacyTransport, NetPrivacyError, PrivacyTransport,
    TransportMode,
};
use zk_privacy_rails::{
    anchor_account_discriminator, anchor_event_discriminator, auto_shield_stealth_receive,
    build_sol_transact_instruction, build_spl_transact_instruction,
    calculate_complete_ext_data_hash, check_public_amount, clean_sweep_and_retire_ghost,
    cosign_partially_signed_tx_as_fee_payer, derive_associated_token_address,
    derive_associated_token_address_for_program, derive_global_config_pda, derive_nullifier_pdas,
    derive_sol_tree_pda, derive_spl_tree_pda, derive_tree_token_pda, encode_token_account_data,
    parse_and_verify_signed_tx, parse_token_or_system_ix, parse_transact_ix_data,
    privacy_cash_program_id, resolve_asset_by_symbol, sol_mint_pubkey, spl_token_program_pubkey,
    sysvar_instructions_pubkey, token_2022_program_pubkey, validate_onchain_fee,
    verify_flash_sponsor_spl_tx, AddressLookupTableAccount, CleanSweepExecutionOptions,
    ConfidentialCleanupContext, FeeBasis, GlobalConfigState, LocalPoseidonMerkleTree,
    MerkleTreeAccountState, ParsedTokenAccount, ParsedTokenOrSystemIx, PrivacyCashClient,
    PrivacyCashKeyBundle, PrivateRelayerTransport, PrivateSolanaRpcFeed, PublicChainFeed,
    PublicPoolTransaction, RailError, RelayerConfigResponse, RelayerEndpointConfig,
    RelayerFlashSponsorSplRequest, RelayerSignedDepositRequest, RelayerSolWithdrawRequest,
    RelayerSplWithdrawRequest, RelayerTransport, SolanaInstruction, SolanaTxWireVersion,
    SplTokenAccountState, UnshieldRequest, MAX_LEGACY_OR_V0_TX_BYTES, MAX_V1_TX_BYTES,
    PRIVACY_CASH_MAINNET_ALT, PRIVACY_CASH_MERKLE_HEIGHT,
    PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS, SOL_SYSTEM_ACCOUNT_RENT_EXEMPT_LAMPORTS,
    SPL_ATA_RENT_LAMPORTS, WRAPPED_SOL_MINT_STR,
};
use zk_prover_client::{Groth16ProofBundle, LocalGroth16Prover, ProverError};
use zk_wallet_core::clean_sweep_plan::{
    SkipReason, SolDisposition, TokenProgramKind, FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS,
    SOLANA_BASE_SIG_FEE_LAMPORTS,
};
use zk_wallet_core::dpapi::default_os_key_protector;
use zk_wallet_core::ghost::GhostRiskBadge;
use zk_wallet_core::policy::{
    check_ledger_tx_version, InflowSource, OutflowDestination, PolicyViolation, TxWireVersion,
    LAMPORTS_PER_SOL,
};
use zk_wallet_core::vault::{Argon2Params, VaultStorage};
use zk_wallet_core::{
    NetworkKind, PublicSyncCache, SolanaDerivationPath, SolanaPubkey, WalletError,
};

struct DeterministicAuditProver;

impl LocalGroth16Prover for DeterministicAuditProver {
    fn verify_artifacts(&self) -> Result<(), ProverError> {
        Ok(())
    }

    fn prove_transact_2in2out(
        &self,
        witness_json: Zeroizing<Vec<u8>>,
    ) -> Result<Groth16ProofBundle, ProverError> {
        let v: Value = serde_json::from_slice(&witness_json)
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
                .and_then(Value::as_str)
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

#[derive(Clone, Debug)]
struct ExecutedTxAuditRecord {
    signature: String,
    wire_version: SolanaTxWireVersion,
    wire_len: usize,
    signers: Vec<SolanaPubkey>,
    instructions: Vec<SolanaInstruction>,
    tx_fee_lamports: u64,
    nullifier_rent_locked_lamports: u64,
    total_sol_before: u128,
    total_sol_after: u128,
}

#[derive(Clone)]
struct AuditL1Simulator {
    program_id: SolanaPubkey,
    global_config_pda: SolanaPubkey,
    global_config: GlobalConfigState,
    trees: BTreeMap<SolanaPubkey, (LocalPoseidonMerkleTree, u64)>,
    tree_txs: BTreeMap<SolanaPubkey, Vec<PublicPoolTransaction>>,
    tx_by_sig: BTreeMap<String, PublicPoolTransaction>,
    nullifier_pdas_created: BTreeSet<SolanaPubkey>,
    sol_balances: BTreeMap<SolanaPubkey, u64>,
    token_accounts: BTreeMap<SolanaPubkey, ParsedTokenAccount>,
    mint_harvested_fees: BTreeMap<SolanaPubkey, u64>,
    lookup_tables: BTreeMap<SolanaPubkey, AddressLookupTableAccount>,
    slot: u64,
    executed_txs: Vec<ExecutedTxAuditRecord>,
}

impl AuditL1Simulator {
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
        // Seed Privacy Cash pool vault with existing anonymity-set liquidity.
        sol_balances.insert(tree_token_pda, 500 * LAMPORTS_PER_SOL);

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
            global_config_pda,
            global_config: GlobalConfigState {
                authority: SolanaPubkey::new([1u8; 32]),
                deposit_fee_rate: 0,
                withdrawal_fee_rate: 35,
                fee_error_margin: 500,
                bump: 255,
            },
            trees,
            tree_txs: BTreeMap::new(),
            tx_by_sig: BTreeMap::new(),
            nullifier_pdas_created: BTreeSet::new(),
            sol_balances,
            token_accounts,
            mint_harvested_fees: BTreeMap::new(),
            lookup_tables: BTreeMap::new(),
            slot: 1_000,
            executed_txs: Vec::new(),
        }
    }

    fn total_lamports_in_system(&self) -> u128 {
        let sol_sum: u128 = self.sol_balances.values().map(|&v| u128::from(v)).sum();
        let ata_sum: u128 = self
            .token_accounts
            .values()
            .map(|a| u128::from(a.lamports))
            .sum();
        sol_sum + ata_sum
    }

    fn register_protocol_alt(
        &mut self,
        network: NetworkKind,
        alt_key: SolanaPubkey,
        fee_recipient: SolanaPubkey,
    ) {
        let sol_tree = derive_sol_tree_pda(&self.program_id).expect("sol tree").0;
        let tree_token = derive_tree_token_pda(&self.program_id).expect("tree token").0;
        let global_config = self.global_config_pda;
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

    fn serialize_tree_account(&self, tree_pda: &SolanaPubkey) -> Option<Vec<u8>> {
        let (tree, max_deposit) = self.trees.get(tree_pda)?;
        let mut data = vec![0u8; MerkleTreeAccountState::EXPECTED_ACCOUNT_BYTES];
        data[0..8].copy_from_slice(&anchor_account_discriminator("MerkleTreeAccount"));
        data[8..40].copy_from_slice(&[1u8; 32]);
        data[40..48].copy_from_slice(&tree.next_index().to_le_bytes());
        // subtrees at [48..880] stay zeroed (client tracks subtrees locally via events)
        data[880..912].copy_from_slice(&tree.root());
        for i in 0..100 {
            let start = 912 + i * 32;
            data[start..start + 32].copy_from_slice(&tree.root());
        }
        data[4112..4120].copy_from_slice(&(tree.root_index() as u64).to_le_bytes());
        data[4120..4128].copy_from_slice(&max_deposit.to_le_bytes());
        data[4128] = PRIVACY_CASH_MERKLE_HEIGHT;
        data[4129] = 100;
        data[4130] = 255;
        Some(data)
    }

    fn serialize_global_config(&self) -> Vec<u8> {
        let mut data = vec![0u8; GlobalConfigState::EXPECTED_ACCOUNT_BYTES];
        data[0..8].copy_from_slice(&anchor_account_discriminator("GlobalConfig"));
        data[8..40].copy_from_slice(&self.global_config.authority.to_bytes());
        data[40..42].copy_from_slice(&self.global_config.deposit_fee_rate.to_le_bytes());
        data[42..44].copy_from_slice(&self.global_config.withdrawal_fee_rate.to_le_bytes());
        data[44..46].copy_from_slice(&self.global_config.fee_error_margin.to_le_bytes());
        data[46] = self.global_config.bump;
        data
    }

    fn execute_atomic_tx(&mut self, tx_bytes: &[u8]) -> Result<String, RailError> {
        let alts: Vec<AddressLookupTableAccount> = self.lookup_tables.values().cloned().collect();
        let parsed = parse_and_verify_signed_tx(tx_bytes, &alts)?;
        let fee_payer = parsed.signers[0];
        let tx_fee = (parsed.signers.len() as u64) * SOLANA_BASE_SIG_FEE_LAMPORTS;
        let total_before = self.total_lamports_in_system();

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
        let mut last_sig = format!("m15_tx_slot_{}", next.slot + 1);
        let mut nullifier_rent_locked = 0u64;

        for ix in &parsed.instructions {
            if ix.program_id == cb_prog {
                continue;
            }
            if ix.program_id == next.program_id {
                last_sig = next.execute_privacy_cash_ix(ix, &signers_set)?;
                nullifier_rent_locked += PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS;
                continue;
            }
            if let Some(parsed_ix) = parse_token_or_system_ix(ix)? {
                next.execute_token_or_system_ix(&parsed_ix, &signers_set)?;
            } else {
                return Err(RailError::Protocol(format!(
                    "unsupported program instruction: {}",
                    ix.program_id
                )));
            }
        }

        let total_after = next.total_lamports_in_system();
        assert_eq!(
            total_before,
            total_after + u128::from(tx_fee) + u128::from(nullifier_rent_locked),
            "EXACT LAMPORT CONSERVATION VIOLATED on tx {last_sig}"
        );

        next.executed_txs.push(ExecutedTxAuditRecord {
            signature: last_sig.clone(),
            wire_version: parsed.version,
            wire_len: parsed.wire_len,
            signers: parsed.signers,
            instructions: parsed.instructions,
            tx_fee_lamports: tx_fee,
            nullifier_rent_locked_lamports: nullifier_rent_locked,
            total_sol_before: total_before,
            total_sol_after: total_after,
        });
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
                    return Err(RailError::Protocol("Burn missing signer".to_string()));
                }
                let acct = self
                    .token_accounts
                    .get_mut(account)
                    .ok_or_else(|| RailError::Protocol("Burn account not found".to_string()))?;
                if acct.program_id != *program_id || acct.mint != *mint || acct.owner != *authority
                {
                    return Err(RailError::Protocol("Burn authority/mint mismatch".to_string()));
                }
                if acct.state == SplTokenAccountState::Frozen {
                    return Err(RailError::Protocol("TokenError::AccountFrozen".to_string()));
                }
                if acct.is_native.is_some() {
                    return Err(RailError::Protocol(
                        "TokenError::NativeNotSupported".to_string(),
                    ));
                }
                if acct.amount < *amount {
                    return Err(RailError::Protocol(
                        "TokenError::InsufficientFunds".to_string(),
                    ));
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
                    return Err(RailError::Protocol("ApplyPending missing signer".to_string()));
                }
                let acct = self
                    .token_accounts
                    .get_mut(account)
                    .ok_or_else(|| RailError::Protocol("ApplyPending not found".to_string()))?;
                if acct.owner != *owner {
                    return Err(RailError::Protocol("ApplyPending owner mismatch".to_string()));
                }
                acct.confidential_pending_nonzero = false;
                acct.confidential_pending_credit_counter = 0;
                Ok(())
            }
            ParsedTokenOrSystemIx::Token2022EmptyConfidentialAccount { account, owner, .. } => {
                if !signers.contains(owner) {
                    return Err(RailError::Protocol("EmptyAccount missing signer".to_string()));
                }
                let acct = self
                    .token_accounts
                    .get_mut(account)
                    .ok_or_else(|| RailError::Protocol("EmptyAccount not found".to_string()))?;
                if acct.owner != *owner || acct.confidential_pending_nonzero {
                    return Err(RailError::Protocol(
                        "EmptyAccount owner/pending mismatch".to_string(),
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
                let acct = self
                    .token_accounts
                    .get(account)
                    .ok_or_else(|| RailError::Protocol("CloseAccount not found".to_string()))?;
                if acct.program_id != *program_id {
                    return Err(RailError::Protocol("CloseAccount program mismatch".to_string()));
                }
                if acct.is_native.is_none() && acct.amount != 0 {
                    return Err(RailError::Protocol(
                        "TokenError::NonNativeHasBalance".to_string(),
                    ));
                }
                let expected_auth = acct.close_authority.unwrap_or(acct.owner);
                if expected_auth != *authority {
                    return Err(RailError::Protocol("TokenError::OwnerMismatch".to_string()));
                }
                if acct.program_kind == TokenProgramKind::Token2022
                    && (acct.withheld_transfer_fee != 0
                        || acct.confidential_pending_nonzero
                        || acct.confidential_available_nonzero
                        || acct.confidential_withheld_fee_nonzero)
                {
                    return Err(RailError::Protocol(
                        "Token2022 extension blocks CloseAccount".to_string(),
                    ));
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
        let signer_bal = self.sol_balances.entry(signer).or_insert(0);
        if *signer_bal < PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS {
            return Err(RailError::Protocol(
                "signer lacks 2x NullifierAccount rent".to_string(),
            ));
        }
        *signer_bal -= PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS;

        let (tree, max_deposit) = self
            .trees
            .get(&tree_pda)
            .ok_or_else(|| RailError::Protocol("unknown tree PDA".to_string()))?;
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
            return Err(RailError::Protocol("ExtDataHashMismatch".to_string()));
        }
        if !check_public_amount(ext.ext_amount, ext.fee, &proof.public_amount) {
            return Err(RailError::Protocol("InvalidPublicAmountData".to_string()));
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
                    return Err(RailError::Protocol("insufficient SOL for deposit".to_string()));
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
                let src = self
                    .token_accounts
                    .get_mut(&signer_ata)
                    .ok_or_else(|| RailError::Protocol("signer_ata not found".to_string()))?;
                if src.owner != signer || src.mint != mint || src.amount < dep {
                    return Err(RailError::Protocol("invalid SPL deposit".to_string()));
                }
                src.amount -= dep;
                let dst = self
                    .token_accounts
                    .get_mut(&tree_ata)
                    .ok_or_else(|| RailError::Protocol("tree_ata not found".to_string()))?;
                dst.amount += dep;
            } else if ext.ext_amount < 0 {
                let out = (-ext.ext_amount) as u64;
                let src = self
                    .token_accounts
                    .get_mut(&tree_ata)
                    .ok_or_else(|| RailError::Protocol("tree_ata not found".to_string()))?;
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
        let sig = format!("m15_slot_{}_leaf_{idx0}", self.slot);
        let tx_rec = PublicPoolTransaction {
            signature: sig.clone(),
            slot: self.slot,
            log_messages: vec![log0, log1],
            program_instructions: vec![ix.data.clone()],
        };
        self.tree_txs
            .entry(tree_pda)
            .or_default()
            .push(tx_rec.clone());
        self.tx_by_sig.insert(sig.clone(), tx_rec);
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

/// Real RFC 9458 OHTTP Gateway Forwarder routing BOTH Solana JSON-RPC (`PrivateSolanaRpcFeed`)
/// AND Privacy Cash Relayer HTTP endpoints (`PrivateRelayerTransport`) directly to `AuditL1Simulator`,
/// while recording EVERY decapsulated inner request for zero-leak forensic verification.
struct AuditL1OhttpGateway {
    sim: Arc<Mutex<AuditL1Simulator>>,
    relayer_key: SigningKey,
    sponsor_key: SigningKey,
    recorded_inner_requests: Mutex<Vec<DecapsulatedInnerRequest>>,
}

impl AuditL1OhttpGateway {
    fn json_ok(body: Value) -> GatewayInnerResponse {
        GatewayInnerResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: serde_json::to_vec(&body).expect("json"),
        }
    }

    fn json_err(status: u16, msg: impl Into<String>) -> GatewayInnerResponse {
        GatewayInnerResponse {
            status,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: serde_json::to_vec(&serde_json::json!({
                "success": false,
                "error": msg.into(),
            }))
            .expect("json"),
        }
    }
}

#[async_trait]
impl GatewayForwarder for AuditL1OhttpGateway {
    async fn handle(
        &self,
        req: DecapsulatedInnerRequest,
    ) -> Result<GatewayInnerResponse, NetPrivacyError> {
        self.recorded_inner_requests
            .lock()
            .expect("lock")
            .push(req.clone());

        // --- Relayer HTTP endpoints ---
        if req.method == "GET" && req.path == "/config" {
            let body = serde_json::to_vec(&RelayerConfigResponse::default_static()).expect("cfg");
            return Ok(GatewayInnerResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body,
            });
        }

        if req.method == "POST" && req.path == "/withdraw" {
            let parsed_req: RelayerSolWithdrawRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return Ok(Self::json_err(400, e.to_string())),
            };
            let ix_data = BASE64
                .decode(&parsed_req.serialized_proof)
                .expect("b64 proof");
            let parsed_ix = parse_transact_ix_data(&ix_data)
                .expect("parse")
                .expect("valid transact");
            let recipient = SolanaPubkey::from_base58(&parsed_req.recipient).expect("recipient");
            let fee_recipient =
                SolanaPubkey::from_base58(&parsed_req.fee_recipient_account).expect("fee");
            let relayer_pk = SolanaPubkey::new(self.relayer_key.verifying_key().to_bytes());

            let mut guard = self.sim.lock().expect("lock");
            let total_before = guard.total_lamports_in_system();
            let ix = build_sol_transact_instruction(
                &guard.program_id,
                &parsed_ix.proof,
                parsed_ix.ext_data,
                &parsed_ix.encrypted_output1,
                &parsed_ix.encrypted_output2,
                &recipient,
                &fee_recipient,
                &relayer_pk,
            )
            .expect("build withdraw ix");
            let mut signers = BTreeSet::new();
            signers.insert(relayer_pk);
            let sig = match guard.execute_privacy_cash_ix(&ix, &signers) {
                Ok(s) => s,
                Err(e) => return Ok(Self::json_err(400, e.to_string())),
            };
            let total_after = guard.total_lamports_in_system();
            assert_eq!(
                total_before,
                total_after + u128::from(PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS),
                "EXACT LAMPORT CONSERVATION VIOLATED on relayer withdraw {sig}"
            );
            guard.executed_txs.push(ExecutedTxAuditRecord {
                signature: sig.clone(),
                wire_version: SolanaTxWireVersion::V0,
                wire_len: 1_150,
                signers: vec![relayer_pk],
                instructions: vec![ix],
                tx_fee_lamports: 0,
                nullifier_rent_locked_lamports: PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS,
                total_sol_before: total_before,
                total_sol_after: total_after,
            });
            return Ok(Self::json_ok(serde_json::json!({
                "success": true,
                "signature": sig,
            })));
        }

        if req.method == "POST" && req.path == "/withdraw/spl" {
            let parsed_req: RelayerSplWithdrawRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return Ok(Self::json_err(400, e.to_string())),
            };
            let ix_data = BASE64
                .decode(&parsed_req.serialized_proof)
                .expect("b64 proof");
            let parsed_ix = parse_transact_ix_data(&ix_data)
                .expect("parse")
                .expect("valid transact");
            let mint = SolanaPubkey::from_base58(&parsed_req.mint_address).expect("mint");
            let recipient = SolanaPubkey::from_base58(&parsed_req.recipient).expect("recipient");
            let recipient_ata =
                SolanaPubkey::from_base58(&parsed_req.recipient_ata).expect("recipient ata");
            let fee_ata =
                SolanaPubkey::from_base58(&parsed_req.fee_recipient_token_account).expect("fee");
            let relayer_pk = SolanaPubkey::new(self.relayer_key.verifying_key().to_bytes());
            let signer_ata = derive_associated_token_address(&relayer_pk, &mint).expect("ata");

            let mut guard = self.sim.lock().expect("lock");
            let total_before = guard.total_lamports_in_system();
            let ix = build_spl_transact_instruction(
                &guard.program_id,
                &mint,
                &parsed_ix.proof,
                parsed_ix.ext_data,
                &parsed_ix.encrypted_output1,
                &parsed_ix.encrypted_output2,
                &relayer_pk,
                &signer_ata,
                &recipient,
                &recipient_ata,
                &fee_ata,
            )
            .expect("build spl withdraw ix");
            let mut signers = BTreeSet::new();
            signers.insert(relayer_pk);
            let sig = match guard.execute_privacy_cash_ix(&ix, &signers) {
                Ok(s) => s,
                Err(e) => return Ok(Self::json_err(400, e.to_string())),
            };
            let total_after = guard.total_lamports_in_system();
            assert_eq!(
                total_before,
                total_after + u128::from(PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS)
            );
            guard.executed_txs.push(ExecutedTxAuditRecord {
                signature: sig.clone(),
                wire_version: SolanaTxWireVersion::V0,
                wire_len: 1_150,
                signers: vec![relayer_pk],
                instructions: vec![ix],
                tx_fee_lamports: 0,
                nullifier_rent_locked_lamports: PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS,
                total_sol_before: total_before,
                total_sol_after: total_after,
            });
            return Ok(Self::json_ok(serde_json::json!({
                "success": true,
                "signature": sig,
            })));
        }

        if req.method == "POST" && (req.path == "/deposit" || req.path == "/deposit/spl") {
            let parsed_req: RelayerSignedDepositRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return Ok(Self::json_err(400, e.to_string())),
            };
            let tx_bytes = BASE64
                .decode(&parsed_req.signed_transaction)
                .expect("b64 tx");
            let mut guard = self.sim.lock().expect("lock");
            return match guard.execute_atomic_tx(&tx_bytes) {
                Ok(sig) => Ok(Self::json_ok(serde_json::json!({
                    "success": true,
                    "signature": sig,
                }))),
                Err(e) => Ok(Self::json_err(400, e.to_string())),
            };
        }

        if req.method == "POST" && req.path == "/flash-sponsor/spl" {
            let parsed_req: RelayerFlashSponsorSplRequest = match serde_json::from_slice(&req.body)
            {
                Ok(v) => v,
                Err(e) => return Ok(Self::json_err(400, e.to_string())),
            };
            let partial_bytes = BASE64
                .decode(&parsed_req.partially_signed_transaction)
                .expect("b64 partial");
            let sponsor_pk = SolanaPubkey::new(self.sponsor_key.verifying_key().to_bytes());
            let (program_id, alts) = {
                let guard = self.sim.lock().expect("lock");
                (
                    guard.program_id,
                    guard.lookup_tables.values().cloned().collect::<Vec<_>>(),
                )
            };
            let verified =
                match verify_flash_sponsor_spl_tx(&partial_bytes, sponsor_pk, program_id, &alts) {
                    Ok(v) => v,
                    Err(e) => return Ok(Self::json_err(400, e.to_string())),
                };
            assert_eq!(
                verified.sponsor_advance_lamports,
                PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS
            );
            let (finalized_tx, _, full_parsed) =
                cosign_partially_signed_tx_as_fee_payer(&partial_bytes, &self.sponsor_key, &alts)
                    .expect("sponsor cosign");
            match full_parsed.version {
                SolanaTxWireVersion::V0 | SolanaTxWireVersion::Legacy => {
                    assert!(full_parsed.wire_len <= MAX_LEGACY_OR_V0_TX_BYTES);
                }
                SolanaTxWireVersion::V1 => {
                    assert!(full_parsed.wire_len <= MAX_V1_TX_BYTES);
                }
            }
            let mut guard = self.sim.lock().expect("lock");
            return match guard.execute_atomic_tx(&finalized_tx) {
                Ok(sig) => Ok(Self::json_ok(serde_json::json!({
                    "success": true,
                    "signature": sig,
                }))),
                Err(e) => Ok(Self::json_err(400, e.to_string())),
            };
        }

        // --- Solana JSON-RPC endpoints (served through RFC 9458 OHTTP!) ---
        if let Ok(rpc) = serde_json::from_slice::<Value>(&req.body) {
            let method = rpc.get("method").and_then(Value::as_str).unwrap_or("");
            let params = rpc.get("params").and_then(Value::as_array);
            let mut guard = self.sim.lock().expect("lock");

            match method {
                "getMinimumBalanceForRentExemption" => {
                    let data_len = params
                        .and_then(|p| p.first())
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let rent = (data_len + 128) * 6_960;
                    return Ok(Self::json_ok(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": rent
                    })));
                }
                "getLatestBlockhash" => {
                    let bh = bs58::encode([0x42u8; 32]).into_string();
                    return Ok(Self::json_ok(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": { "value": { "blockhash": bh } }
                    })));
                }
                "getAccountInfo" => {
                    let pk_str = params
                        .and_then(|p| p.first())
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let pk = SolanaPubkey::from_base58(pk_str).expect("pk");
                    if let Some(tree_data) = guard.serialize_tree_account(&pk) {
                        return Ok(Self::json_ok(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "value": {
                                    "lamports": 100_000_000u64,
                                    "data": [BASE64.encode(&tree_data), "base64"]
                                }
                            }
                        })));
                    }
                    if pk == guard.global_config_pda {
                        let gc_data = guard.serialize_global_config();
                        return Ok(Self::json_ok(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "value": {
                                    "lamports": 10_000_000u64,
                                    "data": [BASE64.encode(&gc_data), "base64"]
                                }
                            }
                        })));
                    }
                    if let Some(alt) = guard.lookup_tables.get(&pk) {
                        let raw = alt.to_account_data().expect("alt data");
                        return Ok(Self::json_ok(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "value": {
                                    "lamports": 10_000_000u64,
                                    "data": [BASE64.encode(&raw), "base64"]
                                }
                            }
                        })));
                    }
                    let lamports = guard.sol_balances.get(&pk).copied().unwrap_or(0);
                    return Ok(Self::json_ok(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "value": if lamports > 0 {
                                serde_json::json!({ "lamports": lamports, "data": ["", "base64"] })
                            } else {
                                Value::Null
                            }
                        }
                    })));
                }
                "getSignaturesForAddress" => {
                    let pk_str = params
                        .and_then(|p| p.first())
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let pk = SolanaPubkey::from_base58(pk_str).expect("pk");
                    let txs = guard.tree_txs.get(&pk).cloned().unwrap_or_default();
                    let entries: Vec<Value> = txs
                        .into_iter()
                        .rev()
                        .map(|t| {
                            serde_json::json!({
                                "signature": t.signature,
                                "slot": t.slot,
                                "err": Value::Null,
                            })
                        })
                        .collect();
                    return Ok(Self::json_ok(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": entries
                    })));
                }
                "getTransaction" => {
                    let sig = params
                        .and_then(|p| p.first())
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let Some(tx) = guard.tx_by_sig.get(sig).cloned() else {
                        return Ok(Self::json_ok(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": Value::Null
                        })));
                    };
                    let prog_b58 = guard.program_id.to_base58();
                    let ixs: Vec<Value> = tx
                        .program_instructions
                        .iter()
                        .map(|data| {
                            serde_json::json!({
                                "programIdIndex": 0,
                                "data": bs58::encode(data).into_string(),
                            })
                        })
                        .collect();
                    return Ok(Self::json_ok(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "slot": tx.slot,
                            "meta": {
                                "err": Value::Null,
                                "logMessages": tx.log_messages,
                            },
                            "transaction": {
                                "message": {
                                    "accountKeys": [prog_b58],
                                    "instructions": ixs,
                                }
                            }
                        }
                    })));
                }
                "getTokenAccountsByOwner" => {
                    let owner_str = params
                        .and_then(|p| p.first())
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let prog_str = params
                        .and_then(|p| p.get(1))
                        .and_then(|o| o.get("programId"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let owner = SolanaPubkey::from_base58(owner_str).expect("owner");
                    let prog = SolanaPubkey::from_base58(prog_str).expect("prog");
                    let mut entries = Vec::new();
                    for acct in guard.token_accounts.values() {
                        if acct.owner == owner && acct.program_id == prog {
                            let raw = encode_token_account_data(acct);
                            entries.push(serde_json::json!({
                                "pubkey": acct.address.to_base58(),
                                "account": {
                                    "lamports": acct.lamports,
                                    "data": [BASE64.encode(&raw), "base64"],
                                }
                            }));
                        }
                    }
                    return Ok(Self::json_ok(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": { "value": entries }
                    })));
                }
                "sendTransaction" => {
                    let tx_b64 = params
                        .and_then(|p| p.first())
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let tx_bytes = BASE64.decode(tx_b64).expect("tx b64");
                    return match guard.execute_atomic_tx(&tx_bytes) {
                        Ok(sig) => Ok(Self::json_ok(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": sig
                        }))),
                        Err(e) => Ok(Self::json_ok(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "error": { "code": -32002, "message": e.to_string() }
                        }))),
                    };
                }
                _ => {}
            }
        }

        Ok(Self::json_err(404, format!("unexpected OHTTP route: {} {}", req.method, req.path)))
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn milestone_1_5_full_stack_zero_leak_ohttp_trace_and_forensic_audit() {
    let network = NetworkKind::Mainnet;
    let dir = tempdir().expect("tempdir");
    let vault_path = dir.path().join("m15_audit.vault");
    let sqlite_path = dir.path().join("public_sync_cache.sqlite");
    let master_password = "Milestone-1-5-Formal-Security-Audit-2026!";

    // 1. Create real on-disk encrypted vault + real on-disk SQLite public sync cache.
    let storage = VaultStorage::with_config(
        vault_path.clone(),
        Argon2Params::fast_for_tests(),
        default_os_key_protector(),
    );
    let (mut vault, mnemonic) = storage
        .create_new(master_password, network)
        .expect("create vault");
    let mnemonic_words: Vec<String> = mnemonic
        .as_str()
        .split_whitespace()
        .map(ToString::to_string)
        .collect();
    assert_eq!(mnemonic_words.len(), 24);
    let shielded_spend_secret = *vault.shielded_keys().spending_key_bytes();
    let shielded_view_secret = *vault.shielded_keys().viewing_secret_bytes();
    let shielded_nullifier_secret = *vault.shielded_keys().nullifier_key_bytes();

    // 2. Stand up real RFC 9458 OHTTP Gateway + Relay + HybridPrivacyTransport +
    //    production PrivateSolanaRpcFeed + production PrivateRelayerTransport!
    let sim = Arc::new(Mutex::new(AuditL1Simulator::new(network)));
    let relayer_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let sponsor_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let relayer_pk = SolanaPubkey::new(relayer_key.verifying_key().to_bytes());
    let sponsor_pk = SolanaPubkey::new(sponsor_key.verifying_key().to_bytes());
    let alt_key = SolanaPubkey::from_base58(PRIVACY_CASH_MAINNET_ALT).expect("alt");

    {
        let mut guard = sim.lock().expect("lock");
        guard.sol_balances.insert(relayer_pk, 20 * LAMPORTS_PER_SOL);
        guard.sol_balances.insert(sponsor_pk, 20 * LAMPORTS_PER_SOL);
        guard.register_protocol_alt(network, alt_key, relayer_pk);
    }

    let gateway_forwarder = Arc::new(AuditL1OhttpGateway {
        sim: Arc::clone(&sim),
        relayer_key,
        sponsor_key,
        recorded_inner_requests: Mutex::new(Vec::new()),
    });
    let ohttp_gateway =
        OhttpGatewayServer::generate_new(15, Arc::clone(&gateway_forwarder) as _).expect("gw");
    let key_config_bytes = ohttp_gateway.encoded_key_config_list().expect("key list");
    let relay_sender = Arc::new(DuplexGatewayRelaySender::new(ohttp_gateway));
    let ohttp_cfg = OhttpClientConfig::new(
        "https://relay.zk-audit.example/ohttp-relay",
        Some("https://relay.zk-audit.example/ohttp-keys".to_string()),
    );
    let key_store =
        Arc::new(OhttpKeyConfigStore::from_encoded_keys(&key_config_bytes).expect("key store"));
    let ohttp_transport: Arc<dyn PrivacyTransport> = Arc::new(
        OhttpTransport::with_sender(
            ohttp_cfg,
            key_store,
            Arc::clone(&relay_sender) as _,
            TransportMode::HybridOhttpDefault,
        )
        .expect("ohttp transport"),
    );
    let hybrid: Arc<dyn PrivacyTransport> = Arc::new(HybridPrivacyTransport::new(
        TransportMode::HybridOhttpDefault,
        Some(ohttp_transport),
        None,
    ));

    let rpc_feed = Arc::new(PrivateSolanaRpcFeed::new(
        "https://rpc.zk-audit.example/",
        Arc::clone(&hybrid),
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let relayer_transport = Arc::new(PrivateRelayerTransport::new(
        Arc::clone(&hybrid),
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let relayer_cfg = RelayerEndpointConfig::custom_independent(
        "M1.5 OHTTP Audit Relayer",
        "https://relayer.zk-audit.example",
        relayer_pk,
        FeeBasis::GrossDebit,
        Some(alt_key),
        true,
    )
    .with_flash_sponsor(sponsor_pk);

    let cache = Arc::new(Mutex::new(
        PublicSyncCache::open(&sqlite_path).expect("on-disk sqlite"),
    ));
    let keys = PrivacyCashKeyBundle::derive_from_vault_keys(vault.shielded_keys()).expect("keys");
    let client = PrivacyCashClient::with_key_bundle(
        network,
        keys,
        Arc::new(DeterministicAuditProver),
        rpc_feed.clone(),
        relayer_transport.clone(),
        Arc::clone(&cache),
        relayer_cfg.clone(),
    )
    .expect("client");

    let usdc_mint = resolve_asset_by_symbol("USDC")
        .expect("usdc")
        .mint_pubkey(network);

    // =========================================================================
    // STAGE 1: STEALTH RECEIVE #0 (20 SOL -> EXACT 0 SOL AUTO-SHIELD)
    // =========================================================================
    let stealth0 = vault
        .generate_stealth_receive_address("CEX Withdrawal 20 SOL".to_string())
        .expect("stealth0");
    let stealth0_pk = SolanaPubkey::from_base58(&stealth0.address).expect("pk0");
    let stealth0_secret = vault
        .stealth_signing_key_for_sweep(stealth0.index)
        .expect("s0 key")
        .to_bytes();
    sim.lock()
        .expect("lock")
        .sol_balances
        .insert(stealth0_pk, 20 * LAMPORTS_PER_SOL);

    let s0_report = auto_shield_stealth_receive(
        &client,
        &mut vault,
        stealth0.index,
        CleanSweepExecutionOptions::default(),
    )
    .await
    .expect("auto-shield stealth0");
    let expected_s0_deposit =
        20 * LAMPORTS_PER_SOL - SOLANA_BASE_SIG_FEE_LAMPORTS - PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS;
    assert_eq!(s0_report.shielded_sol_deposit_lamports, expected_s0_deposit);
    assert_eq!(s0_report.post_sweep_sol_lamports, 0);
    assert!(s0_report.retired_permanently);
    assert_eq!(
        sim.lock().expect("lock").sol_balances.get(&stealth0_pk).copied().unwrap_or(0),
        0
    );
    assert!(matches!(
        vault.sign_with_stealth(stealth0.index, b"retired"),
        Err(WalletError::StealthAddressRetired)
    ));

    // =========================================================================
    // STAGE 2: STEALTH RECEIVE #1 (0 SOL + 500 USDC -> 1-TX FLASH-SPONSOR)
    // =========================================================================
    let stealth1 = vault
        .generate_stealth_receive_address("0-SOL 500 USDC Receive".to_string())
        .expect("stealth1");
    let stealth1_pk = SolanaPubkey::from_base58(&stealth1.address).expect("pk1");
    let stealth1_secret = vault
        .stealth_signing_key_for_sweep(stealth1.index)
        .expect("s1 key")
        .to_bytes();
    let stealth1_ata = derive_associated_token_address(&stealth1_pk, &usdc_mint).expect("s1 ata");
    let usdc_500 = 500_000_000u64;
    let sponsor_sol_before = sim
        .lock()
        .expect("lock")
        .sol_balances
        .get(&sponsor_pk)
        .copied()
        .unwrap_or(0);
    {
        let mut guard = sim.lock().expect("lock");
        guard.sol_balances.insert(stealth1_pk, 0);
        guard.token_accounts.insert(
            stealth1_ata,
            ParsedTokenAccount {
                address: stealth1_ata,
                program_id: spl_token_program_pubkey(),
                program_kind: TokenProgramKind::SplToken,
                lamports: SPL_ATA_RENT_LAMPORTS,
                mint: usdc_mint,
                owner: stealth1_pk,
                amount: usdc_500,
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

    let s1_report = auto_shield_stealth_receive(
        &client,
        &mut vault,
        stealth1.index,
        CleanSweepExecutionOptions {
            flash_sponsor_relayer: Some(relayer_cfg.clone()),
            ..Default::default()
        },
    )
    .await
    .expect("0-SOL USDC flash-sponsor");
    assert_eq!(s1_report.executed_tx_signatures.len(), 1);
    assert_eq!(s1_report.post_sweep_sol_lamports, 0);
    assert_eq!(s1_report.shielded_spl_deposits.len(), 1);
    assert_eq!(s1_report.shielded_spl_deposits[0].0, "USDC");
    assert_eq!(s1_report.shielded_spl_deposits[0].1, usdc_500);
    assert!(s1_report.retired_permanently);
    {
        let guard = sim.lock().expect("lock");
        assert_eq!(guard.sol_balances.get(&stealth1_pk).copied().unwrap_or(0), 0);
        assert!(!guard.token_accounts.contains_key(&stealth1_ata));
        let sponsor_sol_after = guard.sol_balances.get(&sponsor_pk).copied().unwrap_or(0);
        let expected_surplus = SPL_ATA_RENT_LAMPORTS
            - PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS
            - FLASH_SPONSOR_BASE_TX_FEE_LAMPORTS;
        assert_eq!(expected_surplus, 122_240);
        assert_eq!(sponsor_sol_after - sponsor_sol_before, expected_surplus);
    }

    // =========================================================================
    // STAGE 3: STEALTH RECEIVE #2 (0.0015 SOL SUB-DUST -> ABANDONED IN PLACE)
    // =========================================================================
    let stealth2 = vault
        .generate_stealth_receive_address("Sub-Dust 0.0015 SOL".to_string())
        .expect("stealth2");
    let stealth2_pk = SolanaPubkey::from_base58(&stealth2.address).expect("pk2");
    let stealth2_secret = vault
        .stealth_signing_key_for_sweep(stealth2.index)
        .expect("s2 key")
        .to_bytes();
    sim.lock()
        .expect("lock")
        .sol_balances
        .insert(stealth2_pk, 1_500_000);
    let tx_count_before_s2 = sim.lock().expect("lock").executed_txs.len();

    let s2_report = auto_shield_stealth_receive(
        &client,
        &mut vault,
        stealth2.index,
        CleanSweepExecutionOptions::default(),
    )
    .await
    .expect("sub-dust stealth2");
    assert!(s2_report.executed_tx_signatures.is_empty());
    assert_eq!(sim.lock().expect("lock").executed_txs.len(), tx_count_before_s2);
    assert_eq!(s2_report.post_sweep_sol_lamports, 1_500_000);
    assert_eq!(s2_report.plan.external_rent_topup_lamports, 0);
    assert_eq!(s2_report.plan.dust_sent_to_other_user_wallet_lamports, 0);
    assert!(matches!(
        s2_report.plan.sol_disposition,
        SolDisposition::AbandonSubDustInPlace {
            abandoned_lamports: 1_500_000,
            ..
        }
    ));
    assert!(s2_report.retired_permanently);

    // =========================================================================
    // STAGE 4: SHIELDED VAULT -> LEDGER COLD #0 (10.000000000 SOL CLEAN CHUNK)
    // =========================================================================
    client.sync_asset("SOL").await.expect("sync SOL");
    client.sync_asset("USDC").await.expect("sync USDC");
    assert_eq!(
        client.shielded_balance_units("SOL").expect("sol bal"),
        expected_s0_deposit
    );
    assert_eq!(
        client.shielded_balance_units("USDC").expect("usdc bal"),
        usdc_500
    );

    let ledger_cold_pk = SolanaPubkey::new([0x77u8; 32]);
    let ledger_cold = vault
        .register_ledger_cold_account(
            "Ledger Flex Cold #0".to_string(),
            SolanaDerivationPath::hardened_account(0).expect("hardened path"),
            ledger_cold_pk,
        )
        .expect("register ledger cold");

    let (_cold_receipt, cold_quote, _cold_bundle) = client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: "SOL".to_string(),
            target_net_units: 10 * LAMPORTS_PER_SOL,
            destination_pubkey: ledger_cold.pubkey,
            relayer_url: relayer_cfg.base_url.clone(),
        })
        .await
        .expect("unshield exact 10 SOL to Ledger Cold");
    assert_eq!(cold_quote.recipient_net_units, 10 * LAMPORTS_PER_SOL);
    assert_eq!(
        sim.lock()
            .expect("lock")
            .sol_balances
            .get(&ledger_cold_pk)
            .copied()
            .unwrap_or(0),
        10 * LAMPORTS_PER_SOL
    );

    // Policy guardrails on Ledger Cold #0:
    vault
        .record_ledger_cold_inflow(
            ledger_cold.id,
            InflowSource::ShieldedPool,
            10 * LAMPORTS_PER_SOL,
        )
        .expect("clean round pool inflow allowed");
    assert!(matches!(
        vault.record_ledger_cold_inflow(
            ledger_cold.id,
            InflowSource::PublicOrKyc,
            LAMPORTS_PER_SOL
        ),
        Err(WalletError::PolicyViolation(
            PolicyViolation::LedgerAntiMixPublicInflow
        ))
    ));
    assert!(matches!(
        vault.record_ledger_cold_inflow(
            ledger_cold.id,
            InflowSource::GhostWallet,
            LAMPORTS_PER_SOL
        ),
        Err(WalletError::PolicyViolation(
            PolicyViolation::LedgerAntiMixGhostInflow
        ))
    ));
    assert!(matches!(
        vault.evaluate_ledger_cold_outflow(
            ledger_cold.id,
            OutflowDestination::DirectPublicSpend,
            LAMPORTS_PER_SOL
        ),
        Err(WalletError::PolicyViolation(
            PolicyViolation::LedgerRequiresReShieldBeforeSpend
        ))
    ));
    vault
        .evaluate_ledger_cold_outflow(
            ledger_cold.id,
            OutflowDestination::ReShieldIntoPrivacyCash,
            10 * LAMPORTS_PER_SOL,
        )
        .expect("re-shield back into privacy pool allowed");
    assert_eq!(
        check_ledger_tx_version(TxWireVersion::V1Simd0385),
        Err(PolicyViolation::LedgerUnsupportedTxV1)
    );

    // =========================================================================
    // STAGE 5: SHIELDED VAULT -> GHOST #1 (5.0 SOL) -> FULL CLEAN SWEEP & BURN
    // =========================================================================
    let jup_origin = "https://jup.ag".to_string();
    let ghost1 = vault
        .create_ghost_compartment(
            "Jupiter Session".to_string(),
            5 * LAMPORTS_PER_SOL,
            Some(jup_origin.clone()),
        )
        .expect("ghost1");
    let ghost1_pk = ghost1.pubkey;
    let ghost1_secret = vault
        .ghost_signing_key_for_sweep(ghost1.id)
        .expect("g1 key")
        .to_bytes();

    // Strict per-origin binding verification on Ghost #1
    ghost1
        .authorize_origin(&jup_origin)
        .expect("bound origin matches");
    assert!(matches!(
        ghost1.authorize_origin("https://phish.example"),
        Err(WalletError::PolicyViolation(
            PolicyViolation::OriginBindingMismatch
        ))
    ));

    client.sync_asset("SOL").await.expect("sync SOL pre-ghost1");
    let (_g1_receipt, g1_quote, _g1_bundle) = client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: "SOL".to_string(),
            target_net_units: 5 * LAMPORTS_PER_SOL,
            destination_pubkey: ghost1_pk,
            relayer_url: relayer_cfg.base_url.clone(),
        })
        .await
        .expect("unshield exact 5 SOL to Ghost #1");
    assert_eq!(g1_quote.recipient_net_units, 5 * LAMPORTS_PER_SOL);
    vault
        .record_ghost_funding(ghost1.id, 5 * LAMPORTS_PER_SOL)
        .expect("record funding at cap");
    assert!(matches!(
        vault.record_ghost_funding(ghost1.id, 1),
        Err(WalletError::PolicyViolation(
            PolicyViolation::GhostFundingCapExceeded { .. }
        ))
    ));

    // Populate Ghost #1 with realistic DeFi + spam + Token-2022 + frozen scam ATA portfolio:
    let wsol_mint = SolanaPubkey::from_base58(WRAPPED_SOL_MINT_STR).expect("wsol");
    let spam_mint = SolanaPubkey::new([0xA1u8; 32]);
    let t22_fee_mint = SolanaPubkey::new([0xA2u8; 32]);
    let t22_conf_mint = SolanaPubkey::new([0xA3u8; 32]);
    let frozen_scam_mint = SolanaPubkey::new([0xA4u8; 32]);

    let ata_usdc = derive_associated_token_address(&ghost1_pk, &usdc_mint).expect("ata usdc");
    let ata_wsol = derive_associated_token_address(&ghost1_pk, &wsol_mint).expect("ata wsol");
    let ata_spam = derive_associated_token_address(&ghost1_pk, &spam_mint).expect("ata spam");
    let ata_t22_fee = derive_associated_token_address_for_program(
        &ghost1_pk,
        &t22_fee_mint,
        &token_2022_program_pubkey(),
    )
    .expect("ata t22 fee");
    let ata_t22_conf = derive_associated_token_address_for_program(
        &ghost1_pk,
        &t22_conf_mint,
        &token_2022_program_pubkey(),
    )
    .expect("ata t22 conf");
    let ata_frozen_scam =
        derive_associated_token_address(&ghost1_pk, &frozen_scam_mint).expect("ata frozen");

    let wsol_lamports = SPL_ATA_RENT_LAMPORTS + 500_000_000; // rent + 0.5 WSOL
    let t22_fee_rent = 2_157_600u64;
    let t22_conf_rent = 3_600_000u64;
    let ghost1_usdc = 100_000_000u64; // 100 USDC

    {
        let mut guard = sim.lock().expect("lock");
        let mk_ata = |address, program_id, program_kind, lamports, mint, amount, state, is_native| {
            ParsedTokenAccount {
                address,
                program_id,
                program_kind,
                lamports,
                mint,
                owner: ghost1_pk,
                amount,
                delegate: None,
                state,
                is_native,
                delegated_amount: 0,
                close_authority: None,
                withheld_transfer_fee: 0,
                confidential_pending_nonzero: false,
                confidential_available_nonzero: false,
                confidential_pending_credit_counter: 0,
                confidential_withheld_fee_nonzero: false,
                has_pausable_account_extension: false,
            }
        };
        guard.token_accounts.insert(
            ata_usdc,
            mk_ata(
                ata_usdc,
                spl_token_program_pubkey(),
                TokenProgramKind::SplToken,
                SPL_ATA_RENT_LAMPORTS,
                usdc_mint,
                ghost1_usdc,
                SplTokenAccountState::Initialized,
                None,
            ),
        );
        guard.token_accounts.insert(
            ata_wsol,
            mk_ata(
                ata_wsol,
                spl_token_program_pubkey(),
                TokenProgramKind::SplToken,
                wsol_lamports,
                wsol_mint,
                500_000_000,
                SplTokenAccountState::Initialized,
                Some(SPL_ATA_RENT_LAMPORTS),
            ),
        );
        guard.token_accounts.insert(
            ata_spam,
            mk_ata(
                ata_spam,
                spl_token_program_pubkey(),
                TokenProgramKind::SplToken,
                SPL_ATA_RENT_LAMPORTS,
                spam_mint,
                42_000,
                SplTokenAccountState::Initialized,
                None,
            ),
        );
        let mut t22_fee_acct = mk_ata(
            ata_t22_fee,
            token_2022_program_pubkey(),
            TokenProgramKind::Token2022,
            t22_fee_rent,
            t22_fee_mint,
            999,
            SplTokenAccountState::Initialized,
            None,
        );
        t22_fee_acct.withheld_transfer_fee = 555;
        guard.token_accounts.insert(ata_t22_fee, t22_fee_acct);

        let mut t22_conf_acct = mk_ata(
            ata_t22_conf,
            token_2022_program_pubkey(),
            TokenProgramKind::Token2022,
            t22_conf_rent,
            t22_conf_mint,
            0,
            SplTokenAccountState::Initialized,
            None,
        );
        t22_conf_acct.confidential_pending_nonzero = true;
        t22_conf_acct.confidential_available_nonzero = true;
        t22_conf_acct.confidential_pending_credit_counter = 2;
        guard.token_accounts.insert(ata_t22_conf, t22_conf_acct);

        guard.token_accounts.insert(
            ata_frozen_scam,
            mk_ata(
                ata_frozen_scam,
                spl_token_program_pubkey(),
                TokenProgramKind::SplToken,
                SPL_ATA_RENT_LAMPORTS,
                frozen_scam_mint,
                1_000_000,
                SplTokenAccountState::Frozen,
                None,
            ),
        );
    }

    let mut sweep_opts = CleanSweepExecutionOptions::default();
    sweep_opts.confidential_contexts.insert(
        ata_t22_conf,
        ConfidentialCleanupContext {
            new_decryptable_available_balance: [0x22u8; 36],
            withdraw_instructions: Vec::new(),
            empty_proof_account: sysvar_instructions_pubkey(),
            empty_proof_instruction_offset: 0,
            inline_verify_zero_ciphertext_ix: None,
        },
    );

    let g1_sweep = clean_sweep_and_retire_ghost(&client, &mut vault, ghost1.id, sweep_opts)
        .await
        .expect("Clean Sweep & Burn on Ghost #1");
    assert_eq!(g1_sweep.post_sweep_sol_lamports, 0);
    assert_eq!(g1_sweep.plan.external_rent_topup_lamports, 0);
    assert_eq!(g1_sweep.plan.dust_sent_to_other_user_wallet_lamports, 0);
    assert!(g1_sweep.retired_permanently);
    assert_eq!(g1_sweep.warnings.len(), 1);
    assert_eq!(g1_sweep.warnings[0].reason, SkipReason::FrozenNonZeroAccount);
    assert_eq!(
        g1_sweep.warnings[0].trapped_rent_lamports,
        SPL_ATA_RENT_LAMPORTS
    );
    {
        let guard = sim.lock().expect("lock");
        assert_eq!(guard.sol_balances.get(&ghost1_pk).copied().unwrap_or(0), 0);
        assert!(!guard.token_accounts.contains_key(&ata_usdc));
        assert!(!guard.token_accounts.contains_key(&ata_wsol));
        assert!(!guard.token_accounts.contains_key(&ata_spam));
        assert!(!guard.token_accounts.contains_key(&ata_t22_fee));
        assert!(!guard.token_accounts.contains_key(&ata_t22_conf));
        assert!(guard.token_accounts.contains_key(&ata_frozen_scam));
        assert_eq!(guard.mint_harvested_fees.get(&t22_fee_mint).copied(), Some(555));
    }

    // Verify Ghost #1 retirement persists across vault reload and blocks ALL operations.
    let g1_after = vault.get_ghost_compartment(ghost1.id).expect("g1 exists");
    assert_eq!(g1_after.risk_badge(), GhostRiskBadge::RetiredLocked);
    assert!(matches!(
        vault.sign_with_ghost(ghost1.id, b"retired"),
        Err(WalletError::GhostRetired)
    ));
    assert!(matches!(
        vault.record_ghost_funding(ghost1.id, 1),
        Err(WalletError::PolicyViolation(
            PolicyViolation::GhostRetired
        ))
    ));
    let reopened = storage.unlock(master_password).expect("reopen vault");
    assert!(matches!(
        reopened.sign_with_ghost(ghost1.id, b"retired-after-reload"),
        Err(WalletError::GhostRetired)
    ));

    // =========================================================================
    // STAGE 6: LOCAL SQLITE + POSEIDON SYNC -> GHOST #2 (3.000000000 SOL)
    // =========================================================================
    client.sync_asset("SOL").await.expect("sync SOL post-sweep");
    client
        .sync_asset("USDC")
        .await
        .expect("sync USDC post-sweep");
    assert_eq!(
        client.shielded_balance_units("USDC").expect("usdc total"),
        usdc_500 + ghost1_usdc
    );

    let ray_origin = "https://raydium.io".to_string();
    let ghost2 = vault
        .create_ghost_compartment(
            "Raydium Session".to_string(),
            5 * LAMPORTS_PER_SOL,
            Some(ray_origin.clone()),
        )
        .expect("ghost2");
    let ghost2_pk = ghost2.pubkey;
    let ghost2_secret = vault
        .ghost_signing_key_for_sweep(ghost2.id)
        .expect("g2 key")
        .to_bytes();
    assert!(matches!(
        ghost2.authorize_origin(&jup_origin),
        Err(WalletError::PolicyViolation(
            PolicyViolation::OriginBindingMismatch
        ))
    ));
    ghost2
        .authorize_origin(&ray_origin)
        .expect("raydium origin allowed on Ghost #2");

    let (_g2_receipt, g2_quote, _g2_bundle) = client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: "SOL".to_string(),
            target_net_units: 3 * LAMPORTS_PER_SOL,
            destination_pubkey: ghost2_pk,
            relayer_url: relayer_cfg.base_url.clone(),
        })
        .await
        .expect("unshield exact 3 SOL to Ghost #2");
    assert_eq!(g2_quote.recipient_net_units, 3 * LAMPORTS_PER_SOL);
    assert_eq!(
        sim.lock()
            .expect("lock")
            .sol_balances
            .get(&ghost2_pk)
            .copied()
            .unwrap_or(0),
        3 * LAMPORTS_PER_SOL
    );

    // =========================================================================
    // STAGE 7: FORENSIC TRACE, ZERO-LINK, ZERO-SDK-LEAK, OHTTP & SECRET AUDIT
    // =========================================================================
    let user_compartments: Vec<(&str, SolanaPubkey)> = vec![
        ("stealth_0", stealth0_pk),
        ("stealth_1", stealth1_pk),
        ("stealth_2", stealth2_pk),
        ("ledger_cold_0", ledger_cold_pk),
        ("ghost_1", ghost1_pk),
        ("ghost_2", ghost2_pk),
    ];

    // 7a. All 6 compartments must be pairwise distinct pubkeys; also map every compartment-owned
    //     ATA back to its owning compartment label (L3) so indirect ATA co-appearance is caught too.
    let unique_pks: BTreeSet<SolanaPubkey> = user_compartments.iter().map(|(_, pk)| *pk).collect();
    assert_eq!(unique_pks.len(), 6);

    let mut addr_to_compartment: BTreeMap<SolanaPubkey, &'static str> = BTreeMap::new();
    for (label, pk) in &user_compartments {
        addr_to_compartment.insert(*pk, *label);
    }
    addr_to_compartment.insert(stealth1_ata, "stealth_1");
    for g1_ata in [
        ata_usdc,
        ata_wsol,
        ata_spam,
        ata_t22_fee,
        ata_t22_conf,
        ata_frozen_scam,
    ] {
        addr_to_compartment.insert(g1_ata, "ghost_1");
    }

    // 7b. Inspect EVERY executed tx's full signer list & full instruction account list:
    //     - ZERO transaction may EVER mention 2+ user compartments (directly or via any owned ATA!)
    //     - ZERO SystemTransfer may EVER move SOL between any two user compartments!
    {
        let guard = sim.lock().expect("lock");
        assert!(
            guard.executed_txs.len() >= 8,
            "expected >= 8 executed txs across full audit lifecycle, got {}",
            guard.executed_txs.len()
        );
        for tx in &guard.executed_txs {
            match tx.wire_version {
                SolanaTxWireVersion::Legacy | SolanaTxWireVersion::V0 => {
                    assert!(
                        tx.wire_len <= MAX_LEGACY_OR_V0_TX_BYTES,
                        "tx {} exceeded Solana v0 MTU: {}",
                        tx.signature,
                        tx.wire_len
                    );
                }
                SolanaTxWireVersion::V1 => {
                    assert!(tx.wire_len <= MAX_V1_TX_BYTES);
                }
            }
            assert_eq!(
                tx.total_sol_before,
                tx.total_sol_after
                    + u128::from(tx.tx_fee_lamports)
                    + u128::from(tx.nullifier_rent_locked_lamports),
                "global lamport conservation violated on {}",
                tx.signature
            );
            let mut mentioned_compartments: BTreeSet<&'static str> = BTreeSet::new();
            for s in &tx.signers {
                if let Some(owner_label) = addr_to_compartment.get(s) {
                    mentioned_compartments.insert(*owner_label);
                }
            }
            for ix in &tx.instructions {
                for acct in &ix.accounts {
                    if let Some(owner_label) = addr_to_compartment.get(&acct.pubkey) {
                        mentioned_compartments.insert(*owner_label);
                    }
                }
                if let Ok(Some(ParsedTokenOrSystemIx::SystemTransfer { from, to, .. })) =
                    parse_token_or_system_ix(ix)
                {
                    if let (Some(from_c), Some(to_c)) = (
                        addr_to_compartment.get(&from),
                        addr_to_compartment.get(&to),
                    ) {
                        assert_eq!(
                            from_c, to_c,
                            "FORENSIC FAIL: cross-wallet SOL transfer {} ({from_c}) -> {} ({to_c}) in tx {}",
                            from, to, tx.signature
                        );
                    }
                }
            }
            assert!(
                mentioned_compartments.len() <= 1,
                "FORENSIC FAIL: tx {} linked multiple user compartments (direct or ATA): {:?}",
                tx.signature,
                mentioned_compartments
            );
            assert!(
                !mentioned_compartments.contains("stealth_2"),
                "FORENSIC FAIL: abandoned sub-dust stealth_2 appeared in tx {}",
                tx.signature
            );
        }
    }

    // 7c. Inspect EVERY decapsulated RFC 9458 OHTTP request at the Gateway:
    //     - ZERO leaky Privacy Cash SDK paths (/utxos/indices, /merkle/proofv2, /utxos/check)
    //     - ZERO getMultipleAccounts RPC nullifier batching
    //     - ZERO identifying headers (cookie, user-agent, x-forwarded-for, referer, origin)
    {
        let reqs = gateway_forwarder
            .recorded_inner_requests
            .lock()
            .expect("lock");
        assert!(
            reqs.len() >= 25,
            "expected >= 25 OHTTP-encapsulated RPC/relayer requests, got {}",
            reqs.len()
        );
        for req in reqs.iter() {
            assert!(!req.path.contains("/utxos/indices"), "LEAK #1: {}", req.path);
            assert!(!req.path.contains("/merkle/proofv2"), "LEAK #2: {}", req.path);
            assert!(!req.path.contains("/utxos/check"), "LEAK #3: {}", req.path);
            for forbidden_header in [
                "cookie",
                "user-agent",
                "x-forwarded-for",
                "referer",
                "origin",
            ] {
                assert!(
                    !req.headers.contains_key(forbidden_header),
                    "OHTTP header leak `{forbidden_header}` on {}",
                    req.path
                );
            }
            if let Ok(json) = serde_json::from_slice::<Value>(&req.body) {
                if let Some(m) = json.get("method").and_then(Value::as_str) {
                    assert!(
                        !m.contains("getMultipleAccounts"),
                        "LEAK #3 (getMultipleAccounts RPC clustering): {m}"
                    );
                }
            }
        }
    }

    // 7d. Fail-closed verification: take OHTTP Relay offline -> RPC & Relayer MUST fail closed!
    relay_sender.set_offline(true);
    assert!(
        rpc_feed.fetch_latest_blockhash().await.is_err(),
        "offline OHTTP relay must fail closed on RPC"
    );
    assert!(
        relayer_transport.fetch_config(&relayer_cfg).await.is_err(),
        "offline OHTTP relay must fail closed on Relayer"
    );

    // 7e. Persistence & Debug-log secret hygiene audit (L3):
    //     Verify ZERO mnemonic phrases/trigrams, ZERO shielded keys, ZERO Ghost/Stealth secret
    //     bytes (raw, Base58, or hex) appear in on-disk `public_sync_cache.sqlite`, on-disk
    //     `.vault` ciphertext, or Debug logs of all reports & OHTTP transport config!
    let sqlite_bytes = std::fs::read(&sqlite_path).expect("read sqlite");
    let vault_bytes = std::fs::read(&vault_path).expect("read vault");
    let debug_dump = format!("{:?} {:?} {:?} {:?}", s0_report, s1_report, s2_report, g1_sweep);
    let debug_lower = debug_dump.to_ascii_lowercase();

    for (label, secret) in [
        ("shielded_spend_key", shielded_spend_secret.as_slice()),
        ("shielded_view_key", shielded_view_secret.as_slice()),
        ("shielded_nullifier_key", shielded_nullifier_secret.as_slice()),
        ("stealth0_secret", stealth0_secret.as_slice()),
        ("stealth1_secret", stealth1_secret.as_slice()),
        ("stealth2_secret", stealth2_secret.as_slice()),
        ("ghost1_secret", ghost1_secret.as_slice()),
        ("ghost2_secret", ghost2_secret.as_slice()),
    ] {
        assert!(
            !contains_subslice(&sqlite_bytes, secret),
            "SECRET LEAK: {label} found in public_sync_cache.sqlite!"
        );
        assert!(
            !contains_subslice(&vault_bytes, secret),
            "SECRET LEAK: raw unencrypted {label} found in .vault file!"
        );
        let secret_b58 = bs58::encode(secret).into_string();
        let secret_hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            !debug_dump.contains(&secret_b58),
            "SECRET LEAK: {label} (Base58) appeared in Debug output!"
        );
        assert!(
            !debug_lower.contains(&secret_hex),
            "SECRET LEAK: {label} (hex) appeared in Debug output!"
        );
        assert!(
            !contains_subslice(&sqlite_bytes, secret_hex.as_bytes()),
            "SECRET LEAK: {label} (hex) found in public_sync_cache.sqlite!"
        );
        assert!(
            !contains_subslice(&vault_bytes, secret_hex.as_bytes()),
            "SECRET LEAK: {label} (hex) found in .vault file!"
        );
    }
    let full_mnemonic_bytes = mnemonic.as_str().as_bytes();
    assert!(!contains_subslice(&sqlite_bytes, full_mnemonic_bytes));
    assert!(!contains_subslice(&vault_bytes, full_mnemonic_bytes));
    assert!(!debug_dump.contains(mnemonic.as_str()));
    let mnemonic_words: Vec<&str> = mnemonic.as_str().split_whitespace().collect();
    for trigram in mnemonic_words.windows(3) {
        let phrase = trigram.join(" ");
        assert!(!contains_subslice(&sqlite_bytes, phrase.as_bytes()));
        assert!(!contains_subslice(&vault_bytes, phrase.as_bytes()));
        assert!(!debug_dump.contains(&phrase));
    }
}
