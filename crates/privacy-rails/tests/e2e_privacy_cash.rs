//! End-to-end zero-leak Privacy Cash client, adversarial security, real Groth16 proving
//! (`transaction2.wasm` + `transaction2.zkey`), and Solana balance-delta / zero-link trace tests.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use borsh::BorshSerialize;
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;
use zk_privacy_rails::{
    anchor_event_discriminator, build_sol_transact_instruction, build_spl_transact_instruction,
    calculate_complete_ext_data_hash, check_public_amount, compute_public_amount_fr,
    derive_associated_token_address, derive_global_config_pda, derive_nullifier_pdas,
    derive_sol_tree_pda, derive_spl_tree_pda, derive_tree_token_pda, fr_to_be_bytes,
    parse_and_verify_signed_tx, parse_transact_ix_data, privacy_cash_program_id,
    resolve_asset_by_symbol, sol_mint_pubkey, validate_onchain_fee, AddressLookupTableAccount,
    FeeBasis, GlobalConfigState, GrossUpError, LocalPoseidonMerkleTree, MergeOrder, MergeStrategy,
    MerkleTreeAccountState, OnChainProof, PrivacyCashClient, PrivacyRail, PublicChainFeed,
    PublicPoolTransaction, RailError, RelayerConfigResponse, RelayerEndpointConfig,
    RelayerSignedDepositRequest, RelayerSolWithdrawRequest, RelayerSplWithdrawRequest,
    RelayerTransport, ShieldedTransferRequest, SolanaInstruction, SolanaRpcPublicFeed,
    SolanaTxWireVersion, UnshieldRequest, UtxoSelectError, ParsedTokenAccount,
    RelayerFlashSponsorSplRequest, MAX_LEGACY_OR_V0_TX_BYTES,
    MAX_V1_TX_BYTES, PRIVACY_CASH_HOSTED_FEE_RECIPIENT, PRIVACY_CASH_MAINNET_ALT,
    PRIVACY_CASH_MERKLE_HEIGHT, SOL_SYSTEM_ACCOUNT_RENT_EXEMPT_LAMPORTS, SPL_ATA_RENT_LAMPORTS,
};
use zk_prover_client::{
    verify_solana_proof_bundle, CircuitArtifactManifest, Groth16ProofBundle, LocalGroth16Prover,
    NativePrivacyCashProver, ProverError,
};
use zk_wallet_core::{NetworkKind, PublicSyncCache, ShieldedVaultKeys, SolanaPubkey};

/// Deterministic test prover that extracts the exact 7 public inputs from the Circom JSON
/// witness for fast logic/trace tests without requiring the 19 MB `.zkey` file.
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

/// Exact in-process Privacy Cash Solana L1 ledger & verifier simulator.
///
/// Mirrors `Privacy-Cash/privacy-cash/anchor/programs/zkcash/src/{lib.rs, utils.rs, merkle_tree.rs}`:
/// - Real BN254 Groth16 pairing verification against `VERIFYING_KEY` when `verify_groth16 = true`
/// - Real `calculate_complete_ext_data_hash`, `check_public_amount`, `validate_fee`
/// - Real `nullifier0..3` PDA double-spend AND cross-slot collision rejection
/// - Real SOL lamport & SPL token balance deltas + Solana rent-exemption checks
/// - Full RPC/relayer call log for zero-leak assertions
struct SimulatedPrivacyCashLedger {
    program_id: SolanaPubkey,
    verify_groth16: bool,
    global_config: GlobalConfigState,
    trees: BTreeMap<SolanaPubkey, (LocalPoseidonMerkleTree, u64)>, // tree_pda -> (tree, max_deposit)
    tree_txs: BTreeMap<SolanaPubkey, Vec<PublicPoolTransaction>>,
    nullifier_pdas_created: BTreeSet<SolanaPubkey>,
    sol_balances: BTreeMap<SolanaPubkey, u64>,
    spl_balances: BTreeMap<SolanaPubkey, u64>,
    lookup_tables: BTreeMap<SolanaPubkey, AddressLookupTableAccount>,
    slot: u64,
    recorded_rpc_methods: Vec<String>,
    recorded_relayer_paths: Vec<String>,
    executed_instructions: Vec<SolanaInstruction>,
    last_submitted_tx_version: Option<SolanaTxWireVersion>,
    last_submitted_tx_wire_len: Option<usize>,
}

impl SimulatedPrivacyCashLedger {
    fn new(network: NetworkKind, verify_groth16: bool) -> Self {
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
                1_000_000_000_000, // 1000 SOL default limit
            ),
        );

        let mut sol_balances = BTreeMap::new();
        // Rent-exempt seed in SOL tree_token PDA.
        sol_balances.insert(tree_token_pda, 2_000_000);

        // Initialize USDC SPL tree too.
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
                1_000_000_000_000, // 1M USDC
            ),
        );
        let usdc_tree_ata =
            derive_associated_token_address(&global_config_pda, &usdc_mint).expect("tree ata");
        let mut spl_balances = BTreeMap::new();
        spl_balances.insert(usdc_tree_ata, 0);

        Self {
            program_id,
            verify_groth16,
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
            spl_balances,
            lookup_tables: BTreeMap::new(),
            slot: 100,
            recorded_rpc_methods: Vec::new(),
            recorded_relayer_paths: Vec::new(),
            executed_instructions: Vec::new(),
            last_submitted_tx_version: None,
            last_submitted_tx_wire_len: None,
        }
    }

    /// Registers a simulated Privacy Cash Address Lookup Table containing all constant protocol,
    /// system, SPL token, and USDC accounts (mirroring Mainnet ALT `HEN49U2y...`).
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
                SolanaPubkey::from_base58("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
                    .expect("tok"),
                SolanaPubkey::from_base58("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
                    .expect("atap"),
                usdc_mint,
                usdc_tree_ata,
                usdc_fee_ata,
            ],
        };
        self.lookup_tables.insert(alt_key, alt);
    }

    fn execute_transact_ix(&mut self, ix: &SolanaInstruction) -> Result<String, RailError> {
        let parsed = parse_transact_ix_data(&ix.data)?
            .ok_or_else(|| RailError::Protocol("not a transact instruction".to_string()))?;
        let proof = &parsed.proof;
        let ext = parsed.ext_data;
        let is_spl = parsed.is_spl;

        // 1. Check nullifier0..3 PDA uniqueness & cross-slot collision (`lib.rs:604-636`).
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
                return Err(RailError::Protocol(format!(
                    "on-chain nullifier double-spend / cross-slot collision: {}",
                    pda.to_base58()
                )));
            }
        }
        if proof.input_nullifiers[0] == proof.input_nullifiers[1] {
            return Err(RailError::Protocol("duplicate input nullifiers".to_string()));
        }

        // 2. Identify accounts matching exact Anchor struct layouts (`Transact` / `TransactSpl`).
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
                ix.accounts[10].pubkey, // recipient_token_account
                ix.accounts[12].pubkey, // fee_recipient_ata
                ix.accounts[7].pubkey,  // mint
                ix.accounts[6].pubkey,  // signer
            )
        };

        // 3. Check root in tree history (`lib.rs:223-226`).
        let (tree, max_deposit) = self
            .trees
            .get(&tree_pda)
            .ok_or_else(|| RailError::Protocol("unknown tree_account PDA".to_string()))?;
        if !tree.is_known_root(&proof.root) {
            return Err(RailError::Protocol("ErrorCode::UnknownRoot".to_string()));
        }
        let max_deposit_limit = *max_deposit;

        // 4. Verify `calculate_complete_ext_data_hash` (`lib.rs:229-242`).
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
            return Err(RailError::Protocol(
                "ErrorCode::ExtDataHashMismatch".to_string(),
            ));
        }

        // 5. Verify `check_public_amount` (`lib.rs:244-247` — rejects ext_amount == 0!).
        if !check_public_amount(ext.ext_amount, ext.fee, &proof.public_amount) {
            return Err(RailError::Protocol(
                "ErrorCode::InvalidPublicAmountData".to_string(),
            ));
        }

        // 6. Verify `validate_fee` (`lib.rs:253-259`).
        validate_onchain_fee(
            ext.ext_amount,
            ext.fee,
            self.global_config.deposit_fee_rate,
            self.global_config.withdrawal_fee_rate,
            self.global_config.fee_error_margin,
        )?;

        // 7. Verify Groth16 proof against exact on-chain VERIFYING_KEY (`lib.rs:262`).
        if self.verify_groth16 {
            let valid = verify_solana_proof_bundle(&proof.to_prover_bundle())
                .map_err(|e| RailError::Prover(e.to_string()))?;
            if !valid {
                return Err(RailError::Protocol("ErrorCode::InvalidProof".to_string()));
            }
        }

        // 8. Apply exact SOL or SPL balance deltas (including Solana rent-exemption check!).
        if !is_spl {
            let tree_token_pda = ix.accounts[5].pubkey;
            if ext.ext_amount > 0 {
                let dep = ext.ext_amount as u64;
                if dep > max_deposit_limit {
                    return Err(RailError::Protocol(
                        "ErrorCode::DepositLimitExceeded".to_string(),
                    ));
                }
                let src_bal = self.sol_balances.entry(signer).or_insert(0);
                if *src_bal < dep {
                    return Err(RailError::Protocol("signer insufficient SOL".to_string()));
                }
                *src_bal -= dep;
                *self.sol_balances.entry(tree_token_pda).or_insert(0) += dep;
            } else if ext.ext_amount < 0 {
                let out = (-ext.ext_amount) as u64;
                let vault_bal = self.sol_balances.get(&tree_token_pda).copied().unwrap_or(0);
                if vault_bal < out + ext.fee + 890_880 {
                    return Err(RailError::Protocol(
                        "ErrorCode::InsufficientFundsForWithdrawal".to_string(),
                    ));
                }
                // Simulate Solana runtime InsufficientFundsForRent check on recipient!
                let recipient_after =
                    self.sol_balances.get(&recipient_ext).copied().unwrap_or(0) + out;
                if recipient_after < SOL_SYSTEM_ACCOUNT_RENT_EXEMPT_LAMPORTS {
                    return Err(RailError::Protocol(
                        "Solana runtime error: InsufficientFundsForRent on recipient".to_string(),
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
                    return Err(RailError::Protocol(
                        "ErrorCode::DepositLimitExceeded".to_string(),
                    ));
                }
                let src_bal = self.spl_balances.entry(signer_ata).or_insert(0);
                if *src_bal < dep {
                    return Err(RailError::Protocol("signer insufficient SPL".to_string()));
                }
                *src_bal -= dep;
                *self.spl_balances.entry(tree_ata).or_insert(0) += dep;
            } else if ext.ext_amount < 0 {
                let out = (-ext.ext_amount) as u64;
                let pool_bal = self.spl_balances.get(&tree_ata).copied().unwrap_or(0);
                if pool_bal < out + ext.fee {
                    return Err(RailError::Protocol("pool insufficient SPL".to_string()));
                }
                *self.spl_balances.entry(tree_ata).or_insert(0) -= out;
                *self.spl_balances.entry(recipient_ext).or_insert(0) += out;
            }
            if ext.fee > 0 {
                *self.spl_balances.entry(tree_ata).or_insert(0) -= ext.fee;
                *self.spl_balances.entry(fee_recipient_ext).or_insert(0) += ext.fee;
            }
        }

        // 9. Mark nullifier0 and nullifier1 PDAs initialized, append 2 commitments, emit Anchor logs.
        self.nullifier_pdas_created.insert(nfs.nullifier0);
        self.nullifier_pdas_created.insert(nfs.nullifier1);

        let (tree_mut, _) = self.trees.get_mut(&tree_pda).expect("tree exists");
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
        let sig = format!("sim_tx_slot_{}_idx_{idx0}", self.slot);
        self.tree_txs
            .entry(tree_pda)
            .or_default()
            .push(PublicPoolTransaction {
                signature: sig.clone(),
                slot: self.slot,
                log_messages: vec![log0, log1],
                program_instructions: vec![ix.data.clone()],
            });
        self.executed_instructions.push(ix.clone());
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

struct MockChainAndRelayer {
    ledger: Arc<Mutex<SimulatedPrivacyCashLedger>>,
    relayer_signer: SolanaPubkey,
}

#[async_trait]
impl PublicChainFeed for MockChainAndRelayer {
    async fn fetch_tree_account(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<MerkleTreeAccountState, RailError> {
        let mut guard = self.ledger.lock().expect("lock");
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
        let mut guard = self.ledger.lock().expect("lock");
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
        let mut guard = self.ledger.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push(format!("getSignaturesForAddress:{}", tree_pda.to_base58()));
        let txs = guard
            .tree_txs
            .get(tree_pda)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|t| t.slot >= after_slot)
            .collect();
        Ok(txs)
    }

    async fn fetch_latest_blockhash(&self) -> Result<[u8; 32], RailError> {
        let mut guard = self.ledger.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push("getLatestBlockhash".to_string());
        Ok([7u8; 32])
    }

    async fn fetch_account_lamports(&self, pubkey: &SolanaPubkey) -> Result<u64, RailError> {
        let mut guard = self.ledger.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push(format!("getAccountInfo:lamports:{}", pubkey.to_base58()));
        Ok(guard.sol_balances.get(pubkey).copied().unwrap_or(0))
    }

    async fn fetch_owner_token_accounts(
        &self,
        owner: &SolanaPubkey,
    ) -> Result<Vec<ParsedTokenAccount>, RailError> {
        let mut guard = self.ledger.lock().expect("lock");
        guard.recorded_rpc_methods.push(format!(
            "getTokenAccountsByOwner:{}",
            owner.to_base58()
        ));
        Ok(Vec::new())
    }

    async fn fetch_address_lookup_table(
        &self,
        alt_address: &SolanaPubkey,
    ) -> Result<AddressLookupTableAccount, RailError> {
        let mut guard = self.ledger.lock().expect("lock");
        guard
            .recorded_rpc_methods
            .push(format!("getAccountInfo:alt:{}", alt_address.to_base58()));
        let alt = guard.lookup_tables.get(alt_address).cloned().ok_or_else(|| {
            RailError::Protocol(format!("mock ALT {} not registered", alt_address))
        })?;
        // Exercise the exact 56-byte binary account deserializer on every fetch.
        let raw = alt.to_account_data()?;
        AddressLookupTableAccount::from_account_data(*alt_address, &raw)
    }

    async fn send_raw_transaction(&self, tx_bytes: &[u8]) -> Result<String, RailError> {
        let (program_id, alts): (SolanaPubkey, Vec<AddressLookupTableAccount>) = {
            let guard = self.ledger.lock().expect("lock");
            (guard.program_id, guard.lookup_tables.values().cloned().collect())
        };
        // Enforces hard <= 1232 B for Legacy/v0, <= 4096 B for SIMD-0385 v1, and verifies Ed25519!
        let parsed = parse_and_verify_signed_tx(tx_bytes, &alts)?;
        let ix = parsed
            .instructions
            .into_iter()
            .find(|i| i.program_id == program_id)
            .ok_or_else(|| {
                RailError::Protocol("no Privacy Cash instruction found in tx".to_string())
            })?;
        let mut guard = self.ledger.lock().expect("lock");
        guard.last_submitted_tx_version = Some(parsed.version);
        guard.last_submitted_tx_wire_len = Some(parsed.wire_len);
        guard
            .recorded_rpc_methods
            .push("sendTransaction".to_string());
        guard.execute_transact_ix(&ix)
    }
}

#[async_trait]
impl RelayerTransport for MockChainAndRelayer {
    async fn fetch_config(
        &self,
        _relayer: &RelayerEndpointConfig,
    ) -> Result<RelayerConfigResponse, RailError> {
        let mut guard = self.ledger.lock().expect("lock");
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

        let mut guard = self.ledger.lock().expect("lock");
        guard.recorded_relayer_paths.push("/withdraw".to_string());
        let ix = build_sol_transact_instruction(
            &guard.program_id,
            &parsed.proof,
            parsed.ext_data,
            &parsed.encrypted_output1,
            &parsed.encrypted_output2,
            &recipient,
            &fee_recipient,
            &self.relayer_signer,
        )?;
        guard.execute_transact_ix(&ix)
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
        let signer_ata = derive_associated_token_address(&self.relayer_signer, &mint)?;

        let mut guard = self.ledger.lock().expect("lock");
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
            &self.relayer_signer,
            &signer_ata,
            &recipient,
            &recipient_ata,
            &fee_ata,
        )?;
        guard.execute_transact_ix(&ix)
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
        // Real Privacy Cash `/deposit` & `/deposit/spl` enforce Solana's hard 1,232-byte MTU!
        if tx_bytes.len() > MAX_LEGACY_OR_V0_TX_BYTES {
            return Err(RailError::Protocol(format!(
                "relayer rejected oversized deposit tx: {} B > {} B",
                tx_bytes.len(),
                MAX_LEGACY_OR_V0_TX_BYTES
            )));
        }
        let (program_id, alts): (SolanaPubkey, Vec<AddressLookupTableAccount>) = {
            let guard = self.ledger.lock().expect("lock");
            (guard.program_id, guard.lookup_tables.values().cloned().collect())
        };
        let parsed = parse_and_verify_signed_tx(&tx_bytes, &alts)?;
        if parsed.version == SolanaTxWireVersion::V1 {
            return Err(RailError::Protocol(
                "relayer /deposit endpoint requires Legacy or Versioned v0 (<= 1232 B), not v1"
                    .to_string(),
            ));
        }
        let ix = parsed
            .instructions
            .into_iter()
            .find(|i| i.program_id == program_id)
            .ok_or_else(|| {
                RailError::Protocol("no Privacy Cash instruction found in tx".to_string())
            })?;
        let mut guard = self.ledger.lock().expect("lock");
        guard.last_submitted_tx_version = Some(parsed.version);
        guard.last_submitted_tx_wire_len = Some(parsed.wire_len);
        guard
            .recorded_relayer_paths
            .push(if is_spl { "/deposit/spl" } else { "/deposit" }.to_string());
        guard.execute_transact_ix(&ix)
    }

    async fn submit_flash_sponsor_spl(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerFlashSponsorSplRequest,
    ) -> Result<String, RailError> {
        Err(RailError::Protocol(
            "flash-sponsor not enabled on base MockChainAndRelayer (tested in e2e_milestone_1_3)"
                .to_string(),
        ))
    }
}

fn assert_zero_sdk_leaks(ledger: &SimulatedPrivacyCashLedger) {
    for path in &ledger.recorded_relayer_paths {
        assert!(
            !path.contains("/utxos/indices"),
            "LEAK #1 VIOLATION: called {path}"
        );
        assert!(
            !path.contains("/merkle/proofv2"),
            "LEAK #2 VIOLATION: called {path}"
        );
        assert!(
            !path.contains("/utxos/check"),
            "LEAK VIOLATION: called {path}"
        );
    }
    for method in &ledger.recorded_rpc_methods {
        assert!(
            !method.starts_with("getMultipleAccounts"),
            "LEAK #3 VIOLATION: called {method}"
        );
    }
}

#[tokio::test]
async fn e2e_zero_leak_sol_and_spl_deposit_consolidate_gross_up_withdraw_and_adversarial_checks() {
    let mnemonic = ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic");
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(&mnemonic).expect("keys");
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("sqlite")));

    let ledger = Arc::new(Mutex::new(SimulatedPrivacyCashLedger::new(
        NetworkKind::Devnet,
        false,
    )));
    let relayer_signer = SolanaPubkey::new([0xEEu8; 32]);
    let mock = Arc::new(MockChainAndRelayer {
        ledger: Arc::clone(&ledger),
        relayer_signer,
    });

    let client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        Arc::new(DeterministicTestProver),
        mock.clone(),
        mock.clone(),
        Arc::clone(&cache),
    )
    .expect("client");

    // Fund two independent one-time Stealth Receive addresses (7 SOL and 5 SOL).
    let stealth_a = SigningKey::from_bytes(&[0x11u8; 32]);
    let stealth_a_pk = SolanaPubkey::new(stealth_a.verifying_key().to_bytes());
    let stealth_b = SigningKey::from_bytes(&[0x22u8; 32]);
    let stealth_b_pk = SolanaPubkey::new(stealth_b.verifying_key().to_bytes());

    let usdc_mint = resolve_asset_by_symbol("USDC")
        .expect("usdc")
        .mint_pubkey(NetworkKind::Devnet);
    let stealth_a_usdc_ata =
        derive_associated_token_address(&stealth_a_pk, &usdc_mint).expect("ata");

    {
        let mut g = ledger.lock().expect("lock");
        g.sol_balances.insert(stealth_a_pk, 7_000_000_000);
        g.sol_balances.insert(stealth_b_pk, 5_000_000_000);
        g.spl_balances.insert(stealth_a_usdc_ata, 250_000_000); // 250 USDC
    }

    // 1. Deposit 7 SOL from Stealth_A directly via RPC (no relayer needed).
    let (_, dep1_bundle, _) = client
        .shield_with_signer("SOL", 7_000_000_000, &stealth_a, false)
        .await
        .expect("deposit 1");
    assert_eq!(dep1_bundle.plan.ext_amount, 7_000_000_000);
    let report1 = client.sync_asset("SOL").await.expect("sync 1");
    assert!(report1.root_verified);
    assert_eq!(client.shielded_balance_units("SOL").expect("bal 1"), 7_000_000_000);

    // 2. Deposit 5 SOL from Stealth_B -> opportunistically consolidates 7 + 5 = 12 SOL into 1 note!
    let (_, dep2_bundle, _) = client
        .shield_with_signer("SOL", 5_000_000_000, &stealth_b, false)
        .await
        .expect("deposit 2");
    assert_eq!(dep2_bundle.plan.outputs, [12_000_000_000, 0]);
    let _ = client.sync_asset("SOL").await.expect("sync 2");
    assert_eq!(client.unspent_utxos("SOL").expect("utxos").len(), 1);
    assert_eq!(
        client.shielded_balance_units("SOL").expect("bal 2"),
        12_000_000_000
    );

    // 3. Gross-Up Withdrawal: deliver EXACT 10.000000000 SOL to fresh GhostWallet_1!
    let ghost_1 = SolanaPubkey::new([0x77u8; 32]);
    let (_receipt, quote, wd_bundle) = client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: "SOL".to_string(),
            target_net_units: 10_000_000_000,
            destination_pubkey: ghost_1,
            relayer_url: String::new(),
        })
        .await
        .expect("10 SOL gross-up withdrawal");
    assert_eq!(quote.recipient_net_units, 10_000_000_000);
    assert_eq!(wd_bundle.plan.ext_amount, -10_000_000_000);
    assert_eq!(quote.total_fee_units, 41_144_005);

    // Inspect exact on-chain balance deltas AND zero-address-link trace!
    {
        let g = ledger.lock().expect("lock");
        assert_eq!(
            g.sol_balances.get(&ghost_1).copied().unwrap_or(0),
            10_000_000_000,
            "GhostWallet_1 must receive EXACT 10.000000000 SOL (zero odd-amount fingerprint)"
        );
        let fee_recip = client.active_relayer().expect("rel").fee_recipient;
        assert_eq!(
            g.sol_balances.get(&fee_recip).copied().unwrap_or(0),
            41_144_005
        );
        // Zero-link check: last instruction (withdrawal) must NEVER reference Stealth_A or Stealth_B.
        let wd_ix = g.executed_instructions.last().expect("wd ix");
        let wd_accounts: Vec<SolanaPubkey> = wd_ix.accounts.iter().map(|a| a.pubkey).collect();
        assert!(!wd_accounts.contains(&stealth_a_pk));
        assert!(!wd_accounts.contains(&stealth_b_pk));
        assert!(wd_accounts.contains(&ghost_1));
        assert_zero_sdk_leaks(&g);
    }

    // Sync after withdrawal -> encrypted shielded change = 12 SOL - 10.041144005 SOL.
    let _ = client.sync_asset("SOL").await.expect("sync 3");
    assert_eq!(
        client.shielded_balance_units("SOL").expect("bal 3"),
        12_000_000_000 - 10_041_144_005
    );

    // 4. Adversarial: double-spend replay AND cross-slot nullifier swap MUST fail on-chain!
    {
        let mut g = ledger.lock().expect("lock");
        let last_ix = g.executed_instructions.last().expect("last ix").clone();
        assert!(
            g.execute_transact_ix(&last_ix).is_err(),
            "exact double-spend replay must fail"
        );
        // Swap nullifier[0] <-> nullifier[1] -> caught by nullifier2/nullifier3 cross-check PDAs!
        let mut parsed = parse_transact_ix_data(&last_ix.data)
            .expect("parse")
            .expect("ix");
        parsed.proof.input_nullifiers.swap(0, 1);
        let swapped_ix = build_sol_transact_instruction(
            &g.program_id,
            &parsed.proof,
            parsed.ext_data,
            &parsed.encrypted_output1,
            &parsed.encrypted_output2,
            &ghost_1,
            &client.active_relayer().expect("rel").fee_recipient,
            &relayer_signer,
        )
        .expect("swapped ix");
        assert!(
            g.execute_transact_ix(&swapped_ix).is_err(),
            "cross-slot nullifier swap must fail via nullifier2/nullifier3 PDAs"
        );
    }

    // 5. SPL Token (USDC): deposit 250 USDC + gross-up round withdrawal of EXACT 100.000000 USDC!
    let _ = client
        .shield_with_signer("USDC", 250_000_000, &stealth_a, false)
        .await
        .expect("usdc deposit");
    let _ = client.sync_asset("USDC").await.expect("sync usdc 1");
    assert_eq!(
        client.shielded_balance_units("USDC").expect("usdc bal"),
        250_000_000
    );

    let ghost_2 = SolanaPubkey::new([0x88u8; 32]);
    let (_, usdc_quote, _) = client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: "USDC".to_string(),
            target_net_units: 100_000_000, // exact 100.000000 USDC
            destination_pubkey: ghost_2,
            relayer_url: String::new(),
        })
        .await
        .expect("100 USDC gross-up withdrawal");
    assert_eq!(usdc_quote.recipient_net_units, 100_000_000);
    let ghost_2_usdc_ata = derive_associated_token_address(&ghost_2, &usdc_mint).expect("ata");
    {
        let g = ledger.lock().expect("lock");
        assert_eq!(
            g.spl_balances.get(&ghost_2_usdc_ata).copied().unwrap_or(0),
            100_000_000,
            "GhostWallet_2 ATA must receive EXACT 100.000000 USDC"
        );
        assert_zero_sdk_leaks(&g);
    }

    // 6. Adversarial: stORE-legacy deposits disabled + hostile on-chain admin fee hike blocked!
    assert!(matches!(
        client
            .shield_with_signer("stORE-legacy", 1_000_000_000, &stealth_a, false)
            .await,
        Err(RailError::UnsupportedAsset(_))
    ));
    {
        let mut g = ledger.lock().expect("lock");
        g.global_config.withdrawal_fee_rate = 2_500; // hostile 25% on-chain admin fee hike!
    }
    let relayer = client.active_relayer().expect("rel");
    assert!(matches!(
        client.quote_withdrawal("SOL", 100_000_000, &relayer).await,
        Err(RailError::GrossUp(
            GrossUpError::FeeRateExceedsClientGuardrail {
                fee_bps: 2_500,
                max_allowed_bps: 500
            }
        ))
    ));
}

#[tokio::test]
async fn permissionless_relayer_micro_merge_enforces_rent_exempt_sink_and_default_opportunistic_guardrail() {
    let mnemonic = ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic");
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(&mnemonic).expect("keys");
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("sqlite")));

    let ledger = Arc::new(Mutex::new(SimulatedPrivacyCashLedger::new(
        NetworkKind::Devnet,
        false,
    )));
    let relayer_signer = SolanaPubkey::new([0xDDu8; 32]);
    let mock = Arc::new(MockChainAndRelayer {
        ledger: Arc::clone(&ledger),
        relayer_signer,
    });

    let custom_fee_recipient = SolanaPubkey::new([0xCCu8; 32]);
    let custom_relayer = RelayerEndpointConfig::custom_independent(
        "Independent Community Relayer",
        "https://relayer.example.invalid",
        custom_fee_recipient,
        FeeBasis::NetOutput,
        None,
        true,
    );

    let client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        Arc::new(DeterministicTestProver),
        mock.clone(),
        mock.clone(),
        Arc::clone(&cache),
    )
    .expect("client");
    client
        .add_relayer(custom_relayer.clone(), true)
        .expect("add custom relayer");

    // Seed 3 separate fragmented 4 SOL notes directly into the pool (simulating 3 separate stealth receives).
    let sender = SigningKey::from_bytes(&[0x33u8; 32]);
    let sender_pk = SolanaPubkey::new(sender.verifying_key().to_bytes());
    {
        let mut g = ledger.lock().expect("lock");
        g.sol_balances.insert(sender_pk, 12_000_000_000);
        // Simulate 3 fragmented 4 SOL notes by executing 3 fresh-dummy deposits directly.
        let pc_keys = zk_privacy_rails::PrivacyCashKeyBundle::derive_from_vault_keys(&vault_keys)
            .expect("keys");
        let sol_tree_pda = derive_sol_tree_pda(&g.program_id).expect("tree").0;
        for _ in 0..3 {
            let (root, next_idx) = {
                let (t, _) = g.trees.get(&sol_tree_pda).expect("tree");
                (t.root(), t.next_index())
            };
            let d0 = zk_privacy_rails::ShieldedUtxo::dummy(
                pc_keys.utxo_keypair_v2().pubkey_fr(),
                sol_mint_pubkey(),
            );
            let d1 = zk_privacy_rails::ShieldedUtxo::dummy(
                pc_keys.utxo_keypair_v2().pubkey_fr(),
                sol_mint_pubkey(),
            );
            let out0 = zk_privacy_rails::ShieldedUtxo::new_random_v2(
                4_000_000_000,
                pc_keys.utxo_keypair_v2().pubkey_fr(),
                next_idx,
                sol_mint_pubkey(),
            );
            let out1 = zk_privacy_rails::ShieldedUtxo::new_random_v2(
                0,
                pc_keys.utxo_keypair_v2().pubkey_fr(),
                next_idx + 1,
                sol_mint_pubkey(),
            );
            let enc1 = zk_privacy_rails::encrypt_utxo_v2(&pc_keys, &out0).expect("e1");
            let enc2 = zk_privacy_rails::encrypt_utxo_v2(&pc_keys, &out1).expect("e2");
            let ext_hash = calculate_complete_ext_data_hash(
                &custom_fee_recipient,
                4_000_000_000,
                &enc1,
                &enc2,
                0,
                &custom_fee_recipient,
                &sol_mint_pubkey(),
            )
            .expect("eh");
            let pub_amt = compute_public_amount_fr(4_000_000_000, 0).expect("pa");
            let proof = OnChainProof {
                proof_a: [1u8; 64],
                proof_b: [2u8; 128],
                proof_c: [3u8; 64],
                root,
                public_amount: fr_to_be_bytes(&pub_amt),
                ext_data_hash: ext_hash.proof_be_bytes,
                input_nullifiers: [
                    d0.nullifier_be(pc_keys.utxo_keypair_v2()).expect("n0"),
                    d1.nullifier_be(pc_keys.utxo_keypair_v2()).expect("n1"),
                ],
                output_commitments: [
                    out0.commitment_be().expect("c0"),
                    out1.commitment_be().expect("c1"),
                ],
            };
            let ix = build_sol_transact_instruction(
                &g.program_id,
                &proof,
                zk_privacy_rails::ExtDataMinified {
                    ext_amount: 4_000_000_000,
                    fee: 0,
                },
                &enc1,
                &enc2,
                &custom_fee_recipient,
                &custom_fee_recipient,
                &sender_pk,
            )
            .expect("ix");
            g.execute_transact_ix(&ix).expect("seed deposit");
        }
    }

    let _ = client.sync_asset("SOL").await.expect("sync");
    assert_eq!(client.unspent_utxos("SOL").expect("utxos").len(), 3);

    // 1. Default `merge_utxos` uses OpportunisticOnDeposit -> returns Ok(None), zero 1-lamport tx!
    assert!(client
        .merge_utxos("SOL")
        .await
        .expect("default opportunistic merge")
        .is_none());

    // 2. Trying to withdraw 10 SOL cleanly returns ConsolidationRequired (NEVER odd partial amount!).
    let ghost = SolanaPubkey::new([0x99u8; 32]);
    assert!(matches!(
        client
            .unshield_via_relayer(UnshieldRequest {
                asset_symbol: "SOL".to_string(),
                target_net_units: 10_000_000_000,
                destination_pubkey: ghost,
                relayer_url: custom_relayer.base_url.clone(),
            })
            .await,
        Err(RailError::ConsolidationRequired {
            min_merge_rounds_needed: 1,
            ..
        })
    ));

    // 3. Guardrail #1: micro-merge MUST FAIL if custom_fee_recipient is unfunded (0 lamports)!
    let micro_strategy = MergeStrategy::PermissionlessRelayerMicroWithdraw {
        relayer_fee_units: 2_000_000,
        recipient_is_rent_exempt: true,
    };
    assert!(matches!(
        client
            .merge_utxos_with_strategy(
                "SOL",
                MergeOrder::LargestFirst,
                micro_strategy,
                &custom_relayer,
                None
            )
            .await,
        Err(RailError::UtxoSelect(
            UtxoSelectError::MicroMergeRecipientNotRentExempt
        ))
    ));

    // 4. Fund custom_fee_recipient to rent-exempt floor -> micro-merge succeeds cleanly!
    {
        let mut g = ledger.lock().expect("lock");
        g.sol_balances
            .insert(custom_fee_recipient, SOL_SYSTEM_ACCOUNT_RENT_EXEMPT_LAMPORTS);
    }
    let (_, merged_bundle) = client
        .merge_utxos_with_strategy(
            "SOL",
            MergeOrder::LargestFirst,
            micro_strategy,
            &custom_relayer,
            None,
        )
        .await
        .expect("micro merge succeeds when fee_recipient is rent-exempt")
        .expect("merged");
    assert_eq!(merged_bundle.plan.ext_amount, -1);
    assert_eq!(merged_bundle.recipient, custom_fee_recipient);

    // 5. Now 2 unspent notes exist (~8 SOL + 4 SOL) -> exact 10.000000000 SOL withdrawal succeeds!
    let _ = client.sync_asset("SOL").await.expect("sync post-merge");
    assert_eq!(client.unspent_utxos("SOL").expect("utxos").len(), 2);
    let _ = client
        .unshield_via_relayer(UnshieldRequest {
            asset_symbol: "SOL".to_string(),
            target_net_units: 10_000_000_000,
            destination_pubkey: ghost,
            relayer_url: custom_relayer.base_url.clone(),
        })
        .await
        .expect("10 SOL withdrawal succeeds after merge");
    let g = ledger.lock().expect("lock");
    assert_eq!(g.sol_balances.get(&ghost).copied().unwrap_or(0), 10_000_000_000);
    assert_zero_sdk_leaks(&g);
    assert_eq!(SPL_ATA_RENT_LAMPORTS, 2_039_280);
}

/// REAL Native Multi-Threaded Rust Groth16 Proving End-to-End Test against official SHA-256-pinned
/// `transaction2.wasm` + `transaction2.zkey` + Privacy Cash's EXACT on-chain `VERIFYING_KEY`!
///
/// Activated when `PRIVACY_CASH_CIRCUIT_DIR` points to a directory containing `transaction2.wasm`
/// and `transaction2.zkey` (auto-skips only if the 19 MB binary artifacts are not present on disk).
#[tokio::test]
async fn real_native_rust_groth16_proving_end_to_end_verified_against_onchain_vk() {
    let Some(circuit_dir) = std::env::var_os("PRIVACY_CASH_CIRCUIT_DIR") else {
        return;
    };
    let dir = PathBuf::from(circuit_dir);
    let manifest = CircuitArtifactManifest::privacy_cash_pinned(
        dir.join("transaction2.wasm"),
        dir.join("transaction2.zkey"),
    );

    let t_load = std::time::Instant::now();
    let prover =
        Arc::new(NativePrivacyCashProver::load_verified(manifest).expect("load verified zkey/wasm"));
    let load_ms = t_load.elapsed().as_millis();
    assert_eq!(prover.circuit_dimensions(), (33_862, 7, 33_806, 65_536));

    let mnemonic = ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic");
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(&mnemonic).expect("keys");
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("sqlite")));

    // `verify_groth16 = true` runs FULL BN254 pairing verification against Privacy Cash's exact
    // deployed on-chain `VERIFYING_KEY` on EVERY transaction!
    let ledger = Arc::new(Mutex::new(SimulatedPrivacyCashLedger::new(
        NetworkKind::Devnet,
        true,
    )));
    let mock = Arc::new(MockChainAndRelayer {
        ledger: Arc::clone(&ledger),
        relayer_signer: SolanaPubkey::new([0xAAu8; 32]),
    });

    let client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        prover,
        mock.clone(),
        mock.clone(),
        Arc::clone(&cache),
    )
    .expect("client");

    let stealth_sender = SigningKey::from_bytes(&[0x55u8; 32]);
    let stealth_pk = SolanaPubkey::new(stealth_sender.verifying_key().to_bytes());
    {
        let mut g = ledger.lock().expect("lock");
        g.sol_balances.insert(stealth_pk, 12_000_000_000);
    }

    // REAL Groth16 proof #1: fresh 12 SOL deposit (dummy inputs -> 1 real 12 SOL note).
    let t_dep = std::time::Instant::now();
    let (_, dep_bundle, _) = client
        .shield_with_signer("SOL", 12_000_000_000, &stealth_sender, false)
        .await
        .expect("REAL Groth16 deposit must verify against Privacy Cash on-chain VERIFYING_KEY");
    let dep_ms = t_dep.elapsed().as_millis();
    assert!(verify_solana_proof_bundle(&dep_bundle.proof.to_prover_bundle()).expect("verify dep"));

    let report = client.sync_asset("SOL").await.expect("sync");
    assert!(report.root_verified);
    assert_eq!(client.shielded_balance_units("SOL").expect("bal"), 12_000_000_000);

    // REAL Groth16 proof #2: gross-up exact 10.000000000 SOL withdrawal with local Merkle proof!
    let ghost_dest = SolanaPubkey::new([0x66u8; 32]);
    let t_wd = std::time::Instant::now();
    let (_, quote, wd_bundle) = client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: "SOL".to_string(),
            target_net_units: 10_000_000_000,
            destination_pubkey: ghost_dest,
            relayer_url: String::new(),
        })
        .await
        .expect("REAL Groth16 withdrawal with local Merkle proof must verify against on-chain VK");
    let wd_ms = t_wd.elapsed().as_millis();
    assert!(verify_solana_proof_bundle(&wd_bundle.proof.to_prover_bundle()).expect("verify wd"));
    assert_eq!(quote.recipient_net_units, 10_000_000_000);

    // Adversarial: flipping 1 bit of proof_c or public_amount MUST fail on-chain VK pairing check!
    let mut tampered = wd_bundle.proof.to_prover_bundle();
    tampered.proof_c[63] ^= 0x01;
    assert!(
        !verify_solana_proof_bundle(&tampered).unwrap_or(false),
        "tampered real Groth16 proof MUST fail on-chain VERIFYING_KEY pairing check"
    );

    println!(
        "REAL NATIVE RUST GROTH16 PROVING VERIFIED AGAINST ON-CHAIN VK:\n  load_verified(wasm+zkey): {load_ms}ms\n  deposit proof+verify:     {dep_ms}ms\n  withdraw proof+verify:    {wd_ms}ms\n  gross-up debit:           {} lamports -> exact {} lamports net (fee={})",
        quote.total_shielded_debit_units,
        quote.recipient_net_units,
        quote.total_fee_units,
    );

    let g = ledger.lock().expect("lock");
    assert_eq!(
        g.sol_balances.get(&ghost_dest).copied().unwrap_or(0),
        10_000_000_000
    );
    assert_zero_sdk_leaks(&g);
}

/// Live Solana Devnet RPC verification test against deployed Privacy Cash Devnet program
/// (`ATZj4jZ4FFzkvAcvk27DW9GRkgSbFnHo49fKKPQXU7VS`). Ignored by default for offline CI;
/// run with `cargo test -p zk-privacy-rails -- --ignored live_devnet`.
#[tokio::test]
#[ignore]
async fn live_devnet_privacy_cash_tree_and_global_config_deserialization() {
    let feed = SolanaRpcPublicFeed::new("https://api.devnet.solana.com").expect("rpc feed");
    let prog = SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Devnet)).expect("id");
    let (tree_pda, tree_bump) = derive_sol_tree_pda(&prog).expect("tree");
    let (tree_token_pda, tree_token_bump) =
        zk_privacy_rails::derive_tree_token_pda(&prog).expect("tree_token");
    let (gc_pda, gc_bump) = derive_global_config_pda(&prog).expect("gc");

    let tree = feed.fetch_tree_account(&tree_pda).await.expect("live devnet tree");
    let gc = feed
        .fetch_global_config(&gc_pda)
        .await
        .expect("live devnet global_config");

    println!(
        "LIVE DEVNET VERIFIED:\n  program_id: {prog}\n  tree_pda: {tree_pda} (bump={tree_bump}, on_chain_bump={}, next_index={}, height={}, root_history_size={})\n  tree_token_pda: {tree_token_pda} (bump={tree_token_bump})\n  global_config_pda: {gc_pda} (bump={gc_bump}, on_chain_bump={}, authority={}, dep_bps={}, wd_bps={}, margin_bps={})",
        tree.bump,
        tree.next_index,
        tree.height,
        tree.root_history_size,
        gc.bump,
        gc.authority,
        gc.deposit_fee_rate,
        gc.withdrawal_fee_rate,
        gc.fee_error_margin,
    );

    assert_eq!(tree.bump, tree_bump);
    assert_eq!(gc.bump, gc_bump);
    assert_eq!(tree.height, PRIVACY_CASH_MERKLE_HEIGHT);
    assert_eq!(tree.root_history_size, 100);
    assert!(gc.withdrawal_fee_rate <= 10_000);
    assert!(gc.deposit_fee_rate <= 10_000);
}

/// Audit Fix #1 (CRITICAL): Verifies SOL & SPL (USDC) deposit transactions compress cleanly to
/// Versioned v0 (`0x80`) `<= 1,232` bytes when an ALT is configured (passing Privacy Cash's
/// `/deposit` & `/deposit/spl` wire-size gate), cleanly reject oversized relayed deposits without
/// an ALT, and fall back to valid SIMD-0385 Transaction v1 (`0x81`, `<= 4,096 B`) for direct RPC
/// submission without an ALT.
#[tokio::test]
async fn deposit_wire_size_sol_and_spl_v0_alt_under_1232_and_v1_fallback_without_alt() {
    let mnemonic = ShieldedVaultKeys::generate_24_word_mnemonic().expect("m");
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(&mnemonic).expect("vk");
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("sqlite")));

    let ledger = Arc::new(Mutex::new(SimulatedPrivacyCashLedger::new(
        NetworkKind::Mainnet,
        false,
    )));
    let alt_key = SolanaPubkey::from_base58(PRIVACY_CASH_MAINNET_ALT).expect("alt");
    let hosted_fee_recipient =
        SolanaPubkey::from_base58(PRIVACY_CASH_HOSTED_FEE_RECIPIENT).expect("fee");

    let payer = SigningKey::from_bytes(&[0x44u8; 32]);
    let payer_pk = SolanaPubkey::new(payer.verifying_key().to_bytes());
    let usdc_mint = resolve_asset_by_symbol("USDC")
        .expect("usdc")
        .mint_pubkey(NetworkKind::Mainnet);
    let payer_usdc_ata = derive_associated_token_address(&payer_pk, &usdc_mint).expect("ata");

    {
        let mut g = ledger.lock().expect("lock");
        g.register_protocol_alt(NetworkKind::Mainnet, alt_key, hosted_fee_recipient);
        g.sol_balances.insert(payer_pk, 20_000_000_000);
        g.spl_balances.insert(payer_usdc_ata, 500_000_000);
    }

    let mock = Arc::new(MockChainAndRelayer {
        ledger: Arc::clone(&ledger),
        relayer_signer: SolanaPubkey::new([0xBBu8; 32]),
    });

    // Mainnet default relayer automatically sets `lookup_table_address = Some(PRIVACY_CASH_MAINNET_ALT)`.
    let client = PrivacyCashClient::new(
        NetworkKind::Mainnet,
        &vault_keys,
        Arc::new(DeterministicTestProver),
        mock.clone(),
        mock.clone(),
        Arc::clone(&cache),
    )
    .expect("client");

    // 1. Relayed SOL deposit MUST compile as Versioned v0 + ALT and fit strictly <= 1,232 bytes.
    client
        .shield_with_signer("SOL", 5_000_000_000, &payer, true)
        .await
        .expect("relayed SOL deposit with ALT must fit <= 1232 B");
    {
        let g = ledger.lock().expect("lock");
        assert_eq!(g.last_submitted_tx_version, Some(SolanaTxWireVersion::V0));
        let sol_len = g.last_submitted_tx_wire_len.expect("sol len");
        assert!(
            sol_len <= MAX_LEGACY_OR_V0_TX_BYTES,
            "SOL v0+ALT tx length {sol_len} > 1232"
        );
    }

    // 2. Relayed USDC SPL deposit MUST compile as Versioned v0 + ALT and fit strictly <= 1,232 bytes.
    client
        .shield_with_signer("USDC", 100_000_000, &payer, true)
        .await
        .expect("relayed USDC SPL deposit with ALT must fit <= 1232 B");
    {
        let g = ledger.lock().expect("lock");
        assert_eq!(g.last_submitted_tx_version, Some(SolanaTxWireVersion::V0));
        let spl_len = g.last_submitted_tx_wire_len.expect("spl len");
        assert!(
            spl_len <= MAX_LEGACY_OR_V0_TX_BYTES,
            "SPL v0+ALT tx length {spl_len} > 1232"
        );
    }

    // 3. Switch to an independent relayer WITHOUT an ALT (e.g., Devnet / custom RPC).
    let no_alt_relayer = RelayerEndpointConfig::custom_independent(
        "No-ALT Relayer",
        "https://no-alt.example.invalid",
        hosted_fee_recipient,
        FeeBasis::NetOutput,
        None,
        false,
    );
    client.add_relayer(no_alt_relayer, true).expect("add");

    // Relayed deposit without ALT MUST fail closed (exceeds 1,232 B MTU).
    let oversized_relayed = client
        .shield_with_signer("USDC", 50_000_000, &payer, true)
        .await;
    assert!(
        oversized_relayed.is_err(),
        "relayed SPL deposit without ALT must fail closed instead of sending > 1232 B"
    );

    // Direct RPC deposit without ALT MUST compile as valid SIMD-0385 Transaction v1 (<= 4,096 B).
    client
        .shield_with_signer("USDC", 50_000_000, &payer, false)
        .await
        .expect("direct RPC SPL deposit without ALT must succeed via SIMD-0385 v1");
    {
        let g = ledger.lock().expect("lock");
        assert_eq!(g.last_submitted_tx_version, Some(SolanaTxWireVersion::V1));
        let v1_len = g.last_submitted_tx_wire_len.expect("v1 len");
        assert!(v1_len <= MAX_V1_TX_BYTES);
        assert_zero_sdk_leaks(&g);
    }
}

/// Audit Fix #2 (HIGH): Full two-wallet asymmetric V3 ECIES `shielded_transfer` test:
/// Alice sends 2 SOL to Bob's `(utxo_pubkey, viewing_pubkey_x25519)`:
/// - Malformed / wrong-length / non-canonical / zero recipient keys are strictly rejected.
/// - Alice CANNOT decrypt Bob's `encrypted_output1` (only sees her own change note).
/// - Third-party Charlie CANNOT decrypt Bob's note.
/// - Bob syncs the public stream, locally decrypts his V3 ECIES note, verifies commitment binding,
///   sees 2 SOL shielded balance, AND successfully unshields an exact 1.000000000 SOL withdrawal!
#[tokio::test]
async fn two_wallet_asymmetric_shielded_transfer_bob_decrypts_and_spends_while_alice_cannot_decrypt() {
    let alice_vk = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("am"),
    )
    .expect("avk");
    let bob_vk = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("bm"),
    )
    .expect("bvk");
    let charlie_vk = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("cm"),
    )
    .expect("cvk");

    let ledger = Arc::new(Mutex::new(SimulatedPrivacyCashLedger::new(
        NetworkKind::Devnet,
        false,
    )));
    let relayer_fee_sink = SolanaPubkey::new([0xF1u8; 32]);
    let alice_stealth = SigningKey::from_bytes(&[0x77u8; 32]);
    let alice_stealth_pk = SolanaPubkey::new(alice_stealth.verifying_key().to_bytes());
    {
        let mut g = ledger.lock().expect("lock");
        g.sol_balances.insert(alice_stealth_pk, 5_000_000_000);
        // Relayer sink is already rent-exempt (Guardrail #1).
        g.sol_balances
            .insert(relayer_fee_sink, SOL_SYSTEM_ACCOUNT_RENT_EXEMPT_LAMPORTS * 2);
    }

    let mock = Arc::new(MockChainAndRelayer {
        ledger: Arc::clone(&ledger),
        relayer_signer: SolanaPubkey::new([0xF2u8; 32]),
    });

    let alice_client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &alice_vk,
        Arc::new(DeterministicTestProver),
        mock.clone(),
        mock.clone(),
        Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("ac"))),
    )
    .expect("alice");
    let bob_client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &bob_vk,
        Arc::new(DeterministicTestProver),
        mock.clone(),
        mock.clone(),
        Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("bc"))),
    )
    .expect("bob");
    let charlie_client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &charlie_vk,
        Arc::new(DeterministicTestProver),
        mock.clone(),
        mock.clone(),
        Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cc"))),
    )
    .expect("charlie");

    // Configure permissionless micro-merge relayer on Alice & Bob.
    let micro_relayer = RelayerEndpointConfig::custom_independent(
        "Permissionless Shielded Relayer",
        "https://shielded.relayer.invalid",
        relayer_fee_sink,
        FeeBasis::NetOutput,
        None,
        true,
    );
    alice_client
        .add_relayer(micro_relayer.clone(), true)
        .expect("alice relayer");
    bob_client
        .add_relayer(micro_relayer, true)
        .expect("bob relayer");

    // 1. Alice shields 5 SOL.
    alice_client
        .shield_with_signer("SOL", 5_000_000_000, &alice_stealth, false)
        .await
        .expect("alice shield");
    alice_client.sync_asset("SOL").await.expect("alice sync 1");
    assert_eq!(
        alice_client.shielded_balance_units("SOL").expect("abal"),
        5_000_000_000
    );

    let bob_addr = bob_client
        .shielded_recipient_address()
        .expect("bob recipient addr");

    // 2. Adversarial key validation checks BEFORE any transfer succeeds:
    //    - wrong length hex
    assert!(alice_client
        .shielded_transfer(ShieldedTransferRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 2_000_000_000,
            recipient_utxo_pubkey_hex: "abcd".to_string(),
            recipient_viewing_pubkey_hex: bob_addr.viewing_pubkey_hex(),
        })
        .await
        .is_err());
    //    - non-canonical BN254 scalar (>= Fr::MODULUS)
    assert!(alice_client
        .shielded_transfer(ShieldedTransferRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 2_000_000_000,
            recipient_utxo_pubkey_hex: hex::encode([0xFFu8; 32]),
            recipient_viewing_pubkey_hex: bob_addr.viewing_pubkey_hex(),
        })
        .await
        .is_err());
    //    - all-zero X25519 viewing pubkey
    assert!(alice_client
        .shielded_transfer(ShieldedTransferRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 2_000_000_000,
            recipient_utxo_pubkey_hex: bob_addr.utxo_pubkey_hex(),
            recipient_viewing_pubkey_hex: hex::encode([0u8; 32]),
        })
        .await
        .is_err());

    // 3. Alice executes asymmetric V3 ECIES shielded transfer of 2 SOL to Bob!
    alice_client
        .shielded_transfer(ShieldedTransferRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 2_000_000_000,
            recipient_utxo_pubkey_hex: bob_addr.utxo_pubkey_hex(),
            recipient_viewing_pubkey_hex: bob_addr.viewing_pubkey_hex(),
        })
        .await
        .expect("asymmetric shielded transfer to Bob");

    // 4. Sync all 3 wallets independently from the exact same public chain stream:
    //    - Alice ONLY sees her own change (5 SOL - 2 SOL - 0.006 SOL fee - 1 lamport sink),
    //      NOT Bob's 2 SOL note!
    alice_client.sync_asset("SOL").await.expect("alice sync 2");
    assert_eq!(
        alice_client.shielded_balance_units("SOL").expect("alice change"),
        5_000_000_000 - 2_000_000_000 - 6_000_000 - 1
    );

    //    - Third-party Charlie sees 0 SOL.
    charlie_client.sync_asset("SOL").await.expect("charlie sync");
    assert_eq!(
        charlie_client.shielded_balance_units("SOL").expect("cbal"),
        0
    );

    //    - Bob locally decrypts his V3 ECIES note, verifies commitment binding, and sees exact 2 SOL!
    bob_client.sync_asset("SOL").await.expect("bob sync");
    assert_eq!(
        bob_client.shielded_balance_units("SOL").expect("bob bal"),
        2_000_000_000
    );

    // 5. Bob genuinely SPENDS his received shielded note via an exact 1.000000000 SOL gross-up withdrawal!
    let bob_ghost = SolanaPubkey::new([0x99u8; 32]);
    let (_, bob_quote, _) = bob_client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: "SOL".to_string(),
            target_net_units: 1_000_000_000,
            destination_pubkey: bob_ghost,
            relayer_url: String::new(),
        })
        .await
        .expect("Bob must be able to spend his received V3 ECIES shielded note");
    assert_eq!(bob_quote.recipient_net_units, 1_000_000_000);

    let g = ledger.lock().expect("lock");
    assert_eq!(
        g.sol_balances.get(&bob_ghost).copied().unwrap_or(0),
        1_000_000_000
    );
    assert_zero_sdk_leaks(&g);
}

/// Audit Fix #3 (MEDIUM): Verifies hostile uncapped on-chain `deposit_fee_rate = 2500` (25%)
/// is strictly rejected before proving against `relayer.max_allowed_fee_bps` (default 500 bps).
#[tokio::test]
async fn hostile_onchain_deposit_fee_rate_2500_is_rejected_before_proving() {
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("m"),
    )
    .expect("vk");
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("sqlite")));
    let ledger = Arc::new(Mutex::new(SimulatedPrivacyCashLedger::new(
        NetworkKind::Devnet,
        false,
    )));
    let payer = SigningKey::from_bytes(&[0x61u8; 32]);
    let payer_pk = SolanaPubkey::new(payer.verifying_key().to_bytes());
    {
        let mut g = ledger.lock().expect("lock");
        g.sol_balances.insert(payer_pk, 10_000_000_000);
        // Simulate Privacy Cash's mutable admin raising `deposit_fee_rate` to 25% (2500 bps)!
        g.global_config.deposit_fee_rate = 2_500;
    }

    let mock = Arc::new(MockChainAndRelayer {
        ledger: Arc::clone(&ledger),
        relayer_signer: SolanaPubkey::new([0x62u8; 32]),
    });
    let client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        Arc::new(DeterministicTestProver),
        mock.clone(),
        mock.clone(),
        Arc::clone(&cache),
    )
    .expect("client");

    let err = client
        .shield_with_signer("SOL", 5_000_000_000, &payer, false)
        .await
        .expect_err("hostile deposit_fee_rate = 2500 bps MUST be rejected");
    assert!(
        matches!(
            err,
            RailError::GrossUp(GrossUpError::FeeRateExceedsClientGuardrail {
                fee_bps: 2_500,
                max_allowed_bps: 500,
            })
        ),
        "expected FeeRateExceedsClientCap(2500 > 500), got {err:?}"
    );
    assert!(
        ledger.lock().expect("lock").executed_instructions.is_empty(),
        "no transaction should execute when deposit_fee_rate exceeds client cap"
    );

    // Lowering deposit_fee_rate to 100 bps (1%, within 500 bps cap) allows deposit cleanly.
    ledger.lock().expect("lock").global_config.deposit_fee_rate = 100;
    client
        .shield_with_signer("SOL", 5_000_000_000, &payer, false)
        .await
        .expect("deposit_fee_rate = 100 bps within cap should succeed");
    assert_eq!(ledger.lock().expect("lock").executed_instructions.len(), 1);
}

/// Live Solana Mainnet RPC verification of Privacy Cash's actual Address Lookup Table
/// (`HEN49U2ySJ85Vc78qprSW9y6mFDhs1NczRxyppNHjofe`). Ignored by default for offline CI.
#[tokio::test]
#[ignore]
async fn live_mainnet_privacy_cash_alt_deserialization() {
    let feed = SolanaRpcPublicFeed::new("https://api.mainnet-beta.solana.com").expect("rpc");
    let alt_key = SolanaPubkey::from_base58(PRIVACY_CASH_MAINNET_ALT).expect("alt");
    let alt = feed
        .fetch_address_lookup_table(&alt_key)
        .await
        .expect("fetch live mainnet Privacy Cash ALT");
    println!(
        "LIVE MAINNET ALT VERIFIED: {} ({} addresses, last_extended_slot={})",
        alt.key,
        alt.addresses.len(),
        alt.last_extended_slot
    );
    let prog = SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Mainnet)).expect("p");
    let (sol_tree, _) = derive_sol_tree_pda(&prog).expect("sol tree");
    let (global_config, _) = derive_global_config_pda(&prog).expect("gc");
    assert!(alt.addresses.contains(&sol_tree));
    assert!(alt.addresses.contains(&global_config));
}
