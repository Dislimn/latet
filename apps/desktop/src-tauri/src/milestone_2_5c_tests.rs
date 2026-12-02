//! Milestone 2.5c — Desktop Hardening Tests:
//! 1. Mullvad SOL burner Ghost rent dead-zone avoidance (`resolve_safe_sol_burner_funding_units`).
//! 2. Upfront `min_withdrawal_units` rejection in `execute_private_send_inner` BEFORE loading prover.
//! 3. `quote_max_withdrawal_inner` IPC end-to-end exact & clean-round max withdrawal.
//! 4. Ledger Cold Vault confirmation polling (`Failed` / `NotFound` do NOT mutate `.vault`;
//!    `Processed -> Confirmed` records re-shield AND runs automatic post-tx incremental sync).
//! 5. Automatic post-tx incremental sync across Private Send, Stealth Auto-Shield, and Ghost Clean
//!    Sweep — plus verification that follow-up sync RPC errors NEVER turn a confirmed tx into Err!
//! 6. Monotonic timeout hierarchy invariants (`ArtiTorConfig`, `OhttpClientConfig`,
//!    `MAX_BROADCAST_JITTER_MS`, `DEFAULT_BROADCAST_TIMEOUT`, `IPC_IO_TIMEOUT`).

use crate::commands::{
    build_overview, execute_ghost_clean_sweep_and_retire_inner,
    execute_ledger_cold_reshield_with_transport, execute_private_send_inner,
    execute_stealth_auto_shield_inner, get_sync_status_inner, quote_max_withdrawal_inner,
    PrivateSendDestination, PrivateSendRequest,
};
use crate::mullvad_commands::{
    compute_worst_case_sol_burner_cap, resolve_safe_sol_burner_funding_units,
};
use crate::state::{BackgroundSyncState, DesktopAppState};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use num_bigint::BigUint;
use num_traits::Num;
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use zeroize::Zeroizing;
use zk_native_host::bridge_service::{DEFAULT_APPROVAL_TIMEOUT, DEFAULT_BROADCAST_TIMEOUT};
use zk_native_host::ipc::IPC_IO_TIMEOUT;
use zk_net_privacy::{ArtiTorConfig, OhttpClientConfig, MAX_BROADCAST_JITTER_MS};
use zk_privacy_rails::{
    anchor_event_discriminator, derive_global_config_pda, derive_sol_tree_pda,
    derive_tree_token_pda, encrypt_utxo_v2, parse_and_verify_signed_tx, parse_transact_ix_data,
    privacy_cash_program_id, resolve_asset_by_symbol, system_program_pubkey,
    AddressLookupTableAccount, FeeBasis, GlobalConfigState, LocalPoseidonMerkleTree,
    MerkleTreeAccountState, ParsedTokenAccount, PrivacyCashClient, PrivacyCashKeyBundle,
    PublicChainFeed, PublicPoolTransaction, RailError, RelayerConfigResponse,
    RelayerEndpointConfig, RelayerFlashSponsorSplRequest, RelayerSignedDepositRequest,
    RelayerSolWithdrawRequest, RelayerSplWithdrawRequest, RelayerTransport, ShieldedUtxo,
    SignatureConfirmationState, PRIVACY_CASH_HOSTED_FEE_RECIPIENT, PRIVACY_CASH_MERKLE_HEIGHT,
};
use zk_prover_client::{Groth16ProofBundle, LocalGroth16Prover, ProverError};
use zk_wallet_core::ledger::{
    ApduCommand, ApduResponse, LedgerTransport, INS_GET_APP_CONFIGURATION, INS_GET_PUBKEY,
    INS_SIGN_MESSAGE, P2_EXTEND, P2_MORE,
};
use zk_wallet_core::policy::InflowSource;
use zk_wallet_core::types::{NetworkKind, SolanaDerivationPath, SolanaPubkey};
use zk_wallet_core::vault::Argon2Params;
use zk_wallet_core::WalletError;

struct DeterministicMockProver;
impl LocalGroth16Prover for DeterministicMockProver {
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

struct LocalMockLedgerTransport {
    signing_key: SigningKey,
    sign_buffer: Mutex<Vec<u8>>,
}

impl LocalMockLedgerTransport {
    fn new(signing_key: SigningKey) -> Self {
        Self {
            signing_key,
            sign_buffer: Mutex::new(Vec::new()),
        }
    }
}

impl LedgerTransport for LocalMockLedgerTransport {
    fn exchange(&self, command: &ApduCommand) -> Result<ApduResponse, WalletError> {
        match command.ins {
            INS_GET_APP_CONFIGURATION => Ok(ApduResponse {
                data: vec![1, 0, 1, 8, 0],
                status_word: 0x9000,
            }),
            INS_GET_PUBKEY => Ok(ApduResponse {
                data: self.signing_key.verifying_key().to_bytes().to_vec(),
                status_word: 0x9000,
            }),
            INS_SIGN_MESSAGE => {
                let mut buf = self.sign_buffer.lock().expect("lock");
                if (command.p2 & P2_EXTEND) == 0 {
                    buf.clear();
                }
                buf.extend_from_slice(&command.data);
                if (command.p2 & P2_MORE) != 0 {
                    return Ok(ApduResponse {
                        data: Vec::new(),
                        status_word: 0x9000,
                    });
                }
                let path_elems = buf[1] as usize;
                let msg_start = 2 + path_elems * 4;
                let sig = self.signing_key.sign(&buf[msg_start..]).to_bytes().to_vec();
                buf.clear();
                Ok(ApduResponse {
                    data: sig,
                    status_word: 0x9000,
                })
            }
            _ => Ok(ApduResponse {
                data: Vec::new(),
                status_word: 0x6D00,
            }),
        }
    }
}

fn encode_commitment_data_log(index: u64, commitment: [u8; 32], enc: &[u8]) -> String {
    // Borsh layout of CommitmentData event: 8B disc | 8B le u64 | 32B [u8; 32] | 4B le len | bytes
    let mut raw = Vec::with_capacity(8 + 8 + 32 + 4 + enc.len());
    raw.extend_from_slice(&anchor_event_discriminator("CommitmentData"));
    raw.extend_from_slice(&index.to_le_bytes());
    raw.extend_from_slice(&commitment);
    raw.extend_from_slice(&(enc.len() as u32).to_le_bytes());
    raw.extend_from_slice(enc);
    format!("Program data: {}", BASE64.encode(raw))
}

fn synthetic_valid_sig(tag: u8) -> String {
    // 88-char valid Base58 signature string (all valid Base58 chars, length in 64..=96).
    let ch = match tag % 4 {
        0 => '2',
        1 => '3',
        2 => '4',
        _ => '5',
    };
    std::iter::repeat_n(ch, 88).collect()
}

struct InteractiveMockPool {
    rent_0: u64,
    rent_9: u64,
    rent_165: u64,
    tree: Mutex<LocalPoseidonMerkleTree>,
    txs: Mutex<Vec<PublicPoolTransaction>>,
    balances: Mutex<BTreeMap<SolanaPubkey, u64>>,
    lookup_tables: Mutex<BTreeMap<SolanaPubkey, AddressLookupTableAccount>>,
    status_queue: Mutex<VecDeque<SignatureConfirmationState>>,
    fail_sync_after_tx: AtomicBool,
    tx_broadcast_seen: AtomicBool,
    suppress_tx_debit: AtomicBool,
}

impl InteractiveMockPool {
    fn new(rent_0: u64, rent_9: u64, rent_165: u64) -> Self {
        Self {
            rent_0,
            rent_9,
            rent_165,
            tree: Mutex::new(LocalPoseidonMerkleTree::new_privacy_cash().expect("tree")),
            txs: Mutex::new(Vec::new()),
            balances: Mutex::new(BTreeMap::new()),
            lookup_tables: Mutex::new(BTreeMap::new()),
            status_queue: Mutex::new(VecDeque::new()),
            fail_sync_after_tx: AtomicBool::new(false),
            tx_broadcast_seen: AtomicBool::new(false),
            suppress_tx_debit: AtomicBool::new(false),
        }
    }

    fn append_commitment_log(
        &self,
        commitment: [u8; 32],
        enc: Vec<u8>,
        program_ix: Option<Vec<u8>>,
    ) {
        let mut tree = self.tree.lock().expect("tree");
        let idx = tree.append(commitment).expect("append");
        let log = encode_commitment_data_log(idx, commitment, &enc);
        let mut txs = self.txs.lock().expect("txs");
        let slot = (txs.len() as u64) + 100;
        txs.push(PublicPoolTransaction {
            signature: synthetic_valid_sig(slot as u8),
            slot,
            log_messages: vec![log],
            program_instructions: program_ix.into_iter().collect(),
        });
    }

    fn seed_utxo(&self, amount: u64, mint: SolanaPubkey, keys: &PrivacyCashKeyBundle) {
        let next_idx = self.tree.lock().expect("tree").next_index();
        let utxo = ShieldedUtxo::new_random_v2(
            amount,
            keys.utxo_keypair_v2().pubkey_fr(),
            next_idx,
            mint,
        );
        let comm = utxo.commitment_be().expect("comm");
        let enc = encrypt_utxo_v2(keys, &utxo).expect("enc");
        self.append_commitment_log(comm, enc, None);
    }
}

#[async_trait]
impl PublicChainFeed for InteractiveMockPool {
    async fn fetch_tree_account(
        &self,
        _tree_pda: &SolanaPubkey,
    ) -> Result<MerkleTreeAccountState, RailError> {
        if self.fail_sync_after_tx.load(Ordering::SeqCst)
            && self.tx_broadcast_seen.load(Ordering::SeqCst)
        {
            return Err(RailError::Transport(
                "simulated post-tx sync RPC outage".to_string(),
            ));
        }
        let tree = self.tree.lock().expect("tree");
        let subtrees: [[u8; 32]; 26] = tree.subtrees().try_into().expect("26");
        Ok(MerkleTreeAccountState {
            authority: SolanaPubkey::new([1u8; 32]),
            next_index: tree.next_index(),
            subtrees,
            root: tree.root(),
            root_history: vec![tree.root(); 100],
            root_index: tree.root_index() as u64,
            max_deposit_amount: 1_000_000_000_000,
            height: PRIVACY_CASH_MERKLE_HEIGHT,
            root_history_size: 100,
            bump: 254,
        })
    }

    async fn fetch_global_config(
        &self,
        _global_config_pda: &SolanaPubkey,
    ) -> Result<GlobalConfigState, RailError> {
        Ok(GlobalConfigState {
            authority: SolanaPubkey::new([9u8; 32]),
            deposit_fee_rate: 0,
            withdrawal_fee_rate: 35,
            fee_error_margin: 500,
            bump: 254,
        })
    }

    async fn fetch_public_pool_txs(
        &self,
        _tree_pda: &SolanaPubkey,
        _program_id: &SolanaPubkey,
        after_slot: u64,
    ) -> Result<Vec<PublicPoolTransaction>, RailError> {
        let txs = self.txs.lock().expect("txs");
        Ok(txs
            .iter()
            .filter(|t| t.slot >= after_slot)
            .cloned()
            .collect())
    }

    async fn fetch_latest_blockhash(&self) -> Result<[u8; 32], RailError> {
        Ok([0x77u8; 32])
    }

    async fn fetch_account_lamports(&self, pubkey: &SolanaPubkey) -> Result<u64, RailError> {
        Ok(*self.balances.lock().expect("bal").get(pubkey).unwrap_or(&0))
    }

    async fn fetch_owner_token_accounts(
        &self,
        _owner: &SolanaPubkey,
    ) -> Result<Vec<ParsedTokenAccount>, RailError> {
        Ok(Vec::new())
    }

    async fn fetch_address_lookup_table(
        &self,
        alt_address: &SolanaPubkey,
    ) -> Result<AddressLookupTableAccount, RailError> {
        self.lookup_tables
            .lock()
            .expect("alts")
            .get(alt_address)
            .cloned()
            .ok_or_else(|| RailError::Protocol("no ALT in mock".to_string()))
    }

    async fn send_raw_transaction(&self, tx_bytes: &[u8]) -> Result<String, RailError> {
        self.tx_broadcast_seen.store(true, Ordering::SeqCst);
        let alts: Vec<AddressLookupTableAccount> = self
            .lookup_tables
            .lock()
            .expect("alts")
            .values()
            .cloned()
            .collect();
        let parsed = parse_and_verify_signed_tx(tx_bytes, &alts)?;
        if self.suppress_tx_debit.load(Ordering::SeqCst) {
            return Ok(synthetic_valid_sig(1));
        }
        let payer = parsed.signers[0];
        let pair_rent = self.rent_9 * 2;
        for ix in &parsed.instructions {
            if let Ok(Some(transact)) = parse_transact_ix_data(&ix.data) {
                if transact.ext_data.ext_amount > 0 {
                    let dep = transact.ext_data.ext_amount as u64;
                    let total_cost = dep + pair_rent + 5_000;
                    let mut bals = self.balances.lock().expect("bal");
                    let cur = bals.get(&payer).copied().unwrap_or(0);
                    bals.insert(payer, cur.saturating_sub(total_cost));
                }
                self.append_commitment_log(
                    transact.proof.output_commitments[0],
                    transact.encrypted_output1,
                    Some(ix.data.clone()),
                );
                self.append_commitment_log(
                    transact.proof.output_commitments[1],
                    transact.encrypted_output2,
                    None,
                );
            }
        }
        Ok(synthetic_valid_sig(1))
    }

    async fn fetch_rent_exemption_lamports(&self, data_len: usize) -> Result<u64, RailError> {
        Ok(match data_len {
            0 => self.rent_0,
            9 => self.rent_9,
            165 => self.rent_165,
            other => (other as u64 + 128) * 6_960,
        })
    }

    async fn fetch_signature_status(
        &self,
        _signature: &str,
    ) -> Result<SignatureConfirmationState, RailError> {
        let mut q = self.status_queue.lock().expect("status");
        Ok(q.pop_front()
            .unwrap_or(SignatureConfirmationState::Confirmed { slot: Some(420) }))
    }
}

struct InteractiveRelayerMock {
    pool: Arc<InteractiveMockPool>,
}

#[async_trait]
impl RelayerTransport for InteractiveRelayerMock {
    async fn fetch_config(
        &self,
        _relayer: &RelayerEndpointConfig,
    ) -> Result<RelayerConfigResponse, RailError> {
        Ok(RelayerConfigResponse::default_static())
    }

    async fn submit_sol_withdraw(
        &self,
        _relayer: &RelayerEndpointConfig,
        req: &RelayerSolWithdrawRequest,
    ) -> Result<String, RailError> {
        self.pool.tx_broadcast_seen.store(true, Ordering::SeqCst);
        let ix_data = BASE64
            .decode(&req.serialized_proof)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let parsed = parse_transact_ix_data(&ix_data)?
            .ok_or_else(|| RailError::Protocol("invalid transact ix".to_string()))?;
        let enc1 = BASE64
            .decode(&req.encrypted_output1)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let enc2 = BASE64
            .decode(&req.encrypted_output2)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        self.pool
            .append_commitment_log(parsed.proof.output_commitments[0], enc1, Some(ix_data));
        self.pool
            .append_commitment_log(parsed.proof.output_commitments[1], enc2, None);
        Ok(synthetic_valid_sig(2))
    }

    async fn submit_spl_withdraw(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerSplWithdrawRequest,
    ) -> Result<String, RailError> {
        Ok(synthetic_valid_sig(3))
    }

    async fn submit_signed_deposit(
        &self,
        _relayer: &RelayerEndpointConfig,
        _is_spl: bool,
        req: &RelayerSignedDepositRequest,
    ) -> Result<String, RailError> {
        let raw = BASE64
            .decode(&req.signed_transaction)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        self.pool.send_raw_transaction(&raw).await
    }

    async fn submit_flash_sponsor_spl(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerFlashSponsorSplRequest,
    ) -> Result<String, RailError> {
        Ok(synthetic_valid_sig(0))
    }
}

fn setup_unlocked_desktop_with_pool(
    install_prover: bool,
) -> (
    tempfile::TempDir,
    DesktopAppState,
    Arc<InteractiveMockPool>,
    Arc<PrivacyCashClient>,
    PrivacyCashKeyBundle,
) {
    let dir = tempdir().expect("dir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    let (vault, _mnemonic) = state
        .vault_storage
        .create_new("StrongTestPass#2026!", NetworkKind::Devnet)
        .expect("create vault");
    let pc_keys = PrivacyCashKeyBundle::derive_from_vault_keys(vault.shielded_keys())
        .expect("derive pc keys");
    let pool = Arc::new(InteractiveMockPool::new(650_240, 695_960, 1_488_440));
    let relayer = Arc::new(InteractiveRelayerMock {
        pool: Arc::clone(&pool),
    });
    let prover: Arc<dyn LocalGroth16Prover> = Arc::new(DeterministicMockProver);
    let client = Arc::new(
        PrivacyCashClient::new(
            NetworkKind::Devnet,
            vault.shielded_keys(),
            prover,
            Arc::clone(&pool) as _,
            relayer,
            Arc::clone(&state.public_cache),
        )
        .expect("client"),
    );
    state.install_unlocked_vault(vault).expect("install vault");
    state.install_test_privacy_client(Arc::clone(&client));
    if install_prover {
        state.install_test_prover(Arc::new(DeterministicMockProver));
    }
    (dir, state, pool, client, pc_keys)
}

#[test]
fn mullvad_sol_burner_funding_avoids_live_rent_dead_zone_on_mainnet_and_devnet() {
    let tx_fee = 5_000u64;

    // Case 1: Mainnet live rent (`rent_0 = 650_240`, `pair = 1_391_920`, `sweepable = 1_404_880`).
    // `+1%` slippage leaves 95,000 lamports in `(1..650_240)` dead zone -> MUST step up from 0.3 to 0.4 SOL!
    let mn_safe = resolve_safe_sol_burner_funding_units(
        300_000_000,
        299_900_000,
        tx_fee,
        650_240,
        1_391_920,
    )
    .expect("mainnet step-up");
    assert_eq!(mn_safe, 400_000_000);
    let mn_leftover = mn_safe - (299_900_000 + tx_fee);
    assert!(mn_leftover >= 650_240 && mn_leftover >= 1_391_920 + tx_fee + 7_960);

    // Case 2: Exact zero leftover (`leftover == 0`) stays at base clean round.
    let exact_zero = resolve_safe_sol_burner_funding_units(
        300_000_000,
        299_995_000,
        tx_fee,
        650_240,
        1_391_920,
    )
    .expect("exact zero");
    assert_eq!(exact_zero, 300_000_000);

    // Case 3: Devnet live rent (`rent_0 = 329_600`, `pair = 705_550`, `sweepable = 718_510`).
    let dn_safe = resolve_safe_sol_burner_funding_units(
        300_000_000,
        299_495_000,
        tx_fee,
        329_600,
        705_550,
    )
    .expect("devnet step-up");
    assert_eq!(dn_safe, 400_000_000);

    // Case 4: Slippage exceeding `base_clean_round` steps up cleanly to next 0.5 SOL chunk (>= 1 SOL).
    let large_safe = resolve_safe_sol_burner_funding_units(
        1_500_000_000,
        1_501_000_000,
        tx_fee,
        650_240,
        1_391_920,
    )
    .expect("large step-up");
    assert_eq!(large_safe, 2_000_000_000);

    // Case 5 (Red-Team HIGH-1 regression): 0% slippage where `max_slippage` hits exact `leftover == 0`
    // MUST NOT cause `safe_funding > worst_case_cap`!
    let base_rt = 100_000_000u64;
    let quote_rt = 99_004_951u64;
    let max_slip_rt = ((u128::from(quote_rt) * 101u128) / 100u128) as u64; // 99_995_000 -> leftover == 0 at base!
    let worst_cap =
        compute_worst_case_sol_burner_cap(base_rt, max_slip_rt, tx_fee, 890_880, 1_391_920)
            .expect("worst cap");
    let actual_zero_slip =
        resolve_safe_sol_burner_funding_units(base_rt, quote_rt, tx_fee, 890_880, 1_391_920)
            .expect("zero slip safe funding");
    assert_eq!(actual_zero_slip, 200_000_000);
    assert!(
        actual_zero_slip <= worst_cap,
        "Red-Team HIGH-1: actual ({actual_zero_slip}) must ALWAYS be <= worst_cap ({worst_cap})"
    );

    // Case 6 (Red-Team HIGH-1 off-by-one regression): elevated live nullifier_pair_rent (> 1_907_040)
    // must leave leftover STRICTLY > `nullifier_pair_rent + tx_fee + 7_960` so clean_sweep_plan sweeps it!
    let high_pair_rent = 2_500_000u64;
    let exact_edge_deposit = 100_000_000 - (high_pair_rent + tx_fee + 7_960) - tx_fee;
    let edge_safe = resolve_safe_sol_burner_funding_units(
        100_000_000,
        exact_edge_deposit,
        tx_fee,
        890_880,
        high_pair_rent,
    )
    .expect("edge step-up");
    assert_eq!(edge_safe, 200_000_000);
    assert!(edge_safe - (exact_edge_deposit + tx_fee) > high_pair_rent + tx_fee + 7_960);
}

#[tokio::test]
async fn execute_private_send_rejects_below_minimum_before_loading_prover() {
    // Notice `install_prover = false` -> `ensure_prover_loaded()` would fail with "circuit" if reached!
    let (_dir, state, pool, client, pc_keys) = setup_unlocked_desktop_with_pool(false);
    let sol_mint = resolve_asset_by_symbol("SOL")
        .expect("sol")
        .mint_pubkey(NetworkKind::Devnet);
    pool.seed_utxo(1_000_000_000, sol_mint, &pc_keys);
    client.sync_asset("SOL").await.expect("sync");

    let err = execute_private_send_inner(
        &state,
        PrivateSendRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 5_000_000, // 0.005 SOL < 0.01 SOL min withdrawal!
            destination: PrivateSendDestination::ExternalAddress {
                address: SolanaPubkey::new([0x99u8; 32]).to_base58(),
            },
            relayer_url: None,
        },
    )
    .await
    .expect_err("below-minimum withdrawal MUST be rejected upfront");

    assert!(
        err.to_ascii_lowercase().contains("minimum"),
        "expected friendly minimum-withdrawal error before prover load, got: {err}"
    );
    assert!(
        !err.to_ascii_lowercase().contains("circuit")
            && !err.to_ascii_lowercase().contains("prover"),
        "must NOT reach prover load before checking minimum withdrawal! got: {err}"
    );
}

#[tokio::test]
async fn quote_max_withdrawal_ipc_returns_exact_and_clean_round_max() {
    let (_dir, state, pool, client, pc_keys) = setup_unlocked_desktop_with_pool(true);
    let sol_mint = resolve_asset_by_symbol("SOL")
        .expect("sol")
        .mint_pubkey(NetworkKind::Devnet);
    pool.seed_utxo(1_200_000_000, sol_mint, &pc_keys);
    pool.seed_utxo(900_000_000, sol_mint, &pc_keys);
    client.sync_asset("SOL").await.expect("sync");

    let max_q = quote_max_withdrawal_inner(&state, "SOL".to_string(), None)
        .await
        .expect("quote_max_withdrawal_inner");
    assert_eq!(max_q.total_balance_units, 2_100_000_000);
    assert_eq!(max_q.max_two_input_units, 2_100_000_000);
    assert!(!max_q.requires_consolidation);
    let exact = max_q.exact_max_net_units.expect("exact");
    let clean = max_q.clean_round_max_net_units.expect("clean");
    assert!(exact > 2_000_000_000);
    assert_eq!(clean, 2_000_000_000);
}

#[tokio::test]
async fn ledger_reshield_confirmation_polling_rejects_failed_or_unconfirmed_and_syncs_confirmed() {
    let (_dir, state, pool, client, _pc_keys) = setup_unlocked_desktop_with_pool(true);

    // Register a mock ALT compressing Devnet Privacy Cash PDAs so Ledger v0 stays <= 1,232 bytes.
    let prog = SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Devnet)).expect("prog");
    let (tree_pda, _) = derive_sol_tree_pda(&prog).expect("tree");
    let (tree_tok, _) = derive_tree_token_pda(&prog).expect("tok");
    let (gc_pda, _) = derive_global_config_pda(&prog).expect("gc");
    let fee_rec = SolanaPubkey::from_base58(PRIVACY_CASH_HOSTED_FEE_RECIPIENT).expect("fee");
    let alt_key = SolanaPubkey::new([0xA5u8; 32]);
    pool.lookup_tables.lock().expect("alts").insert(
        alt_key,
        AddressLookupTableAccount {
            key: alt_key,
            deactivation_slot: u64::MAX,
            last_extended_slot: 1,
            last_extended_slot_start_index: 0,
            authority: None,
            addresses: vec![prog, tree_pda, tree_tok, gc_pda, fee_rec, system_program_pubkey()],
        },
    );
    client
        .add_relayer(
            RelayerEndpointConfig::custom_independent(
                "Mock ALT Relayer",
                "https://relayer.example",
                fee_rec,
                FeeBasis::GrossDebit,
                Some(alt_key),
                false,
            ),
            true,
        )
        .expect("add alt relayer");

    let ledger_sk = SigningKey::from_bytes(&[0x3Cu8; 32]);
    let ledger_pk = SolanaPubkey::new(ledger_sk.verifying_key().to_bytes());
    let cold_id = {
        let mut guard = state.unlocked_vault.lock().expect("vault");
        let vault = guard.as_mut().expect("unlocked");
        let acct = vault
            .register_ledger_cold_account(
                "Cold Savings".to_string(),
                SolanaDerivationPath::hardened_account(0).expect("path"),
                ledger_pk,
            )
            .expect("register ledger");
        vault
            .record_ledger_cold_inflow(acct.id, InflowSource::ShieldedPool, 3_000_000_000)
            .expect("record inflow");
        acct.id.to_string()
    };
    pool.balances
        .lock()
        .expect("bal")
        .insert(ledger_pk, 3_000_000_000);

    let sk_bytes = ledger_sk.to_bytes();

    // Case A: Failed on-chain tx -> returns Err and NEVER mutates `total_reshielded_lamports`!
    pool.suppress_tx_debit.store(true, Ordering::SeqCst);
    pool.status_queue
        .lock()
        .expect("q")
        .push_back(SignatureConfirmationState::Failed {
            slot: Some(500),
            err_json: r#"{"InstructionError":[0,"Custom(1)"]}"#.to_string(),
        });
    let fail_err = execute_ledger_cold_reshield_with_transport(
        &state,
        cold_id.clone(),
        "SOL".to_string(),
        1_000_000_000,
        false,
        move || Ok(LocalMockLedgerTransport::new(SigningKey::from_bytes(&sk_bytes))),
    )
    .await
    .expect_err("failed Ledger tx MUST error");
    assert!(fail_err.contains("failed on-chain"), "got: {fail_err}");
    let ov_after_fail = build_overview(&state).expect("ov");
    assert_eq!(
        ov_after_fail.ledger_cold_accounts[0].total_reshielded_lamports, 0,
        "failed tx must NOT mutate Ledger reshielded accounting"
    );

    // Case A2 (Red-Team HIGH-2 regression): Unconfirmed (15x NotFound) MUST STILL error and NEVER
    // mutate `total_reshielded_lamports` even if account balance drops or reads 0 (`0 <= 0` clamp bug)!
    pool.balances.lock().expect("bal").insert(ledger_pk, 0);
    {
        let mut q = pool.status_queue.lock().expect("q");
        q.clear();
        for _ in 0..15 {
            q.push_back(SignatureConfirmationState::NotFound);
        }
    }
    let timeout_err = execute_ledger_cold_reshield_with_transport(
        &state,
        cold_id.clone(),
        "SOL".to_string(),
        1_000_000_000,
        false,
        move || Ok(LocalMockLedgerTransport::new(SigningKey::from_bytes(&sk_bytes))),
    )
    .await
    .expect_err("unconfirmed Ledger tx MUST error even when account balance reads 0");
    assert!(
        timeout_err.contains("did not reach 'confirmed'"),
        "got: {timeout_err}"
    );
    let ov_after_timeout = build_overview(&state).expect("ov");
    assert_eq!(
        ov_after_timeout.ledger_cold_accounts[0].total_reshielded_lamports, 0,
        "unconfirmed tx must NOT mutate Ledger reshielded accounting"
    );

    // Case B: Confirmed (`Processed` -> `Confirmed`) records reshield AND auto-syncs shielded balance!
    pool.suppress_tx_debit.store(false, Ordering::SeqCst);
    pool.balances
        .lock()
        .expect("bal")
        .insert(ledger_pk, 3_000_000_000);
    {
        let mut q = pool.status_queue.lock().expect("q");
        q.clear();
        q.push_back(SignatureConfirmationState::Processed { slot: Some(501) });
        q.push_back(SignatureConfirmationState::Confirmed { slot: Some(502) });
    }
    let receipt = execute_ledger_cold_reshield_with_transport(
        &state,
        cold_id,
        "SOL".to_string(),
        1_000_000_000,
        false,
        move || Ok(LocalMockLedgerTransport::new(SigningKey::from_bytes(&sk_bytes))),
    )
    .await
    .expect("confirmed Ledger reshield must succeed");
    assert_eq!(receipt.amount_units, 1_000_000_000);

    let ov_after_ok = build_overview(&state).expect("ov");
    assert_eq!(
        ov_after_ok.ledger_cold_accounts[0].total_reshielded_lamports,
        1_000_000_000
    );
    assert!(
        ov_after_ok.shielded_vault_lamports >= 1_000_000_000,
        "post-tx automatic sync MUST immediately surface newly shielded Ledger funds (got {})",
        ov_after_ok.shielded_vault_lamports
    );
}

#[tokio::test]
async fn post_tx_auto_sync_updates_overview_immediately_and_swallows_sync_errors() {
    let (_dir, state, pool, client, _pc_keys) = setup_unlocked_desktop_with_pool(true);

    // 1. Stealth Auto-Shield immediately updates overview shielded balance via automatic post-tx sync!
    let (stealth_index, stealth_pk) = {
        let mut guard = state.unlocked_vault.lock().expect("vault");
        let rec = guard
            .as_mut()
            .expect("unlocked")
            .generate_stealth_receive_address("CEX Payout".to_string())
            .expect("stealth");
        (
            rec.index,
            SolanaPubkey::from_base58(&rec.address).expect("stealth pk"),
        )
    };
    pool.balances
        .lock()
        .expect("bal")
        .insert(stealth_pk, 500_000_000);

    let rep = execute_stealth_auto_shield_inner(&state, stealth_index, None)
        .await
        .expect("auto shield");
    assert!(rep.shielded_sol_deposit_lamports > 498_000_000);
    let ov1 = build_overview(&state).expect("ov1");
    assert_eq!(
        ov1.shielded_vault_lamports, rep.shielded_sol_deposit_lamports,
        "Stealth Auto-Shield must auto-sync balance immediately"
    );

    // 2. Private Send immediately reflects spent nullifier + shielded change via automatic post-tx sync!
    let send_rep = execute_private_send_inner(
        &state,
        PrivateSendRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 100_000_000,
            destination: PrivateSendDestination::ExternalAddress {
                address: SolanaPubkey::new([0x88u8; 32]).to_base58(),
            },
            relayer_url: None,
        },
    )
    .await
    .expect("private send");
    let debit = send_rep.quote.expect("q").total_shielded_debit_units;
    let ov2 = build_overview(&state).expect("ov2");
    assert_eq!(
        ov2.shielded_vault_lamports,
        ov1.shielded_vault_lamports - debit,
        "Private Send must immediately sync spent input & shielded change"
    );

    // 3. Ghost Clean Sweep with simulated post-tx sync RPC outage MUST STILL return Ok(...) and
    //    NOT leave sync_status stuck in `Syncing`!
    let (ghost_id, ghost_pk) = {
        let mut guard = state.unlocked_vault.lock().expect("vault");
        let g = guard
            .as_mut()
            .expect("unlocked")
            .create_ghost_compartment("Swap Ghost".to_string(), 1_000_000_000, None)
            .expect("ghost");
        (g.id.to_string(), g.pubkey)
    };
    pool.balances
        .lock()
        .expect("bal")
        .insert(ghost_pk, 200_000_000);
    client.sync_asset("SOL").await.expect("pre-sync");
    pool.tx_broadcast_seen.store(false, Ordering::SeqCst);
    pool.fail_sync_after_tx.store(true, Ordering::SeqCst);

    let sweep_rep = execute_ghost_clean_sweep_and_retire_inner(&state, ghost_id, None)
        .await
        .expect("confirmed Ghost Clean Sweep MUST succeed even if post-tx sync RPC fails");
    assert!(sweep_rep.retired_permanently);
    assert_eq!(sweep_rep.post_sweep_sol_lamports, 0);
    let sync_st = get_sync_status_inner(&state);
    assert_ne!(
        sync_st.state,
        BackgroundSyncState::Syncing,
        "failed best-effort post-tx sync must NOT leave status stuck in Syncing"
    );
}

#[test]
fn monotonic_timeout_hierarchy_invariants_verified() {
    let dir = tempdir().expect("dir");
    let arti_cfg = ArtiTorConfig::in_data_dir(dir.path());
    let ohttp_cfg = OhttpClientConfig::new("https://relay.example/ohttp", None);

    assert_eq!(ohttp_cfg.timeout, Duration::from_secs(45));
    assert_eq!(arti_cfg.timeout, Duration::from_secs(90));
    assert_eq!(MAX_BROADCAST_JITTER_MS, 25_000);
    assert_eq!(DEFAULT_APPROVAL_TIMEOUT, Duration::from_secs(120));
    assert_eq!(DEFAULT_BROADCAST_TIMEOUT, Duration::from_secs(120));
    assert_eq!(IPC_IO_TIMEOUT, Duration::from_secs(250));

    let worst_tor_broadcast =
        arti_cfg.timeout + Duration::from_millis(MAX_BROADCAST_JITTER_MS);
    assert!(
        DEFAULT_BROADCAST_TIMEOUT > worst_tor_broadcast,
        "DEFAULT_BROADCAST_TIMEOUT ({DEFAULT_BROADCAST_TIMEOUT:?}) must exceed jitter + Tor ({worst_tor_broadcast:?})"
    );
    assert!(
        IPC_IO_TIMEOUT > DEFAULT_APPROVAL_TIMEOUT + DEFAULT_BROADCAST_TIMEOUT,
        "IPC_IO_TIMEOUT ({IPC_IO_TIMEOUT:?}) must exceed approval + broadcast"
    );
}
