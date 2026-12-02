//! Comprehensive Milestone 2.1 integration & adversarial tests for live desktop engine wiring:
//! 1. Live locally decrypted shielded balances in `build_overview` & clean teardown on `lock_vault_state`
//! 2. Circuit artifact local install + fail-closed chunked privacy download + RAII temp cleanup
//! 3. Hardware-signed Ledger Versioned v0 re-shield, OLED verification, v1 rejection & account mgmt
//! 4. Ghost Clean Sweep & Burn (with frozen scam ATA warning) + atomic Chrome Bridge revocation
//!    + Stealth Receive auto-shield
//! 5. Single-compartment balance refresh enforcing per-compartment `CompartmentIsolationKey` & zero `getMultipleAccounts`
//! 6. Live Private Send (`ExternalAddress`, `GhostCompartment`, `LedgerColdAccount`), gross-up quotes & relayer management

use crate::commands::{
    add_custom_relayer_inner, build_overview, download_circuit_artifacts_inner,
    execute_ghost_clean_sweep_and_retire_inner, execute_ledger_cold_reshield_with_transport,
    execute_private_send_inner, execute_stealth_auto_shield_inner, get_circuit_status_inner,
    get_shielded_receive_address_inner, install_circuit_artifacts_from_files_inner,
    list_relayers_inner, preview_ghost_clean_sweep_inner, preview_stealth_auto_shield_inner,
    quote_withdrawal_inner, refresh_compartment_balance_inner, remove_ledger_cold_account_inner,
    rename_ledger_cold_account_inner, set_active_relayer_inner, sync_shielded_vault_inner,
    verify_ledger_cold_address_with_transport, AddCustomRelayerRequest, CompartmentKind,
    PrivateSendDestination, PrivateSendRequest, ARTIFACT_DOWNLOAD_CHUNK_BYTES,
};
use crate::state::DesktopAppState;
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use num_bigint::BigUint;
use num_traits::Num;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use zeroize::Zeroizing;
use zk_native_host::protocol::{
    BridgeRequestEnvelope, BridgeRequestPayload, BridgeResponseResult,
};
use zk_net_privacy::{
    CompartmentIsolationKey, DecoyPollingConfig, NetPrivacyError, NetworkPrivacyConfig,
    PrivacyHttpRequest, PrivacyHttpResponse, PrivacyTransport, TransportMode,
};
use zk_privacy_rails::{
    cache_rail_id, derive_global_config_pda, derive_sol_tree_pda, derive_tree_token_pda,
    encode_token_account_data, encrypt_utxo_v2, parse_and_verify_signed_tx,
    resolve_asset_by_symbol, spl_token_program_pubkey, system_program_pubkey,
    token_2022_program_pubkey, AddressLookupTableAccount, FeeBasis, GlobalConfigState,
    LocalPoseidonMerkleTree, MerkleTreeAccountState, ParsedTokenAccount, PrivacyCashClient,
    PrivacyCashKeyBundle, PublicChainFeed, PublicPoolTransaction, RailError, RelayerConfigResponse,
    RelayerEndpointConfig, RelayerFlashSponsorSplRequest, RelayerSignedDepositRequest,
    RelayerSolWithdrawRequest, RelayerSplWithdrawRequest, RelayerTransport, ShieldedUtxo,
    SolanaTxWireVersion, SplTokenAccountState, PRIVACY_CASH_HOSTED_FEE_RECIPIENT,
    PRIVACY_CASH_MERKLE_HEIGHT, PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS, SPL_ATA_RENT_LAMPORTS,
};
use zk_prover_client::{
    CircuitArtifactManager, CircuitArtifactSpec, CircuitArtifactState, Groth16ProofBundle,
    LocalGroth16Prover, ProverError,
};
use zk_wallet_core::clean_sweep_plan::{SkipReason, SOLANA_BASE_SIG_FEE_LAMPORTS};
use zk_wallet_core::ghost::GhostStatus;
use zk_wallet_core::ledger::{
    ApduCommand, ApduResponse, LedgerSolanaClient, LedgerSolanaSigner, LedgerTransport,
    INS_GET_APP_CONFIGURATION, INS_GET_PUBKEY, INS_SIGN_MESSAGE, P1_CONFIRM, P2_EXTEND, P2_MORE,
};
use zk_wallet_core::policy::{
    ColdAccountProvenance, InflowSource, TxWireVersion, LAMPORTS_PER_SOL,
};
use zk_wallet_core::public_cache::CommitmentRecord;
use zk_wallet_core::vault::Argon2Params;
use zk_wallet_core::{NetworkKind, SolanaDerivationPath, SolanaPubkey, WalletError};

// ============================================================================
// Deterministic Test Fixtures (Prover, Chain Feed, Relayer, Transport, Ledger)
// ============================================================================

struct DeterministicTestProver;

impl LocalGroth16Prover for DeterministicTestProver {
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

#[derive(Default)]
struct MockChainState {
    lamports: BTreeMap<SolanaPubkey, u64>,
    token_accounts: BTreeMap<SolanaPubkey, Vec<ParsedTokenAccount>>,
    tree_states: BTreeMap<SolanaPubkey, MerkleTreeAccountState>,
    lookup_tables: BTreeMap<SolanaPubkey, AddressLookupTableAccount>,
    global_config: Option<GlobalConfigState>,
    submitted_raw_txs: Vec<Vec<u8>>,
    submitted_sol_withdraws: Vec<RelayerSolWithdrawRequest>,
    submitted_signed_deposits: Vec<RelayerSignedDepositRequest>,
    relayer_config: Option<RelayerConfigResponse>,
    blockhash: [u8; 32],
}

#[derive(Clone, Default)]
struct MockChainAndRelayer {
    inner: Arc<Mutex<MockChainState>>,
}

impl MockChainAndRelayer {
    fn new_devnet(sol_tree_pda: SolanaPubkey, initial_root: [u8; 32], next_index: u64) -> Self {
        let mut st = MockChainState {
            blockhash: [0x5Au8; 32],
            global_config: Some(GlobalConfigState {
                authority: SolanaPubkey::new([1u8; 32]),
                deposit_fee_rate: 0,
                withdrawal_fee_rate: 35,
                fee_error_margin: 500,
                bump: 255,
            }),
            relayer_config: Some(RelayerConfigResponse::default_static()),
            ..Default::default()
        };
        st.tree_states.insert(
            sol_tree_pda,
            MerkleTreeAccountState {
                authority: SolanaPubkey::new([1u8; 32]),
                next_index,
                subtrees: [[0u8; 32]; PRIVACY_CASH_MERKLE_HEIGHT as usize],
                root: initial_root,
                root_history: vec![initial_root],
                root_index: 0,
                max_deposit_amount: 1_000 * LAMPORTS_PER_SOL,
                height: PRIVACY_CASH_MERKLE_HEIGHT,
                root_history_size: 100,
                bump: 254,
            },
        );
        Self {
            inner: Arc::new(Mutex::new(st)),
        }
    }

    fn set_lamports(&self, pk: SolanaPubkey, amount: u64) {
        self.inner.lock().expect("lock").lamports.insert(pk, amount);
    }

    fn set_token_accounts(&self, owner: SolanaPubkey, accounts: Vec<ParsedTokenAccount>) {
        self.inner
            .lock()
            .expect("lock")
            .token_accounts
            .insert(owner, accounts);
    }

    fn set_lookup_table(&self, alt: AddressLookupTableAccount) {
        self.inner
            .lock()
            .expect("lock")
            .lookup_tables
            .insert(alt.key, alt);
    }

    fn submitted_raw_txs(&self) -> Vec<Vec<u8>> {
        self.inner.lock().expect("lock").submitted_raw_txs.clone()
    }

    fn submitted_sol_withdraws(&self) -> Vec<RelayerSolWithdrawRequest> {
        self.inner
            .lock()
            .expect("lock")
            .submitted_sol_withdraws
            .clone()
    }

    fn submitted_signed_deposits(&self) -> Vec<RelayerSignedDepositRequest> {
        self.inner
            .lock()
            .expect("lock")
            .submitted_signed_deposits
            .clone()
    }
}

#[async_trait]
impl PublicChainFeed for MockChainAndRelayer {
    async fn fetch_tree_account(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<MerkleTreeAccountState, RailError> {
        self.inner
            .lock()
            .expect("lock")
            .tree_states
            .get(tree_pda)
            .cloned()
            .ok_or_else(|| RailError::Protocol(format!("tree PDA {tree_pda} not found")))
    }

    async fn fetch_global_config(
        &self,
        _global_config_pda: &SolanaPubkey,
    ) -> Result<GlobalConfigState, RailError> {
        self.inner
            .lock()
            .expect("lock")
            .global_config
            .clone()
            .ok_or_else(|| RailError::Protocol("global config missing".to_string()))
    }

    async fn fetch_public_pool_txs(
        &self,
        _tree_pda: &SolanaPubkey,
        _program_id: &SolanaPubkey,
        _after_slot: u64,
    ) -> Result<Vec<PublicPoolTransaction>, RailError> {
        Ok(Vec::new())
    }

    async fn fetch_latest_blockhash(&self) -> Result<[u8; 32], RailError> {
        Ok(self.inner.lock().expect("lock").blockhash)
    }

    async fn fetch_account_lamports(&self, pubkey: &SolanaPubkey) -> Result<u64, RailError> {
        Ok(self
            .inner
            .lock()
            .expect("lock")
            .lamports
            .get(pubkey)
            .copied()
            .unwrap_or(0))
    }

    async fn fetch_owner_token_accounts(
        &self,
        owner: &SolanaPubkey,
    ) -> Result<Vec<ParsedTokenAccount>, RailError> {
        Ok(self
            .inner
            .lock()
            .expect("lock")
            .token_accounts
            .get(owner)
            .cloned()
            .unwrap_or_default())
    }

    async fn fetch_address_lookup_table(
        &self,
        alt_address: &SolanaPubkey,
    ) -> Result<AddressLookupTableAccount, RailError> {
        if let Some(alt) = self
            .inner
            .lock()
            .expect("lock")
            .lookup_tables
            .get(alt_address)
            .cloned()
        {
            return Ok(alt);
        }
        Ok(AddressLookupTableAccount {
            key: *alt_address,
            deactivation_slot: u64::MAX,
            last_extended_slot: 1,
            last_extended_slot_start_index: 0,
            authority: None,
            addresses: Vec::new(),
        })
    }

    async fn send_raw_transaction(&self, tx_bytes: &[u8]) -> Result<String, RailError> {
        let alts: Vec<AddressLookupTableAccount> = self
            .inner
            .lock()
            .expect("lock")
            .lookup_tables
            .values()
            .cloned()
            .collect();
        let parsed = parse_and_verify_signed_tx(tx_bytes, &alts)?;
        let mut guard = self.inner.lock().expect("lock");
        // Simulate exact on-chain fee + Privacy Cash deposit deduction for Clean Sweep conservation checks.
        if let Some(&payer) = parsed.signers.first() {
            let cur = guard.lamports.get(&payer).copied().unwrap_or(0);
            let mut spent = SOLANA_BASE_SIG_FEE_LAMPORTS;
            for ix in &parsed.instructions {
                if let Some(pc) = zk_privacy_rails::parse_transact_ix_data(&ix.data)? {
                    if !pc.is_spl && pc.ext_data.ext_amount > 0 {
                        spent = spent
                            .saturating_add(pc.ext_data.ext_amount as u64)
                            .saturating_add(PRIVACY_CASH_TWO_NULLIFIER_RENT_LAMPORTS);
                    }
                }
            }
            guard.lamports.insert(payer, cur.saturating_sub(spent));
        }
        guard.submitted_raw_txs.push(tx_bytes.to_vec());
        Ok(zk_wallet_core::SolanaSignature::new(parsed.signatures[0]).to_base58())
    }
}

#[async_trait]
impl RelayerTransport for MockChainAndRelayer {
    async fn fetch_config(
        &self,
        _relayer: &RelayerEndpointConfig,
    ) -> Result<RelayerConfigResponse, RailError> {
        self.inner
            .lock()
            .expect("lock")
            .relayer_config
            .clone()
            .ok_or_else(|| RailError::Transport("missing relayer config".to_string()))
    }

    async fn submit_sol_withdraw(
        &self,
        _relayer: &RelayerEndpointConfig,
        req: &RelayerSolWithdrawRequest,
    ) -> Result<String, RailError> {
        let mut guard = self.inner.lock().expect("lock");
        guard.submitted_sol_withdraws.push(req.clone());
        Ok(format!("mock_relayed_wd_{}", guard.submitted_sol_withdraws.len()))
    }

    async fn submit_spl_withdraw(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerSplWithdrawRequest,
    ) -> Result<String, RailError> {
        Ok("mock_relayed_spl_wd_1".to_string())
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
        let alts: Vec<AddressLookupTableAccount> = self
            .inner
            .lock()
            .expect("lock")
            .lookup_tables
            .values()
            .cloned()
            .collect();
        let parsed = parse_and_verify_signed_tx(&raw, &alts)?;
        let mut guard = self.inner.lock().expect("lock");
        guard.submitted_signed_deposits.push(req.clone());
        guard.submitted_raw_txs.push(raw);
        Ok(zk_wallet_core::SolanaSignature::new(parsed.signatures[0]).to_base58())
    }

    async fn submit_flash_sponsor_spl(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerFlashSponsorSplRequest,
    ) -> Result<String, RailError> {
        Ok("mock_flash_sponsor_1".to_string())
    }
}

/// Deterministic mock Ledger USB HID APDU responder supporting `INS 0x04`, `INS 0x05`, and
/// multi-chunk `INS 0x06` signing with a real Ed25519 keypair + configurable APDU error injection.
struct MockLedgerTransport {
    signing_key: SigningKey,
    blind_signing_enabled: bool,
    reject_sign_status: Option<u16>,
    observed_confirm_flags: Arc<Mutex<Vec<bool>>>,
    sign_buffer: Mutex<Vec<u8>>,
}

impl MockLedgerTransport {
    fn new(signing_key: SigningKey) -> Self {
        Self {
            signing_key,
            blind_signing_enabled: true,
            reject_sign_status: None,
            observed_confirm_flags: Arc::new(Mutex::new(Vec::new())),
            sign_buffer: Mutex::new(Vec::new()),
        }
    }

    fn with_sign_error(mut self, status_word: u16) -> Self {
        self.reject_sign_status = Some(status_word);
        self
    }
}

impl LedgerTransport for MockLedgerTransport {
    fn exchange(&self, command: &ApduCommand) -> Result<ApduResponse, WalletError> {
        match command.ins {
            INS_GET_APP_CONFIGURATION => Ok(ApduResponse {
                data: vec![if self.blind_signing_enabled { 1 } else { 0 }, 0, 1, 8, 0],
                status_word: 0x9000,
            }),
            INS_GET_PUBKEY => {
                self.observed_confirm_flags
                    .lock()
                    .expect("lock")
                    .push(command.p1 == P1_CONFIRM);
                Ok(ApduResponse {
                    data: self.signing_key.verifying_key().to_bytes().to_vec(),
                    status_word: 0x9000,
                })
            }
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
                if let Some(err_sw) = self.reject_sign_status {
                    buf.clear();
                    return Ok(ApduResponse {
                        data: Vec::new(),
                        status_word: err_sw,
                    });
                }
                // Decode `[num_signers=1][path_len=4][4*4B path][message_bytes...]`.
                let num_signers = buf[0];
                assert_eq!(num_signers, 1);
                let path_elems = buf[1] as usize;
                let msg_start = 2 + path_elems * 4;
                let message = &buf[msg_start..];
                let sig = self.signing_key.sign(message).to_bytes().to_vec();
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

type RecordedRangeRequests = Arc<Mutex<Vec<(String, Option<String>)>>>;

struct MockArtifactDownloadTransport {
    mode: TransportMode,
    files: BTreeMap<String, Vec<u8>>,
    force_200_even_on_range: bool,
    recorded_ranges: RecordedRangeRequests,
}

#[async_trait]
impl PrivacyTransport for MockArtifactDownloadTransport {
    fn mode(&self) -> TransportMode {
        self.mode
    }

    async fn send_request(
        &self,
        _isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        let range_hdr = request.extra_headers.get("range").cloned();
        self.recorded_ranges
            .lock()
            .expect("lock")
            .push((request.url.clone(), range_hdr.clone()));

        let Some(bytes) = self.files.get(&request.url) else {
            return Ok(PrivacyHttpResponse {
                status: 404,
                content_type: None,
                content_range: None,
                retry_after_secs: None,
                body: Vec::new(),
            });
        };

        if let Some(range) = range_hdr {
            if !self.force_200_even_on_range {
                let spec = range.strip_prefix("bytes=").expect("bytes= prefix");
                let (s, e) = spec.split_once('-').expect("start-end");
                let start: usize = s.parse().expect("start");
                let end_inc: usize = e.parse().expect("end");
                let slice_end = (end_inc + 1).min(bytes.len());
                let actual_end_inc = slice_end.saturating_sub(1);
                return Ok(PrivacyHttpResponse {
                    status: 206,
                    content_type: Some("application/octet-stream".to_string()),
                    content_range: Some(format!(
                        "bytes {start}-{actual_end_inc}/{}",
                        bytes.len()
                    )),
                    retry_after_secs: None,
                    body: bytes[start..slice_end].to_vec(),
                });
            }
        }

        Ok(PrivacyHttpResponse {
            status: 200,
            content_type: Some("application/octet-stream".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: bytes.clone(),
        })
    }
}

struct RecordingRpcPrivacyTransport {
    sol_balances: BTreeMap<String, u64>,
    spl_accounts: BTreeMap<String, Vec<(String, Vec<u8>, u64)>>,
    token2022_accounts: BTreeMap<String, Vec<(String, Vec<u8>, u64)>>,
    recorded_calls: Arc<Mutex<Vec<(CompartmentIsolationKey, String, Value)>>>,
}

#[async_trait]
impl PrivacyTransport for RecordingRpcPrivacyTransport {
    fn mode(&self) -> TransportMode {
        TransportMode::HybridOhttpDefault
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        let body: Value = serde_json::from_slice(&request.body).expect("json-rpc body");
        let method = body
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let params = body.get("params").cloned().unwrap_or(Value::Null);
        self.recorded_calls
            .lock()
            .expect("lock")
            .push((isolation, method.clone(), params.clone()));

        let result = match method.as_str() {
            "getAccountInfo" => {
                let pk = params[0].as_str().unwrap_or_default();
                let lamports = self.sol_balances.get(pk).copied().unwrap_or(0);
                serde_json::json!({
                    "context": { "slot": 100 },
                    "value": { "lamports": lamports, "data": ["", "base64"] }
                })
            }
            "getTokenAccountsByOwner" => {
                let owner = params[0].as_str().unwrap_or_default();
                let prog = params[1]
                    .get("programId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let entries = if prog == zk_privacy_rails::TOKEN_2022_PROGRAM_ID_STR {
                    self.token2022_accounts.get(owner)
                } else {
                    self.spl_accounts.get(owner)
                };
                let value: Vec<Value> = entries
                    .into_iter()
                    .flatten()
                    .map(|(ata_pk, raw_data, rent)| {
                        serde_json::json!({
                            "pubkey": ata_pk,
                            "account": {
                                "lamports": rent,
                                "data": [BASE64.encode(raw_data), "base64"]
                            }
                        })
                    })
                    .collect();
                serde_json::json!({ "context": { "slot": 100 }, "value": value })
            }
            other => panic!("unexpected RPC method: {other}"),
        };

        Ok(PrivacyHttpResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": result
            }))
            .expect("serialize rpc resp"),
        })
    }
}

fn make_test_token_account(
    address: SolanaPubkey,
    program_id: SolanaPubkey,
    program_kind: zk_wallet_core::clean_sweep_plan::TokenProgramKind,
    mint: SolanaPubkey,
    owner: SolanaPubkey,
    amount: u64,
    state: SplTokenAccountState,
) -> ParsedTokenAccount {
    ParsedTokenAccount {
        address,
        program_id,
        program_kind,
        lamports: SPL_ATA_RENT_LAMPORTS,
        mint,
        owner,
        amount,
        delegate: None,
        state,
        is_native: None,
        delegated_amount: 0,
        close_authority: None,
        withheld_transfer_fee: 0,
        confidential_pending_nonzero: false,
        confidential_available_nonzero: false,
        confidential_pending_credit_counter: 0,
        confidential_withheld_fee_nonzero: false,
        has_pausable_account_extension: false,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn count_tmp_files(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .count()
}

fn seed_shielded_sol_note(
    state: &DesktopAppState,
    network: NetworkKind,
    amount_lamports: u64,
    leaf_index: u64,
) -> (ShieldedUtxo, [u8; 32]) {
    let pc_keys = {
        let guard = state.unlocked_vault.lock().expect("lock");
        PrivacyCashKeyBundle::derive_from_vault_keys(guard.as_ref().expect("unlocked").shielded_keys())
            .expect("pc keys")
    };
    let sol_spec = resolve_asset_by_symbol("SOL").expect("SOL");
    let sol_mint = sol_spec.mint_pubkey(network);
    let utxo = ShieldedUtxo::new_random_v2(
        amount_lamports,
        pc_keys.utxo_keypair_v2().pubkey_fr(),
        leaf_index,
        sol_mint,
    );
    let comm = utxo.commitment_be().expect("comm");
    let enc = encrypt_utxo_v2(&pc_keys, &utxo).expect("enc");
    let rail_id = cache_rail_id(network, sol_spec);
    {
        let mut cache = state.public_cache.lock().expect("cache");
        cache
            .append_sequential_commitments(
                &rail_id,
                &[CommitmentRecord {
                    rail_id: rail_id.clone(),
                    leaf_index,
                    commitment: comm,
                    encrypted_output: enc,
                    slot: 100 + leaf_index,
                    tx_signature: format!("seed_sol_sig_{leaf_index}"),
                }],
            )
            .expect("append sol");
        // Record a verified Merkle root covering the seeded leaf (required by CRITICAL-1 guard).
        cache
            .record_merkle_root(&rail_id, leaf_index + 1, &[0x11u8; 32], leaf_index + 1)
            .expect("record verified sol root");
    }
    (utxo, comm)
}

// ============================================================================
// Test 1: Live Locally Decrypted Shielded Balances & Lock Teardown Hygiene
// ============================================================================

#[tokio::test]
async fn build_overview_computes_real_locally_decrypted_shielded_balances_and_lock_clears_client_and_prover() {
    let dir = tempdir().expect("dir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    let (vault, _mnemonic) = state
        .vault_storage
        .create_new("Shielded-Overview-Live-Test-2026!", NetworkKind::Devnet)
        .expect("create");
    state.install_unlocked_vault(vault).expect("install");

    // Seed two SOL notes (7.5 SOL + 2.5 SOL) and one USDC note (250 USDC) in plain public SQLite.
    let (_note0, _) = seed_shielded_sol_note(&state, NetworkKind::Devnet, 7_500_000_000, 0);
    let (note1, _) = seed_shielded_sol_note(&state, NetworkKind::Devnet, 2_500_000_000, 1);

    let pc_keys = {
        let g = state.unlocked_vault.lock().expect("lock");
        PrivacyCashKeyBundle::derive_from_vault_keys(g.as_ref().expect("vault").shielded_keys())
            .expect("pc keys")
    };
    let usdc_spec = resolve_asset_by_symbol("USDC").expect("USDC");
    let usdc_note = ShieldedUtxo::new_random_v2(
        250_000_000,
        pc_keys.utxo_keypair_v2().pubkey_fr(),
        0,
        usdc_spec.mint_pubkey(NetworkKind::Devnet),
    );
    {
        let mut cache = state.public_cache.lock().expect("cache");
        cache
            .append_sequential_commitments(
                &cache_rail_id(NetworkKind::Devnet, usdc_spec),
                &[CommitmentRecord {
                    rail_id: cache_rail_id(NetworkKind::Devnet, usdc_spec),
                    leaf_index: 0,
                    commitment: usdc_note.commitment_be().expect("comm"),
                    encrypted_output: encrypt_utxo_v2(&pc_keys, &usdc_note).expect("enc"),
                    slot: 105,
                    tx_signature: "seed_usdc_sig_0".to_string(),
                }],
            )
            .expect("append usdc");
        cache
            .record_merkle_root(
                &cache_rail_id(NetworkKind::Devnet, usdc_spec),
                1,
                &[0x22u8; 32],
                1,
            )
            .expect("record verified usdc root");
    }

    // `build_overview` MUST decrypt real balances locally (NEVER hardcoded 0).
    let ov = build_overview(&state).expect("overview");
    assert_eq!(ov.shielded_vault_lamports, 10 * LAMPORTS_PER_SOL);
    assert_eq!(ov.unified_total_lamports, 10 * LAMPORTS_PER_SOL);
    assert_eq!(ov.shielded_balances.get("SOL"), Some(&(10 * LAMPORTS_PER_SOL)));
    assert_eq!(ov.shielded_balances.get("USDC"), Some(&250_000_000));
    assert_eq!(ov.shielded_balances.len(), 9);

    // Marking note1's nullifier spent in SQLite immediately reduces decrypted SOL balance.
    let nf1 = note1.nullifier_be(pc_keys.utxo_keypair_v2()).expect("nf1");
    {
        let cache = state.public_cache.lock().expect("cache");
        cache
            .record_spent_nullifier(
                &cache_rail_id(NetworkKind::Devnet, resolve_asset_by_symbol("SOL").unwrap()),
                &nf1,
                110,
                "spend_sig_1",
            )
            .expect("record spent");
    }
    let ov_after_spend = build_overview(&state).expect("overview after spend");
    assert_eq!(ov_after_spend.shielded_vault_lamports, 7_500_000_000);

    // Wire live OHTTP config + mock prover -> client & prover become active.
    let ohttp_cfg = NetworkPrivacyConfig {
        mode: TransportMode::HybridOhttpDefault,
        ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
        ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-gateway".to_string()),
        ohttp_key_config_url: Some("https://relay.operator-a.example/ohttp-keys".to_string()),
        rpc_url: Some("https://api.devnet.solana.com".to_string()),
        decoy_polling: DecoyPollingConfig {
            enabled: false,
            min_interval_ms: 60_000,
            max_interval_ms: 120_000,
        },
        ..Default::default()
    };
    state
        .apply_network_privacy_config(ohttp_cfg)
        .expect("wire OHTTP");
    state.install_test_prover(Arc::new(DeterministicTestProver));
    assert!(state.is_privacy_client_ready());
    assert!(state.is_prover_loaded());

    // `lock_vault_state` MUST clear live PrivacyCashClient, broadcaster, prover, and vault cleanly!
    state.lock_vault_state().expect("lock vault");
    assert!(!state.is_unlocked());
    assert!(!state.is_privacy_client_ready());
    assert!(!state.is_broadcaster_configured());
    assert!(!state.is_prover_loaded());
    assert!(build_overview(&state).is_err());
    assert!(state.require_privacy_client().is_err());
}

// ============================================================================
// Test 2: Circuit Artifact Installer & Fail-Closed Privacy Download
// ============================================================================

#[tokio::test]
async fn circuit_artifact_installer_and_privacy_download_fail_closed_and_clean_temp_files() {
    let dir = tempdir().expect("dir");
    let src_dir = tempdir().expect("src_dir");
    let mut state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");

    // Synthetic `.wasm` (< 4 MiB single GET) and `.zkey` (> 4 MiB so chunked Range 206 runs!).
    let wasm_bytes = vec![0x5Au8; 64 * 1024 + 17];
    let mut zkey_bytes = vec![0xA5u8; ARTIFACT_DOWNLOAD_CHUNK_BYTES + 123_456];
    for (i, b) in zkey_bytes.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }

    let spec = CircuitArtifactSpec {
        wasm_exact_bytes: wasm_bytes.len() as u64,
        wasm_sha256_hex: sha256_hex(&wasm_bytes),
        zkey_exact_bytes: zkey_bytes.len() as u64,
        zkey_sha256_hex: sha256_hex(&zkey_bytes),
    };
    state.set_test_circuit_manager(CircuitArtifactManager::with_spec(dir.path(), None, spec));

    let st0 = get_circuit_status_inner(&state);
    assert_eq!(st0.status, CircuitArtifactState::Missing);
    assert!(!st0.prover_loaded);

    // 1. Fail-closed download when privacy transport is unconfigured (ZERO clearnet fallback!).
    let err_unconf = download_circuit_artifacts_inner(
        &state,
        "https://circuits.example.invalid/transaction2.wasm".to_string(),
        "https://circuits.example.invalid/transaction2.zkey".to_string(),
    )
    .await
    .expect_err("unconfigured transport must fail closed");
    assert!(err_unconf.contains("fail-closed"));
    assert_eq!(count_tmp_files(state.circuit_manager.app_data_circuits_dir()), 0);

    // 2. Local file install: bad hash & bad size fail closed and delete temp files.
    let src_wasm = src_dir.path().join("transaction2.wasm");
    let src_zkey = src_dir.path().join("transaction2.zkey");
    let bad_zkey = src_dir.path().join("tampered.zkey");
    let short_wasm = src_dir.path().join("short.wasm");
    fs::write(&src_wasm, &wasm_bytes).expect("wasm");
    fs::write(&src_zkey, &zkey_bytes).expect("zkey");
    let mut tampered = zkey_bytes.clone();
    tampered[99] ^= 1;
    fs::write(&bad_zkey, &tampered).expect("bad zkey");
    fs::write(&short_wasm, &wasm_bytes[..100]).expect("short wasm");

    assert!(install_circuit_artifacts_from_files_inner(
        &state,
        src_wasm.to_string_lossy().to_string(),
        bad_zkey.to_string_lossy().to_string(),
    )
    .await
    .is_err());
    assert_eq!(count_tmp_files(state.circuit_manager.app_data_circuits_dir()), 0);

    assert!(install_circuit_artifacts_from_files_inner(
        &state,
        short_wasm.to_string_lossy().to_string(),
        src_zkey.to_string_lossy().to_string(),
    )
    .await
    .is_err());
    assert_eq!(count_tmp_files(state.circuit_manager.app_data_circuits_dir()), 0);

    // Valid local install succeeds cleanly.
    let st_local = install_circuit_artifacts_from_files_inner(
        &state,
        src_wasm.to_string_lossy().to_string(),
        src_zkey.to_string_lossy().to_string(),
    )
    .await
    .expect("valid local install");
    assert_eq!(st_local.status, CircuitArtifactState::Ready);
    assert_eq!(count_tmp_files(state.circuit_manager.app_data_circuits_dir()), 0);

    // 3. Privacy download over mock transport: rejects clearnet http:// & .onion on OHTTP mode,
    //    succeeds with chunked 206 Range requests on >4MiB zkey, and cleans temp on mismatch!
    let wasm_url = "https://circuits.example.invalid/transaction2.wasm".to_string();
    let zkey_url = "https://circuits.example.invalid/transaction2.zkey".to_string();
    let bad_url = "https://circuits.example.invalid/tampered.zkey".to_string();
    let recorded_ranges = Arc::new(Mutex::new(Vec::new()));
    let mut files = BTreeMap::new();
    files.insert(wasm_url.clone(), wasm_bytes.clone());
    files.insert(zkey_url.clone(), zkey_bytes.clone());
    files.insert(bad_url.clone(), tampered);
    state.install_test_privacy_transport(Arc::new(MockArtifactDownloadTransport {
        mode: TransportMode::HybridOhttpDefault,
        files,
        force_200_even_on_range: false,
        recorded_ranges: Arc::clone(&recorded_ranges),
    }));

    assert!(download_circuit_artifacts_inner(
        &state,
        "http://insecure.example.invalid/transaction2.wasm".to_string(),
        zkey_url.clone(),
    )
    .await
    .is_err());
    assert!(download_circuit_artifacts_inner(
        &state,
        "https://circuits.onion/transaction2.wasm".to_string(),
        zkey_url.clone(),
    )
    .await
    .is_err());

    // Tampered zkey download fails closed & cleans temp files without clobbering installed pair.
    assert!(
        download_circuit_artifacts_inner(&state, wasm_url.clone(), bad_url)
            .await
            .is_err()
    );
    assert_eq!(count_tmp_files(state.circuit_manager.app_data_circuits_dir()), 0);

    // Valid chunked privacy download succeeds and uses Range headers for >4 MiB zkey.
    recorded_ranges.lock().expect("lock").clear();
    let st_dl = download_circuit_artifacts_inner(&state, wasm_url, zkey_url)
        .await
        .expect("chunked privacy download");
    assert_eq!(st_dl.status, CircuitArtifactState::Ready);
    assert_eq!(count_tmp_files(state.circuit_manager.app_data_circuits_dir()), 0);
    let ranges = recorded_ranges.lock().expect("lock").clone();
    assert_eq!(ranges.len(), 3, "expected 1 GET for wasm + 2 Range GETs for >4MiB zkey");
    assert_eq!(ranges[0].1, None);
    assert_eq!(ranges[1].1.as_deref(), Some("bytes=0-4194303"));
    assert_eq!(ranges[2].1.as_deref(), Some("bytes=4194304-4317759"));
}

// ============================================================================
// Test 3: Hardware-Signed Ledger V0 Re-Shield, OLED Verify & Account Mgmt
// ============================================================================

#[tokio::test]
async fn hardware_ledger_v0_reshield_verify_and_account_management() {
    let dir = tempdir().expect("dir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    let (mut vault, _mnemonic) = state
        .vault_storage
        .create_new("Ledger-Hardware-V0-Test-2026!", NetworkKind::Devnet)
        .expect("create");

    let ledger_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let ledger_pk = SolanaPubkey::new(ledger_sk.verifying_key().to_bytes());
    let wrong_sk = SigningKey::from_bytes(&[0x99u8; 32]);
    let acct = vault
        .register_ledger_cold_account(
            "Ledger Savings #0".to_string(),
            SolanaDerivationPath::hardened_account(0).expect("path"),
            ledger_pk,
        )
        .expect("register ledger");
    vault
        .record_ledger_cold_inflow(acct.id, InflowSource::ShieldedPool, 10 * LAMPORTS_PER_SOL)
        .expect("record clean inflow");
    state.install_unlocked_vault(vault).expect("install");

    // 1. Account rename (valid + empty rejection) & reload persistence.
    assert!(rename_ledger_cold_account_inner(&state, acct.id.to_string(), "   ".to_string()).is_err());
    let renamed = rename_ledger_cold_account_inner(
        &state,
        acct.id.to_string(),
        "Hardware Sovereign Vault #0".to_string(),
    )
    .expect("rename");
    assert_eq!(renamed.label, "Hardware Sovereign Vault #0");

    // 2. OLED on-device verification: confirms P1_CONFIRM == true AND rejects mismatched device!
    let confirm_flags = Arc::new(Mutex::new(Vec::new()));
    let flags_clone = Arc::clone(&confirm_flags);
    let sk_clone = ledger_sk.clone();
    let verified = verify_ledger_cold_address_with_transport(
        &state,
        acct.id.to_string(),
        move || {
            let mut m = MockLedgerTransport::new(sk_clone);
            m.observed_confirm_flags = flags_clone;
            Ok(m)
        },
    )
    .await
    .expect("matching device must verify");
    assert!(verified.confirmed_on_device);
    assert!(verified.matched_stored_pubkey);
    assert_eq!(*confirm_flags.lock().expect("lock"), vec![true]);

    let wrong_clone = wrong_sk.clone();
    let mismatch_err = verify_ledger_cold_address_with_transport(
        &state,
        acct.id.to_string(),
        move || Ok(MockLedgerTransport::new(wrong_clone)),
    )
    .await
    .expect_err("mismatched Ledger device pubkey must fail");
    assert!(mismatch_err.contains("mismatch"));

    // 3. Wire mock chain + PrivacyCashClient with deterministic prover for V0 hardware re-shield.
    let program_id =
        SolanaPubkey::from_base58(zk_privacy_rails::privacy_cash_program_id(NetworkKind::Devnet))
            .expect("program");
    let (sol_tree_pda, _) = derive_sol_tree_pda(&program_id).expect("tree pda");
    let empty_tree = LocalPoseidonMerkleTree::new_privacy_cash().expect("empty tree");
    let mock_chain = Arc::new(MockChainAndRelayer::new_devnet(
        sol_tree_pda,
        empty_tree.root(),
        0,
    ));
    mock_chain.set_lamports(ledger_pk, 10 * LAMPORTS_PER_SOL);

    let pc_keys = {
        let g = state.unlocked_vault.lock().expect("lock");
        PrivacyCashKeyBundle::derive_from_vault_keys(g.as_ref().expect("v").shielded_keys())
            .expect("keys")
    };
    let client = Arc::new(
        PrivacyCashClient::with_key_bundle(
            NetworkKind::Devnet,
            pc_keys,
            Arc::new(DeterministicTestProver),
            Arc::clone(&mock_chain) as _,
            Arc::clone(&mock_chain) as _,
            Arc::clone(&state.public_cache),
            RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet),
        )
        .expect("client"),
    );
    state.install_test_prover(Arc::new(DeterministicTestProver));
    state.install_test_privacy_client(Arc::clone(&client));

    // Direct hardware WalletSigner API MUST reject SIMD-0385 Transaction v1!
    let ledger_signer = Arc::new(
        LedgerSolanaSigner::connect(
            LedgerSolanaClient::new(MockLedgerTransport::new(ledger_sk.clone())),
            SolanaDerivationPath::hardened_account(0).expect("path"),
            false,
        )
        .expect("connect mock ledger"),
    );
    let v1_err = client
        .shield_with_wallet_signer(
            "SOL",
            2 * LAMPORTS_PER_SOL,
            Arc::clone(&ledger_signer),
            TxWireVersion::V1Simd0385,
            false,
        )
        .await
        .expect_err("Ledger hardware signer must strictly reject SIMD-0385 v1");
    assert!(v1_err.to_string().contains("v1"));

    // Zero-amount outflow MUST fail policy guardrail before touching hardware or chain!
    let sk_zero = ledger_sk.clone();
    assert!(execute_ledger_cold_reshield_with_transport(
        &state,
        acct.id.to_string(),
        "SOL".to_string(),
        0,
        false,
        move || Ok(MockLedgerTransport::new(sk_zero)),
    )
    .await
    .is_err());

    // Without an Address Lookup Table configured, Versioned v0 exceeds Solana's 1,232-byte limit.
    // The client MUST fail closed BEFORE prompting the hardware Ledger (NEVER falling back to v1!).
    let no_alt_err = execute_ledger_cold_reshield_with_transport(
        &state,
        acct.id.to_string(),
        "SOL".to_string(),
        2 * LAMPORTS_PER_SOL,
        false,
        move || -> Result<MockLedgerTransport, WalletError> {
            panic!("Ledger transport must NOT be opened when v0 wire size exceeds 1232 bytes");
        },
    )
    .await
    .expect_err("uncompressed v0 without ALT must fail closed instead of falling back to v1");
    assert!(
        no_alt_err.contains("1232-byte limit"),
        "unexpected no-ALT error: {no_alt_err}"
    );

    // Configure an Address Lookup Table containing Privacy Cash's static pool accounts (matching
    // real Mainnet `PRIVACY_CASH_MAINNET_ALT`) so Versioned v0 fits strictly within <= 1,232 B.
    let (tree_token_pda, _) = derive_tree_token_pda(&program_id).expect("tree token pda");
    let (global_config_pda, _) = derive_global_config_pda(&program_id).expect("global config pda");
    let fee_recipient =
        SolanaPubkey::from_base58(PRIVACY_CASH_HOSTED_FEE_RECIPIENT).expect("fee recipient");
    let alt_key = SolanaPubkey::new([0x44u8; 32]);
    let alt = AddressLookupTableAccount {
        key: alt_key,
        deactivation_slot: u64::MAX,
        last_extended_slot: 1,
        last_extended_slot_start_index: 0,
        authority: None,
        addresses: vec![
            sol_tree_pda,
            tree_token_pda,
            global_config_pda,
            fee_recipient,
            system_program_pubkey(),
            program_id,
        ],
    };
    mock_chain.set_lookup_table(alt.clone());
    let mut alt_relayer = RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet);
    alt_relayer.lookup_table_address = Some(alt_key);
    alt_relayer.base_url = "https://devnet-alt-relayer.example".to_string();
    let alt_idx = client.add_relayer(alt_relayer, true).expect("add ALT relayer");
    assert_eq!(client.active_relayer_index().expect("idx"), alt_idx);

    // Mismatched Ledger device MUST fail before signing!
    let wrong_for_sign = wrong_sk.clone();
    let mismatched_sign = execute_ledger_cold_reshield_with_transport(
        &state,
        acct.id.to_string(),
        "SOL".to_string(),
        2 * LAMPORTS_PER_SOL,
        false,
        move || Ok(MockLedgerTransport::new(wrong_for_sign)),
    )
    .await
    .expect_err("mismatched device must reject re-shield");
    assert!(
        mismatched_sign.contains("mismatch"),
        "unexpected mismatch error: {mismatched_sign}"
    );

    // Blind signing disabled (`0x6808`) & user rejected (`0x6985`) surface clear user errors!
    let sk_blind = ledger_sk.clone();
    let blind_err = execute_ledger_cold_reshield_with_transport(
        &state,
        acct.id.to_string(),
        "SOL".to_string(),
        2 * LAMPORTS_PER_SOL,
        false,
        move || Ok(MockLedgerTransport::new(sk_blind).with_sign_error(0x6808)),
    )
    .await
    .expect_err("blind signing disabled must fail");
    assert!(
        blind_err.contains("blind signing"),
        "unexpected blind signing error: {blind_err}"
    );

    let sk_reject = ledger_sk.clone();
    let reject_err = execute_ledger_cold_reshield_with_transport(
        &state,
        acct.id.to_string(),
        "SOL".to_string(),
        2 * LAMPORTS_PER_SOL,
        false,
        move || Ok(MockLedgerTransport::new(sk_reject).with_sign_error(0x6985)),
    )
    .await
    .expect_err("user rejection must fail");
    assert!(
        reject_err.contains("rejected"),
        "unexpected reject error: {reject_err}"
    );

    // End-to-end hardware-signed Ledger Versioned v0 re-shield succeeds (both direct RPC & relayer)!
    let sk_ok = ledger_sk.clone();
    let receipt = execute_ledger_cold_reshield_with_transport(
        &state,
        acct.id.to_string(),
        "SOL".to_string(),
        2 * LAMPORTS_PER_SOL,
        false,
        move || Ok(MockLedgerTransport::new(sk_ok)),
    )
    .await
    .expect("Ledger v0 re-shield must succeed");
    assert_eq!(receipt.wire_version, SolanaTxWireVersion::V0);
    assert!(receipt.wire_bytes_len <= zk_privacy_rails::MAX_LEGACY_OR_V0_TX_BYTES);
    assert!(!receipt.submitted_via_relayer);

    let raw_txs = mock_chain.submitted_raw_txs();
    assert_eq!(raw_txs.len(), 1);
    let parsed = parse_and_verify_signed_tx(&raw_txs[0], &[alt]).expect("verify Ledger v0 tx");
    assert_eq!(parsed.version, SolanaTxWireVersion::V0);
    assert_eq!(parsed.signers, vec![ledger_pk]);

    // Also test relayer-submitted hardware-signed Ledger v0 re-shield.
    let sk_relayed = ledger_sk.clone();
    let receipt_relayed = execute_ledger_cold_reshield_with_transport(
        &state,
        acct.id.to_string(),
        "SOL".to_string(),
        LAMPORTS_PER_SOL,
        true,
        move || Ok(MockLedgerTransport::new(sk_relayed)),
    )
    .await
    .expect("relayed Ledger v0 re-shield must succeed");
    assert!(receipt_relayed.submitted_via_relayer);
    assert_eq!(mock_chain.submitted_signed_deposits().len(), 1);

    // 4. Verify DTO net-tracked accounting & remove account across reload.
    let ov_before_remove = build_overview(&state).expect("overview before remove");
    assert_eq!(ov_before_remove.ledger_cold_accounts.len(), 1);
    assert_eq!(
        ov_before_remove.ledger_cold_accounts[0].total_reshielded_lamports,
        3 * LAMPORTS_PER_SOL
    );
    assert_eq!(
        ov_before_remove.ledger_cold_accounts[0].net_tracked_lamports,
        7 * LAMPORTS_PER_SOL
    );
    let removed = remove_ledger_cold_account_inner(&state, acct.id.to_string()).expect("remove");
    assert_eq!(removed.id, acct.id.to_string());
    assert_eq!(removed.total_reshielded_lamports, 3 * LAMPORTS_PER_SOL);
    assert_eq!(removed.net_tracked_lamports, 7 * LAMPORTS_PER_SOL);
    state.lock_vault_state().expect("lock");
    let reloaded = state
        .vault_storage
        .unlock("Ledger-Hardware-V0-Test-2026!")
        .expect("reopen");
    assert!(reloaded.list_ledger_cold_accounts().is_empty());
}

// ============================================================================
// Test 4: Ghost Clean Sweep + TrappedRentWarning + Atomic Bridge Revocation
//         & Stealth Receive Auto-Shield
// ============================================================================

#[tokio::test]
async fn ghost_clean_sweep_surfaces_trapped_rent_and_atomically_revokes_bridge_sessions_and_approvals() {
    let dir = tempdir().expect("dir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    let (mut vault, _mnemonic) = state
        .vault_storage
        .create_new("Sweep-Bridge-Revoke-Test-2026!", NetworkKind::Devnet)
        .expect("create");
    let ghost = vault
        .create_ghost_compartment(
            "Jupiter Session".to_string(),
            5 * LAMPORTS_PER_SOL,
            Some("https://jup.ag".to_string()),
        )
        .expect("ghost");
    let stealth = vault
        .generate_stealth_receive_address("CEX Deposit #1".to_string())
        .expect("stealth");
    let stealth_pk = SolanaPubkey::from_base58(&stealth.address).expect("stealth pk");
    state.install_unlocked_vault(vault).expect("install");

    // 1. Establish active Chrome Bridge session & queue a pending approval for this Ghost.
    let bridge_svc = Arc::clone(&state.bridge_service);
    let approvals = Arc::clone(&state.bridge_approvals);
    let ghost_pk_b58 = ghost.pubkey.to_base58();
    let connect_task = tokio::spawn({
        let svc = Arc::clone(&bridge_svc);
        async move {
            svc.handle_request(BridgeRequestEnvelope {
                id: "req-connect-1".to_string(),
                origin: "https://jup.ag".to_string(),
                payload: BridgeRequestPayload::Connect { silent: false },
            })
            .await
        }
    });
    // Approve the connect request once queued.
    for _ in 0..50 {
        let pending = approvals.list_pending();
        if let Some(first) = pending.first() {
            approvals.resolve(&first.approval_id, true);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let connect_resp = connect_task.await.expect("connect join");
    assert!(
        matches!(connect_resp.result, BridgeResponseResult::Ok { .. }),
        "connect session should be active"
    );

    // Queue a pending `sign_message` approval that MUST be rejected atomically when Ghost sweeps!
    let pending_sign_task = tokio::spawn({
        let svc = Arc::clone(&bridge_svc);
        let pk_b58 = ghost_pk_b58.clone();
        async move {
            svc.handle_request(BridgeRequestEnvelope {
                id: "req-sign-2".to_string(),
                origin: "https://jup.ag".to_string(),
                payload: BridgeRequestPayload::SignMessage {
                    account_pubkey: pk_b58,
                    message_b64: BASE64.encode(b"sign-before-sweep"),
                },
            })
            .await
        }
    });
    for _ in 0..50 {
        if !approvals.list_pending().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(approvals.list_pending().len(), 1);

    // 2. Mock chain with 1.0 SOL + 1 Frozen non-zero scam ATA on Ghost, and 1.0 SOL on Stealth.
    let program_id =
        SolanaPubkey::from_base58(zk_privacy_rails::privacy_cash_program_id(NetworkKind::Devnet))
            .expect("program");
    let (sol_tree_pda, _) = derive_sol_tree_pda(&program_id).expect("tree pda");
    let empty_tree = LocalPoseidonMerkleTree::new_privacy_cash().expect("empty tree");
    let mock_chain = Arc::new(MockChainAndRelayer::new_devnet(
        sol_tree_pda,
        empty_tree.root(),
        0,
    ));
    mock_chain.set_lamports(ghost.pubkey, LAMPORTS_PER_SOL);
    mock_chain.set_lamports(stealth_pk, LAMPORTS_PER_SOL);

    let scam_ata = SolanaPubkey::new([0xEEu8; 32]);
    let scam_mint = SolanaPubkey::new([0xDDu8; 32]);
    let frozen_parsed = make_test_token_account(
        scam_ata,
        spl_token_program_pubkey(),
        zk_wallet_core::clean_sweep_plan::TokenProgramKind::SplToken,
        scam_mint,
        ghost.pubkey,
        999_999,
        SplTokenAccountState::Frozen,
    );
    mock_chain.set_token_accounts(ghost.pubkey, vec![frozen_parsed]);

    let pc_keys = {
        let g = state.unlocked_vault.lock().expect("lock");
        PrivacyCashKeyBundle::derive_from_vault_keys(g.as_ref().expect("v").shielded_keys())
            .expect("keys")
    };
    let client = Arc::new(
        PrivacyCashClient::with_key_bundle(
            NetworkKind::Devnet,
            pc_keys,
            Arc::new(DeterministicTestProver),
            Arc::clone(&mock_chain) as _,
            Arc::clone(&mock_chain) as _,
            Arc::clone(&state.public_cache),
            RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet),
        )
        .expect("client"),
    );
    state.install_test_prover(Arc::new(DeterministicTestProver));
    state.install_test_privacy_client(client);

    // 3. Preview Ghost Clean Sweep surfaces TrappedRentWarning cleanly without retiring.
    let preview = preview_ghost_clean_sweep_inner(&state, ghost.id.to_string())
        .await
        .expect("preview ghost sweep");
    assert_eq!(preview.warnings.len(), 1);
    assert_eq!(preview.warnings[0].reason, SkipReason::FrozenNonZeroAccount);
    assert_eq!(preview.plan.expected_post_sweep_sol_lamports, 0);

    // 4. Execute Ghost Clean Sweep & Retire -> exact 0 SOL, retired, AND bridge sessions/approvals revoked!
    let report = execute_ghost_clean_sweep_and_retire_inner(&state, ghost.id.to_string(), None)
        .await
        .expect("execute ghost sweep");
    assert_eq!(report.post_sweep_sol_lamports, 0);
    assert_eq!(report.warnings.len(), 1);
    assert_eq!(report.warnings[0].reason, SkipReason::FrozenNonZeroAccount);
    assert!(report.retired_permanently);
    assert!(report.bridge_sessions_revoked);

    // Pending approval was atomically rejected and active session revoked!
    assert!(approvals.list_pending().is_empty());
    let sign_resp = pending_sign_task.await.expect("sign join");
    assert!(
        matches!(sign_resp.result, BridgeResponseResult::Error { .. }),
        "pending sign approval must be rejected on Ghost sweep"
    );

    // Subsequent Bridge request on revoked origin fails closed.
    let after_resp = bridge_svc
        .handle_request(BridgeRequestEnvelope {
            id: "req-after-sweep".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignMessage {
                account_pubkey: ghost_pk_b58,
                message_b64: BASE64.encode(b"must-fail"),
            },
        })
        .await;
    assert!(matches!(
        after_resp.result,
        BridgeResponseResult::Error { .. }
    ));

    // Ghost is permanently retired in `.vault`.
    {
        let g = state.unlocked_vault.lock().expect("lock");
        let stored = g
            .as_ref()
            .expect("vault")
            .get_ghost_compartment(ghost.id)
            .expect("ghost");
        assert!(matches!(stored.status, GhostStatus::Retired { .. }));
    }

    // 5. Stealth Receive Preview + Auto-Shield leaves exact 0 SOL and permanently retires address!
    let stealth_preview = preview_stealth_auto_shield_inner(&state, stealth.index)
        .await
        .expect("preview stealth");
    assert_eq!(stealth_preview.sol_lamports, LAMPORTS_PER_SOL);
    assert_eq!(stealth_preview.plan.expected_post_sweep_sol_lamports, 0);

    let stealth_report = execute_stealth_auto_shield_inner(&state, stealth.index, None)
        .await
        .expect("execute stealth auto-shield");
    assert_eq!(stealth_report.post_sweep_sol_lamports, 0);
    assert!(stealth_report.retired_permanently);
    assert_eq!(stealth_report.executed_tx_signatures.len(), 1);
}

// ============================================================================
// Test 5: Single-Compartment Balance Refresh Isolation & Zero getMultipleAccounts
// ============================================================================

#[tokio::test]
async fn single_compartment_balance_refresh_enforces_strict_isolation_and_blocks_get_multiple_accounts() {
    let dir = tempdir().expect("dir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    let (mut vault, _mnemonic) = state
        .vault_storage
        .create_new("Compartment-Isolation-Test-2026!", NetworkKind::Devnet)
        .expect("create");

    let ghost1 = vault
        .create_ghost_compartment("G1".to_string(), 5 * LAMPORTS_PER_SOL, None)
        .expect("g1");
    let ghost2 = vault
        .create_ghost_compartment("G2".to_string(), 5 * LAMPORTS_PER_SOL, None)
        .expect("g2");
    let stealth0 = vault
        .generate_stealth_receive_address("S0".to_string())
        .expect("s0");
    let ledger0 = vault
        .register_ledger_cold_account(
            "L0".to_string(),
            SolanaDerivationPath::hardened_account(0).expect("path"),
            SolanaPubkey::new([0x44u8; 32]),
        )
        .expect("l0");
    state.install_unlocked_vault(vault).expect("install");

    // 1. Fails closed when privacy transport is unconfigured!
    let err = refresh_compartment_balance_inner(
        &state,
        CompartmentKind::Ghost,
        ghost1.id.to_string(),
    )
    .await
    .expect_err("must fail closed without privacy transport");
    assert!(err.contains("fail-closed"));

    // 2. Wire recording mock PrivacyTransport with distinct SOL + SPL + Token-2022 balances.
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let mut sol_balances = BTreeMap::new();
    sol_balances.insert(ghost1.pubkey.to_base58(), 3 * LAMPORTS_PER_SOL);
    sol_balances.insert(ghost2.pubkey.to_base58(), 7 * LAMPORTS_PER_SOL);
    sol_balances.insert(stealth0.address.clone(), LAMPORTS_PER_SOL);
    sol_balances.insert(ledger0.pubkey.to_base58(), 25 * LAMPORTS_PER_SOL);

    let usdc_devnet_mint = resolve_asset_by_symbol("USDC")
        .expect("usdc")
        .mint_pubkey(NetworkKind::Devnet);
    let g1_usdc_raw = encode_token_account_data(&make_test_token_account(
        SolanaPubkey::new([0x11u8; 32]),
        spl_token_program_pubkey(),
        zk_wallet_core::clean_sweep_plan::TokenProgramKind::SplToken,
        usdc_devnet_mint,
        ghost1.pubkey,
        150_000_000,
        SplTokenAccountState::Initialized,
    ));
    let g1_t22_raw = encode_token_account_data(&make_test_token_account(
        SolanaPubkey::new([0x22u8; 32]),
        token_2022_program_pubkey(),
        zk_wallet_core::clean_sweep_plan::TokenProgramKind::Token2022,
        SolanaPubkey::new([0x77u8; 32]),
        ghost1.pubkey,
        42,
        SplTokenAccountState::Frozen,
    ));
    let mut spl_accounts = BTreeMap::new();
    spl_accounts.insert(
        ghost1.pubkey.to_base58(),
        vec![(
            SolanaPubkey::new([0x11u8; 32]).to_base58(),
            g1_usdc_raw,
            SPL_ATA_RENT_LAMPORTS,
        )],
    );
    let mut token2022_accounts = BTreeMap::new();
    token2022_accounts.insert(
        ghost1.pubkey.to_base58(),
        vec![(
            SolanaPubkey::new([0x22u8; 32]).to_base58(),
            g1_t22_raw,
            SPL_ATA_RENT_LAMPORTS,
        )],
    );

    state.install_test_privacy_transport(Arc::new(RecordingRpcPrivacyTransport {
        sol_balances,
        spl_accounts,
        token2022_accounts,
        recorded_calls: Arc::clone(&recorded),
    }));

    let b_g1 = refresh_compartment_balance_inner(
        &state,
        CompartmentKind::Ghost,
        ghost1.id.to_string(),
    )
    .await
    .expect("refresh g1");
    assert_eq!(b_g1.sol_lamports, 3 * LAMPORTS_PER_SOL);
    assert_eq!(b_g1.token_accounts.len(), 2);
    assert_eq!(b_g1.token_accounts[0].symbol.as_deref(), Some("USDC"));
    assert_eq!(b_g1.token_accounts[0].amount_units, 150_000_000);
    assert!(!b_g1.token_accounts[0].is_token_2022);
    assert!(b_g1.token_accounts[1].is_token_2022);
    assert!(b_g1.token_accounts[1].is_frozen);
    assert_eq!(
        b_g1.token_accounts[1].program_id,
        token_2022_program_pubkey().to_base58()
    );

    let b_g2 = refresh_compartment_balance_inner(
        &state,
        CompartmentKind::Ghost,
        ghost2.id.to_string(),
    )
    .await
    .expect("refresh g2");
    assert_eq!(b_g2.sol_lamports, 7 * LAMPORTS_PER_SOL);

    let b_s0 = refresh_compartment_balance_inner(
        &state,
        CompartmentKind::Stealth,
        stealth0.index.to_string(),
    )
    .await
    .expect("refresh s0");
    assert_eq!(b_s0.sol_lamports, LAMPORTS_PER_SOL);

    let b_l0 = refresh_compartment_balance_inner(
        &state,
        CompartmentKind::LedgerCold,
        ledger0.id.to_string(),
    )
    .await
    .expect("refresh l0");
    assert_eq!(b_l0.sol_lamports, 25 * LAMPORTS_PER_SOL);

    // Audit EVERY RPC call: strict per-compartment IsolationKey, single pubkey, ZERO getMultipleAccounts!
    let calls = recorded.lock().expect("lock").clone();
    assert_eq!(calls.len(), 12, "4 compartments * (getAccountInfo + 2 token program queries)");
    for (iso, method, params) in &calls {
        assert_ne!(
            method, "getMultipleAccounts",
            "getMultipleAccounts is strictly forbidden"
        );
        let queried_addr = params[0].as_str().expect("single pubkey param");
        match *iso {
            CompartmentIsolationKey::GhostCompartment { ghost_id } if ghost_id == ghost1.id => {
                assert_eq!(queried_addr, ghost1.pubkey.to_base58());
            }
            CompartmentIsolationKey::GhostCompartment { ghost_id } if ghost_id == ghost2.id => {
                assert_eq!(queried_addr, ghost2.pubkey.to_base58());
            }
            CompartmentIsolationKey::StealthReceive { index } if index == stealth0.index => {
                assert_eq!(queried_addr, stealth0.address);
            }
            CompartmentIsolationKey::LedgerCold { account_id } if account_id == ledger0.id => {
                assert_eq!(queried_addr, ledger0.pubkey.to_base58());
            }
            other => panic!("unexpected isolation key {other:?} for queried addr {queried_addr}"),
        }
    }
}

// ============================================================================
// Test 6: Live Private Send, Gross-Up Quotes, Sync & Relayer Management
// ============================================================================

#[tokio::test]
async fn private_send_quotes_relayers_and_policy_guardrails_enforced_before_proving() {
    let dir = tempdir().expect("dir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    let (mut vault, _mnemonic) = state
        .vault_storage
        .create_new("Private-Send-Live-Test-2026!", NetworkKind::Devnet)
        .expect("create");
    let ghost = vault
        .create_ghost_compartment("Trading Cap 2 SOL".to_string(), 2 * LAMPORTS_PER_SOL, None)
        .expect("ghost");
    let ledger = vault
        .register_ledger_cold_account(
            "Cold Savings #0".to_string(),
            SolanaDerivationPath::hardened_account(0).expect("path"),
            SolanaPubkey::new([0x55u8; 32]),
        )
        .expect("ledger");
    state.install_unlocked_vault(vault).expect("install");

    // Shielded receive address works offline right after unlock.
    let recv = get_shielded_receive_address_inner(&state).expect("receive addr");
    assert_eq!(recv.utxo_pubkey_hex.len(), 64);
    assert_eq!(recv.viewing_pubkey_hex.len(), 64);

    // Seed 20 SOL unspent note and sync local Merkle tree to matching root.
    let (_note0, comm0) = seed_shielded_sol_note(&state, NetworkKind::Devnet, 20 * LAMPORTS_PER_SOL, 0);
    let mut tree = LocalPoseidonMerkleTree::new_privacy_cash().expect("tree");
    tree.append(comm0).expect("append");
    let program_id =
        SolanaPubkey::from_base58(zk_privacy_rails::privacy_cash_program_id(NetworkKind::Devnet))
            .expect("program");
    let (sol_tree_pda, _) = derive_sol_tree_pda(&program_id).expect("tree pda");
    let mock_chain = Arc::new(MockChainAndRelayer::new_devnet(sol_tree_pda, tree.root(), 1));

    let pc_keys = {
        let g = state.unlocked_vault.lock().expect("lock");
        PrivacyCashKeyBundle::derive_from_vault_keys(g.as_ref().expect("v").shielded_keys())
            .expect("keys")
    };
    let client = Arc::new(
        PrivacyCashClient::with_key_bundle(
            NetworkKind::Devnet,
            pc_keys,
            Arc::new(DeterministicTestProver),
            Arc::clone(&mock_chain) as _,
            Arc::clone(&mock_chain) as _,
            Arc::clone(&state.public_cache),
            RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet),
        )
        .expect("client"),
    );
    state.install_test_prover(Arc::new(DeterministicTestProver));
    state.install_test_privacy_client(client);

    // 1. Live `sync_shielded_vault` hydrates local Merkle tree and returns real decrypted balance.
    let sync_res = sync_shielded_vault_inner(&state, None).await.expect("sync");
    assert_eq!(sync_res.reports.len(), 1);
    assert!(sync_res.reports[0].root_verified);
    assert_eq!(sync_res.shielded_vault_lamports, 20 * LAMPORTS_PER_SOL);

    // 2. Relayer list / custom add (rejects plaintext http:// & duplicates) / switch active.
    let initial_relayers = list_relayers_inner(&state).expect("list relayers");
    assert_eq!(initial_relayers.relayers.len(), 1);
    assert_eq!(initial_relayers.active_index, 0);

    assert!(add_custom_relayer_inner(
        &state,
        AddCustomRelayerRequest {
            name: "Bad HTTP".to_string(),
            base_url: "http://insecure.relayer.invalid".to_string(),
            fee_recipient: SolanaPubkey::new([8u8; 32]).to_base58(),
            fee_basis: FeeBasis::NetOutput,
            lookup_table_address: None,
            max_allowed_fee_bps: Some(300),
            supports_micro_merge: true,
            flash_sponsor_pubkey: None,
            make_active: true,
        },
    )
    .is_err());

    let added = add_custom_relayer_inner(
        &state,
        AddCustomRelayerRequest {
            name: "Community Relayer".to_string(),
            base_url: "https://relayer.community.example".to_string(),
            fee_recipient: SolanaPubkey::new([8u8; 32]).to_base58(),
            fee_basis: FeeBasis::NetOutput,
            lookup_table_address: None,
            max_allowed_fee_bps: Some(300),
            supports_micro_merge: true,
            flash_sponsor_pubkey: None,
            make_active: true,
        },
    )
    .expect("add custom relayer");
    assert_eq!(added.relayers.len(), 2);
    assert_eq!(added.active_index, 1);

    // Switch back to hosted relayer index 0.
    let switched = set_active_relayer_inner(&state, 0).expect("switch back");
    assert_eq!(switched.active_index, 0);

    // 3. Live `quote_withdrawal` matches exact round net output with gross-up fee.
    let quote = quote_withdrawal_inner(&state, "SOL".to_string(), 2 * LAMPORTS_PER_SOL, None)
        .await
        .expect("quote");
    assert_eq!(quote.recipient_net_units, 2 * LAMPORTS_PER_SOL);
    assert!(quote.total_shielded_debit_units > 2 * LAMPORTS_PER_SOL);

    // 4. Ghost over-cap send MUST be rejected BEFORE proving/submitting (0 relayer calls!).
    assert!(execute_private_send_inner(
        &state,
        PrivateSendRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 3 * LAMPORTS_PER_SOL, // exceeds 2 SOL Ghost cap
            destination: PrivateSendDestination::GhostCompartment {
                ghost_id: ghost.id.to_string(),
            },
            relayer_url: None,
        },
    )
    .await
    .is_err());
    assert_eq!(mock_chain.submitted_sol_withdraws().len(), 0);

    // 5. Ledger Cold non-round inflow (1.5 SOL) MUST be rejected BEFORE proving/submitting!
    assert!(execute_private_send_inner(
        &state,
        PrivateSendRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 1_500_000_000,
            destination: PrivateSendDestination::LedgerColdAccount {
                account_id: ledger.id.to_string(),
            },
            relayer_url: None,
        },
    )
    .await
    .is_err());
    assert_eq!(mock_chain.submitted_sol_withdraws().len(), 0);

    // 6. Valid Ghost funding (2.0 SOL) succeeds & atomically persists funding in `.vault`!
    let ghost_send = execute_private_send_inner(
        &state,
        PrivateSendRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 2 * LAMPORTS_PER_SOL,
            destination: PrivateSendDestination::GhostCompartment {
                ghost_id: ghost.id.to_string(),
            },
            relayer_url: None,
        },
    )
    .await
    .expect("valid ghost fund");
    let updated_ghost = ghost_send.updated_ghost.expect("updated ghost");
    assert_eq!(updated_ghost.total_funded_lamports, 2 * LAMPORTS_PER_SOL);

    // 7. Valid Ledger Cold clean round chunk (2.0 SOL) succeeds & updates provenance in `.vault`!
    let ledger_send = execute_private_send_inner(
        &state,
        PrivateSendRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: 2 * LAMPORTS_PER_SOL,
            destination: PrivateSendDestination::LedgerColdAccount {
                account_id: ledger.id.to_string(),
            },
            relayer_url: None,
        },
    )
    .await
    .expect("valid ledger inflow");
    let updated_ledger = ledger_send.updated_ledger_account.expect("updated ledger");
    assert_eq!(
        updated_ledger.provenance,
        ColdAccountProvenance::PrivatelyFundedFromShieldedPool
    );
    assert_eq!(updated_ledger.total_private_inflow_lamports, 2 * LAMPORTS_PER_SOL);

    // 8. External address private send delivers exact clean 1.000000000 SOL.
    let ext_dest = SolanaPubkey::new([0xAAu8; 32]);
    let ext_send = execute_private_send_inner(
        &state,
        PrivateSendRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: LAMPORTS_PER_SOL,
            destination: PrivateSendDestination::ExternalAddress {
                address: ext_dest.to_base58(),
            },
            relayer_url: None,
        },
    )
    .await
    .expect("external send");
    assert_eq!(ext_send.net_amount_units, LAMPORTS_PER_SOL);
    let submitted = mock_chain.submitted_sol_withdraws();
    assert_eq!(submitted.len(), 3);
    assert_eq!(submitted[2].ext_amount, -(LAMPORTS_PER_SOL as i64));
    assert_eq!(submitted[2].recipient, ext_dest.to_base58());
}

// ============================================================================
// Test 7: Red-Team Security Regression Suite (C1, H1, H2, H3, H4, M1-M3, L1-L2)
// ============================================================================

struct MaliciousRangeTransport {
    unsolicited_206_for_small: bool,
    bad_content_range_for_large: bool,
    wasm_bytes: Vec<u8>,
    zkey_bytes: Vec<u8>,
}

#[async_trait]
impl PrivacyTransport for MaliciousRangeTransport {
    fn mode(&self) -> TransportMode {
        TransportMode::HybridOhttpDefault
    }

    async fn send_request(
        &self,
        _isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        if request.url.ends_with("transaction2.wasm") {
            if self.unsolicited_206_for_small {
                return Ok(PrivacyHttpResponse {
                    status: 206,
                    content_type: Some("application/octet-stream".to_string()),
                    content_range: Some(format!("bytes 0-15/{}", self.wasm_bytes.len())),
                    retry_after_secs: None,
                    body: self.wasm_bytes[..16.min(self.wasm_bytes.len())].to_vec(),
                });
            }
            return Ok(PrivacyHttpResponse {
                status: 200,
                content_type: Some("application/octet-stream".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: self.wasm_bytes.clone(),
            });
        }
        if self.bad_content_range_for_large {
            return Ok(PrivacyHttpResponse {
                status: 206,
                content_type: Some("application/octet-stream".to_string()),
                content_range: Some(format!("bytes 999-1024/{}", self.zkey_bytes.len())),
                retry_after_secs: None,
                body: self.zkey_bytes[..26].to_vec(),
            });
        }
        Ok(PrivacyHttpResponse {
            status: 200,
            content_type: Some("application/octet-stream".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: self.zkey_bytes.clone(),
        })
    }
}

#[tokio::test]
async fn red_team_regressions_c1_deadlock_h1_isolation_h2_epoch_h3_bypass_h4_unc_m1_m3_l1_l2() {
    let dir = tempdir().expect("dir");
    let mut state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    let (mut vault, _mnemonic) = state
        .vault_storage
        .create_new("RedTeam-Audit-Regression-2026!", NetworkKind::Devnet)
        .expect("create");
    let active_ghost = vault
        .create_ghost_compartment("Active Ghost".to_string(), 5 * LAMPORTS_PER_SOL, None)
        .expect("active ghost");
    let retired_ghost = vault
        .create_ghost_compartment("Retired Ghost".to_string(), 5 * LAMPORTS_PER_SOL, None)
        .expect("retired ghost");
    vault
        .retire_ghost_compartment(retired_ghost.id, "Retired before test".to_string())
        .expect("retire");
    let stealth = vault
        .generate_stealth_receive_address("Own Stealth".to_string())
        .expect("stealth");
    let ledger_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let ledger_pk = SolanaPubkey::new(ledger_sk.verifying_key().to_bytes());
    let ledger = vault
        .register_ledger_cold_account(
            "Cold Vault".to_string(),
            SolanaDerivationPath::hardened_account(0).expect("path"),
            ledger_pk,
        )
        .expect("ledger");
    vault
        .record_ledger_cold_inflow(
            ledger.id,
            InflowSource::ShieldedPool,
            5 * LAMPORTS_PER_SOL,
        )
        .expect("record inflow");

    state.install_unlocked_vault(vault).expect("install");

    // ------------------------------------------------------------------------
    // C1: Unregistered relayer URL MUST fail immediately (ZERO self-deadlock, ZERO lock wedge!)
    // ------------------------------------------------------------------------
    let program_id =
        SolanaPubkey::from_base58(zk_privacy_rails::privacy_cash_program_id(NetworkKind::Devnet))
            .expect("program");
    let (sol_tree_pda, _) = derive_sol_tree_pda(&program_id).expect("tree pda");
    let empty_tree = LocalPoseidonMerkleTree::new_privacy_cash().expect("empty tree");
    let mock_chain = Arc::new(MockChainAndRelayer::new_devnet(
        sol_tree_pda,
        empty_tree.root(),
        0,
    ));
    let pc_keys = {
        let g = state.unlocked_vault.lock().expect("lock");
        PrivacyCashKeyBundle::derive_from_vault_keys(g.as_ref().expect("v").shielded_keys())
            .expect("keys")
    };
    let client = Arc::new(
        PrivacyCashClient::with_key_bundle(
            NetworkKind::Devnet,
            pc_keys,
            Arc::new(DeterministicTestProver),
            Arc::clone(&mock_chain) as _,
            Arc::clone(&mock_chain) as _,
            Arc::clone(&state.public_cache),
            RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet),
        )
        .expect("client"),
    );
    state.install_test_prover(Arc::new(DeterministicTestProver));
    state.install_test_privacy_client(Arc::clone(&client));

    // Must NOT deadlock inside `resolve_relayer_by_url` and must reject unregistered URL!
    let unreg_quote = quote_withdrawal_inner(
        &state,
        "SOL".to_string(),
        LAMPORTS_PER_SOL,
        Some("https://unregistered-attacker-relayer.example".to_string()),
    )
    .await
    .expect_err("unregistered relayer URL must fail without deadlocking");
    assert!(
        unreg_quote.contains("not registered"),
        "unexpected C1 quote error: {unreg_quote}"
    );

    let unreg_send = execute_private_send_inner(
        &state,
        PrivateSendRequest {
            asset_symbol: "SOL".to_string(),
            amount_units: LAMPORTS_PER_SOL,
            destination: PrivateSendDestination::ExternalAddress {
                address: SolanaPubkey::new([0xBBu8; 32]).to_base58(),
            },
            relayer_url: Some("https://unregistered-attacker-relayer.example".to_string()),
        },
    )
    .await
    .expect_err("unregistered relayer URL in execute_private_send must fail cleanly");
    assert!(unreg_send.contains("not registered"));
    // Verify tx_execution_lock was NOT wedged by C1!
    assert!(state.tx_execution_lock.try_lock().is_ok());

    // ------------------------------------------------------------------------
    // H3: ExternalAddress MUST reject targeting Retired Ghost, Active Ghost, Stealth, or Ledger!
    // ------------------------------------------------------------------------
    for (label, target_addr, expected_substr) in [
        ("retired ghost", retired_ghost.pubkey.to_base58(), "retired Ghost"),
        ("active ghost", active_ghost.pubkey.to_base58(), "ghost_compartment"),
        ("stealth receive", stealth.address.clone(), "Stealth Receive"),
        ("ledger cold", ledger.pubkey.to_base58(), "ledger_cold_account"),
    ] {
        let err = execute_private_send_inner(
            &state,
            PrivateSendRequest {
                asset_symbol: "SOL".to_string(),
                amount_units: LAMPORTS_PER_SOL,
                destination: PrivateSendDestination::ExternalAddress {
                    address: target_addr,
                },
                relayer_url: None,
            },
        )
        .await
        .expect_err(&format!("ExternalAddress targeting {label} MUST be blocked"));
        assert!(
            err.contains(expected_substr),
            "unexpected H3 error for {label}: {err}"
        );
    }

    // ------------------------------------------------------------------------
    // M3: Relayer base_url rejects query strings, fragments, and leaky SDK paths
    // ------------------------------------------------------------------------
    for bad_relayer_url in [
        "https://relayer.example?foo=bar",
        "https://relayer.example#frag",
        "https://relayer.example/utxos/indices",
        "https://relayer.example/merkle/proofv2",
        "https://127.0.0.1/relayer",
        "https://169.254.169.254/latest",
        "https://localhost/relayer",
    ] {
        let err = add_custom_relayer_inner(
            &state,
            AddCustomRelayerRequest {
                name: "Bad Relayer".to_string(),
                base_url: bad_relayer_url.to_string(),
                fee_recipient: SolanaPubkey::new([7u8; 32]).to_base58(),
                fee_basis: FeeBasis::NetOutput,
                lookup_table_address: None,
                max_allowed_fee_bps: None,
                supports_micro_merge: true,
                flash_sponsor_pubkey: None,
                make_active: false,
            },
        )
        .expect_err(&format!("bad relayer URL {bad_relayer_url} must fail"));
        assert!(!err.is_empty());
    }

    // ------------------------------------------------------------------------
    // H1: EphemeralOperation Tor tokens are unique & non-cached + case-insensitive header dedup (L2)
    // ------------------------------------------------------------------------
    let registry = zk_net_privacy::CompartmentIsolationRegistry::new();
    let t1 = registry
        .token_for(CompartmentIsolationKey::EphemeralOperation {
            op_id: uuid::Uuid::new_v4(),
        })
        .expect("token 1");
    let t2 = registry
        .token_for(CompartmentIsolationKey::EphemeralOperation {
            op_id: uuid::Uuid::new_v4(),
        })
        .expect("token 2");
    assert_ne!(t1, t2);
    assert_eq!(
        registry.compartment_count(),
        0,
        "ephemeral tokens must NOT accumulate in long-lived HashMap"
    );

    let mut dup_headers = BTreeMap::new();
    dup_headers.insert("Accept".to_string(), "application/octet-stream".to_string());
    dup_headers.insert("accept".to_string(), "application/json".to_string());
    let sanitized = zk_net_privacy::sanitize_privacy_headers(&dup_headers);
    assert_eq!(
        sanitized.iter().filter(|(k, _)| k == "accept").count(),
        1,
        "case-distinct duplicate headers must be deduplicated"
    );

    // ------------------------------------------------------------------------
    // H2: tx_execution_lock blocks concurrent vault mutations & EpochGuardedTransport aborts on lock
    // ------------------------------------------------------------------------
    {
        let _held = state.tx_execution_lock.lock().await;
        let blocked = remove_ledger_cold_account_inner(&state, ledger.id.to_string())
            .expect_err("cannot remove Ledger Cold account while a tx holds tx_execution_lock");
        assert!(blocked.contains("in flight"));
    }

    // L2: Recording a Ledger Cold SOL re-shield decrements `ledger_cold_lamports` in `build_overview`
    // so re-shielded SOL is never double-counted in `unified_total_lamports`.
    let before = build_overview(&state).expect("overview before");
    assert_eq!(before.ledger_cold_lamports, 5 * LAMPORTS_PER_SOL);
    {
        let mut g = state.unlocked_vault.lock().expect("lock");
        g.as_mut()
            .expect("vault")
            .record_ledger_cold_reshield(ledger.id, 2 * LAMPORTS_PER_SOL)
            .expect("record reshield");
    }
    let after = build_overview(&state).expect("overview after");
    assert_eq!(after.ledger_cold_lamports, 3 * LAMPORTS_PER_SOL);

    // ------------------------------------------------------------------------
    // H4 + M1 + M2: UNC/SMB path blocking, path traversal rejection, unsolicited 206 & bad Content-Range
    // ------------------------------------------------------------------------
    assert!(
        zk_native_host::manifest::validate_strict_local_file_path(Path::new(
            r"\\attacker.example\share\zk-native-host.exe"
        ))
        .is_err(),
        "UNC/SMB path MUST be rejected syntactically without touching network"
    );
    assert!(
        zk_native_host::manifest::validate_strict_local_file_path(Path::new(
            r"C:\safe\..\escape\zk-native-host.exe"
        ))
        .is_err()
    );
    assert!(
        zk_prover_client::artifacts::validate_local_artifact_source_path(Path::new(
            r"\\attacker.example\share\transaction2.wasm"
        ))
        .is_err(),
        "UNC/SMB circuit source path MUST be rejected syntactically"
    );
    assert!(
        zk_prover_client::StagedArtifactFile::begin(
            dir.path(),
            "../escape.wasm",
            16,
            "00"
        )
        .is_err(),
        "StagedArtifactFile::begin MUST reject path traversal in artifact_name"
    );

    // M2: Unsolicited HTTP 206 on small non-Range wasm download & bad Content-Range on large zkey download
    let wasm_bytes = vec![0x33u8; 64];
    let zkey_bytes = vec![0x44u8; ARTIFACT_DOWNLOAD_CHUNK_BYTES + 128];
    let spec = CircuitArtifactSpec {
        wasm_exact_bytes: wasm_bytes.len() as u64,
        wasm_sha256_hex: hex::encode(Sha256::digest(&wasm_bytes)),
        zkey_exact_bytes: zkey_bytes.len() as u64,
        zkey_sha256_hex: hex::encode(Sha256::digest(&zkey_bytes)),
    };
    state.set_test_circuit_manager(CircuitArtifactManager::with_spec(dir.path(), None, spec));

    state.install_test_privacy_transport(Arc::new(MaliciousRangeTransport {
        unsolicited_206_for_small: true,
        bad_content_range_for_large: false,
        wasm_bytes: wasm_bytes.clone(),
        zkey_bytes: zkey_bytes.clone(),
    }));
    let err_unsolicited = download_circuit_artifacts_inner(
        &state,
        "https://circuits.example/transaction2.wasm".to_string(),
        "https://circuits.example/transaction2.zkey".to_string(),
    )
    .await
    .expect_err("unsolicited 206 on non-Range small artifact must fail");
    assert!(err_unsolicited.contains("unsolicited HTTP 206"));

    state.install_test_privacy_transport(Arc::new(MaliciousRangeTransport {
        unsolicited_206_for_small: false,
        bad_content_range_for_large: true,
        wasm_bytes,
        zkey_bytes,
    }));
    let err_bad_cr = download_circuit_artifacts_inner(
        &state,
        "https://circuits.example/transaction2.wasm".to_string(),
        "https://circuits.example/transaction2.zkey".to_string(),
    )
    .await
    .expect_err("mismatched Content-Range on chunked 206 must fail immediately");
    assert!(err_bad_cr.contains("Content-Range mismatch"));

    // H2: EpochGuardedTransport aborts in-flight RPC calls immediately after `lock_vault_state()`!
    let recorded_calls = Arc::new(Mutex::new(Vec::new()));
    state.install_test_privacy_transport(Arc::new(RecordingRpcPrivacyTransport {
        sol_balances: BTreeMap::new(),
        spl_accounts: BTreeMap::new(),
        token2022_accounts: BTreeMap::new(),
        recorded_calls: Arc::clone(&recorded_calls),
    }));
    let feed_before_lock = state
        .isolated_rpc_feed(CompartmentIsolationKey::EphemeralOperation {
            op_id: uuid::Uuid::new_v4(),
        })
        .expect("isolated feed before lock");
    state.lock_vault_state().expect("lock vault");
    let aborted = feed_before_lock
        .fetch_account_lamports(&ledger_pk)
        .await
        .expect_err("EpochGuardedTransport MUST abort in-flight request after lock_vault_state");
    assert!(
        aborted.to_string().contains("vault locked"),
        "unexpected post-lock abort error: {aborted}"
    );
    assert!(
        recorded_calls.lock().expect("lock").is_empty(),
        "zero network requests may be emitted after vault lock!"
    );
}

#[test]
fn vault_create_unlock_and_poseidon_overview_succeed_on_1mib_windows_stack() {
    // Regression test for Windows MSVC 1 MiB main-thread STATUS_STACK_OVERFLOW (0xc00000fd)
    // triggered by unoptimized `light-poseidon` parameter tables (`bn254_x5.rs`) and Argon2id
    // during `create_vault` / `unlock_vault` / `build_overview`.
    let handle = std::thread::Builder::new()
        .name("win-1mib-stack-regression".to_string())
        .stack_size(1024 * 1024)
        .spawn(|| {
            let dir = tempdir().expect("dir");
            let state =
                DesktopAppState::open_in_dir(dir.path(), Argon2Params::production()).expect("open");
            let (vault, mnemonic) = state
                .vault_storage
                .create_new("Windows-1MiB-Stack-Regression-2026!", NetworkKind::Devnet)
                .expect("create_new on 1 MiB stack");
            assert_eq!(mnemonic.split_whitespace().count(), 24);
            state
                .install_unlocked_vault(vault)
                .expect("install_unlocked_vault on 1 MiB stack");
            let ov = build_overview(&state).expect("build_overview on 1 MiB stack");
            assert_eq!(ov.metadata.network, NetworkKind::Devnet);
            let recv = get_shielded_receive_address_inner(&state)
                .expect("get_shielded_receive_address on 1 MiB stack");
            assert_eq!(recv.utxo_pubkey_hex.len(), 64);
            assert_eq!(recv.viewing_pubkey_hex.len(), 64);

            state.lock_vault_state().expect("lock");
            let reopened = state
                .vault_storage
                .unlock("Windows-1MiB-Stack-Regression-2026!")
                .expect("unlock on 1 MiB stack");
            state
                .install_unlocked_vault(reopened)
                .expect("reinstall on 1 MiB stack");
            let _ = build_overview(&state).expect("build_overview after unlock on 1 MiB stack");
        })
        .expect("spawn 1 MiB stack thread");

    handle
        .join()
        .expect("1 MiB stack thread must complete without STATUS_STACK_OVERFLOW");
}
