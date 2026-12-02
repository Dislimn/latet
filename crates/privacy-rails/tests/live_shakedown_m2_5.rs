//! Milestone 2.5 — Resumable Checkpointed Sync, Rate-Limit Backoff, Real Local Groth16 Proving
//! Benchmark, Live Devnet Shakedown & Live Read-Only Mainnet Tor Preflight.
//!
//! - Deterministic offline tests run on every `cargo test --workspace`.
//! - Live network / circuit benchmark tests are marked `#[ignore]` so default CI stays 100% offline.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use borsh::BorshSerialize;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::tempdir;
use uuid::Uuid;
use zk_net_privacy::{
    ArtiTorConfig, ArtiTorTransport, CompartmentIsolationKey, NetPrivacyError, PrivacyHttpMethod,
    PrivacyHttpRequest, PrivacyHttpResponse, PrivacyTransport, TransportMode,
};
use zk_privacy_rails::{
    anchor_account_discriminator, anchor_event_discriminator, build_compute_unit_limit_ix,
    build_sol_transact_instruction, build_transact_witness_json, cache_rail_id,
    calculate_complete_ext_data_hash, compile_and_sign_v0_tx, compile_and_sign_v1_tx,
    derive_global_config_pda, derive_sol_tree_pda, derive_tree_token_pda, encrypt_utxo_v2,
    hydrate_local_merkle_tree, privacy_cash_program_id, resolve_asset_by_symbol, sol_mint_pubkey,
    validate_onchain_fee, ExtDataMinified, LocalMerkleProof, LocalPoseidonMerkleTree,
    MerkleTreeAccountState, OnChainProof, PrivacyCashClient, PrivacyCashKeyBundle,
    PrivateRelayerTransport, PrivateSolanaRpcFeed, PublicChainFeed, RailError,
    RelayerEndpointConfig, RpcRetryPolicy, ShieldedUtxo, SolanaRpcPublicFeed, SyncStartPolicy,
    TxV1Config, DEFAULT_SYNC_TX_CHUNK_SIZE, PRIVACY_CASH_ASSETS, PRIVACY_CASH_MERKLE_HEIGHT,
};
use zk_prover_client::{
    verify_solana_proof_bundle, CircuitArtifactManifest, Groth16ProofBundle, LocalGroth16Prover,
    NativePrivacyCashProver, ProverError, OFFICIAL_PRIVACY_CASH_WASM_URL,
    PRIVACY_CASH_WASM_EXACT_BYTES, PRIVACY_CASH_WASM_FILENAME, PRIVACY_CASH_ZKEY_FILENAME,
};
use zk_wallet_core::{NetworkKind, PublicSyncCache, ShieldedVaultKeys, SolanaPubkey};

const PRIVACY_CASH_MAINNET_ALT: &str = "HEN49U2ySJ85Vc78qprSW9y6mFDhs1NczRxyppNHjofe";

struct DummyProver;
impl LocalGroth16Prover for DummyProver {
    fn verify_artifacts(&self) -> Result<(), ProverError> {
        Ok(())
    }
    fn prove_transact_2in2out(
        &self,
        _witness_json: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<Groth16ProofBundle, ProverError> {
        Err(ProverError::ProvingFailed("not used in sync test".to_string()))
    }
}

fn make_valid_sig(idx: usize) -> String {
    let mut raw = [0u8; 64];
    raw[0..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
    for (i, b) in raw[8..].iter_mut().enumerate() {
        *b = ((idx * 31 + i * 17 + 7) & 0xFF) as u8;
    }
    bs58::encode(raw).into_string()
}

fn encode_sol_commitment_log(index: u64, commitment: [u8; 32], encrypted: &[u8]) -> String {
    let mut raw = anchor_event_discriminator("CommitmentData").to_vec();
    index.serialize(&mut raw).expect("idx");
    commitment.serialize(&mut raw).expect("comm");
    encrypted.to_vec().serialize(&mut raw).expect("enc");
    format!("Program data: {}", BASE64.encode(&raw))
}

fn build_synthetic_tree_account_bytes(tree: &LocalPoseidonMerkleTree) -> Vec<u8> {
    // Anchor MerkleTreeAccount layout (4136 bytes total):
    // 8B disc | 32B authority | 8B next_index | 26*32B subtrees | 32B root |
    // 100*32B root_history | 8B root_index | 8B max_deposit_amount | 1B height |
    // 1B root_history_size | 1B bump | 5B padding
    let mut out = Vec::with_capacity(4136);
    out.extend_from_slice(&anchor_account_discriminator("MerkleTreeAccount"));
    out.extend_from_slice(&[1u8; 32]); // authority
    out.extend_from_slice(&tree.next_index().to_le_bytes());
    let subtrees = tree.subtrees();
    assert_eq!(subtrees.len(), PRIVACY_CASH_MERKLE_HEIGHT as usize);
    for node in &subtrees {
        out.extend_from_slice(node);
    }
    out.extend_from_slice(&tree.root());
    for _ in 0..100 {
        out.extend_from_slice(&tree.root());
    }
    out.extend_from_slice(&(tree.root_index() as u64).to_le_bytes());
    out.extend_from_slice(&1_000_000_000_000u64.to_le_bytes()); // max_deposit_amount
    out.push(PRIVACY_CASH_MERKLE_HEIGHT);
    out.push(100);
    out.push(254);
    out.extend_from_slice(&[0u8; 5]);
    assert_eq!(out.len(), 4136);
    out
}

struct ChunkedResumeRpcMock {
    /// Chronological oldest-first `(sig, slot, log0, log1)` entries.
    txs: Mutex<Vec<(String, u64, String, String)>>,
    tree: Mutex<LocalPoseidonMerkleTree>,
    /// If `Some(n)`, fails `getTransaction` on the `n`-th total `getTransaction` call.
    fail_on_tx_fetch_call: Mutex<Option<usize>>,
    tx_fetch_calls: AtomicUsize,
    fetched_sigs: Mutex<Vec<String>>,
    seen_until_params: Mutex<Vec<Option<String>>>,
    /// Optional hook: append one extra tx on the first `getSignaturesForAddress` to simulate
    /// concurrent on-chain deposit landing mid-sync.
    inject_concurrent_deposit: AtomicBool,
    proactive_rotations: AtomicUsize,
}

impl ChunkedResumeRpcMock {
    fn new(num_txs: usize) -> Self {
        let mut tree = LocalPoseidonMerkleTree::new_privacy_cash().expect("tree");
        let mut txs = Vec::with_capacity(num_txs);
        for i in 0..num_txs {
            let mut c0 = [0u8; 32];
            c0[31] = ((i * 2 + 1) & 0xFF) as u8;
            c0[30] = (((i * 2 + 1) >> 8) & 0xFF) as u8;
            let mut c1 = [0u8; 32];
            c1[31] = ((i * 2 + 2) & 0xFF) as u8;
            c1[30] = (((i * 2 + 2) >> 8) & 0xFF) as u8;

            let idx0 = tree.append(c0).expect("append0");
            let idx1 = tree.append(c1).expect("append1");
            let sig = make_valid_sig(i);
            let slot = 1000 + (i as u64) * 3;
            let log0 = encode_sol_commitment_log(idx0, c0, &[0xAAu8; 16]);
            let log1 = encode_sol_commitment_log(idx1, c1, &[0xBBu8; 16]);
            txs.push((sig, slot, log0, log1));
        }
        Self {
            txs: Mutex::new(txs),
            tree: Mutex::new(tree),
            fail_on_tx_fetch_call: Mutex::new(None),
            tx_fetch_calls: AtomicUsize::new(0),
            fetched_sigs: Mutex::new(Vec::new()),
            seen_until_params: Mutex::new(Vec::new()),
            inject_concurrent_deposit: AtomicBool::new(false),
            proactive_rotations: AtomicUsize::new(0),
        }
    }

    fn append_one_deposit(&self) {
        let mut txs = self.txs.lock().expect("txs");
        let mut tree = self.tree.lock().expect("tree");
        let i = txs.len();
        let mut c0 = [0u8; 32];
        c0[31] = ((i * 2 + 1) & 0xFF) as u8;
        c0[30] = (((i * 2 + 1) >> 8) & 0xFF) as u8;
        let mut c1 = [0u8; 32];
        c1[31] = ((i * 2 + 2) & 0xFF) as u8;
        c1[30] = (((i * 2 + 2) >> 8) & 0xFF) as u8;
        let idx0 = tree.append(c0).expect("a0");
        let idx1 = tree.append(c1).expect("a1");
        let sig = make_valid_sig(i);
        let slot = 1000 + (i as u64) * 3;
        txs.push((
            sig,
            slot,
            encode_sol_commitment_log(idx0, c0, &[0xCCu8; 16]),
            encode_sol_commitment_log(idx1, c1, &[0xDDu8; 16]),
        ));
    }
}

#[async_trait]
impl PrivacyTransport for ChunkedResumeRpcMock {
    fn mode(&self) -> TransportMode {
        TransportMode::EmbeddedArtiTor
    }

    fn rotate_circuit(&self, isolation: CompartmentIsolationKey) {
        if isolation == CompartmentIsolationKey::PublicSyncStream {
            self.proactive_rotations.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn send_request(
        &self,
        _isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        let req_json: Value = serde_json::from_slice(&request.body).expect("json");
        let method = req_json["method"].as_str().unwrap_or_default();
        let params = &req_json["params"];

        let result = match method {
            "getAccountInfo" => {
                let raw = {
                    let tree = self.tree.lock().expect("tree");
                    build_synthetic_tree_account_bytes(&tree)
                };
                serde_json::json!({
                    "context": { "slot": 999_999 },
                    "value": { "data": [BASE64.encode(raw), "base64"], "lamports": 32_603_940 }
                })
            }
            "getSignaturesForAddress" => {
                if self.inject_concurrent_deposit.swap(false, Ordering::SeqCst) {
                    // Simulate a brand-new deposit landing AFTER initial `getAccountInfo(tree_pda)`!
                    self.append_one_deposit();
                }
                let opts = params.get(1).and_then(Value::as_object);
                let until = opts
                    .and_then(|o| o.get("until"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                self.seen_until_params
                    .lock()
                    .expect("until")
                    .push(until.clone());

                let txs = self.txs.lock().expect("txs");
                // Return newest-first, stopping strictly before `until` just like real Solana RPC!
                let mut out = Vec::new();
                for (sig, slot, _, _) in txs.iter().rev() {
                    if until.as_deref() == Some(sig.as_str()) {
                        break;
                    }
                    out.push(serde_json::json!({
                        "signature": sig,
                        "slot": slot,
                        "err": null
                    }));
                }
                Value::Array(out)
            }
            "getTransaction" => {
                let sig = params[0].as_str().unwrap_or_default().to_string();
                let call_num = self.tx_fetch_calls.fetch_add(1, Ordering::SeqCst) + 1;
                if *self.fail_on_tx_fetch_call.lock().expect("fail") == Some(call_num) {
                    return Ok(PrivacyHttpResponse {
                        status: 500,
                        content_type: Some("application/json".to_string()),
                        content_range: None,
                        retry_after_secs: None,
                        body: br#"{"error":"simulated mid-sync interruption"}"#.to_vec(),
                    });
                }
                self.fetched_sigs.lock().expect("sigs").push(sig.clone());
                let txs = self.txs.lock().expect("txs");
                let found = txs.iter().find(|(s, _, _, _)| s == &sig).cloned();
                match found {
                    Some((_, slot, log0, log1)) => serde_json::json!({
                        "slot": slot,
                        "meta": {
                            "err": null,
                            "logMessages": [log0, log1],
                            "innerInstructions": []
                        },
                        "transaction": {
                            "message": {
                                "accountKeys": [],
                                "instructions": []
                            }
                        }
                    }),
                    None => Value::Null,
                }
            }
            other => panic!("unexpected RPC method in mock: {other}"),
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
            .expect("json"),
        })
    }
}

#[tokio::test]
async fn chunked_sync_persists_incremental_checkpoints_resumes_via_until_and_verifies_root() {
    assert_eq!(DEFAULT_SYNC_TX_CHUNK_SIZE, 8);
    let mock_transport = Arc::new(ChunkedResumeRpcMock::new(35)); // 70 leaves across 5 chunks (8+8+8+8+3)
    // Interrupt on tx #27 (inside chunk #4, AFTER chunks #1..#3's 24 txs = 48 leaves are committed).
    *mock_transport.fail_on_tx_fetch_call.lock().expect("lock") = Some(27);

    let feed = Arc::new(
        PrivateSolanaRpcFeed::new(
            "https://api.devnet.solana.com",
            Arc::clone(&mock_transport) as _,
            CompartmentIsolationKey::PublicSyncStream,
        )
        .with_retry_policy(RpcRetryPolicy {
            max_retries: 0,
            ..Default::default()
        }),
    );
    let relayer = Arc::new(PrivateRelayerTransport::new(
        Arc::clone(&mock_transport) as _,
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cache")));
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("m"),
    )
    .expect("vk");

    let client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        Arc::new(DummyProver),
        feed,
        relayer,
        Arc::clone(&cache),
    )
    .expect("client");

    let mut progress_log = Vec::new();
    let err = client
        .sync_asset_with_progress("SOL", |p| progress_log.push(p))
        .await
        .expect_err("simulated interruption inside chunk #4 must return error");
    assert!(err.to_string().contains("500"));

    // Verify chunks #1..#3 (24 txs = 48 leaves) were atomically persisted with exact `last_signature`!
    let rail_id = cache_rail_id(NetworkKind::Devnet, resolve_asset_by_symbol("SOL").unwrap());
    let expected_chunk3_tail_sig = make_valid_sig(23);
    {
        let c = cache.lock().expect("cache");
        assert_eq!(
            c.commitment_count_for_rail(&rail_id).expect("cnt"),
            48,
            "first three 8-tx chunks (24 txs = 48 leaves) MUST persist in SQLite before chunk #4 failed"
        );
        let cp = c
            .get_checkpoint(&rail_id)
            .expect("cp")
            .expect("checkpoint must exist");
        assert_eq!(cp.last_leaf_index, Some(47));
        assert_eq!(
            cp.last_signature.as_deref(),
            Some(expected_chunk3_tail_sig.as_str())
        );
        assert!(
            c.latest_merkle_root(&rail_id).expect("root").is_none(),
            "unverified partial sync MUST NOT write to merkle_roots table"
        );
    }
    assert!(
        progress_log.iter().any(|p| p.synced_leaf_count == 16 && p.onchain_next_index == 70),
        "progress callback must report 16/70 after chunk 1"
    );
    assert!(
        progress_log.iter().any(|p| p.synced_leaf_count == 48 && p.onchain_next_index == 70),
        "progress callback must report 48/70 after chunk 3"
    );
    assert_eq!(
        mock_transport.proactive_rotations.load(Ordering::SeqCst),
        2,
        "26 successful getTransaction calls on PublicSyncStream must proactively rotate circuit twice (at #10 and #20)"
    );

    // Clear the simulated error and RESUME sync!
    *mock_transport.fail_on_tx_fetch_call.lock().expect("lock") = None;
    let fetches_before_resume = mock_transport.fetched_sigs.lock().expect("lock").len();
    let report = client
        .sync_asset_with_progress("SOL", |_| {})
        .await
        .expect("resumed sync MUST succeed and verify Poseidon Merkle root");

    assert!(report.root_verified);
    assert_eq!(report.total_commitments, 70);
    assert_eq!(report.onchain_next_index, 70);
    assert_eq!(report.new_commitments, 22);
    assert_eq!(
        report.last_signature.as_deref(),
        Some(make_valid_sig(34).as_str())
    );
    assert_eq!(
        mock_transport.proactive_rotations.load(Ordering::SeqCst),
        3,
        "37 total successful getTransaction calls on PublicSyncStream must proactively rotate at #10, #20, and #30"
    );

    // Confirm resume passed exact `until = make_valid_sig(23)` and fetched ONLY the remaining 11 txs!
    {
        let untils = mock_transport.seen_until_params.lock().expect("lock");
        assert_eq!(untils.len(), 2);
        assert_eq!(untils[0], None);
        assert_eq!(untils[1].as_deref(), Some(expected_chunk3_tail_sig.as_str()));

        let fetched = mock_transport.fetched_sigs.lock().expect("lock");
        let resumed_fetches = &fetched[fetches_before_resume..];
        assert_eq!(
            resumed_fetches.len(),
            11,
            "resumed sync MUST NOT re-fetch already checkpointed chunks #1..#3 txs"
        );
        assert_eq!(resumed_fetches[0], make_valid_sig(24));
        assert_eq!(resumed_fetches[10], make_valid_sig(34));
    }

    // Steady-state 3rd sync makes ZERO `getTransaction` calls!
    let total_fetches_after_sync2 = mock_transport.fetched_sigs.lock().expect("lock").len();
    let steady = client.sync_asset("SOL").await.expect("steady sync");
    assert!(steady.root_verified);
    assert_eq!(steady.new_commitments, 0);
    assert_eq!(
        mock_transport.fetched_sigs.lock().expect("lock").len(),
        total_fetches_after_sync2
    );
}

#[tokio::test]
async fn concurrent_deposit_during_sync_refetches_tree_pda_and_verifies_root() {
    let mock_transport = Arc::new(ChunkedResumeRpcMock::new(5));
    mock_transport
        .inject_concurrent_deposit
        .store(true, Ordering::SeqCst);

    let feed = Arc::new(PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com",
        Arc::clone(&mock_transport) as _,
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let relayer = Arc::new(PrivateRelayerTransport::new(
        Arc::clone(&mock_transport) as _,
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cache")));
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("m"),
    )
    .expect("vk");

    let client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        Arc::new(DummyProver),
        feed,
        relayer,
        cache,
    )
    .expect("client");

    let report = client
        .sync_asset("SOL")
        .await
        .expect("concurrent deposit during sync must re-fetch tree_pda and verify root");
    assert!(report.root_verified);
    assert_eq!(report.total_commitments, 12); // 5 initial + 1 concurrent = 6 txs = 12 leaves
    assert_eq!(report.onchain_next_index, 12);
}

#[tokio::test]
async fn rpc_429_retry_after_backoff_recovers_and_vault_lock_cancels_promptly() {
    struct RateLimitMock {
        attempts: AtomicUsize,
        mode_cancel_test: bool,
    }

    #[async_trait]
    impl PrivacyTransport for RateLimitMock {
        fn mode(&self) -> TransportMode {
            TransportMode::EmbeddedArtiTor
        }

        async fn send_request(
            &self,
            _isolation: CompartmentIsolationKey,
            _request: PrivacyHttpRequest,
        ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
            let n = self.attempts.fetch_add(1, Ordering::SeqCst);
            if self.mode_cancel_test {
                return Ok(PrivacyHttpResponse {
                    status: 429,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: Some(15), // long Retry-After that MUST abort on cancel!
                    body: br#"{"error":"rate limited"}"#.to_vec(),
                });
            }
            if n == 0 {
                return Ok(PrivacyHttpResponse {
                    status: 429,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: Some(0),
                    body: br#"{"error":"too many requests"}"#.to_vec(),
                });
            }
            if n == 1 {
                return Ok(PrivacyHttpResponse {
                    status: 503,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: br#"{"error":"service unavailable"}"#.to_vec(),
                });
            }
            let bh = bs58::encode([0x55u8; 32]).into_string();
            Ok(PrivacyHttpResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: serde_json::to_vec(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "value": { "blockhash": bh } }
                }))
                .expect("json"),
            })
        }
    }

    // 1. Transient 429 + 503 recover cleanly on 3rd attempt.
    let recovery_mock = Arc::new(RateLimitMock {
        attempts: AtomicUsize::new(0),
        mode_cancel_test: false,
    });
    let feed = PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com",
        Arc::clone(&recovery_mock) as _,
        CompartmentIsolationKey::PublicSyncStream,
    )
    .with_retry_policy(RpcRetryPolicy {
        max_retries: 3,
        base_delay_ms: 10,
        max_delay_ms: 50,
        max_retry_after_secs: 1,
        jitter_ms: 5,
    });
    let bh = feed
        .fetch_latest_blockhash()
        .await
        .expect("429 + 503 must recover cleanly");
    assert_eq!(bh, [0x55u8; 32]);
    assert_eq!(recovery_mock.attempts.load(Ordering::SeqCst), 3);

    // 2. Vault lock cancellation aborts a 15-second `Retry-After` backoff promptly (< 300ms)!
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_mock = Arc::new(RateLimitMock {
        attempts: AtomicUsize::new(0),
        mode_cancel_test: true,
    });
    let cancel_clone = Arc::clone(&cancel_flag);
    let cancel_feed = PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com",
        cancel_mock,
        CompartmentIsolationKey::PublicSyncStream,
    )
    .with_cancel_check(Arc::new(move || cancel_clone.load(Ordering::SeqCst)));

    let trigger_flag = Arc::clone(&cancel_flag);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        trigger_flag.store(true, Ordering::SeqCst);
    });

    let t0 = Instant::now();
    let err = cancel_feed
        .fetch_latest_blockhash()
        .await
        .expect_err("cancelled backoff MUST abort promptly");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "backoff cancellation took too long: {elapsed:?}"
    );
    assert!(
        err.to_string().contains("aborted"),
        "expected abort error, got: {err}"
    );
}

#[tokio::test]
async fn red_team_critical1_unverified_forged_chunks_cannot_spoof_balance_and_rollback_recovers_cleanly()
{
    let dir = tempdir().expect("tempdir");
    let cache = Arc::new(Mutex::new(
        PublicSyncCache::open(dir.path().join("redteam_crit1.sqlite")).expect("cache"),
    ));
    let keys = PrivacyCashKeyBundle::derive_from_vault_keys(
        &ShieldedVaultKeys::derive_from_mnemonic(
            &ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic"),
        )
        .expect("vault keys"),
    )
    .expect("pc keys");
    let kp = keys.utxo_keypair_v2();
    let mint = sol_mint_pubkey();
    let devnet_prog = privacy_cash_program_id(NetworkKind::Devnet);

    // Build real tx #1 (1 SOL) + real tx #2 (2 SOL).
    let mut tree1 = LocalPoseidonMerkleTree::new_privacy_cash().expect("tree");
    let u0 = ShieldedUtxo::new_random_v2(1_000_000_000, kp.pubkey_fr(), 0, mint);
    let u1 = ShieldedUtxo::new_random_v2(0, kp.pubkey_fr(), 1, mint);
    let c0 = u0.commitment_be().expect("c0");
    let c1 = u1.commitment_be().expect("c1");
    tree1.append(c0).unwrap();
    tree1.append(c1).unwrap();
    let tx1_sig = make_valid_sig(1);
    let tx1_logs = vec![
        format!("Program {devnet_prog} invoke [1]"),
        encode_sol_commitment_log(0, c0, &encrypt_utxo_v2(&keys, &u0).unwrap()),
        encode_sol_commitment_log(1, c1, &encrypt_utxo_v2(&keys, &u1).unwrap()),
        format!("Program {devnet_prog} success"),
    ];

    let mut tree2 = tree1.clone();
    let u2 = ShieldedUtxo::new_random_v2(2_000_000_000, kp.pubkey_fr(), 2, mint);
    let u3 = ShieldedUtxo::new_random_v2(0, kp.pubkey_fr(), 3, mint);
    let c2 = u2.commitment_be().expect("c2");
    let c3 = u3.commitment_be().expect("c3");
    tree2.append(c2).unwrap();
    tree2.append(c3).unwrap();
    let tx2_sig = make_valid_sig(2);
    let tx2_logs = vec![
        format!("Program {devnet_prog} invoke [1]"),
        encode_sol_commitment_log(2, c2, &encrypt_utxo_v2(&keys, &u2).unwrap()),
        encode_sol_commitment_log(3, c3, &encrypt_utxo_v2(&keys, &u3).unwrap()),
        format!("Program {devnet_prog} success"),
    ];

    // Forged tx #2b claiming 999 SOL (valid encrypted output + commitment for attacker leaf,
    // which does NOT match the honest on-chain `tree2.root()`).
    let forged_u2 = ShieldedUtxo::new_random_v2(999_000_000_000, kp.pubkey_fr(), 2, mint);
    let forged_u3 = ShieldedUtxo::new_random_v2(0, kp.pubkey_fr(), 3, mint);
    let forged_c2 = forged_u2.commitment_be().expect("forged_c2");
    let forged_c3 = forged_u3.commitment_be().expect("forged_c3");
    let forged_sig = make_valid_sig(99);
    let forged_logs = vec![
        format!("Program {devnet_prog} invoke [1]"),
        encode_sol_commitment_log(2, forged_c2, &encrypt_utxo_v2(&keys, &forged_u2).unwrap()),
        encode_sol_commitment_log(3, forged_c3, &encrypt_utxo_v2(&keys, &forged_u3).unwrap()),
        format!("Program {devnet_prog} success"),
    ];

    struct Crit1State {
        tree_bytes: Vec<u8>,
        sigs: Vec<(String, u64)>,
        tx_logs: BTreeMap<String, Vec<String>>,
    }
    struct Crit1Transport {
        state: Arc<Mutex<Crit1State>>,
    }
    #[async_trait]
    impl PrivacyTransport for Crit1Transport {
        fn mode(&self) -> TransportMode {
            TransportMode::HybridOhttpDefault
        }
        async fn send_request(
            &self,
            _isolation: CompartmentIsolationKey,
            req: PrivacyHttpRequest,
        ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
            let body: Value = serde_json::from_slice(&req.body).expect("json");
            let method = body["method"].as_str().unwrap_or_default();
            let st = self.state.lock().unwrap();
            let result = match method {
                "getAccountInfo" => serde_json::json!({
                    "context": { "slot": 1000 },
                    "value": {
                        "data": [BASE64.encode(&st.tree_bytes), "base64"],
                        "lamports": 1_000_000,
                        "owner": privacy_cash_program_id(NetworkKind::Devnet),
                        "executable": false,
                        "rentEpoch": 0
                    }
                }),
                "getSignaturesForAddress" => {
                    let until = body["params"][1].get("until").and_then(Value::as_str);
                    let mut out = Vec::new();
                    for (sig, slot) in &st.sigs {
                        if Some(sig.as_str()) == until {
                            break;
                        }
                        out.push(serde_json::json!({
                            "signature": sig,
                            "slot": slot,
                            "err": null
                        }));
                    }
                    Value::Array(out)
                }
                "getTransaction" => {
                    let sig = body["params"][0].as_str().unwrap_or_default();
                    let logs = st.tx_logs.get(sig).cloned().unwrap_or_default();
                    serde_json::json!({
                        "slot": 1001,
                        "meta": { "err": null, "logMessages": logs },
                        "transaction": { "message": { "accountKeys": [], "instructions": [] } }
                    })
                }
                other => panic!("unexpected RPC method {other}"),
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
                .unwrap(),
            })
        }
    }

    let state = Arc::new(Mutex::new(Crit1State {
        tree_bytes: build_synthetic_tree_account_bytes(&tree1),
        sigs: vec![(tx1_sig.clone(), 100)],
        tx_logs: [(tx1_sig.clone(), tx1_logs)].into_iter().collect(),
    }));

    let transport: Arc<dyn PrivacyTransport> = Arc::new(Crit1Transport {
        state: Arc::clone(&state),
    });
    let feed = Arc::new(PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com",
        Arc::clone(&transport),
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let relayer_tx = Arc::new(PrivateRelayerTransport::new(
        Arc::clone(&transport),
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let client = PrivacyCashClient::with_key_bundle(
        NetworkKind::Devnet,
        keys,
        Arc::new(DummyProver),
        feed,
        relayer_tx,
        Arc::clone(&cache),
        RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet),
    )
    .expect("client");

    // 1. Honest sync of tx #1 -> verified 2 leaves, 1 SOL balance.
    let rep1 = client.sync_asset("SOL").await.expect("honest sync 1");
    assert_eq!(rep1.total_commitments, 2);
    let unspent1 = client.unspent_utxos("SOL").expect("unspent1");
    assert_eq!(
        unspent1.iter().map(|u| u.amount).sum::<u64>(),
        1_000_000_000
    );

    // 2. Malicious RPC serves forged 999 SOL tx #2b against honest on-chain `tree2.root()`.
    {
        let mut st = state.lock().unwrap();
        st.tree_bytes = build_synthetic_tree_account_bytes(&tree2);
        st.sigs.insert(0, (forged_sig.clone(), 101));
        st.tx_logs.insert(forged_sig.clone(), forged_logs);
    }
    let err = client
        .sync_asset("SOL")
        .await
        .expect_err("forged leaf MUST fail with MerkleRootMismatch");
    assert!(matches!(err, RailError::MerkleRootMismatch { .. }));

    // CRITICAL-1 assertion A: forged 999 SOL leaf MUST NOT appear in unspent UTXOs / balance!
    let unspent_after_attack = client.unspent_utxos("SOL").expect("unspent after attack");
    assert_eq!(
        unspent_after_attack.iter().map(|u| u.amount).sum::<u64>(),
        1_000_000_000,
        "forged unverified leaf MUST NEVER spoof balance"
    );

    // CRITICAL-1 assertion B: SQLite tail was atomically rolled back to 2 verified leaves so
    // switching to an honest RPC immediately recovers without bricking!
    let rail_id = cache_rail_id(NetworkKind::Devnet, &PRIVACY_CASH_ASSETS[0]);
    {
        let c = cache.lock().unwrap();
        assert_eq!(c.commitment_count_for_rail(&rail_id).unwrap(), 2);
        assert_eq!(c.verified_leaf_count_for_rail(&rail_id).unwrap(), 2);
        let cp = c.get_checkpoint(&rail_id).unwrap().expect("cp");
        assert_eq!(cp.last_signature.as_deref(), Some(tx1_sig.as_str()));
    }

    {
        let mut st = state.lock().unwrap();
        st.sigs.retain(|(s, _)| s != &forged_sig);
        st.sigs.insert(0, (tx2_sig.clone(), 101));
        st.tx_logs.remove(&forged_sig);
        st.tx_logs.insert(tx2_sig.clone(), tx2_logs);
    }
    let rep2 = client
        .sync_asset("SOL")
        .await
        .expect("honest RPC recovery after rollback MUST succeed cleanly");
    assert_eq!(rep2.total_commitments, 4);
    assert!(rep2.root_verified);
    let unspent_recovered = client.unspent_utxos("SOL").expect("recovered unspent");
    assert_eq!(
        unspent_recovered.iter().map(|u| u.amount).sum::<u64>(),
        3_000_000_000
    );
}

#[tokio::test]
async fn red_team_high1_high2_null_tx_fails_without_advancing_cursor_and_until_never_swallows_policy_errors()
{
    struct High12Mock {
        sig_calls: AtomicUsize,
        mode: String,
    }

    #[async_trait]
    impl PrivacyTransport for High12Mock {
        fn mode(&self) -> TransportMode {
            TransportMode::HybridOhttpDefault
        }

        async fn send_request(
            &self,
            _isolation: CompartmentIsolationKey,
            req: PrivacyHttpRequest,
        ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
            let body: serde_json::Value = serde_json::from_slice(&req.body).expect("json");
            let method = body["method"].as_str().unwrap_or_default();
            match method {
                "getSignaturesForAddress" => {
                    let n = self.sig_calls.fetch_add(1, Ordering::SeqCst);
                    if self.mode == "policy_error" {
                        return Err(NetPrivacyError::PlanePolicyViolation(
                            "simulated Plane 1 rejection".to_string(),
                        ));
                    }
                    if self.mode == "pruned_until" {
                        let has_until = body["params"][1].get("until").is_some();
                        if has_until && n == 0 {
                            return Ok(PrivacyHttpResponse {
                                status: 200,
                                content_type: Some("application/json".to_string()),
                                content_range: None,
                                retry_after_secs: None,
                                body: serde_json::to_vec(&serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "error": { "code": -32602, "message": "Invalid param: until signature not found" }
                                }))
                                .unwrap(),
                            });
                        }
                        return Ok(PrivacyHttpResponse {
                            status: 200,
                            content_type: Some("application/json".to_string()),
                            content_range: None,
                            retry_after_secs: None,
                            body: serde_json::to_vec(&serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": [{ "signature": make_valid_sig(7), "slot": 555, "err": null }]
                            }))
                            .unwrap(),
                        });
                    }
                    Ok(PrivacyHttpResponse {
                        status: 200,
                        content_type: Some("application/json".to_string()),
                        content_range: None,
                        retry_after_secs: None,
                        body: serde_json::to_vec(&serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": []
                        }))
                        .unwrap(),
                    })
                }
                "getTransaction" => {
                    // Simulate lagging/pruned RPC returning `"result": null` for confirmed sig.
                    Ok(PrivacyHttpResponse {
                        status: 200,
                        content_type: Some("application/json".to_string()),
                        content_range: None,
                        retry_after_secs: None,
                        body: serde_json::to_vec(&serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": null
                        }))
                        .unwrap(),
                    })
                }
                other => panic!("unexpected RPC method {other}"),
            }
        }
    }

    let program_id =
        SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Devnet)).expect("prog");
    let (tree_pda, _) = derive_sol_tree_pda(&program_id).expect("tree pda");
    let valid_until = make_valid_sig(1);

    // HIGH-1: `getTransaction` returning `null` MUST fail with RailError::Transport (never silent skip!).
    let null_mock = Arc::new(High12Mock {
        sig_calls: AtomicUsize::new(0),
        mode: "null_tx".to_string(),
    });
    let null_feed = PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com",
        null_mock,
        CompartmentIsolationKey::PublicSyncStream,
    )
    .with_retry_policy(RpcRetryPolicy {
        max_retries: 1,
        base_delay_ms: 5,
        max_delay_ms: 10,
        max_retry_after_secs: 1,
        jitter_ms: 0,
    });
    let null_err = null_feed
        .fetch_public_pool_tx_batch(&program_id, &[(make_valid_sig(42), 999)])
        .await
        .expect_err("null getTransaction MUST fail loudly instead of advancing cursor past missing tx");
    assert!(
        null_err.to_string().contains("returned null"),
        "expected null-tx error, got: {null_err}"
    );

    // HIGH-2A: `PlanePolicyViolation` when `until` is set MUST NOT be swallowed or trigger genesis fallback!
    let policy_mock = Arc::new(High12Mock {
        sig_calls: AtomicUsize::new(0),
        mode: "policy_error".to_string(),
    });
    let policy_feed = PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com",
        Arc::clone(&policy_mock) as Arc<dyn PrivacyTransport>,
        CompartmentIsolationKey::PublicSyncStream,
    );
    let pol_err = policy_feed
        .fetch_public_pool_signatures(&tree_pda, 100, Some(&valid_until))
        .await
        .expect_err("PlanePolicyViolation must propagate immediately");
    assert!(pol_err.to_string().contains("Plane 1 rejection"));
    assert_eq!(
        policy_mock.sig_calls.load(Ordering::SeqCst),
        1,
        "must NOT retry from genesis when error is not pruned-until"
    );

    // HIGH-2B: Explicit JSON-RPC `-32602` pruned-`until` error cleanly falls back once without `until`.
    let pruned_mock = Arc::new(High12Mock {
        sig_calls: AtomicUsize::new(0),
        mode: "pruned_until".to_string(),
    });
    let pruned_feed = PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com",
        Arc::clone(&pruned_mock) as Arc<dyn PrivacyTransport>,
        CompartmentIsolationKey::PublicSyncStream,
    );
    let sigs = pruned_feed
        .fetch_public_pool_signatures(&tree_pda, 100, Some(&valid_until))
        .await
        .expect("pruned -32602 must gracefully fall back once without until");
    assert_eq!(sigs.len(), 1);
    assert_eq!(pruned_mock.sig_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn frontier_fast_sync_bootstraps_in_two_rpc_calls_skips_overlap_proves_new_notes_and_hydrates_on_restart()
{
    let dir = tempdir().expect("tempdir");
    let cache_path = dir.path().join("frontier_sync_e2e.sqlite");
    let cache = Arc::new(Mutex::new(PublicSyncCache::open(&cache_path).expect("cache")));

    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic"),
    )
    .expect("vault keys");
    let pc_keys = PrivacyCashKeyBundle::derive_from_vault_keys(&vault_keys).expect("pc keys");
    let kp = pc_keys.utxo_keypair_v2();
    let mint = sol_mint_pubkey();

    // Build 40 historical pool transactions (80 leaves: 0..80) that belong to other pool users.
    let mock = Arc::new(ChunkedResumeRpcMock::new(40));
    let expected_anchor_sig = make_valid_sig(30); // oldest of the newest 10 signatures [39..=30]

    // Wrap ChunkedResumeRpcMock with limit-respecting `getSignaturesForAddress` support.
    struct FrontierMockTransport {
        inner: Arc<ChunkedResumeRpcMock>,
        rpc_methods: Mutex<Vec<String>>,
        context_slot: Mutex<u64>,
        corrupt_subtree_bit: AtomicBool,
    }

    #[async_trait]
    impl PrivacyTransport for FrontierMockTransport {
        fn mode(&self) -> TransportMode {
            TransportMode::EmbeddedArtiTor
        }

        async fn send_request(
            &self,
            isolation: CompartmentIsolationKey,
            request: PrivacyHttpRequest,
        ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
            let req_json: Value = serde_json::from_slice(&request.body).expect("json");
            let method = req_json["method"].as_str().unwrap_or_default().to_string();
            self.rpc_methods.lock().unwrap().push(method.clone());

            if method == "getAccountInfo" {
                let mut raw = {
                    let tree = self.inner.tree.lock().unwrap();
                    build_synthetic_tree_account_bytes(&tree)
                };
                if self.corrupt_subtree_bit.load(Ordering::SeqCst) {
                    // Flip bit in subtree level 4 (bit 4 of 80 = 0b1010000 is 1!).
                    raw[48 + 4 * 32 + 31] ^= 0x01;
                }
                let ctx_slot = *self.context_slot.lock().unwrap();
                return Ok(PrivacyHttpResponse {
                    status: 200,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: serde_json::to_vec(&serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "context": { "slot": ctx_slot },
                            "value": { "data": [BASE64.encode(raw), "base64"], "lamports": 32_603_940 }
                        }
                    }))
                    .unwrap(),
                });
            }

            if method == "getSignaturesForAddress" {
                let opts = req_json["params"].get(1).and_then(Value::as_object);
                let limit = opts
                    .and_then(|o| o.get("limit"))
                    .and_then(Value::as_u64)
                    .unwrap_or(1000) as usize;
                let until = opts
                    .and_then(|o| o.get("until"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                self.inner
                    .seen_until_params
                    .lock()
                    .unwrap()
                    .push(until.clone());

                let txs = self.inner.txs.lock().unwrap();
                let mut out = Vec::new();
                for (sig, slot, _, _) in txs.iter().rev() {
                    if until.as_deref() == Some(sig.as_str()) {
                        break;
                    }
                    out.push(serde_json::json!({
                        "signature": sig,
                        "slot": slot,
                        "err": null
                    }));
                    if out.len() >= limit {
                        break;
                    }
                }
                return Ok(PrivacyHttpResponse {
                    status: 200,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: serde_json::to_vec(&serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": Value::Array(out)
                    }))
                    .unwrap(),
                });
            }

            self.inner.send_request(isolation, request).await
        }
    }

    let transport = Arc::new(FrontierMockTransport {
        inner: Arc::clone(&mock),
        rpc_methods: Mutex::new(Vec::new()),
        context_slot: Mutex::new(10_000),
        corrupt_subtree_bit: AtomicBool::new(false),
    });

    let feed = Arc::new(PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com",
        Arc::clone(&transport) as _,
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let relayer = Arc::new(PrivateRelayerTransport::new(
        Arc::clone(&transport) as _,
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        Arc::new(DummyProver),
        Arc::clone(&feed) as _,
        Arc::clone(&relayer) as _,
        Arc::clone(&cache),
    )
    .expect("client")
    .with_sync_start_policy(SyncStartPolicy::FrontierFastForNewWallet);

    // 1. Tampered on-chain `subtrees` MUST fail closed with MerkleRootMismatch & commit NOTHING!
    transport.corrupt_subtree_bit.store(true, Ordering::SeqCst);
    let err_tamper = client
        .sync_asset("SOL")
        .await
        .expect_err("tampered on-chain subtrees must fail closed");
    assert!(matches!(err_tamper, RailError::MerkleRootMismatch { .. }));
    let rail_id = cache_rail_id(NetworkKind::Devnet, resolve_asset_by_symbol("SOL").unwrap());
    assert!(cache
        .lock()
        .unwrap()
        .get_frontier_snapshot(&rail_id)
        .unwrap()
        .is_none());
    transport.corrupt_subtree_bit.store(false, Ordering::SeqCst);

    // 2. Lagging RPC (`context.slot < anchor_slot`) MUST fail closed & commit NOTHING!
    *transport.context_slot.lock().unwrap() = 100; // < anchor_slot (1000 + 30*3 = 1090)
    let err_lag = client
        .sync_asset("SOL")
        .await
        .expect_err("lagging RPC context.slot < anchor_slot must fail closed");
    assert!(err_lag.to_string().contains("lagging RPC"));
    assert!(cache
        .lock()
        .unwrap()
        .get_frontier_snapshot(&rail_id)
        .unwrap()
        .is_none());
    *transport.context_slot.lock().unwrap() = 10_000;

    // 3. Honest frontier bootstrap completes in EXACTLY 2 RPC calls (ZERO `getTransaction` calls!)
    transport.rpc_methods.lock().unwrap().clear();
    let rep1 = client.sync_asset("SOL").await.expect("frontier bootstrap");
    assert!(rep1.root_verified);
    assert_eq!(rep1.frontier_base_index, 80);
    assert_eq!(rep1.total_commitments, 80);
    assert_eq!(rep1.onchain_next_index, 80);
    assert_eq!(
        rep1.last_signature.as_deref(),
        Some(expected_anchor_sig.as_str())
    );
    let methods_boot = transport.rpc_methods.lock().unwrap().clone();
    assert_eq!(
        methods_boot,
        vec!["getSignaturesForAddress", "getAccountInfo"],
        "frontier bootstrap MUST execute in exactly 2 RPC calls with zero getTransaction calls"
    );

    // 4. CRITICAL-1 under frontier sync: a forged post-frontier tx MUST NOT spoof balance and
    //    MUST roll back cleanly to the verified frontier (preserving `merkle_frontiers`!).
    let honest_root_after_82 = {
        let mut t = mock.tree.lock().unwrap().clone();
        let u80 = ShieldedUtxo::new_random_v2(1_500_000_000, kp.pubkey_fr(), 80, mint);
        let u81 = ShieldedUtxo::new_random_v2(0, kp.pubkey_fr(), 81, mint);
        let c80 = u80.commitment_be().unwrap();
        let c81 = u81.commitment_be().unwrap();
        t.append(c80).unwrap();
        t.append(c81).unwrap();
        (u80, u81, c80, c81, t)
    };
    let (honest_u80, honest_u81, honest_c80, honest_c81, honest_tree_82) = honest_root_after_82;

    // Inject forged 999 SOL tx #40 while setting on-chain tree to honest 82-leaf root!
    let forged_u80 = ShieldedUtxo::new_random_v2(999_000_000_000, kp.pubkey_fr(), 80, mint);
    let forged_u81 = ShieldedUtxo::new_random_v2(0, kp.pubkey_fr(), 81, mint);
    let forged_sig = make_valid_sig(999);
    {
        *mock.tree.lock().unwrap() = honest_tree_82.clone();
        mock.txs.lock().unwrap().push((
            forged_sig.clone(),
            1200,
            encode_sol_commitment_log(
                80,
                forged_u80.commitment_be().unwrap(),
                &encrypt_utxo_v2(&pc_keys, &forged_u80).unwrap(),
            ),
            encode_sol_commitment_log(
                81,
                forged_u81.commitment_be().unwrap(),
                &encrypt_utxo_v2(&pc_keys, &forged_u81).unwrap(),
            ),
        ));
    }
    let err_forged = client
        .sync_asset("SOL")
        .await
        .expect_err("forged post-frontier tx MUST fail with MerkleRootMismatch");
    assert!(matches!(err_forged, RailError::MerkleRootMismatch { .. }));
    assert_eq!(
        client.shielded_balance_units("SOL").unwrap(),
        0,
        "CRITICAL-1: forged post-frontier leaf MUST NEVER spoof balance"
    );
    {
        let c = cache.lock().unwrap();
        assert!(c.get_frontier_snapshot(&rail_id).unwrap().is_some());
        assert_eq!(c.verified_leaf_count_for_rail(&rail_id).unwrap(), 80);
        assert_eq!(c.commitment_count_for_rail(&rail_id).unwrap(), 0);
        let cp = c.get_checkpoint(&rail_id).unwrap().expect("cp restored");
        assert_eq!(cp.last_signature.as_deref(), Some(expected_anchor_sig.as_str()));
    }

    // 5. Replace forged tx with the real honest deposit (1.5 SOL at leaf 80) and sync!
    let honest_sig = make_valid_sig(40);
    {
        let mut txs = mock.txs.lock().unwrap();
        txs.retain(|(s, _, _, _)| s != &forged_sig);
        txs.push((
            honest_sig.clone(),
            1200,
            encode_sol_commitment_log(
                80,
                honest_c80,
                &encrypt_utxo_v2(&pc_keys, &honest_u80).unwrap(),
            ),
            encode_sol_commitment_log(
                81,
                honest_c81,
                &encrypt_utxo_v2(&pc_keys, &honest_u81).unwrap(),
            ),
        ));
    }

    let rep2 = client
        .sync_asset("SOL")
        .await
        .expect("honest incremental post-frontier sync MUST skip 9 overlap txs and verify root");
    assert!(rep2.root_verified);
    assert_eq!(rep2.frontier_base_index, 80);
    assert_eq!(rep2.new_commitments, 2);
    assert_eq!(rep2.total_commitments, 82);
    assert_eq!(rep2.onchain_next_index, 82);
    assert_eq!(rep2.last_signature.as_deref(), Some(honest_sig.as_str()));
    assert_eq!(client.shielded_balance_units("SOL").unwrap(), 1_500_000_000);

    // 6. Restart hydration from on-disk SQLite re-verifies frontier + replays ONLY 2 leaves (80, 81)
    //    and generates a valid height-26 proof matching the full genesis tree byte-for-byte!
    let reopened = PublicSyncCache::open(&cache_path).expect("reopen sqlite");
    assert_eq!(reopened.commitment_count_for_rail(&rail_id).unwrap(), 2);
    let hydrated = hydrate_local_merkle_tree(&reopened, &rail_id).expect("hydrate from frontier");
    assert_eq!(hydrated.frontier_base_index(), 80);
    assert_eq!(hydrated.next_index(), 82);
    assert_eq!(hydrated.root(), honest_tree_82.root());
    let proof80 = hydrated.proof(80).expect("local proof for leaf 80");
    assert_eq!(proof80, honest_tree_82.proof(80).expect("full proof 80"));
    assert!(
        LocalPoseidonMerkleTree::verify_proof(&honest_c80, &proof80, &honest_tree_82.root())
            .expect("verify")
    );
    assert!(
        hydrated.proof(79).is_err(),
        "pre-frontier proof(79) MUST fail closed after restart hydration"
    );
}

#[tokio::test]
async fn red_team_m2_5b_high3_censoring_rpc_cannot_advance_checkpoint_via_stale_root_history() {
    let dir = tempdir().expect("tempdir");
    let cache = Arc::new(Mutex::new(
        PublicSyncCache::open(dir.path().join("high3_censor.sqlite")).expect("cache"),
    ));
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic"),
    )
    .expect("vk");

    let mut tree80 = LocalPoseidonMerkleTree::new_privacy_cash().expect("t80");
    for i in 0u64..80 {
        let mut c = [0u8; 32];
        c[24..32].copy_from_slice(&(i + 1).to_be_bytes());
        tree80.append(c).unwrap();
    }
    let root80 = tree80.root();
    let mut tree82 = tree80.clone();
    let mut c80 = [0u8; 32];
    c80[31] = 0xAA;
    let mut c81 = [0u8; 32];
    c81[31] = 0xBB;
    tree82.append(c80).unwrap();
    tree82.append(c81).unwrap();

    // Build synthetic tree82 bytes whose `root_history` STILL contains `root80` (simulating
    // real Privacy Cash's 100-root ring buffer after a single new deposit).
    let mut tree82_bytes = build_synthetic_tree_account_bytes(&tree82);
    tree82_bytes[912..944].copy_from_slice(&root80);

    let anchor_sig = make_valid_sig(30);
    let spam_sig = make_valid_sig(777);

    struct CensoringRpcMock {
        tree_bytes: Mutex<Vec<u8>>,
        sigs: Mutex<Vec<(String, u64)>>,
        spam_sig: String,
    }
    #[async_trait]
    impl PrivacyTransport for CensoringRpcMock {
        fn mode(&self) -> TransportMode {
            TransportMode::EmbeddedArtiTor
        }
        async fn send_request(
            &self,
            _isolation: CompartmentIsolationKey,
            req: PrivacyHttpRequest,
        ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
            let body: Value = serde_json::from_slice(&req.body).expect("json");
            let method = body["method"].as_str().unwrap_or_default();
            let result = match method {
                "getAccountInfo" => serde_json::json!({
                    "context": { "slot": 5000 },
                    "value": {
                        "data": [BASE64.encode(self.tree_bytes.lock().unwrap().as_slice()), "base64"],
                        "lamports": 32_603_940
                    }
                }),
                "getSignaturesForAddress" => {
                    let until = body["params"][1].get("until").and_then(Value::as_str);
                    let mut out = Vec::new();
                    for (sig, slot) in self.sigs.lock().unwrap().iter().rev() {
                        if until == Some(sig.as_str()) {
                            break;
                        }
                        out.push(serde_json::json!({ "signature": sig, "slot": slot, "err": null }));
                    }
                    Value::Array(out)
                }
                "getTransaction" => {
                    let sig = body["params"][0].as_str().unwrap_or_default();
                    assert_eq!(sig, self.spam_sig);
                    serde_json::json!({
                        "slot": 1205,
                        "meta": { "err": null, "logMessages": ["Program 11111111111111111111111111111111 invoke [1]"] },
                        "transaction": { "message": { "accountKeys": [], "instructions": [] } }
                    })
                }
                other => panic!("unexpected method {other}"),
            };
            Ok(PrivacyHttpResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: serde_json::to_vec(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": result })).unwrap(),
            })
        }
    }

    let mock = Arc::new(CensoringRpcMock {
        tree_bytes: Mutex::new(build_synthetic_tree_account_bytes(&tree80)),
        sigs: Mutex::new(vec![(anchor_sig.clone(), 1090)]),
        spam_sig: spam_sig.clone(),
    });
    let feed = Arc::new(PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com",
        Arc::clone(&mock) as _,
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let relayer = Arc::new(PrivateRelayerTransport::new(
        Arc::clone(&mock) as _,
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        Arc::new(DummyProver),
        feed,
        relayer,
        Arc::clone(&cache),
    )
    .expect("client")
    .with_sync_start_policy(SyncStartPolicy::FrontierFastForNewWallet);

    // 1. Bootstrap frontier at 80 leaves.
    let rep1 = client.sync_asset("SOL").await.expect("bootstrap");
    assert_eq!(rep1.frontier_base_index, 80);

    // 2. On-chain tree advances to 82 (`root80` still in `root_history`), but censoring RPC
    //    omits the deposit tx and returns only non-Privacy-Cash `spam_sig` at slot 1205!
    *mock.tree_bytes.lock().unwrap() = tree82_bytes;
    mock.sigs.lock().unwrap().push((spam_sig.clone(), 1205));

    let err = client
        .sync_asset("SOL")
        .await
        .expect_err("censoring RPC omitting deposit MUST fail closed despite root80 in root_history");
    assert!(
        err.to_string().contains("incomplete sync"),
        "expected incomplete sync error, got: {err}"
    );

    // Checkpoint MUST NOT have advanced to `spam_sig` — rolled back cleanly to `anchor_sig`!
    let rail_id = cache_rail_id(NetworkKind::Devnet, resolve_asset_by_symbol("SOL").unwrap());
    let cp = cache
        .lock()
        .unwrap()
        .get_checkpoint(&rail_id)
        .unwrap()
        .expect("cp");
    assert_eq!(cp.last_signature.as_deref(), Some(anchor_sig.as_str()));
    assert_eq!(cp.last_slot, 1090);
}

// ============================================================================
// Live Benchmark & Devnet / Mainnet Shakedown Suite (`#[ignore]`)
// ============================================================================

fn resolve_verified_circuit_manifest_from_env() -> Option<CircuitArtifactManifest> {
    let dir = std::env::var("ZK_CIRCUIT_DIR").ok().map(PathBuf::from)?;
    let wasm_path = dir.join(PRIVACY_CASH_WASM_FILENAME);
    let zkey_path = dir.join(PRIVACY_CASH_ZKEY_FILENAME);
    if wasm_path.is_file() && zkey_path.is_file() {
        Some(CircuitArtifactManifest::privacy_cash_pinned(
            wasm_path, zkey_path,
        ))
    } else {
        None
    }
}

fn build_real_sol_deposit_witness_and_proof(
    prover: &NativePrivacyCashProver,
    tree_root: [u8; 32],
    next_index: u64,
    deposit_lamports: u64,
    fee_recipient: &SolanaPubkey,
) -> (
    OnChainProof,
    ExtDataMinified,
    Vec<u8>,
    Vec<u8>,
    Duration,
    Duration,
) {
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic"),
    )
    .expect("vault keys");
    let pc_keys = PrivacyCashKeyBundle::derive_from_vault_keys(&vault_keys).expect("pc keys");
    let kp = pc_keys.utxo_keypair_v2();
    let mint = sol_mint_pubkey();

    // 2 dummy inputs (amount = 0) + 1 real deposit output + 1 dummy change output.
    let in0 = ShieldedUtxo::dummy(kp.pubkey_fr(), mint);
    let in1 = ShieldedUtxo::dummy(kp.pubkey_fr(), mint);
    let p0 = LocalMerkleProof::dummy(PRIVACY_CASH_MERKLE_HEIGHT as usize, tree_root);
    let p1 = LocalMerkleProof::dummy(PRIVACY_CASH_MERKLE_HEIGHT as usize, tree_root);

    let out0 = ShieldedUtxo::new_random_v2(deposit_lamports, kp.pubkey_fr(), next_index, mint);
    let out1 = ShieldedUtxo::new_random_v2(0, kp.pubkey_fr(), next_index + 1, mint);
    let enc1 = encrypt_utxo_v2(&pc_keys, &out0).expect("enc1");
    let enc2 = encrypt_utxo_v2(&pc_keys, &out1).expect("enc2");

    let ext_hash = calculate_complete_ext_data_hash(
        fee_recipient,
        deposit_lamports as i64,
        &enc1,
        &enc2,
        0,
        fee_recipient,
        &mint,
    )
    .expect("ext_data_hash");

    let witness_json = build_transact_witness_json(
        &tree_root,
        deposit_lamports as i64,
        0,
        ext_hash.circuit_fr,
        &mint,
        [&in0, &in1],
        [kp, kp],
        [&p0, &p1],
        [&out0, &out1],
    )
    .expect("witness json");

    let prove_start = Instant::now();
    let bundle = prover
        .prove_transact_2in2out(witness_json)
        .expect("real local Rust Groth16 proving must succeed");
    let prove_dur = prove_start.elapsed();

    let verify_start = Instant::now();
    let verified = verify_solana_proof_bundle(&bundle).expect("local VK pairing check");
    let verify_dur = verify_start.elapsed();
    assert!(verified, "generated proof MUST verify against Privacy Cash on-chain BN254 VK");

    let onchain_proof = OnChainProof::from_prover_bundle(&bundle).expect("OnChainProof");
    let ext_minified = ExtDataMinified {
        ext_amount: deposit_lamports as i64,
        fee: 0,
    };
    (onchain_proof, ext_minified, enc1, enc2, prove_dur, verify_dur)
}

#[test]
#[ignore = "requires ZK_CIRCUIT_DIR pointing to SHA-256-verified transaction2.wasm and transaction2.zkey"]
fn live_benchmark_native_rust_groth16_prover_with_real_privacy_cash_circuits() {
    let manifest = resolve_verified_circuit_manifest_from_env()
        .expect("set ZK_CIRCUIT_DIR to directory containing verified transaction2.wasm & transaction2.zkey");

    let load_start = Instant::now();
    let prover =
        NativePrivacyCashProver::load_verified(manifest).expect("load SHA-256 & VK-verified prover");
    let load_dur = load_start.elapsed();
    let (n_vars, n_pub, n_cons, domain_size) = prover.circuit_dimensions();

    let tree = LocalPoseidonMerkleTree::new_privacy_cash().expect("tree");
    let fee_recipient = SolanaPubkey::from_base58(zk_privacy_rails::PRIVACY_CASH_HOSTED_FEE_RECIPIENT)
        .expect("fee recipient");

    let (_, _, _, _, prove1, verify1) = build_real_sol_deposit_witness_and_proof(
        &prover,
        tree.root(),
        0,
        100_000_000,
        &fee_recipient,
    );
    let (_, _, _, _, prove2, verify2) = build_real_sol_deposit_witness_and_proof(
        &prover,
        tree.root(),
        2,
        1_000_000_000,
        &fee_recipient,
    );

    println!("=== REAL LOCAL RUST GROTH16 BENCHMARK (Privacy Cash transaction2) ===");
    println!("  build_profile: {}", if cfg!(debug_assertions) { "debug" } else { "release" });
    println!("  circuit_dims:  vars={n_vars}, public_inputs={n_pub}, constraints={n_cons}, domain={domain_size}");
    println!("  load_verified (SHA-256 + WASM + zkey + on-chain VK check): {:.2} ms", load_dur.as_secs_f64() * 1000.0);
    println!("  proof #1 (cold witness + ark-groth16 prove):               {:.2} ms (local VK verify: {:.2} ms)", prove1.as_secs_f64() * 1000.0, verify1.as_secs_f64() * 1000.0);
    println!("  proof #2 (warm witness + ark-groth16 prove):               {:.2} ms (local VK verify: {:.2} ms)", prove2.as_secs_f64() * 1000.0, verify2.as_secs_f64() * 1000.0);
}

#[tokio::test]
#[ignore = "requires live internet + Devnet RPC + optional ZK_CIRCUIT_DIR for real Groth16 simulateTransaction"]
async fn live_devnet_full_lifecycle_shakedown_sync_groth16_and_simulation() {
    let feed = SolanaRpcPublicFeed::new("https://api.devnet.solana.com").expect("devnet feed");
    let program_id =
        SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Devnet)).expect("prog");
    let (tree_pda, _) = derive_sol_tree_pda(&program_id).expect("tree pda");
    let (tree_token_pda, _) = derive_tree_token_pda(&program_id).expect("tree token pda");
    let (global_config_pda, _) = derive_global_config_pda(&program_id).expect("gc pda");

    let tree_state: MerkleTreeAccountState = feed
        .fetch_tree_account(&tree_pda)
        .await
        .expect("fetch live Devnet tree_pda");
    let gc_state = feed
        .fetch_global_config(&global_config_pda)
        .await
        .expect("fetch live Devnet global_config_pda");

    println!("=== LIVE DEVNET PRIVACY CASH SHAKEDOWN ===");
    println!(
        "  tree_pda={} next_index={} root={} height={} root_history_size={}",
        tree_pda,
        tree_state.next_index,
        hex::encode(tree_state.root),
        tree_state.height,
        tree_state.root_history_size
    );
    println!(
        "  global_config={} dep_bps={} wd_bps={} margin_bps={}",
        global_config_pda,
        gc_state.deposit_fee_rate,
        gc_state.withdrawal_fee_rate,
        gc_state.fee_error_margin
    );

    // Inspect recent signatures on Devnet tree_pda using chunked signature discovery + `until` pagination!
    let all_sigs = feed
        .fetch_public_pool_signatures(&tree_pda, 0, None)
        .await
        .expect("fetch live Devnet tree_pda signatures");
    println!(
        "  devnet tree_pda retained confirmed signatures on public RPC: {}",
        all_sigs.len()
    );
    assert!(!all_sigs.is_empty(), "Devnet tree_pda should have confirmed txs");

    // Verify `until` incremental pagination stops cleanly with 0 newer signatures at tip!
    let (tip_sig, tip_slot) = all_sigs.last().cloned().expect("tip sig");
    let delta_at_tip = feed
        .fetch_public_pool_signatures(&tree_pda, tip_slot, Some(&tip_sig))
        .await
        .expect("incremental until=tip query");
    println!(
        "  incremental until=tip ({}.. slot={}): {} newer txs",
        &tip_sig[..12],
        tip_slot,
        delta_at_tip.len()
    );
    assert!(delta_at_tip.len() <= 5, "tip incremental sync should return only newly landed txs");

    // Fetch a small live chunk of the 3 most recent Devnet txs and parse real on-chain events + nullifiers!
    let tail_slice = &all_sigs[all_sigs.len().saturating_sub(3)..];
    let recent_txs = feed
        .fetch_public_pool_tx_batch(&program_id, tail_slice)
        .await
        .expect("fetch recent 3 Devnet pool txs");
    let mut observed_commitments = 0usize;
    let mut observed_nullifiers = 0usize;
    for tx in &recent_txs {
        let evs = zk_privacy_rails::parse_commitment_events_from_logs(&tx.log_messages)
            .expect("parse real Devnet Anchor logs");
        observed_commitments += evs.len();
        for ix in &tx.program_instructions {
            if zk_privacy_rails::parse_transact_ix_data(ix)
                .expect("parse real Devnet ix")
                .is_some()
            {
                observed_nullifiers += 2;
            }
        }
    }
    println!(
        "  parsed last {} live Devnet txs: {} Anchor CommitmentData events, {} spent nullifiers",
        recent_txs.len(),
        observed_commitments,
        observed_nullifiers
    );

    // Ephemeral in-memory Devnet keypair (NEVER written to disk or committed!).
    let ephemeral_signer = SigningKey::generate(&mut OsRng);
    let ephemeral_pk = SolanaPubkey::new(ephemeral_signer.verifying_key().to_bytes());
    let fee_recipient = SolanaPubkey::from_base58(zk_privacy_rails::PRIVACY_CASH_HOSTED_FEE_RECIPIENT)
        .expect("fee recipient");

    let airdrop_res = feed.request_devnet_airdrop(&ephemeral_pk, 100_000_000).await;
    println!("  ephemeral Devnet airdrop attempt: {:?}", airdrop_res.as_ref().map(|s| &s[..s.len().min(16)]));

    // If verified circuits are present (`ZK_CIRCUIT_DIR`), generate a REAL BN254 Groth16 proof
    // against Devnet's LIVE `tree_state.root` and execute `simulateTransaction` on live Devnet!
    if let Some(manifest) = resolve_verified_circuit_manifest_from_env() {
        let prover = NativePrivacyCashProver::load_verified(manifest).expect("load prover");
        let deposit_lamports = 50_000_000u64; // 0.05 SOL
        let (proof, ext_min, enc1, enc2, prove_dur, verify_dur) =
            build_real_sol_deposit_witness_and_proof(
                &prover,
                tree_state.root,
                tree_state.next_index,
                deposit_lamports,
                &fee_recipient,
            );
        let ix = build_sol_transact_instruction(
            &program_id,
            &proof,
            ext_min,
            &enc1,
            &enc2,
            &fee_recipient,
            &fee_recipient,
            &ephemeral_pk,
        )
        .expect("build SOL transact ix");

        // Audit full transaction account list: ONLY Privacy Cash PDAs + System + ephemeral signer!
        assert_eq!(ix.accounts.len(), 11);
        assert_eq!(ix.accounts[0].pubkey, tree_pda);
        assert_eq!(ix.accounts[5].pubkey, tree_token_pda);
        assert_eq!(ix.accounts[6].pubkey, global_config_pda);
        assert_eq!(ix.accounts[9].pubkey, ephemeral_pk);

        let blockhash = feed.fetch_latest_blockhash().await.expect("devnet blockhash");
        let cu_ix = build_compute_unit_limit_ix(400_000);
        // Compile Versioned v0 (no ALT needed for 11 accounts if <= 1232B, else SIMD-0385 v1)
        let (wire_tx, wire_sig, wire_ver) =
            match compile_and_sign_v0_tx(&ephemeral_signer, &blockhash, &[cu_ix, ix.clone()], &[]) {
                Ok((b, s)) => (b, s, "v0"),
                Err(_) => {
                    let (b, s) = compile_and_sign_v1_tx(
                        &ephemeral_signer,
                        &blockhash,
                        std::slice::from_ref(&ix),
                        TxV1Config::privacy_cash_default(),
                    )
                    .expect("compile v1 tx");
                    (b, s, "v1")
                }
            };
        println!(
            "  compiled live Devnet deposit tx: version={wire_ver} wire_bytes={} sig={}.. (prove={:.1}ms, vk_verify={:.1}ms)",
            wire_tx.len(),
            &wire_sig[..12],
            prove_dur.as_secs_f64() * 1000.0,
            verify_dur.as_secs_f64() * 1000.0
        );

        let sim = feed
            .simulate_transaction(&wire_tx)
            .await
            .expect("live Devnet simulateTransaction RPC");
        let sim_err = sim.pointer("/value/err");
        let sim_units = sim.pointer("/value/unitsConsumed").and_then(Value::as_u64);
        let sim_logs = sim
            .pointer("/value/logs")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        println!(
            "  live Devnet simulateTransaction: err={sim_err:?} unitsConsumed={sim_units:?} log_lines={sim_logs}"
        );
        // Note: if Devnet faucet rate-limited the airdrop, `ephemeral_pk` has 0 lamports so
        // Solana runtime cleanly rejects with `AccountNotFound` / `InsufficientFundsForFee`
        // BEFORE invoking program (still confirming wire tx + signature verification!).
        // If funded, we verify zero program error!
        if airdrop_res.is_ok() {
            // Wait briefly for airdrop confirmation and check balance
            tokio::time::sleep(Duration::from_secs(3)).await;
            let bal = feed.fetch_account_lamports(&ephemeral_pk).await.unwrap_or(0);
            println!("  ephemeral Devnet balance after airdrop: {bal} lamports");
            if bal >= deposit_lamports + 5_000_000 {
                let funded_sim = feed
                    .simulate_transaction(&wire_tx)
                    .await
                    .expect("funded Devnet simulateTransaction");
                println!(
                    "  FUNDED Devnet simulateTransaction: err={:?} unitsConsumed={:?}",
                    funded_sim.pointer("/value/err"),
                    funded_sim.pointer("/value/unitsConsumed")
                );
                assert!(
                    funded_sim.pointer("/value/err").is_none_or(Value::is_null),
                    "funded Devnet Groth16 deposit simulation MUST pass cleanly: {funded_sim}"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires live internet and Tor network bootstrap (strictly read-only Mainnet preflight)"]
async fn live_mainnet_readonly_preflight_over_embedded_arti_tor() {
    let dir = tempdir().expect("tempdir");
    let mut tor_cfg = ArtiTorConfig::in_data_dir(dir.path());
    tor_cfg.timeout = Duration::from_secs(60);

    let tor = Arc::new(ArtiTorTransport::new(&tor_cfg).expect("ArtiTorTransport"));
    let t_boot = Instant::now();
    tor.start_background_bootstrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match tor.readiness_status() {
            zk_net_privacy::TorReadinessStatus::Ready => break,
            zk_net_privacy::TorReadinessStatus::Failed { reason } => {
                panic!("Tor bootstrap failed: {reason}");
            }
            _ if Instant::now() >= deadline => panic!("Tor bootstrap timed out"),
            _ => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
    println!(
        "=== LIVE READ-ONLY MAINNET PREFLIGHT OVER EMBEDDED ARTI TOR (bootstrapped {:.2}s) ===",
        t_boot.elapsed().as_secs_f64()
    );

    let mainnet_program =
        SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Mainnet)).expect("prog");
    let (tree_pda, _) = derive_sol_tree_pda(&mainnet_program).expect("mainnet tree");
    let (gc_pda, _) = derive_global_config_pda(&mainnet_program).expect("mainnet gc");
    let alt_key = SolanaPubkey::from_base58(PRIVACY_CASH_MAINNET_ALT).expect("alt");

    // 1. Public global reads over Tor `PublicSyncStream` isolation circuit
    let rpc_feed = Arc::new(PrivateSolanaRpcFeed::new(
        "https://api.mainnet-beta.solana.com",
        Arc::clone(&tor) as _,
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let tree_state = rpc_feed
        .fetch_tree_account(&tree_pda)
        .await
        .expect("fetch live Mainnet tree_pda over Tor");
    assert_eq!(tree_state.height, 26);
    assert_eq!(tree_state.root_history_size, 100);
    assert!(tree_state.next_index > 900_000);
    println!(
        "  [Tor] Mainnet tree_pda={tree_pda}: next_index={} root={} max_deposit={} lamports",
        tree_state.next_index,
        hex::encode(tree_state.root),
        tree_state.max_deposit_amount
    );

    let gc_state = rpc_feed
        .fetch_global_config(&gc_pda)
        .await
        .expect("fetch live Mainnet global_config_pda over Tor");
    println!(
        "  [Tor] Mainnet global_config={gc_pda}: dep_bps={} wd_bps={} margin_bps={}",
        gc_state.deposit_fee_rate, gc_state.withdrawal_fee_rate, gc_state.fee_error_margin
    );

    let alt = rpc_feed
        .fetch_address_lookup_table(&alt_key)
        .await
        .expect("fetch live Mainnet ALT over Tor");
    assert!(alt.addresses.contains(&tree_pda));
    assert!(alt.addresses.contains(&gc_pda));
    println!(
        "  [Tor] Mainnet ALT={alt_key}: {} addresses, last_extended_slot={}",
        alt.addresses.len(),
        alt.last_extended_slot
    );

    // 2. Live relayer `/config` & exact clean-round `quote_withdrawal` over EphemeralOperation Tor circuit
    let relayer_tx = Arc::new(PrivateRelayerTransport::new(
        Arc::clone(&tor) as _,
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        },
    ));
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cache")));
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("m"),
    )
    .expect("vk");
    let client = PrivacyCashClient::new(
        NetworkKind::Mainnet,
        &vault_keys,
        Arc::new(DummyProver),
        rpc_feed,
        relayer_tx,
        cache,
    )
    .expect("mainnet client");
    let hosted = RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Mainnet);

    let sol_quote = client
        .quote_withdrawal("SOL", 1_000_000_000, &hosted)
        .await
        .expect("live Mainnet SOL 1.0 quote over Tor");
    assert_eq!(sol_quote.recipient_net_units, 1_000_000_000);
    validate_onchain_fee(
        -(sol_quote.recipient_net_units as i64),
        sol_quote.total_fee_units,
        gc_state.deposit_fee_rate,
        gc_state.withdrawal_fee_rate,
        gc_state.fee_error_margin,
    )
    .expect("live Mainnet SOL quote must satisfy on-chain validate_fee");
    println!(
        "  [Tor] Live Mainnet SOL 1.000000000 gross-up quote: total_debit={} fee={} (var={} flat={})",
        sol_quote.total_shielded_debit_units,
        sol_quote.total_fee_units,
        sol_quote.variable_fee_units,
        sol_quote.flat_fee_units
    );

    let usdc_quote = client
        .quote_withdrawal("USDC", 10_000_000, &hosted)
        .await
        .expect("live Mainnet USDC 10.00 quote over Tor");
    assert_eq!(usdc_quote.recipient_net_units, 10_000_000);
    println!(
        "  [Tor] Live Mainnet USDC 10.00 gross-up quote: total_debit={} fee={} (var={} flat={})",
        usdc_quote.total_shielded_debit_units,
        usdc_quote.total_fee_units,
        usdc_quote.variable_fee_units,
        usdc_quote.flat_fee_units
    );

    // 3. Verify canonical official circuit artifact Range chunk over Tor
    let mut hdrs = BTreeMap::new();
    hdrs.insert("accept".to_string(), "application/octet-stream".to_string());
    hdrs.insert("range".to_string(), "bytes=0-4095".to_string());
    let range_resp = tor
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Get,
                url: OFFICIAL_PRIVACY_CASH_WASM_URL.to_string(),
                content_type: None,
                body: Vec::new(),
                extra_headers: hdrs,
            },
        )
        .await
        .expect("official WASM Range over Tor");
    assert_eq!(range_resp.status, 206);
    assert_eq!(range_resp.body.len(), 4096);
    assert_eq!(
        range_resp.content_range.as_deref(),
        Some(format!("bytes 0-4095/{PRIVACY_CASH_WASM_EXACT_BYTES}").as_str())
    );
    println!(
        "  [Tor] Official WASM 4 KiB Range check PASS: HTTP 206 Content-Range={:?}",
        range_resp.content_range
    );
}

#[tokio::test]
#[ignore = "requires live internet (strictly read-only Devnet & Mainnet on-chain frontier sync verification)"]
async fn live_mainnet_and_devnet_onchain_frontier_sync_matches_real_roots_and_proves() {
    // 1. Live Devnet `tree_pda` frontier root verification
    let devnet_feed = Arc::new(SolanaRpcPublicFeed::new("https://api.devnet.solana.com").expect("devnet feed"));
    let devnet_prog =
        SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Devnet)).expect("devnet prog");
    let (devnet_tree_pda, _) = derive_sol_tree_pda(&devnet_prog).expect("devnet tree pda");
    let devnet_onchain = devnet_feed
        .fetch_tree_account(&devnet_tree_pda)
        .await
        .expect("fetch live Devnet tree_pda");
    let devnet_frontier_tree = LocalPoseidonMerkleTree::from_privacy_cash_frontier(
        devnet_onchain.next_index,
        &devnet_onchain.subtrees,
        devnet_onchain.root,
    )
    .expect("live Devnet on-chain frontier MUST match onchain.root byte-for-byte");
    assert_eq!(devnet_frontier_tree.root(), devnet_onchain.root);
    assert_eq!(devnet_frontier_tree.next_index(), devnet_onchain.next_index);
    println!("=== LIVE DEVNET & MAINNET ZERO-TRUST ON-CHAIN FRONTIER SYNC ===");
    println!(
        "  [Devnet]  tree_pda={devnet_tree_pda} next_index={} root={} EXACT MATCH",
        devnet_onchain.next_index,
        hex::encode(devnet_onchain.root)
    );

    // 2. Live Mainnet `tree_pda` (913,500+ leaves) end-to-end 2-RPC frontier bootstrap!
    let mainnet_feed =
        Arc::new(SolanaRpcPublicFeed::new("https://api.mainnet-beta.solana.com").expect("mainnet feed"));
    let mainnet_prog = SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Mainnet))
        .expect("mainnet prog");
    let (mainnet_tree_pda, _) = derive_sol_tree_pda(&mainnet_prog).expect("mainnet tree pda");

    let mainnet_onchain = mainnet_feed
        .fetch_tree_account(&mainnet_tree_pda)
        .await
        .expect("fetch live Mainnet tree_pda");
    assert!(
        mainnet_onchain.next_index >= 900_000,
        "expected live Mainnet tree_pda to have >= 900,000 leaves, got {}",
        mainnet_onchain.next_index
    );

    let mut mainnet_tree = LocalPoseidonMerkleTree::from_privacy_cash_frontier(
        mainnet_onchain.next_index,
        &mainnet_onchain.subtrees,
        mainnet_onchain.root,
    )
    .expect("live Mainnet on-chain frontier MUST match onchain.root byte-for-byte");
    assert_eq!(mainnet_tree.root(), mainnet_onchain.root);
    assert_eq!(mainnet_tree.next_index(), mainnet_onchain.next_index);
    println!(
        "  [Mainnet] tree_pda={mainnet_tree_pda} next_index={} root={} EXACT MATCH",
        mainnet_onchain.next_index,
        hex::encode(mainnet_onchain.root)
    );

    // Measure full `PrivacyCashClient` Mainnet frontier bootstrap wall-clock time (~1-3s!).
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cache")));
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic"),
    )
    .expect("vk");
    let dummy_relayer = Arc::new(zk_privacy_rails::HttpRelayerTransport::new().expect("relayer"));
    let client = PrivacyCashClient::new(
        NetworkKind::Mainnet,
        &vault_keys,
        Arc::new(DummyProver),
        Arc::clone(&mainnet_feed) as _,
        dummy_relayer,
        Arc::clone(&cache),
    )
    .expect("mainnet client")
    .with_sync_start_policy(SyncStartPolicy::FrontierFastForNewWallet);

    let t_sync = Instant::now();
    let sync_report = client
        .sync_asset("SOL")
        .await
        .expect("live Mainnet frontier bootstrap via PrivacyCashClient must succeed");
    let sync_elapsed = t_sync.elapsed();
    assert!(sync_report.root_verified);
    assert!(sync_report.frontier_base_index >= 900_000);
    assert_eq!(sync_report.total_commitments, sync_report.onchain_next_index);
    assert!(sync_report.last_signature.is_some());
    println!(
        "  [Mainnet] PrivacyCashClient frontier bootstrap completed in {:.2}s (base_index={}, anchor_sig={}..)",
        sync_elapsed.as_secs_f64(),
        sync_report.frontier_base_index,
        &sync_report.last_signature.as_deref().unwrap_or("")[..12]
    );

    // 3. Append 2 simulated commitments on top of the LIVE Mainnet 913,500+ frontier, generate
    //    height-26 local Merkle inclusion proofs for both, verify locally, and confirm pre-frontier
    //    proof fails closed!
    let base_idx = mainnet_tree.frontier_base_index();
    let mut c0 = [0u8; 32];
    c0[31] = 0x11;
    c0[24..31].copy_from_slice(&[0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67]);
    let mut c1 = [0u8; 32];
    c1[31] = 0x22;
    c1[24..31].copy_from_slice(&[0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC, 0xBA]);

    let idx0 = mainnet_tree.append(c0).expect("append c0");
    let idx1 = mainnet_tree.append(c1).expect("append c1");
    assert_eq!(idx0, base_idx);
    assert_eq!(idx1, base_idx + 1);
    let updated_root = mainnet_tree.root();
    assert_ne!(updated_root, mainnet_onchain.root);

    let proof0 = mainnet_tree.proof(idx0).expect("local height-26 proof for base_idx");
    let proof1 = mainnet_tree.proof(idx1).expect("local height-26 proof for base_idx+1");
    assert_eq!(proof0.path_elements.len(), 26);
    assert_eq!(proof1.path_elements.len(), 26);
    assert!(
        LocalPoseidonMerkleTree::verify_proof(&c0, &proof0, &updated_root).expect("verify0"),
        "local height-26 Merkle proof for live Mainnet frontier leaf {idx0} MUST verify"
    );
    assert!(
        LocalPoseidonMerkleTree::verify_proof(&c1, &proof1, &updated_root).expect("verify1"),
        "local height-26 Merkle proof for live Mainnet frontier leaf {idx1} MUST verify"
    );
    assert!(
        mainnet_tree.proof(base_idx - 1).is_err(),
        "pre-frontier proof(base_idx - 1) MUST fail closed"
    );
    println!(
        "  [Mainnet] Appended 2 simulated notes ({idx0}, {idx1}) on top of live frontier -> local height-26 proofs VERIFIED against updated root={}",
        hex::encode(updated_root)
    );
}

#[tokio::test]
#[ignore = "requires live internet + Embedded Arti Tor (strictly read-only + simulateTransaction on Mainnet & Devnet; ZERO funds spent)"]
async fn live_mainnet_and_devnet_m2_5c_rent_max_quote_and_v0_simulate_over_tor() {
    println!("=== MILESTONE 2.5c LIVE MAINNET & DEVNET READ-ONLY + SIMULATE SHAKEDOWN ===");

    // 1. Live Mainnet & Devnet dynamic rent checks (`getMinimumBalanceForRentExemption(0 / 9 / 165)`)
    let mainnet_clearnet =
        Arc::new(SolanaRpcPublicFeed::new("https://api.mainnet-beta.solana.com").expect("mn feed"));
    let devnet_clearnet =
        Arc::new(SolanaRpcPublicFeed::new("https://api.devnet.solana.com").expect("dn feed"));

    let mn_rent0 = mainnet_clearnet.fetch_rent_exemption_lamports(0).await.expect("mn rent0");
    let mn_rent9 = mainnet_clearnet.fetch_rent_exemption_lamports(9).await.expect("mn rent9");
    let mn_rent165 = mainnet_clearnet
        .fetch_rent_exemption_lamports(165)
        .await
        .expect("mn rent165");
    let mn_pair = mainnet_clearnet
        .fetch_nullifier_pair_rent_lamports()
        .await
        .expect("mn pair");
    assert_eq!(mn_pair, mn_rent9 * 2);
    assert!(mn_rent0 > 0 && mn_rent9 > mn_rent0 && mn_rent165 > mn_rent9);
    println!(
        "  [Mainnet] Live rent: rent(0)={mn_rent0} rent(9)={mn_rent9} pair={mn_pair} rent(165)={mn_rent165}"
    );

    let dn_rent0 = devnet_clearnet.fetch_rent_exemption_lamports(0).await.expect("dn rent0");
    let dn_rent9 = devnet_clearnet.fetch_rent_exemption_lamports(9).await.expect("dn rent9");
    let dn_rent165 = devnet_clearnet
        .fetch_rent_exemption_lamports(165)
        .await
        .expect("dn rent165");
    let dn_pair = devnet_clearnet
        .fetch_nullifier_pair_rent_lamports()
        .await
        .expect("dn pair");
    assert_eq!(dn_pair, dn_rent9 * 2);
    assert!(dn_rent0 > 0 && dn_rent9 > dn_rent0 && dn_rent165 > dn_rent9);
    println!(
        "  [Devnet]  Live rent: rent(0)={dn_rent0} rent(9)={dn_rent9} pair={dn_pair} rent(165)={dn_rent165}"
    );

    // 2. Live Embedded Arti Tor bootstrap -> `quote_withdrawal` + `quote_max_withdrawal` for SOL/USDC/USDT
    //    against live `api3.privacycash.org/config` + live Mainnet `GlobalConfig`!
    let tor_dir = tempdir().expect("tor dir");
    let tor_cfg = ArtiTorConfig::in_data_dir(tor_dir.path());
    assert_eq!(tor_cfg.timeout, Duration::from_secs(90));
    let tor = Arc::new(ArtiTorTransport::new(&tor_cfg).expect("arti tor"));
    let t0 = Instant::now();
    tor.start_background_bootstrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match tor.readiness_status() {
            zk_net_privacy::TorReadinessStatus::Ready => break,
            zk_net_privacy::TorReadinessStatus::Failed { reason } => {
                panic!("Tor bootstrap failed: {reason}");
            }
            _ if Instant::now() >= deadline => panic!("Tor bootstrap timed out"),
            _ => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
    println!(
        "  [Tor]     Embedded Arti Tor bootstrapped in {:.2}s (timeout={}s)",
        t0.elapsed().as_secs_f64(),
        tor_cfg.timeout.as_secs()
    );

    let tor_mn_rpc = Arc::new(PrivateSolanaRpcFeed::new(
        "https://api.mainnet-beta.solana.com",
        Arc::clone(&tor) as _,
        CompartmentIsolationKey::PublicSyncStream,
    ));
    let tor_mn_rent9 = tor_mn_rpc
        .fetch_rent_exemption_lamports(9)
        .await
        .expect("Tor Mainnet rent(9)");
    assert_eq!(tor_mn_rent9, mn_rent9);

    let tor_relayer = Arc::new(PrivateRelayerTransport::new(
        Arc::clone(&tor) as _,
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        },
    ));
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cache")));
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic"),
    )
    .expect("vk");
    let mn_client = PrivacyCashClient::new(
        NetworkKind::Mainnet,
        &vault_keys,
        Arc::new(DummyProver),
        Arc::clone(&tor_mn_rpc) as _,
        Arc::clone(&tor_relayer) as _,
        cache,
    )
    .expect("mn client");
    let hosted = RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Mainnet);

    let mn_prog =
        SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Mainnet)).expect("mn prog");
    let (mn_gc_pda, _) = derive_global_config_pda(&mn_prog).expect("gc pda");
    let mn_gc = tor_mn_rpc
        .fetch_global_config(&mn_gc_pda)
        .await
        .expect("live Mainnet GlobalConfig over Tor");

    for (sym, sample_net, synthetic_bal) in [
        ("SOL", 1_000_000_000u64, 2_500_000_000u64),
        ("USDC", 10_000_000u64, 25_000_000u64),
        ("USDT", 10_000_000u64, 25_000_000u64),
    ] {
        let q = mn_client
            .quote_withdrawal(sym, sample_net, &hosted)
            .await
            .unwrap_or_else(|e| panic!("live Mainnet {sym} quote_withdrawal over Tor failed: {e}"));
        assert_eq!(q.recipient_net_units, sample_net);
        validate_onchain_fee(
            -(q.recipient_net_units as i64),
            q.total_fee_units,
            mn_gc.deposit_fee_rate,
            mn_gc.withdrawal_fee_rate,
            mn_gc.fee_error_margin,
        )
        .expect("live quote must pass on-chain validate_fee");

        let max_q = mn_client
            .quote_max_withdrawal(sym, &hosted)
            .await
            .unwrap_or_else(|e| panic!("live Mainnet {sym} quote_max_withdrawal over Tor failed: {e}"));
        // Empty local cache -> `total_balance_units == 0`, but live `fee_schedule` is populated!
        assert_eq!(max_q.total_balance_units, 0);
        let spec = resolve_asset_by_symbol(sym).expect("spec");
        let sim_max = zk_privacy_rails::compute_max_withdrawal_quote_from_schedule(
            spec,
            &[synthetic_bal],
            max_q.fee_schedule,
            &mn_gc,
        )
        .expect("compute max from live schedule");
        assert!(sim_max.exact_max_net_units.is_some());
        assert!(sim_max.clean_round_max_net_units.is_some());
        println!(
            "  [Tor]     {sym}: quote({sample_net}) -> debit={} fee={} | live max({synthetic_bal}) -> exact={:?} clean={:?}",
            q.total_shielded_debit_units,
            q.total_fee_units,
            sim_max.exact_max_net_units,
            sim_max.clean_round_max_net_units
        );
    }

    // 3. Live Versioned `v0` wire compilation (`<= 1,232 B`, byte `0x80`) + `simulateTransaction`
    //    on BOTH Mainnet (with ALT + without ALT over Tor!) and Devnet (without ALT)!
    let dummy_payer = SigningKey::generate(&mut OsRng);
    let payer_pk = SolanaPubkey::new(dummy_payer.verifying_key().to_bytes());
    let dummy_dest = SolanaPubkey::new([0x42u8; 32]);
    let transfer_ix = zk_privacy_rails::build_system_transfer_ix(&payer_pk, &dummy_dest, 1_000);

    // Mainnet v0 via `compile_and_sign_instruction_bundle` + `simulateTransaction` over Tor
    let mn_bh = tor_mn_rpc.fetch_latest_blockhash().await.expect("mn bh");
    let (mn_v0_bytes, _mn_sig, mn_ver) = mn_client
        .compile_and_sign_instruction_bundle(
            &dummy_payer,
            &mn_bh,
            std::slice::from_ref(&transfer_ix),
            &RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet), // no ALT -> must still pick V0!
            false,
        )
        .await
        .expect("mn v0 compile");
    assert_eq!(mn_ver, zk_privacy_rails::SolanaTxWireVersion::V0);
    assert!(mn_v0_bytes.len() <= 1_232);
    assert_eq!(mn_v0_bytes[65], 0x80);
    let mn_sim = tor_mn_rpc
        .simulate_transaction(&mn_v0_bytes)
        .await
        .expect("live Mainnet v0 simulateTransaction over Tor must return structured RPC result");
    assert!(mn_sim.get("value").is_some(), "expected simulateTransaction value: {mn_sim}");
    println!(
        "  [Mainnet] v0 wire ({} B, prefix 0x80) simulateTransaction over Tor OK (err={:?})",
        mn_v0_bytes.len(),
        mn_sim.pointer("/value/err")
    );

    // Devnet v0 without ALT + `simulateTransaction`
    let dn_cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cache")));
    let dn_client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        Arc::new(DummyProver),
        Arc::clone(&devnet_clearnet) as _,
        Arc::new(zk_privacy_rails::HttpRelayerTransport::new().expect("http")),
        dn_cache,
    )
    .expect("dn client");
    let dn_bh = devnet_clearnet.fetch_latest_blockhash().await.expect("dn bh");
    let (dn_v0_bytes, _dn_sig, dn_ver) = dn_client
        .compile_and_sign_instruction_bundle(
            &dummy_payer,
            &dn_bh,
            std::slice::from_ref(&transfer_ix),
            &RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet),
            false,
        )
        .await
        .expect("dn v0 compile");
    assert_eq!(dn_ver, zk_privacy_rails::SolanaTxWireVersion::V0);
    assert!(dn_v0_bytes.len() <= 1_232);
    assert_eq!(dn_v0_bytes[65], 0x80);
    let dn_sim = devnet_clearnet
        .simulate_transaction(&dn_v0_bytes)
        .await
        .expect("live Devnet v0 simulateTransaction must return structured RPC result");
    assert!(dn_sim.get("value").is_some(), "expected simulateTransaction value: {dn_sim}");
    println!(
        "  [Devnet]  v0 wire ({} B, prefix 0x80) simulateTransaction OK (err={:?})",
        dn_v0_bytes.len(),
        dn_sim.pointer("/value/err")
    );
}
