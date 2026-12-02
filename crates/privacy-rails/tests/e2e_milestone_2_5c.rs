//! Milestone 2.5c — Comprehensive Offline Hardening Verification Suite:
//! 1. Smart Fee-Deducted `Max` Withdrawal (`quote_max_withdrawal` + `compute_max_withdrawal_quote_from_schedule`):
//!    exact conservation, 2-in/2-out UTXO cap, clean-round whole-SOL/sub-SOL steps, below-min
//!    rejection, hostile fee-hike rejection, and randomized boundary verification.
//! 2. Live Dynamic Solana Rent Propagation (Mainnet `650_240/695_960/1_488_440` & Devnet
//!    `329_600/352_775/754_475`) across Clean Sweep, Flash-Sponsor verification, and Micro-Merge.
//! 3. Transaction Wire Selection (`v0` without ALT BEFORE `v1` fallback).
//! 4. Self-Healing Tor Circuit Rotation strictly on read-only calls (`getAccountInfo`, `GET /config`),
//!    with STRICTLY ZERO retries on non-idempotent broadcast writes (`sendTransaction`, `POST /withdraw`,
//!    `POST /withdraw/spl`, `POST /deposit`, `POST /flash-sponsor/spl`).

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use borsh::BorshSerialize;
use ed25519_dalek::SigningKey;
use num_bigint::BigUint;
use num_traits::Num;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zk_net_privacy::{
    CompartmentIsolationKey, NetPrivacyError, PrivacyHttpRequest, PrivacyHttpResponse,
    PrivacyTransport, TransportMode,
};
use zk_privacy_rails::utxo_select::{MergeOrder, MergeStrategy};
use zk_privacy_rails::{
    anchor_event_discriminator, build_partially_signed_tx_for_sponsor,
    build_spl_close_account_ix, build_spl_transact_instruction, build_system_transfer_ix,
    compute_gross_up, compute_max_withdrawal_quote_from_schedule,
    derive_associated_token_address, encrypt_utxo_v2, is_idempotent_read_only_rpc_method,
    preview_wallet_clean_sweep, privacy_cash_program_id, resolve_asset_by_symbol,
    spl_token_program_pubkey, validate_onchain_fee, verify_flash_sponsor_spl_tx_with_expected_rent,
    AddressLookupTableAccount, CleanSweepExecutionOptions, ExtDataMinified, FeeBasis,
    GlobalConfigState, LocalPoseidonMerkleTree, MerkleTreeAccountState, OnChainProof,
    ParsedTokenAccount, PrivacyCashClient, PrivacyCashKeyBundle, PrivateRelayerTransport,
    PrivateSolanaRpcFeed, PublicChainFeed, PublicPoolTransaction, RailError, RelayerConfigResponse,
    RelayerEndpointConfig, RelayerFlashSponsorSplRequest, RelayerSignedDepositRequest,
    RelayerSolWithdrawRequest, RelayerSplWithdrawRequest, RelayerTransport, RpcRetryPolicy,
    ShieldedUtxo, SolanaInstruction, SolanaTxWireVersion, TxV1Config, WithdrawalFeeSchedule,
    PRIVACY_CASH_MERKLE_HEIGHT,
};
use zk_prover_client::{Groth16ProofBundle, LocalGroth16Prover, ProverError};
use zk_wallet_core::clean_sweep_plan::SolDisposition;
use zk_wallet_core::policy::is_clean_round_sol_chunk;
use zk_wallet_core::{NetworkKind, PublicSyncCache, ShieldedVaultKeys, SolanaPubkey};

struct DeterministicMockProver;
impl LocalGroth16Prover for DeterministicMockProver {
    fn verify_artifacts(&self) -> Result<(), ProverError> {
        Ok(())
    }

    fn prove_transact_2in2out(
        &self,
        witness_json: zeroize::Zeroizing<Vec<u8>>,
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

struct DynamicRentMockFeed {
    rent_0: u64,
    rent_9: u64,
    rent_165: u64,
    tree: Mutex<LocalPoseidonMerkleTree>,
    txs: Mutex<Vec<PublicPoolTransaction>>,
    balances: Mutex<BTreeMap<SolanaPubkey, u64>>,
    global_config: Mutex<GlobalConfigState>,
}

impl DynamicRentMockFeed {
    fn new(rent_0: u64, rent_9: u64, rent_165: u64) -> Self {
        Self {
            rent_0,
            rent_9,
            rent_165,
            tree: Mutex::new(LocalPoseidonMerkleTree::new_privacy_cash().expect("tree")),
            txs: Mutex::new(Vec::new()),
            balances: Mutex::new(BTreeMap::new()),
            global_config: Mutex::new(GlobalConfigState {
                authority: SolanaPubkey::new([9u8; 32]),
                deposit_fee_rate: 0,
                withdrawal_fee_rate: 35,
                fee_error_margin: 500,
                bump: 254,
            }),
        }
    }

    fn append_owned_utxo(&self, amount: u64, mint: SolanaPubkey, keys: &PrivacyCashKeyBundle) {
        let mut tree = self.tree.lock().expect("tree");
        let next_idx = tree.next_index();
        let utxo = ShieldedUtxo::new_random_v2(
            amount,
            keys.utxo_keypair_v2().pubkey_fr(),
            next_idx,
            mint,
        );
        let commitment = utxo.commitment_be().expect("commitment");
        let enc = encrypt_utxo_v2(keys, &utxo).expect("encrypt");
        let idx = tree.append(commitment).expect("append");
        assert_eq!(idx, next_idx);
        let mut raw = anchor_event_discriminator("CommitmentData").to_vec();
        idx.serialize(&mut raw).expect("idx");
        commitment.serialize(&mut raw).expect("comm");
        enc.serialize(&mut raw).expect("enc");
        let log = format!("Program data: {}", BASE64.encode(raw));
        let mut txs = self.txs.lock().expect("txs");
        let slot = (txs.len() as u64) + 100;
        txs.push(PublicPoolTransaction {
            signature: bs58::encode([slot as u8; 64]).into_string(),
            slot,
            log_messages: vec![log],
            program_instructions: Vec::new(),
        });
    }
}

#[async_trait]
impl PublicChainFeed for DynamicRentMockFeed {
    async fn fetch_tree_account(
        &self,
        _tree_pda: &SolanaPubkey,
    ) -> Result<MerkleTreeAccountState, RailError> {
        let tree = self.tree.lock().expect("tree");
        let subtrees: [[u8; 32]; 26] = tree
            .subtrees()
            .try_into()
            .expect("26 subtrees");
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
        Ok(self.global_config.lock().expect("gc").clone())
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
        _alt_address: &SolanaPubkey,
    ) -> Result<AddressLookupTableAccount, RailError> {
        Err(RailError::Protocol("no ALT in mock".to_string()))
    }

    async fn send_raw_transaction(&self, _tx_bytes: &[u8]) -> Result<String, RailError> {
        Ok(bs58::encode([0x55u8; 64]).into_string())
    }

    async fn fetch_rent_exemption_lamports(&self, data_len: usize) -> Result<u64, RailError> {
        Ok(match data_len {
            0 => self.rent_0,
            9 => self.rent_9,
            165 => self.rent_165,
            other => (other as u64 + 128) * 6_960,
        })
    }
}

struct StaticRelayerMock {
    cfg: Mutex<RelayerConfigResponse>,
}

impl StaticRelayerMock {
    fn new(cfg: RelayerConfigResponse) -> Self {
        Self {
            cfg: Mutex::new(cfg),
        }
    }
}

#[async_trait]
impl RelayerTransport for StaticRelayerMock {
    async fn fetch_config(
        &self,
        _relayer: &RelayerEndpointConfig,
    ) -> Result<RelayerConfigResponse, RailError> {
        Ok(self.cfg.lock().expect("cfg").clone())
    }

    async fn submit_sol_withdraw(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerSolWithdrawRequest,
    ) -> Result<String, RailError> {
        Ok(bs58::encode([0x11u8; 64]).into_string())
    }

    async fn submit_spl_withdraw(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerSplWithdrawRequest,
    ) -> Result<String, RailError> {
        Ok(bs58::encode([0x22u8; 64]).into_string())
    }

    async fn submit_signed_deposit(
        &self,
        _relayer: &RelayerEndpointConfig,
        _is_spl: bool,
        _req: &RelayerSignedDepositRequest,
    ) -> Result<String, RailError> {
        Ok(bs58::encode([0x33u8; 64]).into_string())
    }

    async fn submit_flash_sponsor_spl(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerFlashSponsorSplRequest,
    ) -> Result<String, RailError> {
        Ok(bs58::encode([0x44u8; 64]).into_string())
    }
}

#[tokio::test]
async fn quote_max_withdrawal_exact_and_clean_round_conservation_2utxo_cap_and_boundaries() {
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic"),
    )
    .expect("vk");
    let keys = PrivacyCashKeyBundle::derive_from_vault_keys(&vault_keys).expect("pc keys");
    let feed = Arc::new(DynamicRentMockFeed::new(650_240, 695_960, 1_488_440));
    let relayer_tx = Arc::new(StaticRelayerMock::new(RelayerConfigResponse::default_static()));
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cache")));

    let client = PrivacyCashClient::new(
        NetworkKind::Mainnet,
        &vault_keys,
        Arc::new(DeterministicMockProver),
        Arc::clone(&feed) as _,
        Arc::clone(&relayer_tx) as _,
        cache,
    )
    .expect("client");
    let sol_asset = resolve_asset_by_symbol("SOL").expect("sol");
    let sol_mint = sol_asset.mint_pubkey(NetworkKind::Mainnet);
    let hosted = RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Mainnet);

    // 1. Seed 3 SOL UTXOs: 1.5 SOL, 0.8 SOL, 0.4 SOL -> total = 2.7 SOL, top-2 = 2.3 SOL!
    for amt in [1_500_000_000u64, 800_000_000, 400_000_000] {
        feed.append_owned_utxo(amt, sol_mint, &keys);
    }
    client.sync_asset("SOL").await.expect("sync SOL");

    let max_q = client
        .quote_max_withdrawal("SOL", &hosted)
        .await
        .expect("quote_max_withdrawal SOL");
    assert_eq!(max_q.total_balance_units, 2_700_000_000);
    assert_eq!(max_q.max_two_input_units, 2_300_000_000);
    assert_eq!(max_q.utxo_count, 3);
    assert!(max_q.requires_consolidation);

    let exact_net = max_q.exact_max_net_units.expect("exact max");
    let exact_quote = max_q.exact_max_quote.expect("exact quote");
    assert_eq!(exact_quote.recipient_net_units, exact_net);
    assert!(exact_quote.total_shielded_debit_units <= max_q.max_two_input_units);
    assert_eq!(
        max_q.remaining_after_exact_max_units,
        max_q.total_balance_units - exact_quote.total_shielded_debit_units
    );

    // Optimality proof: `exact_max_net_units + 1` MUST exceed `max_two_input_units`!
    let next_q = compute_gross_up(exact_net + 1, max_q.fee_schedule).expect("next gross up");
    assert!(
        next_q.total_shielded_debit_units > max_q.max_two_input_units,
        "exact_max_net_units ({exact_net}) was not maximal: exact+1 debit={} <= cap={}",
        next_q.total_shielded_debit_units,
        max_q.max_two_input_units
    );

    // Clean round max >= 1 SOL MUST be whole-SOL (passes `policy::is_clean_round_sol_chunk`)!
    let clean_net = max_q.clean_round_max_net_units.expect("clean round max");
    let clean_quote = max_q.clean_round_max_quote.expect("clean quote");
    assert_eq!(clean_net, 2_000_000_000);
    assert!(is_clean_round_sol_chunk(clean_net));
    assert!(clean_net <= exact_net);
    assert!(clean_quote.total_shielded_debit_units <= max_q.max_two_input_units);

    // 2. Hostile on-chain admin fee hike (> 500 bps guardrail) MUST fail closed!
    feed.global_config.lock().expect("gc").withdrawal_fee_rate = 600;
    assert!(
        client.quote_max_withdrawal("SOL", &hosted).await.is_err(),
        "hostile 600 bps on-chain fee MUST fail closed in quote_max_withdrawal"
    );
    // Red-Team LOW-3: standalone `compute_max_withdrawal_quote_from_schedule` ALSO rejects invalid onchain_cfg rates!
    assert!(
        compute_max_withdrawal_quote_from_schedule(
            sol_asset,
            &[2_000_000_000],
            max_q.fee_schedule,
            &GlobalConfigState {
                authority: SolanaPubkey::new([9u8; 32]),
                deposit_fee_rate: 10_001,
                withdrawal_fee_rate: 35,
                fee_error_margin: 500,
                bump: 254,
            },
        )
        .is_err(),
        "invalid onchain deposit_fee_rate > 10000 must error upfront"
    );
    assert!(
        compute_max_withdrawal_quote_from_schedule(
            sol_asset,
            &[2_000_000_000],
            max_q.fee_schedule,
            &GlobalConfigState {
                authority: SolanaPubkey::new([9u8; 32]),
                deposit_fee_rate: 0,
                withdrawal_fee_rate: 600,
                fee_error_margin: 500,
                bump: 254,
            },
        )
        .is_err(),
        "hostile onchain withdrawal_fee_rate > max_allowed_fee_bps must error upfront"
    );
    feed.global_config.lock().expect("gc").withdrawal_fee_rate = 35;

    // 3. Deterministic randomized boundary fuzz across BOTH GrossDebit & NetOutput, SOL & USDC!
    let mut rng = StdRng::seed_from_u64(0x25C0_2026);
    let sol_sched_gross = WithdrawalFeeSchedule {
        fee_bps: 35,
        flat_fee_units: 6_000_000,
        min_withdrawal_units: 10_000_000,
        max_allowed_fee_bps: 500,
        fee_basis: FeeBasis::GrossDebit,
    };
    let usdc_sched_net = WithdrawalFeeSchedule {
        fee_bps: 35,
        flat_fee_units: 423_000,
        min_withdrawal_units: 2_000_000,
        max_allowed_fee_bps: 500,
        fee_basis: FeeBasis::NetOutput,
    };
    let onchain_cfg = GlobalConfigState {
        authority: SolanaPubkey::new([9u8; 32]),
        deposit_fee_rate: 0,
        withdrawal_fee_rate: 35,
        fee_error_margin: 500,
        bump: 254,
    };

    for (asset_sym, sched, max_range) in [
        ("SOL", sol_sched_gross, 50_000_000_000u64),
        ("USDC", usdc_sched_net, 25_000_000_000u64),
    ] {
        let spec = resolve_asset_by_symbol(asset_sym).expect("spec");
        let tiny_q = compute_max_withdrawal_quote_from_schedule(
            spec,
            &[sched.min_withdrawal_units],
            sched,
            &onchain_cfg,
        )
        .expect("tiny quote");
        assert!(tiny_q.exact_max_net_units.is_none());
        assert!(tiny_q.clean_round_max_net_units.is_none());

        for _ in 0..80 {
            let u0 = rng.gen_range(0..=max_range);
            let u1 = rng.gen_range(0..=max_range / 4);
            let u2 = rng.gen_range(0..=max_range / 10);
            let q = compute_max_withdrawal_quote_from_schedule(
                spec,
                &[u0, u1, u2],
                sched,
                &onchain_cfg,
            )
            .expect("random quote");

            if let Some(exact) = q.exact_max_net_units {
                let eq = q.exact_max_quote.expect("eq");
                assert!(exact >= sched.min_withdrawal_units);
                assert!(eq.total_shielded_debit_units <= q.max_two_input_units);
                validate_onchain_fee(
                    -(exact as i64),
                    eq.total_fee_units,
                    onchain_cfg.deposit_fee_rate,
                    onchain_cfg.withdrawal_fee_rate,
                    onchain_cfg.fee_error_margin,
                )
                .expect("exact max quote must satisfy on-chain validate_fee");
                if let Ok(plus_one) = compute_gross_up(exact + 1, sched) {
                    let plus_one_ok = plus_one.total_shielded_debit_units <= q.max_two_input_units
                        && validate_onchain_fee(
                            -((exact + 1) as i64),
                            plus_one.total_fee_units,
                            onchain_cfg.deposit_fee_rate,
                            onchain_cfg.withdrawal_fee_rate,
                            onchain_cfg.fee_error_margin,
                        )
                        .is_ok();
                    assert!(
                        !plus_one_ok,
                        "exact_max ({exact}) not tight for {asset_sym} budget={}",
                        q.max_two_input_units
                    );
                }
                if let Some(clean) = q.clean_round_max_net_units {
                    let cq = q.clean_round_max_quote.expect("cq");
                    assert!(clean <= exact);
                    assert!(clean >= sched.min_withdrawal_units);
                    assert!(cq.total_shielded_debit_units <= q.max_two_input_units);
                    if asset_sym == "SOL" && clean >= 1_000_000_000 {
                        assert!(is_clean_round_sol_chunk(clean));
                    }
                }
            } else {
                let min_q = compute_gross_up(sched.min_withdrawal_units, sched).expect("min_q");
                assert!(min_q.total_shielded_debit_units > q.max_two_input_units);
            }
        }
    }
}

#[tokio::test]
async fn live_dynamic_rent_propagation_mainnet_and_devnet_across_sweep_flash_sponsor_and_micro_merge() {
    for (cluster_name, rent_0, rent_9, rent_165) in [
        ("Mainnet", 650_240u64, 695_960u64, 1_488_440u64),
        ("Devnet", 329_600u64, 352_775u64, 754_475u64),
    ] {
        let pair_rent = rent_9 * 2;
        let feed = Arc::new(DynamicRentMockFeed::new(rent_0, rent_9, rent_165));
        assert_eq!(
            feed.fetch_nullifier_pair_rent_lamports().await.expect("pair rent"),
            pair_rent,
            "{cluster_name} pair rent mismatch"
        );

        let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
            &ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic"),
        )
        .expect("vk");
        let keys = PrivacyCashKeyBundle::derive_from_vault_keys(&vault_keys).expect("pc keys");
        let relayer_tx = Arc::new(StaticRelayerMock::new(RelayerConfigResponse::default_static()));
        let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cache")));
        let client = PrivacyCashClient::new(
            NetworkKind::Mainnet,
            &vault_keys,
            Arc::new(DeterministicMockProver),
            Arc::clone(&feed) as _,
            relayer_tx,
            cache,
        )
        .expect("client");

        // 1. Clean Sweep preview uses live `2 * rent(9)` — for a funded wallet above the formally
        //    verified dust floor (`1_920_000`), `deposit_lamports` MUST equal `test_bal - pair_rent - 5_000`
        //    using live Mainnet (`1_391_920`) / Devnet (`705_550`) rent (NEVER legacy `1_907_040`)!
        let wallet_pk = SolanaPubkey::new([0x33u8; 32]);
        let test_bal = 5_000_000u64;
        feed.balances.lock().expect("bal").insert(wallet_pk, test_bal);
        let preview = preview_wallet_clean_sweep(
            &client,
            wallet_pk,
            &CleanSweepExecutionOptions::default(),
        )
        .await
        .expect("preview sweep");
        assert!(
            matches!(
                preview.plan.sol_disposition,
                SolDisposition::SweepExactZeroToPrivacyCash {
                    deposit_lamports, ..
                } if deposit_lamports == test_bal - pair_rent - 5_000
            ),
            "{cluster_name}: expected exact-0 sweep deducting live pair_rent={pair_rent}, got {:?}",
            preview.plan.sol_disposition
        );
        assert_eq!(preview.plan.expected_post_sweep_sol_lamports, 0);

        // 2. Micro-merge (`merge_utxos_with_strategy`) verifies fee_recipient against live `rent(0)`
        //    (e.g. 650,240 on Mainnet / 329,600 on Devnet — BOTH below legacy 890,880!).
        let custom_fee_recipient = SolanaPubkey::new([0x77u8; 32]);
        feed.balances
            .lock()
            .expect("bal")
            .insert(custom_fee_recipient, rent_0);
        let custom_relayer = RelayerEndpointConfig::custom_independent(
            "Custom Live-Rent Relayer",
            "https://relayer.example",
            custom_fee_recipient,
            FeeBasis::NetOutput,
            None,
            true,
        );
        let sol_mint = resolve_asset_by_symbol("SOL")
            .expect("sol")
            .mint_pubkey(NetworkKind::Mainnet);
        for amt in [100_000_000u64, 200_000_000u64] {
            feed.append_owned_utxo(amt, sol_mint, &keys);
        }
        let merge_res = client
            .merge_utxos_with_strategy(
                "SOL",
                MergeOrder::SmallestFirst,
                MergeStrategy::PermissionlessRelayerMicroWithdraw {
                    relayer_fee_units: 6_000_000,
                    recipient_is_rent_exempt: true,
                },
                &custom_relayer,
                None,
            )
            .await
            .expect("micro-merge with exact live rent(0) sink MUST succeed");
        assert!(merge_res.is_some());

        // 3. Flash-sponsor sponsor-side verification accepts live `2 * rent(9)` and rejects stale constant!
        let sponsor_pk = SolanaPubkey::new([0xAAu8; 32]);
        let stealth_sk = SigningKey::from_bytes(&[0xBBu8; 32]);
        let stealth_pk = SolanaPubkey::new(stealth_sk.verifying_key().to_bytes());
        let usdc = resolve_asset_by_symbol("USDC").expect("usdc");
        let usdc_mint = usdc.mint_pubkey(NetworkKind::Mainnet);
        let stealth_ata = derive_associated_token_address(&stealth_pk, &usdc_mint).expect("ata");
        let pc_prog =
            SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Mainnet)).expect("pc");

        let ix0 = build_system_transfer_ix(&sponsor_pk, &stealth_pk, pair_rent);
        let ix1 = build_spl_transact_instruction(
            &pc_prog,
            &usdc_mint,
            &OnChainProof {
                proof_a: [1u8; 64],
                proof_b: [2u8; 128],
                proof_c: [3u8; 64],
                root: [4u8; 32],
                public_amount: [5u8; 32],
                ext_data_hash: [6u8; 32],
                input_nullifiers: [[7u8; 32], [8u8; 32]],
                output_commitments: [[9u8; 32], [10u8; 32]],
            },
            ExtDataMinified {
                ext_amount: 5_000_000,
                fee: 0,
            },
            &[0x11u8; 32],
            &[0x22u8; 32],
            &stealth_pk,
            &stealth_ata,
            &custom_fee_recipient,
            &stealth_ata,
            &stealth_ata,
        )
        .expect("transact_spl ix");
        let ix2 = build_spl_close_account_ix(
            &spl_token_program_pubkey(),
            &stealth_ata,
            &sponsor_pk,
            &stealth_pk,
        );
        let partial = build_partially_signed_tx_for_sponsor(
            sponsor_pk,
            &stealth_sk,
            &[0x44u8; 32],
            &[ix0, ix1, ix2],
            &[],
            TxV1Config::privacy_cash_default(),
        )
        .expect("partial flash tx");
        let verified = verify_flash_sponsor_spl_tx_with_expected_rent(
            &partial.tx_bytes,
            sponsor_pk,
            pc_prog,
            &[],
            pair_rent,
        )
        .expect("live-rent flash sponsor verification must pass");
        assert_eq!(verified.sponsor_advance_lamports, pair_rent);
        assert!(
            verify_flash_sponsor_spl_tx_with_expected_rent(
                &partial.tx_bytes,
                sponsor_pk,
                pc_prog,
                &[],
                pair_rent + 1,
            )
            .is_err(),
            "mismatched rent advance must be rejected"
        );
    }
}

#[tokio::test]
async fn wire_selection_prefers_v0_without_alt_before_v1_fallback() {
    let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(
        &ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic"),
    )
    .expect("vk");
    let feed = Arc::new(DynamicRentMockFeed::new(650_240, 695_960, 1_488_440));
    let relayer_tx = Arc::new(StaticRelayerMock::new(RelayerConfigResponse::default_static()));
    let cache = Arc::new(Mutex::new(PublicSyncCache::open_in_memory().expect("cache")));
    let client = PrivacyCashClient::new(
        NetworkKind::Devnet,
        &vault_keys,
        Arc::new(DeterministicMockProver),
        feed,
        relayer_tx,
        cache,
    )
    .expect("client");

    let payer = SigningKey::from_bytes(&[0x5Au8; 32]);
    let payer_pk = SolanaPubkey::new(payer.verifying_key().to_bytes());
    let no_alt_relayer = RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet);
    assert!(no_alt_relayer.lookup_table_address.is_none());

    // 1. Compact bundle (<= 1,232 B) with NO ALT and `submit_via_relayer == false` MUST select V0!
    let small_ix = build_system_transfer_ix(&payer_pk, &SolanaPubkey::new([0x22u8; 32]), 100_000);
    let (v0_bytes, _sig, ver) = client
        .compile_and_sign_instruction_bundle(
            &payer,
            &[0x11u8; 32],
            &[small_ix],
            &no_alt_relayer,
            false,
        )
        .await
        .expect("compact bundle without ALT");
    assert_eq!(ver, SolanaTxWireVersion::V0);
    assert!(v0_bytes.len() <= 1_232);
    assert_eq!(v0_bytes[65], 0x80);

    // 2. Oversized bundle (> 1,232 B) with NO ALT falls back to SIMD-0385 V1 ONLY when direct RPC!
    let mut big_ixs: Vec<SolanaInstruction> = Vec::new();
    for i in 0..38u8 {
        let mut dest = [0u8; 32];
        dest[0] = i + 1;
        dest[31] = i.wrapping_mul(7) ^ 0xA5;
        big_ixs.push(build_system_transfer_ix(&payer_pk, &SolanaPubkey::new(dest), 10_000));
    }
    let (v1_bytes, _sig1, ver1) = client
        .compile_and_sign_instruction_bundle(
            &payer,
            &[0x11u8; 32],
            &big_ixs,
            &no_alt_relayer,
            false,
        )
        .await
        .expect("oversized bundle should fall back to V1 for direct RPC");
    assert_eq!(ver1, SolanaTxWireVersion::V1);
    assert!(v1_bytes.len() > 1_232);
    assert_eq!(v1_bytes[0], 0x81);

    // Same oversized bundle with `submit_via_relayer == true` MUST fail closed (relayers require v0)!
    assert!(
        client
            .compile_and_sign_instruction_bundle(
                &payer,
                &[0x11u8; 32],
                &big_ixs,
                &no_alt_relayer,
                true,
            )
            .await
            .is_err(),
        "oversized bundle for relayer must fail closed instead of emitting V1"
    );
}

enum ScriptedStep {
    Err(NetPrivacyError),
    Resp(u16, Vec<u8>),
}

struct CountingRotationTransport {
    script: Mutex<VecDeque<ScriptedStep>>,
    send_calls: AtomicUsize,
    rotations: Mutex<Vec<CompartmentIsolationKey>>,
    seen_isolations: Mutex<Vec<CompartmentIsolationKey>>,
}

impl CountingRotationTransport {
    fn new(steps: Vec<ScriptedStep>) -> Self {
        Self {
            script: Mutex::new(VecDeque::from(steps)),
            send_calls: AtomicUsize::new(0),
            rotations: Mutex::new(Vec::new()),
            seen_isolations: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl PrivacyTransport for CountingRotationTransport {
    fn mode(&self) -> TransportMode {
        TransportMode::EmbeddedArtiTor
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        _request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        self.seen_isolations.lock().expect("iso").push(isolation);
        let step = self
            .script
            .lock()
            .expect("script")
            .pop_front()
            .expect("scripted step");
        match step {
            ScriptedStep::Err(e) => Err(e),
            ScriptedStep::Resp(status, body) => Ok(PrivacyHttpResponse {
                status,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body,
            }),
        }
    }

    fn rotate_circuit(&self, isolation: CompartmentIsolationKey) {
        self.rotations.lock().expect("rot").push(isolation);
    }
}

#[tokio::test]
async fn tor_read_self_healing_rotates_circuit_while_writes_have_strictly_zero_retries() {
    assert!(is_idempotent_read_only_rpc_method("getAccountInfo"));
    assert!(is_idempotent_read_only_rpc_method("getMinimumBalanceForRentExemption"));
    assert!(is_idempotent_read_only_rpc_method("getSignatureStatuses"));
    assert!(!is_idempotent_read_only_rpc_method("sendTransaction"));
    assert!(!is_idempotent_read_only_rpc_method("sendRawTransaction"));
    assert!(!is_idempotent_read_only_rpc_method("requestAirdrop"));

    let fast_policy = RpcRetryPolicy {
        max_retries: 4,
        base_delay_ms: 1,
        max_delay_ms: 5,
        max_retry_after_secs: 0,
        jitter_ms: 0,
    };

    // 1. Read-only `PrivateSolanaRpcFeed::fetch_account_lamports` recovers across 403 -> 429 -> Tor timeout -> 200!
    let read_rpc_tx = Arc::new(CountingRotationTransport::new(vec![
        ScriptedStep::Resp(403, b"Cloudflare Tor block".to_vec()),
        ScriptedStep::Resp(429, b"rate limit".to_vec()),
        ScriptedStep::Err(NetPrivacyError::TorFailed("Tor request timed out".to_string())),
        ScriptedStep::Resp(
            200,
            serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "value": { "lamports": 1_234_567u64 } }
            }))
            .expect("json"),
        ),
    ]));
    let eph = CompartmentIsolationKey::EphemeralOperation {
        op_id: Uuid::new_v4(),
    };
    let read_feed = PrivateSolanaRpcFeed::new(
        "https://api.mainnet-beta.solana.com",
        Arc::clone(&read_rpc_tx) as _,
        eph,
    )
    .with_retry_policy(fast_policy);
    let bal = read_feed
        .fetch_account_lamports(&SolanaPubkey::new([1u8; 32]))
        .await
        .expect("read RPC must self-heal via circuit rotation");
    assert_eq!(bal, 1_234_567);
    assert_eq!(read_rpc_tx.send_calls.load(Ordering::SeqCst), 4);
    assert_eq!(read_rpc_tx.rotations.lock().expect("rot").len(), 3);
    {
        let seen_isos = read_rpc_tx.seen_isolations.lock().expect("iso");
        assert_eq!(seen_isos.len(), 4);
        assert_ne!(seen_isos[0], seen_isos[1]);
        assert_ne!(seen_isos[1], seen_isos[2]);
    }

    // 2. Non-idempotent `PrivateSolanaRpcFeed::send_raw_transaction` MUST have STRICTLY ZERO retries!
    for failure in [
        ScriptedStep::Err(NetPrivacyError::TorFailed("Tor timeout after send".to_string())),
        ScriptedStep::Resp(503, b"gateway timeout".to_vec()),
    ] {
        let write_tx = Arc::new(CountingRotationTransport::new(vec![failure]));
        let write_feed = PrivateSolanaRpcFeed::new(
            "https://api.mainnet-beta.solana.com",
            Arc::clone(&write_tx) as _,
            CompartmentIsolationKey::GhostCompartment {
                ghost_id: Uuid::new_v4(),
            },
        )
        .with_retry_policy(fast_policy);
        assert!(write_feed.send_raw_transaction(&[0xAA; 120]).await.is_err());
        assert_eq!(write_tx.send_calls.load(Ordering::SeqCst), 1);
        assert!(write_tx.rotations.lock().expect("rot").is_empty());
    }

    // 3. Read-only `PrivateRelayerTransport::fetch_config` (`GET /config`) self-heals on 403 -> 503 -> 200!
    let cfg_json = serde_json::to_vec(&RelayerConfigResponse::default_static()).expect("cfg");
    let relayer_read_tx = Arc::new(CountingRotationTransport::new(vec![
        ScriptedStep::Resp(403, b"cf block".to_vec()),
        ScriptedStep::Resp(503, b"upstream down".to_vec()),
        ScriptedStep::Resp(200, cfg_json),
    ]));
    let relayer = PrivateRelayerTransport::new(
        Arc::clone(&relayer_read_tx) as _,
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        },
    )
    .with_retry_policy(fast_policy);
    let endpoint = RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Mainnet);
    let fetched = relayer
        .fetch_config(&endpoint)
        .await
        .expect("GET /config must self-heal across Tor exits");
    assert!((fetched.withdraw_fee_rate - 0.0035).abs() < 1e-9);
    assert_eq!(relayer_read_tx.send_calls.load(Ordering::SeqCst), 3);
    assert_eq!(relayer_read_tx.rotations.lock().expect("rot").len(), 2);

    // 4. ALL non-idempotent relayer POST writes MUST have STRICTLY ZERO retries!
    let write_relayer_tx = Arc::new(CountingRotationTransport::new(vec![
        ScriptedStep::Err(NetPrivacyError::TorFailed("timeout".to_string())),
        ScriptedStep::Resp(503, b"503".to_vec()),
        ScriptedStep::Err(NetPrivacyError::TorFailed("timeout".to_string())),
        ScriptedStep::Resp(504, b"504".to_vec()),
    ]));
    let write_relayer = PrivateRelayerTransport::new(
        Arc::clone(&write_relayer_tx) as _,
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        },
    )
    .with_retry_policy(fast_policy);

    let dummy_sol_wd = RelayerSolWithdrawRequest {
        serialized_proof: "AA==".to_string(),
        tree_account: "11111111111111111111111111111111".to_string(),
        nullifier0_pda: "11111111111111111111111111111111".to_string(),
        nullifier1_pda: "11111111111111111111111111111111".to_string(),
        nullifier2_pda: "11111111111111111111111111111111".to_string(),
        nullifier3_pda: "11111111111111111111111111111111".to_string(),
        tree_token_account: "11111111111111111111111111111111".to_string(),
        global_config_account: "11111111111111111111111111111111".to_string(),
        recipient: "11111111111111111111111111111111".to_string(),
        fee_recipient_account: "11111111111111111111111111111111".to_string(),
        ext_amount: -1_000_000_000,
        encrypted_output1: "AA==".to_string(),
        encrypted_output2: "AA==".to_string(),
        fee: 9_500_000,
        lookup_table_address: None,
    };
    assert!(write_relayer
        .submit_sol_withdraw(&endpoint, &dummy_sol_wd)
        .await
        .is_err());

    let dummy_spl_wd = RelayerSplWithdrawRequest {
        serialized_proof: "AA==".to_string(),
        tree_account: "11111111111111111111111111111111".to_string(),
        nullifier0_pda: "11111111111111111111111111111111".to_string(),
        nullifier1_pda: "11111111111111111111111111111111".to_string(),
        nullifier2_pda: "11111111111111111111111111111111".to_string(),
        nullifier3_pda: "11111111111111111111111111111111".to_string(),
        tree_token_account: "11111111111111111111111111111111".to_string(),
        global_config_account: "11111111111111111111111111111111".to_string(),
        recipient: "11111111111111111111111111111111".to_string(),
        fee_recipient_account: "11111111111111111111111111111111".to_string(),
        ext_amount: -10_000_000,
        fee: 458_000,
        lookup_table_address: None,
        tree_ata: "11111111111111111111111111111111".to_string(),
        recipient_ata: "11111111111111111111111111111111".to_string(),
        mint_address: "11111111111111111111111111111111".to_string(),
        fee_recipient_token_account: "11111111111111111111111111111111".to_string(),
    };
    assert!(write_relayer
        .submit_spl_withdraw(&endpoint, &dummy_spl_wd)
        .await
        .is_err());

    let dummy_dep = RelayerSignedDepositRequest {
        signed_transaction: "AA==".to_string(),
        sender_address: "11111111111111111111111111111111".to_string(),
        mint_address: None,
    };
    assert!(write_relayer
        .submit_signed_deposit(&endpoint, false, &dummy_dep)
        .await
        .is_err());

    let dummy_flash = RelayerFlashSponsorSplRequest {
        partially_signed_transaction: "AA==".to_string(),
        stealth_signer: "11111111111111111111111111111111".to_string(),
        mint_address: "11111111111111111111111111111111".to_string(),
        sponsor_advance_lamports: 1_391_920,
        expected_reclaimed_rent_lamports: 1_488_440,
    };
    assert!(write_relayer
        .submit_flash_sponsor_spl(&endpoint, &dummy_flash)
        .await
        .is_err());

    assert_eq!(write_relayer_tx.send_calls.load(Ordering::SeqCst), 4);
    assert!(write_relayer_tx.rotations.lock().expect("rot").is_empty());
}
