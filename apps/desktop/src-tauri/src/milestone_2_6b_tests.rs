//! Milestone 2.6b — 0%-Fee Private Solana Swaps (Jupiter Swap API V2 Over Tor + Disposable Burner Ghosts) Tests:
//! 1. Pre-sign `v0` tx inspection (`validate_jupiter_order_and_tx_before_sign`) rejecting wrong output,
//!    slippage widening, excessive price impact, >2 signers, vault-owned co-signer, wrong burner, and >1232 B.
//! 2. Devnet honest rejection, Ledger Cold Vault anti-mix rejection (direct + ExternalAddress bypass),
//!    Active Ghost anti-link rejection, and clean-round SOL burner rent-safe funding math.
//! 3. End-to-end Flow A (`Private Wallet -> Private Wallet`): unshield -> burner Ghost -> Tor Jupiter V2
//!    `/order` + `/execute` (verifying 0% fee URL, valid burner Ed25519 signature, 0 retries) ->
//!    authoritative confirmation -> automatic Clean-Sweep & Retire -> post-tx sync.
//! 4. Fail-safe partial-failure recovery: confirmed swap whose post-swap Clean Sweep hits a transient
//!    error keeps the burner Ghost ACTIVE (NEVER retires it!) and returns a structured recovery receipt.
//! 5. Flow B1 (`Private Wallet -> New Fresh Ghost`) and Flow C (`Active Ghost -> Same Ghost` & `Private Wallet`).

use crate::state::DesktopAppState;
use crate::swap_commands::{
    compute_clean_round_sol_swap_funding, compute_spl_swap_extra_sol_gas,
    execute_private_jupiter_swap_inner, quote_private_jupiter_swap_inner,
    validate_jupiter_order_and_tx_before_sign, PrivateSwapDestination, PrivateSwapExecuteRequest,
    PrivateSwapQuoteRequest, PrivateSwapSource,
};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use num_bigint::BigUint;
use num_traits::Num;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use zeroize::Zeroizing;
use zk_net_privacy::{
    CompartmentIsolationKey, JupiterOrderResponse, NetPrivacyError, PrivacyHttpResponse,
    TorApiMethod, TorAuthHeader, TorAuthenticatedHttp, JUPITER_WRAPPED_SOL_MINT,
};
use zk_privacy_rails::{
    anchor_event_discriminator, derive_associated_token_address, derive_global_config_pda,
    derive_sol_tree_pda, derive_spl_tree_pda, derive_tree_token_pda, encrypt_utxo_v2,
    parse_and_verify_signed_tx, parse_transact_ix_data, privacy_cash_program_id,
    resolve_asset_by_symbol, spl_token_program_pubkey, system_program_pubkey,
    AddressLookupTableAccount, GlobalConfigState, LocalPoseidonMerkleTree, MerkleTreeAccountState,
    ParsedTokenAccount, PrivacyCashClient, PrivacyCashKeyBundle, PublicChainFeed,
    PublicPoolTransaction, RailError, RelayerConfigResponse, RelayerEndpointConfig,
    RelayerFlashSponsorSplRequest, RelayerSignedDepositRequest, RelayerSolWithdrawRequest,
    RelayerSplWithdrawRequest, RelayerTransport, ShieldedUtxo, SignatureConfirmationState,
    SplTokenAccountState, PRIVACY_CASH_HOSTED_FEE_RECIPIENT, PRIVACY_CASH_MERKLE_HEIGHT,
};
use zk_prover_client::{Groth16ProofBundle, LocalGroth16Prover, ProverError};
use zk_wallet_core::clean_sweep_plan::TokenProgramKind;
use zk_wallet_core::types::{NetworkKind, SolanaDerivationPath, SolanaPubkey};
use zk_wallet_core::vault::Argon2Params;
use zk_wallet_core::GhostStatus;

const USDC_MAINNET_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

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

fn build_unsigned_v0_swap_tx(
    taker_pk: SolanaPubkey,
    co_signer: Option<&SigningKey>,
) -> Vec<u8> {
    let bh = [0x42u8; 32];
    let dest = SolanaPubkey::new([0x77u8; 32]);

    if let Some(co) = co_signer {
        let co_pk = SolanaPubkey::new(co.verifying_key().to_bytes());
        let mut msg = vec![
            0x80, // v0 prefix
            2,    // num_req_sigs
            0,    // num_ro_signed
            1,    // num_ro_unsigned (SystemProgram)
            4,    // num_static_keys
        ];
        msg.extend_from_slice(&co_pk.to_bytes());
        msg.extend_from_slice(&taker_pk.to_bytes());
        msg.extend_from_slice(&dest.to_bytes());
        msg.extend_from_slice(&system_program_pubkey().to_bytes());
        msg.extend_from_slice(&bh);
        msg.extend_from_slice(&[1, 3, 2, 1, 2, 12]);
        msg.extend_from_slice(&[2, 0, 0, 0]);
        msg.extend_from_slice(&1_000u64.to_le_bytes());
        msg.push(0); // 0 ALTs

        let co_sig = co.sign(&msg).to_bytes();
        let mut wire = vec![2]; // 2 signatures
        wire.extend_from_slice(&co_sig);
        wire.extend_from_slice(&[0u8; 64]); // taker slot zeroed
        wire.extend_from_slice(&msg);
        wire
    } else {
        let mut msg = vec![
            0x80, // v0 prefix
            1,    // num_req_sigs
            0,    // num_ro_signed
            1,    // num_ro_unsigned (SystemProgram)
            3,    // num_static_keys
        ];
        msg.extend_from_slice(&taker_pk.to_bytes());
        msg.extend_from_slice(&dest.to_bytes());
        msg.extend_from_slice(&system_program_pubkey().to_bytes());
        msg.extend_from_slice(&bh);
        msg.extend_from_slice(&[1, 2, 2, 0, 1, 12]);
        msg.extend_from_slice(&[2, 0, 0, 0]);
        msg.extend_from_slice(&1_000u64.to_le_bytes());
        msg.push(0); // 0 ALTs

        let mut wire = vec![1]; // 1 signature
        wire.extend_from_slice(&[0u8; 64]); // taker slot zeroed
        wire.extend_from_slice(&msg);
        wire
    }
}

fn sample_order_with_tx(
    tx_b64: String,
    out_amount: u64,
    threshold: u64,
    slippage_bps: u16,
    gasless: bool,
) -> JupiterOrderResponse {
    JupiterOrderResponse {
        input_mint: JUPITER_WRAPPED_SOL_MINT.to_string(),
        output_mint: USDC_MAINNET_MINT.to_string(),
        in_amount: 1_000_000_000,
        out_amount,
        other_amount_threshold: threshold,
        swap_mode: Some("ExactIn".to_string()),
        slippage_bps,
        price_impact_pct: Some(0.12),
        route_plan: Vec::new(),
        route_labels: vec!["JupiterZ".to_string()],
        transaction: Some(tx_b64),
        request_id: Some("jup-req-26b".to_string()),
        last_valid_block_height: Some(400_000_000),
        swap_type: Some("rfq".to_string()),
        router: Some("jupiterz".to_string()),
        gasless,
        signature_fee_lamports: if gasless { 0 } else { 5_000 },
        prioritization_fee_lamports: 0,
        rent_fee_lamports: 0,
        router_fee_bps: 2,
        in_usd_value: Some(150.0),
        out_usd_value: Some(149.9),
    }
}

#[test]
fn pre_sign_jupiter_v0_tx_inspector_blocks_tampering_and_accepts_valid_burner_tx() {
    let burner = SigningKey::from_bytes(&[0x31u8; 32]);
    let burner_pk = SolanaPubkey::new(burner.verifying_key().to_bytes());
    let jup_gasless_payer = SigningKey::from_bytes(&[0x32u8; 32]);
    let other_vault_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let other_vault_pk = SolanaPubkey::new(other_vault_key.verifying_key().to_bytes());
    let wsol_mint = SolanaPubkey::from_base58(JUPITER_WRAPPED_SOL_MINT).unwrap();

    let mut forbidden = BTreeSet::new();
    forbidden.insert(other_vault_pk.to_base58());
    forbidden.insert(burner_pk.to_base58());

    // 1. Valid 1-signer non-gasless v0 tx passes
    let tx1 = build_unsigned_v0_swap_tx(burner_pk, None);
    let order1 = sample_order_with_tx(BASE64.encode(&tx1), 150_000_000, 149_250_000, 50, false);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order1,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .is_ok());

    // 2. Valid 2-signer gasless v0 tx (external Jupiter fee-payer + burner) passes
    let tx2 = build_unsigned_v0_swap_tx(burner_pk, Some(&jup_gasless_payer));
    let order2 = sample_order_with_tx(BASE64.encode(&tx2), 150_000_000, 149_250_000, 50, true);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order2,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .is_ok());

    // 3. Rejects tx where another vault-owned key (e.g. Ledger/Master/other Ghost) is co-signer!
    let tx_vault_cosign = build_unsigned_v0_swap_tx(burner_pk, Some(&other_vault_key));
    let order_vault_cosign =
        sample_order_with_tx(BASE64.encode(&tx_vault_cosign), 150_000_000, 149_250_000, 50, true);
    let err = validate_jupiter_order_and_tx_before_sign(
        &order_vault_cosign,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .expect_err("must reject vault-owned co-signer");
    assert!(err.contains("SECURITY BLOCK"));

    // 4. Rejects output below slippage floor
    let order_low_out =
        sample_order_with_tx(BASE64.encode(&tx1), 140_000_000, 139_000_000, 50, false);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order_low_out,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .is_err());

    // 5. Rejects widened slippage
    let order_wide_slip =
        sample_order_with_tx(BASE64.encode(&tx1), 150_000_000, 149_250_000, 100, false);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order_wide_slip,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .is_err());

    // 6. Rejects excessive price impact (> 15%) AND secondary USD loss (> 15%) (HIGH-3)
    let mut order_impact = order1.clone();
    order_impact.price_impact_pct = Some(-18.5);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order_impact,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .is_err());
    let mut order_usd_loss = order1.clone();
    order_usd_loss.price_impact_pct = Some(0.0);
    order_usd_loss.in_usd_value = Some(150.0);
    order_usd_loss.out_usd_value = Some(120.0); // 20% USD loss!
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order_usd_loss,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .is_err());

    // 7. Rejects wrong burner signer
    let wrong_burner = SolanaPubkey::new([0x99u8; 32]);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order1,
        wrong_burner,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .is_err());

    // 8. Rejects oversized tx (> 1,232 bytes)
    let order_huge = sample_order_with_tx(
        BASE64.encode(vec![0u8; 1_233]),
        150_000_000,
        149_250_000,
        50,
        false,
    );
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order_huge,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .is_err());

    // 9. Red-Team HIGH-1: Normal 0.1% downward tick across unshield window MUST NOT abort!
    // Approved quote: 150.00 USDC, 50 bps -> min_expected_out = 149.25 USDC.
    // Live order ticks down 0.1% to 149.85 USDC, threshold = 149.10075 USDC (50 bps off live out).
    let order_small_drift =
        sample_order_with_tx(BASE64.encode(&tx1), 149_850_000, 149_100_750, 50, false);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order_small_drift,
        burner_pk,
        true,
        wsol_mint,
        149_250_000,
        Some(50),
        &forbidden,
    )
    .is_ok());

    // 10. Red-Team CRIT-2: Fake gasless claiming burner as fee payer MUST be blocked!
    let fake_gasless =
        sample_order_with_tx(BASE64.encode(&tx1), 150_000_000, 149_250_000, 50, true);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &fake_gasless,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .is_err());

    // 11. Red-Team CRIT-2: Rogue System::Transfer draining > inAmount + rent headroom MUST be blocked!
    let mut drain_msg = vec![0x80, 1, 0, 1, 3];
    drain_msg.extend_from_slice(&burner_pk.to_bytes());
    drain_msg.extend_from_slice(&[0x77u8; 32]);
    drain_msg.extend_from_slice(&system_program_pubkey().to_bytes());
    drain_msg.extend_from_slice(&[0x42u8; 32]);
    drain_msg.extend_from_slice(&[1, 2, 2, 0, 1, 12]);
    drain_msg.extend_from_slice(&2u32.to_le_bytes()); // System::Transfer
    drain_msg.extend_from_slice(&5_000_000_000u64.to_le_bytes()); // 5 SOL > 1 SOL input!
    drain_msg.push(0);
    let mut drain_wire = vec![1];
    drain_wire.extend_from_slice(&[0u8; 64]);
    drain_wire.extend_from_slice(&drain_msg);
    let order_drain =
        sample_order_with_tx(BASE64.encode(&drain_wire), 150_000_000, 149_250_000, 50, false);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order_drain,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .expect_err("must block excessive System::Transfer drain")
    .contains("SECURITY BLOCK"));

    // 12. Red-Team CRIT-2: Rogue SplToken::CloseAccount routing rent to attacker MUST be blocked!
    let mut close_msg = vec![0x80, 1, 0, 1, 4];
    close_msg.extend_from_slice(&burner_pk.to_bytes());
    close_msg.extend_from_slice(&[0xAAu8; 32]); // some ATA
    close_msg.extend_from_slice(&[0xBBu8; 32]); // attacker dest != burner
    close_msg.extend_from_slice(&spl_token_program_pubkey().to_bytes());
    close_msg.extend_from_slice(&[0x42u8; 32]);
    close_msg.extend_from_slice(&[1, 3, 3, 1, 2, 0, 1, 9]); // CloseAccount(ata, attacker, burner)
    close_msg.push(0);
    let mut close_wire = vec![1];
    close_wire.extend_from_slice(&[0u8; 64]);
    close_wire.extend_from_slice(&close_msg);
    let order_close =
        sample_order_with_tx(BASE64.encode(&close_wire), 150_000_000, 149_250_000, 50, false);
    assert!(validate_jupiter_order_and_tx_before_sign(
        &order_close,
        burner_pk,
        true,
        wsol_mint,
        149_000_000,
        Some(50),
        &forbidden,
    )
    .expect_err("must block CloseAccount to attacker")
    .contains("SECURITY BLOCK"));
}

#[test]
fn clean_round_sol_swap_funding_avoids_rent_dead_zone_and_spl_gas_logic_honors_gasless() {
    let clean = compute_clean_round_sol_swap_funding(1_000_000_000, 2_100_000, 890_880, 1_907_040)
        .expect("clean sol");
    assert_eq!(clean, 1_100_000_000);
    assert!(clean - 1_000_000_000 - 2_100_000 > 1_920_000);

    let small = compute_clean_round_sol_swap_funding(100_000_000, 2_100_000, 890_880, 1_907_040)
        .expect("small sol");
    assert_eq!(small, 150_000_000);

    let mut gasless_order =
        sample_order_with_tx(BASE64.encode([1u8; 100]), 1_000_000_000, 995_000_000, 50, true);
    gasless_order.gasless = true;
    // With flash-sponsor available, gasless USDC -> SOL needs 0 SOL cushion.
    assert_eq!(
        compute_spl_swap_extra_sol_gas(
            &gasless_order,
            &PrivateSwapDestination::ShieldedVault,
            true,
            true
        ),
        None
    );
    // Red-Team MED-5: Without flash-sponsor, ALWAYS reserves clean 0.05 SOL cushion so a burner
    // can NEVER get stranded with 0 SOL if Jupiter flips non-gasless or aborts post-unshield!
    assert_eq!(
        compute_spl_swap_extra_sol_gas(
            &gasless_order,
            &PrivateSwapDestination::ShieldedVault,
            true,
            false
        ),
        Some(50_000_000)
    );
    assert_eq!(
        compute_spl_swap_extra_sol_gas(
            &gasless_order,
            &PrivateSwapDestination::ShieldedVault,
            false,
            true
        ),
        Some(50_000_000)
    );

    let mut non_gasless = gasless_order.clone();
    non_gasless.gasless = false;
    non_gasless.prioritization_fee_lamports = 50_000;
    assert_eq!(
        compute_spl_swap_extra_sol_gas(
            &non_gasless,
            &PrivateSwapDestination::ShieldedVault,
            true,
            true
        ),
        Some(50_000_000)
    );
}

#[tokio::test]
async fn swap_rejects_devnet_ledger_cold_anti_mix_and_active_ghost_cross_link() {
    // 1. Devnet honest rejection
    let dir_dev = tempdir().expect("tempdir");
    let state_dev = DesktopAppState::open_in_dir(dir_dev.path(), Argon2Params::fast_for_tests())
        .expect("open");
    let (vault_dev, _) = state_dev
        .vault_storage
        .create_new("Swap-Devnet-Reject-2026!", NetworkKind::Devnet)
        .expect("create");
    state_dev
        .install_unlocked_vault(vault_dev)
        .expect("install");

    let dev_err = quote_private_jupiter_swap_inner(
        &state_dev,
        PrivateSwapQuoteRequest {
            source: PrivateSwapSource::ShieldedVault,
            destination: PrivateSwapDestination::ShieldedVault,
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 100_000_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect_err("devnet must reject cleanly");
    assert!(dev_err.contains("Solana Mainnet"));

    // 2. Mainnet Ledger Cold Vault anti-mix rejection (direct + ExternalAddress bypass!)
    let dir_main = tempdir().expect("tempdir");
    let state_main = DesktopAppState::open_in_dir(dir_main.path(), Argon2Params::fast_for_tests())
        .expect("open");
    let (mut vault_main, _) = state_main
        .vault_storage
        .create_new("Swap-Mainnet-Policy-2026!", NetworkKind::Mainnet)
        .expect("create");
    let cold_pk = SolanaPubkey::new(
        SigningKey::from_bytes(&[0x55u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let cold_acct = vault_main
        .register_ledger_cold_account(
            "Cold Savings #0".to_string(),
            SolanaDerivationPath::hardened_account(0).expect("path"),
            cold_pk,
        )
        .expect("cold");
    let ghost = vault_main
        .create_ghost_compartment("Active Trader".to_string(), 5_000_000_000, None)
        .expect("ghost");
    state_main
        .install_unlocked_vault(vault_main)
        .expect("install");

    let cold_direct_err = quote_private_jupiter_swap_inner(
        &state_main,
        PrivateSwapQuoteRequest {
            source: PrivateSwapSource::ShieldedVault,
            destination: PrivateSwapDestination::LedgerColdAccount {
                account_id: cold_acct.id.to_string(),
            },
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 100_000_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect_err("Ledger Cold destination must be rejected");
    assert!(cold_direct_err.contains("Swap into Private Wallet first"));

    let cold_bypass_err = quote_private_jupiter_swap_inner(
        &state_main,
        PrivateSwapQuoteRequest {
            source: PrivateSwapSource::ShieldedVault,
            destination: PrivateSwapDestination::ExternalAddress {
                address: cold_pk.to_base58(),
            },
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 100_000_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect_err("ExternalAddress targeting registered Ledger Cold must be rejected");
    assert!(cold_bypass_err.contains("Cold Vault"));

    // 3. Active Ghost -> ExternalAddress anti-link rejection
    let ghost_link_err = quote_private_jupiter_swap_inner(
        &state_main,
        PrivateSwapQuoteRequest {
            source: PrivateSwapSource::ActiveGhost {
                ghost_id: ghost.id.to_string(),
            },
            destination: PrivateSwapDestination::ExternalAddress {
                address: SolanaPubkey::new([0x88u8; 32]).to_base58(),
            },
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 100_000_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect_err("Active Ghost -> ExternalAddress must be blocked");
    assert!(ghost_link_err.contains("Active Ghost"));
}

fn encode_commitment_data_log(index: u64, commitment: [u8; 32], enc: &[u8]) -> String {
    let mut raw = Vec::with_capacity(8 + 8 + 32 + 4 + enc.len());
    raw.extend_from_slice(&anchor_event_discriminator("CommitmentData"));
    raw.extend_from_slice(&index.to_le_bytes());
    raw.extend_from_slice(&commitment);
    raw.extend_from_slice(&(enc.len() as u32).to_le_bytes());
    raw.extend_from_slice(enc);
    format!("Program data: {}", BASE64.encode(raw))
}

fn synthetic_sig(tag: u8) -> String {
    let ch = match tag % 4 {
        0 => '2',
        1 => '3',
        2 => '4',
        _ => '5',
    };
    std::iter::repeat_n(ch, 88).collect()
}

fn parse_query_params(url: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some((_, q)) = url.split_once('?') {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

struct SwapE2eMockState {
    sol_tree: Mutex<LocalPoseidonMerkleTree>,
    usdc_tree: Mutex<LocalPoseidonMerkleTree>,
    sol_pool_txs: Mutex<Vec<PublicPoolTransaction>>,
    usdc_pool_txs: Mutex<Vec<PublicPoolTransaction>>,
    sol_balances: Mutex<BTreeMap<SolanaPubkey, u64>>,
    token_accounts: Mutex<BTreeMap<SolanaPubkey, Vec<ParsedTokenAccount>>>,
    confirmed_sigs: Mutex<BTreeSet<String>>,
    fail_post_swap_sweep: AtomicBool,
    suppress_sweep_confirmation: AtomicBool,
    suppress_post_swap_token_credit: AtomicBool,
    sync_fetches: AtomicUsize,
}

impl SwapE2eMockState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sol_tree: Mutex::new(LocalPoseidonMerkleTree::new_privacy_cash().unwrap()),
            usdc_tree: Mutex::new(LocalPoseidonMerkleTree::new_privacy_cash().unwrap()),
            sol_pool_txs: Mutex::new(Vec::new()),
            usdc_pool_txs: Mutex::new(Vec::new()),
            sol_balances: Mutex::new(BTreeMap::new()),
            token_accounts: Mutex::new(BTreeMap::new()),
            confirmed_sigs: Mutex::new(BTreeSet::new()),
            fail_post_swap_sweep: AtomicBool::new(false),
            suppress_sweep_confirmation: AtomicBool::new(false),
            suppress_post_swap_token_credit: AtomicBool::new(false),
            sync_fetches: AtomicUsize::new(0),
        })
    }

    fn append_sol_commitment(
        &self,
        commitment: [u8; 32],
        enc: Vec<u8>,
        program_ix: Option<Vec<u8>>,
    ) {
        let mut tree = self.sol_tree.lock().unwrap();
        let idx = tree.append(commitment).unwrap();
        let log = encode_commitment_data_log(idx, commitment, &enc);
        let mut txs = self.sol_pool_txs.lock().unwrap();
        let slot = (txs.len() as u64) + 100;
        txs.push(PublicPoolTransaction {
            signature: synthetic_sig(slot as u8),
            slot,
            log_messages: vec![log],
            program_instructions: program_ix.into_iter().collect(),
        });
    }

    fn seed_sol_utxo(&self, amount: u64, keys: &PrivacyCashKeyBundle) {
        let sol_mint = resolve_asset_by_symbol("SOL")
            .unwrap()
            .mint_pubkey(NetworkKind::Mainnet);
        let next_idx = self.sol_tree.lock().unwrap().next_index();
        let utxo = ShieldedUtxo::new_random_v2(
            amount,
            keys.utxo_keypair_v2().pubkey_fr(),
            next_idx,
            sol_mint,
        );
        let comm = utxo.commitment_be().unwrap();
        let enc = encrypt_utxo_v2(keys, &utxo).unwrap();
        self.append_sol_commitment(comm, enc, None);
    }
}

struct SwapMockFeed {
    shared: Arc<SwapE2eMockState>,
}

#[async_trait]
impl PublicChainFeed for SwapMockFeed {
    async fn fetch_tree_account(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<MerkleTreeAccountState, RailError> {
        self.shared.sync_fetches.fetch_add(1, Ordering::SeqCst);
        let program_id =
            SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Mainnet)).unwrap();
        let (sol_tree_pda, _) = derive_sol_tree_pda(&program_id).unwrap();
        let usdc_mint = resolve_asset_by_symbol("USDC")
            .unwrap()
            .mint_pubkey(NetworkKind::Mainnet);
        let (usdc_tree_pda, _) = derive_spl_tree_pda(&program_id, &usdc_mint).unwrap();

        let tree_guard = if *tree_pda == sol_tree_pda {
            self.shared.sol_tree.lock().unwrap()
        } else if *tree_pda == usdc_tree_pda {
            self.shared.usdc_tree.lock().unwrap()
        } else {
            let empty = LocalPoseidonMerkleTree::new_privacy_cash().unwrap();
            let subtrees: [[u8; 32]; 26] = empty.subtrees().try_into().unwrap();
            return Ok(MerkleTreeAccountState {
                authority: SolanaPubkey::new([1u8; 32]),
                next_index: empty.next_index(),
                subtrees,
                root: empty.root(),
                root_history: vec![empty.root(); 100],
                root_index: empty.root_index() as u64,
                max_deposit_amount: 1_000_000_000_000,
                height: PRIVACY_CASH_MERKLE_HEIGHT,
                root_history_size: 100,
                bump: 253,
            });
        };

        let subtrees: [[u8; 32]; 26] = tree_guard.subtrees().try_into().unwrap();
        Ok(MerkleTreeAccountState {
            authority: SolanaPubkey::new([1u8; 32]),
            next_index: tree_guard.next_index(),
            subtrees,
            root: tree_guard.root(),
            root_history: vec![tree_guard.root(); 100],
            root_index: tree_guard.root_index() as u64,
            max_deposit_amount: 1_000_000_000_000,
            height: PRIVACY_CASH_MERKLE_HEIGHT,
            root_history_size: 100,
            bump: 254,
        })
    }

    async fn fetch_global_config(
        &self,
        _config_pda: &SolanaPubkey,
    ) -> Result<GlobalConfigState, RailError> {
        Ok(GlobalConfigState {
            authority: SolanaPubkey::new([9u8; 32]),
            deposit_fee_rate: 0,
            withdrawal_fee_rate: 35,
            fee_error_margin: 500,
            bump: 254,
        })
    }

    async fn fetch_address_lookup_table(
        &self,
        alt_address: &SolanaPubkey,
    ) -> Result<AddressLookupTableAccount, RailError> {
        let program_id =
            SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Mainnet)).unwrap();
        let (sol_tree, _) = derive_sol_tree_pda(&program_id).unwrap();
        let (tree_token, _) = derive_tree_token_pda(&program_id).unwrap();
        let (global_cfg, _) = derive_global_config_pda(&program_id).unwrap();
        let fee_rec = SolanaPubkey::from_base58(PRIVACY_CASH_HOSTED_FEE_RECIPIENT).unwrap();
        Ok(AddressLookupTableAccount {
            key: *alt_address,
            deactivation_slot: u64::MAX,
            last_extended_slot: 0,
            last_extended_slot_start_index: 0,
            authority: None,
            addresses: vec![
                sol_tree,
                tree_token,
                global_cfg,
                fee_rec,
                system_program_pubkey(),
                spl_token_program_pubkey(),
            ],
        })
    }

    async fn fetch_public_pool_txs(
        &self,
        tree_pda: &SolanaPubkey,
        _program_id: &SolanaPubkey,
        after_slot: u64,
    ) -> Result<Vec<PublicPoolTransaction>, RailError> {
        let program_id =
            SolanaPubkey::from_base58(privacy_cash_program_id(NetworkKind::Mainnet)).unwrap();
        let (sol_tree, _) = derive_sol_tree_pda(&program_id).unwrap();
        let list = if *tree_pda == sol_tree {
            self.shared.sol_pool_txs.lock().unwrap().clone()
        } else {
            self.shared.usdc_pool_txs.lock().unwrap().clone()
        };
        Ok(list
            .into_iter()
            .filter(|t| t.slot >= after_slot)
            .collect())
    }

    async fn fetch_latest_blockhash(&self) -> Result<[u8; 32], RailError> {
        Ok([0x77u8; 32])
    }

    async fn fetch_account_lamports(&self, address: &SolanaPubkey) -> Result<u64, RailError> {
        Ok(*self.shared.sol_balances.lock().unwrap().get(address).unwrap_or(&0))
    }

    async fn fetch_owner_token_accounts(
        &self,
        owner: &SolanaPubkey,
    ) -> Result<Vec<ParsedTokenAccount>, RailError> {
        Ok(self
            .shared
            .token_accounts
            .lock()
            .unwrap()
            .get(owner)
            .cloned()
            .unwrap_or_default())
    }

    async fn fetch_rent_exemption_lamports(&self, data_len: usize) -> Result<u64, RailError> {
        Ok(match data_len {
            0 => 890_880,
            9 => 953_520,
            165 => 2_039_280,
            other => (other as u64 + 128) * 6_960,
        })
    }

    async fn fetch_signature_status(
        &self,
        signature: &str,
    ) -> Result<SignatureConfirmationState, RailError> {
        if self.shared.confirmed_sigs.lock().unwrap().contains(signature) {
            Ok(SignatureConfirmationState::Confirmed {
                slot: Some(500_000_000),
            })
        } else {
            Ok(SignatureConfirmationState::NotFound)
        }
    }

    async fn send_raw_transaction(&self, tx_bytes: &[u8]) -> Result<String, RailError> {
        if self.shared.fail_post_swap_sweep.load(Ordering::SeqCst) {
            return Err(RailError::Transport(
                "simulated transient sweep RPC failure".to_string(),
            ));
        }
        let alt_key = RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Mainnet)
            .lookup_table_address
            .unwrap();
        let alt = self.fetch_address_lookup_table(&alt_key).await.unwrap();
        let verified = parse_and_verify_signed_tx(tx_bytes, &[alt])
            .map_err(|e| RailError::Transport(format!("wire verify failed: {e}")))?;
        let sig = synthetic_sig(3);
        if !self.shared.suppress_sweep_confirmation.load(Ordering::SeqCst) {
            self.shared.confirmed_sigs.lock().unwrap().insert(sig.clone());
        }
        if let Some(signer) = verified.signers.first() {
            self.shared.sol_balances.lock().unwrap().insert(*signer, 0);
            self.shared.token_accounts.lock().unwrap().remove(signer);
        }
        Ok(sig)
    }
}

struct SwapMockRelayer {
    shared: Arc<SwapE2eMockState>,
}

#[async_trait]
impl RelayerTransport for SwapMockRelayer {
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
        let recipient = SolanaPubkey::from_base58(&req.recipient)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let ix_data = BASE64
            .decode(&req.serialized_proof)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let parsed = parse_transact_ix_data(&ix_data)?
            .ok_or_else(|| RailError::Protocol("invalid transact ix".to_string()))?;
        let net_amt = (-parsed.ext_data.ext_amount) as u64;
        let enc1 = BASE64
            .decode(&req.encrypted_output1)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        let enc2 = BASE64
            .decode(&req.encrypted_output2)
            .map_err(|e| RailError::Protocol(e.to_string()))?;
        self.shared
            .append_sol_commitment(parsed.proof.output_commitments[0], enc1, Some(ix_data));
        self.shared
            .append_sol_commitment(parsed.proof.output_commitments[1], enc2, None);

        *self
            .shared
            .sol_balances
            .lock()
            .unwrap()
            .entry(recipient)
            .or_insert(0) += net_amt;
        let sig = synthetic_sig(2);
        self.shared.confirmed_sigs.lock().unwrap().insert(sig.clone());
        Ok(sig)
    }

    async fn submit_spl_withdraw(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerSplWithdrawRequest,
    ) -> Result<String, RailError> {
        Ok(synthetic_sig(1))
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
        let feed = SwapMockFeed {
            shared: Arc::clone(&self.shared),
        };
        feed.send_raw_transaction(&raw).await
    }

    async fn submit_flash_sponsor_spl(
        &self,
        _relayer: &RelayerEndpointConfig,
        _req: &RelayerFlashSponsorSplRequest,
    ) -> Result<String, RailError> {
        Ok(synthetic_sig(0))
    }
}

struct MockJupiterTorServer {
    shared: Arc<SwapE2eMockState>,
    order_urls: Mutex<Vec<String>>,
    execute_count: AtomicUsize,
    last_taker: Mutex<Option<SolanaPubkey>>,
}

#[async_trait]
impl TorAuthenticatedHttp for MockJupiterTorServer {
    async fn send_authenticated_tor_request(
        &self,
        _isolation: CompartmentIsolationKey,
        method: TorApiMethod,
        url: &str,
        _content_type: Option<&str>,
        body: Vec<u8>,
        _auth: Option<&TorAuthHeader>,
        _extra_headers: &BTreeMap<String, String>,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        if method == TorApiMethod::Get && url.starts_with("https://api.jup.ag/swap/v2/order?") {
            self.order_urls.lock().unwrap().push(url.to_string());
            let lower = url.to_ascii_lowercase();
            assert!(
                !lower.contains("referral")
                    && !lower.contains("feeaccount")
                    && !lower.contains("platformfeebps"),
                "0% fee invariant violated: {url}"
            );
            let pairs = parse_query_params(url);
            let input_mint = pairs.get("inputMint").cloned().unwrap();
            let output_mint = pairs.get("outputMint").cloned().unwrap();
            let amount: u64 = pairs.get("amount").unwrap().parse().unwrap();
            let taker_opt = pairs.get("taker").cloned();

            let (tx_json, req_id_json) = if let Some(ref taker_b58) = taker_opt {
                let taker_pk = SolanaPubkey::from_base58(taker_b58).unwrap();
                *self.last_taker.lock().unwrap() = Some(taker_pk);
                let unsigned = build_unsigned_v0_swap_tx(taker_pk, None);
                (
                    format!("\"{}\"", BASE64.encode(&unsigned)),
                    "\"jup-req-e2e\"".to_string(),
                )
            } else {
                ("null".to_string(), "null".to_string())
            };

            let out_amount = 150_000_000u64;
            let threshold = 149_250_000u64;
            let resp_body = format!(
                r#"{{
                    "inputMint": "{input_mint}",
                    "outputMint": "{output_mint}",
                    "inAmount": "{amount}",
                    "outAmount": "{out_amount}",
                    "otherAmountThreshold": "{threshold}",
                    "swapMode": "ExactIn",
                    "slippageBps": 50,
                    "priceImpactPct": "-0.05",
                    "routePlan": [{{"percent":100,"bps":10000,"swapInfo":{{"label":"JupiterZ"}}}}],
                    "feeBps": 2,
                    "transaction": {tx_json},
                    "gasless": false,
                    "signatureFeeLamports": 5000,
                    "prioritizationFeeLamports": 0,
                    "rentFeeLamports": 0,
                    "requestId": {req_id_json},
                    "lastValidBlockHeight": "450000000",
                    "swapType": "rfq",
                    "router": "jupiterz",
                    "inUsdValue": 150.0,
                    "outUsdValue": 149.95
                }}"#
            );
            return Ok(PrivacyHttpResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: resp_body.into_bytes(),
            });
        }

        if method == TorApiMethod::Post && url == "https://api.jup.ag/swap/v2/execute" {
            self.execute_count.fetch_add(1, Ordering::SeqCst);
            let req_json: Value = serde_json::from_slice(&body).unwrap();
            let signed_b64 = req_json["signedTransaction"].as_str().unwrap();
            let signed_wire = BASE64.decode(signed_b64).unwrap();
            let verified = parse_and_verify_signed_tx(&signed_wire, &[])
                .expect("submitted Jupiter swap tx must carry valid burner Ed25519 signature");
            let taker_pk = self.last_taker.lock().unwrap().expect("taker set");
            assert_eq!(verified.signers, vec![taker_pk]);

            {
                let mut sols = self.shared.sol_balances.lock().unwrap();
                let bal = sols.entry(taker_pk).or_insert(0);
                *bal = bal.saturating_sub(1_000_000_000);
            }
            if !self
                .shared
                .suppress_post_swap_token_credit
                .load(Ordering::SeqCst)
            {
                let usdc_mint = SolanaPubkey::from_base58(USDC_MAINNET_MINT).unwrap();
                let usdc_ata = derive_associated_token_address(&taker_pk, &usdc_mint).unwrap();
                self.shared
                    .token_accounts
                    .lock()
                    .unwrap()
                    .entry(taker_pk)
                    .or_default()
                    .push(ParsedTokenAccount {
                        address: usdc_ata,
                        program_id: spl_token_program_pubkey(),
                        program_kind: TokenProgramKind::SplToken,
                        lamports: 2_039_280,
                        mint: usdc_mint,
                        owner: taker_pk,
                        amount: 150_000_000,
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
                    });
            }

            let swap_sig =
                "5JupSwapConfirmedSig1111111111111111111111111111111111111111111111111111111111";
            self.shared
                .confirmed_sigs
                .lock()
                .unwrap()
                .insert(swap_sig.to_string());
            let resp_body = format!(
                r#"{{"status":"Success","signature":"{swap_sig}","inputAmountResult":"1000000000","outputAmountResult":"150000000"}}"#
            );
            return Ok(PrivacyHttpResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: resp_body.into_bytes(),
            });
        }

        Err(NetPrivacyError::RequestFailed(format!(
            "unexpected URL: {url}"
        )))
    }
}

fn setup_mainnet_swap_harness(
    fail_post_swap_sweep: bool,
) -> (
    tempfile::TempDir,
    DesktopAppState,
    Arc<SwapE2eMockState>,
    Arc<MockJupiterTorServer>,
) {
    let dir = tempdir().expect("tempdir");
    let state = DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests())
        .expect("open");
    let (vault, _) = state
        .vault_storage
        .create_new("Mainnet-Swap-E2E-Password-2026!", NetworkKind::Mainnet)
        .expect("create");

    let pc_keys = PrivacyCashKeyBundle::derive_from_vault_keys(vault.shielded_keys()).unwrap();
    let shared = SwapE2eMockState::new();
    shared.seed_sol_utxo(5_000_000_000, &pc_keys);
    shared
        .fail_post_swap_sweep
        .store(fail_post_swap_sweep, Ordering::SeqCst);

    let feed = Arc::new(SwapMockFeed {
        shared: Arc::clone(&shared),
    });
    let relayer = Arc::new(SwapMockRelayer {
        shared: Arc::clone(&shared),
    });
    let prover: Arc<dyn LocalGroth16Prover> = Arc::new(DeterministicMockProver);
    let pc_client = Arc::new(
        PrivacyCashClient::new(
            NetworkKind::Mainnet,
            vault.shielded_keys(),
            Arc::clone(&prover),
            feed,
            relayer,
            Arc::clone(&state.public_cache),
        )
        .expect("pc client"),
    );

    state.install_unlocked_vault(vault).expect("install");
    state.install_test_prover(prover);
    state.install_test_privacy_client(pc_client);
    let mock_jup = Arc::new(MockJupiterTorServer {
        shared: Arc::clone(&shared),
        order_urls: Mutex::new(Vec::new()),
        execute_count: AtomicUsize::new(0),
        last_taker: Mutex::new(None),
    });
    state.install_test_mullvad_tor_http(Arc::clone(&mock_jup) as _);

    (dir, state, shared, mock_jup)
}

#[tokio::test]
async fn flow_a_private_wallet_to_private_wallet_swap_unshields_swaps_sweeps_retires_and_syncs() {
    let (_dir, state, shared, mock_jup) = setup_mainnet_swap_harness(false);

    let pc = state.require_privacy_client().unwrap();
    pc.sync_asset("SOL").await.expect("sync sol");
    assert_eq!(pc.shielded_balance_units("SOL").unwrap(), 5_000_000_000);

    let quote = quote_private_jupiter_swap_inner(
        &state,
        PrivateSwapQuoteRequest {
            source: PrivateSwapSource::ShieldedVault,
            destination: PrivateSwapDestination::ShieldedVault,
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 1_000_000_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect("quote ok");
    assert_eq!(quote.latet_fee_bps, 0);
    assert_eq!(quote.out_amount_units, 150_000_000);
    assert_eq!(quote.unshield_funding_units, Some(1_100_000_000));

    let syncs_before = shared.sync_fetches.load(Ordering::SeqCst);
    let receipt = execute_private_jupiter_swap_inner(
        &state,
        PrivateSwapExecuteRequest {
            source: PrivateSwapSource::ShieldedVault,
            destination: PrivateSwapDestination::ShieldedVault,
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 1_000_000_000,
            expected_out_amount_units: quote.out_amount_units,
            min_out_amount_units: quote.min_out_amount_units,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect("flow A swap ok");

    assert_eq!(receipt.input_asset, "SOL");
    assert_eq!(receipt.output_asset, "USDC");
    assert_eq!(receipt.out_amount_units, 150_000_000);
    assert!(receipt.unshield_signature.is_some());
    assert!(receipt.swap_signature.starts_with("5JupSwapConfirmedSig"));
    assert!(
        !receipt.sweep_signatures.is_empty(),
        "auto clean sweep must execute"
    );
    assert!(
        receipt.burner_retired,
        "burner Ghost must be permanently retired on clean sweep success"
    );
    assert!(!receipt.auto_sweep_pending_recovery);
    assert!(receipt.recovery_note.is_none());
    assert_eq!(
        mock_jup.execute_count.load(Ordering::SeqCst),
        1,
        "strictly 0 retries on execute"
    );
    assert!(
        shared.sync_fetches.load(Ordering::SeqCst) > syncs_before,
        "post-tx sync must run automatically on input & output assets"
    );

    let burner_id = uuid::Uuid::parse_str(receipt.burner_ghost_id.as_ref().unwrap()).unwrap();
    let guard = state.unlocked_vault.lock().unwrap();
    let burner = guard
        .as_ref()
        .unwrap()
        .get_ghost_compartment(burner_id)
        .expect("burner exists");
    assert!(matches!(burner.status, GhostStatus::Retired { .. }));
}

#[tokio::test]
async fn flow_a_partial_failure_keeps_burner_ghost_active_for_failsafe_recovery() {
    let (_dir, state, _shared, mock_jup) = setup_mainnet_swap_harness(true);
    let pc = state.require_privacy_client().unwrap();
    pc.sync_asset("SOL").await.expect("sync sol");

    let receipt = execute_private_jupiter_swap_inner(
        &state,
        PrivateSwapExecuteRequest {
            source: PrivateSwapSource::ShieldedVault,
            destination: PrivateSwapDestination::ShieldedVault,
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 1_000_000_000,
            expected_out_amount_units: 150_000_000,
            min_out_amount_units: 149_250_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect("confirmed swap must return fail-safe recovery receipt rather than hiding sig");

    assert!(receipt.swap_signature.starts_with("5JupSwapConfirmedSig"));
    assert!(
        !receipt.burner_retired,
        "MUST NOT retire burner Ghost when auto-sweep fails!"
    );
    assert!(receipt.auto_sweep_pending_recovery);
    assert!(
        receipt
            .recovery_note
            .as_deref()
            .unwrap_or("")
            .contains("kept ACTIVE"),
        "recovery note must instruct user to recover in Ghosts"
    );
    assert_eq!(mock_jup.execute_count.load(Ordering::SeqCst), 1);

    let burner_id = uuid::Uuid::parse_str(receipt.burner_ghost_id.as_ref().unwrap()).unwrap();
    let guard = state.unlocked_vault.lock().unwrap();
    let burner = guard
        .as_ref()
        .unwrap()
        .get_ghost_compartment(burner_id)
        .expect("burner exists");
    assert!(
        matches!(burner.status, GhostStatus::Active),
        "burner Ghost MUST remain Active for fail-safe recovery"
    );
}

#[tokio::test]
async fn flow_b1_new_fresh_ghost_and_flow_c_active_ghost_swaps_work_end_to_end() {
    let (_dir, state, shared, mock_jup) = setup_mainnet_swap_harness(false);
    let pc = state.require_privacy_client().unwrap();
    pc.sync_asset("SOL").await.expect("sync sol");

    // 1. Flow B1: Private Wallet -> New Fresh Ghost
    let receipt_b1 = execute_private_jupiter_swap_inner(
        &state,
        PrivateSwapExecuteRequest {
            source: PrivateSwapSource::ShieldedVault,
            destination: PrivateSwapDestination::NewFreshGhost {
                label: Some("Fresh USDC Ghost".to_string()),
            },
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 1_000_000_000,
            expected_out_amount_units: 150_000_000,
            min_out_amount_units: 149_250_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect("flow B1 ok");

    assert!(!receipt_b1.burner_retired);
    assert!(!receipt_b1.auto_sweep_pending_recovery);
    assert!(receipt_b1.sweep_signatures.is_empty());
    let dest_id = uuid::Uuid::parse_str(receipt_b1.destination_ghost_id.as_ref().unwrap()).unwrap();
    let dest_pk = {
        let guard = state.unlocked_vault.lock().unwrap();
        let g = guard
            .as_ref()
            .unwrap()
            .get_ghost_compartment(dest_id)
            .expect("dest ghost");
        assert_eq!(g.label, "Fresh USDC Ghost");
        assert!(matches!(g.status, GhostStatus::Active));
        g.pubkey
    };

    // 2. Flow C: Active Ghost -> Private Wallet (swaps directly from Ghost, then auto Clean-Sweeps & Retires!)
    shared
        .sol_balances
        .lock()
        .unwrap()
        .insert(dest_pk, 1_100_000_000);
    let receipt_c = execute_private_jupiter_swap_inner(
        &state,
        PrivateSwapExecuteRequest {
            source: PrivateSwapSource::ActiveGhost {
                ghost_id: dest_id.to_string(),
            },
            destination: PrivateSwapDestination::ShieldedVault,
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 1_000_000_000,
            expected_out_amount_units: 150_000_000,
            min_out_amount_units: 149_250_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect("flow C ok");

    assert!(receipt_c.unshield_signature.is_none(), "Flow C must NOT unshield");
    assert!(receipt_c.burner_retired, "Flow C -> Private Wallet must Clean-Sweep & Retire");
    assert!(!receipt_c.sweep_signatures.is_empty());
    assert_eq!(mock_jup.execute_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn red_team_crit1_unconfirmed_or_lagged_sweep_never_retires_burner_and_flow_c_requires_spl_rent() {
    // 1. Lagged RPC output (`getTokenAccountsByOwner` returns [] after swap): MUST NOT retire burner!
    let (_dir1, state1, shared1, _jup1) = setup_mainnet_swap_harness(false);
    shared1
        .suppress_post_swap_token_credit
        .store(true, Ordering::SeqCst);
    state1.require_privacy_client().unwrap().sync_asset("SOL").await.unwrap();
    let r_lag = execute_private_jupiter_swap_inner(
        &state1,
        PrivateSwapExecuteRequest {
            source: PrivateSwapSource::ShieldedVault,
            destination: PrivateSwapDestination::ShieldedVault,
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 1_000_000_000,
            expected_out_amount_units: 150_000_000,
            min_out_amount_units: 149_250_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect("lagged output must return recovery receipt");
    assert!(!r_lag.burner_retired, "CRIT-1: lagged RPC output MUST NOT retire burner Ghost");
    assert!(r_lag.auto_sweep_pending_recovery);
    let b1_id = uuid::Uuid::parse_str(r_lag.burner_ghost_id.as_ref().unwrap()).unwrap();
    assert!(matches!(
        state1
            .unlocked_vault
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .get_ghost_compartment(b1_id)
            .unwrap()
            .status,
        GhostStatus::Active
    ));

    // 2. Dropped/unconfirmed sweep tx signature (`NotFound` on Plane 2): MUST NOT retire burner!
    let (_dir2, state2, shared2, _jup2) = setup_mainnet_swap_harness(false);
    shared2
        .suppress_sweep_confirmation
        .store(true, Ordering::SeqCst);
    state2.require_privacy_client().unwrap().sync_asset("SOL").await.unwrap();
    let r_drop = execute_private_jupiter_swap_inner(
        &state2,
        PrivateSwapExecuteRequest {
            source: PrivateSwapSource::ShieldedVault,
            destination: PrivateSwapDestination::ShieldedVault,
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 1_000_000_000,
            expected_out_amount_units: 150_000_000,
            min_out_amount_units: 149_250_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect("unconfirmed sweep must return recovery receipt");
    assert!(!r_drop.burner_retired, "CRIT-1: unconfirmed sweep tx MUST NOT delete burner key");
    assert!(r_drop.auto_sweep_pending_recovery);
    let b2_id = uuid::Uuid::parse_str(r_drop.burner_ghost_id.as_ref().unwrap()).unwrap();
    assert!(matches!(
        state2
            .unlocked_vault
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .get_ghost_compartment(b2_id)
            .unwrap()
            .status,
        GhostStatus::Active
    ));

    // 3. Flow C1 (`ActiveGhost -> ShieldedVault` `SOL -> USDC`) with exact 1.0 SOL (0 leftover for SPL nullifier rent):
    // MUST be rejected pre-flight BEFORE swapping!
    let ghost = {
        let mut guard = state2.unlocked_vault.lock().unwrap();
        guard
            .as_mut()
            .unwrap()
            .create_ghost_compartment("Exact 1 SOL Ghost".to_string(), 2_000_000_000, None)
            .unwrap()
    };
    shared2
        .sol_balances
        .lock()
        .unwrap()
        .insert(ghost.pubkey, 1_000_000_000);
    let err = execute_private_jupiter_swap_inner(
        &state2,
        PrivateSwapExecuteRequest {
            source: PrivateSwapSource::ActiveGhost {
                ghost_id: ghost.id.to_string(),
            },
            destination: PrivateSwapDestination::ShieldedVault,
            input_asset: "SOL".to_string(),
            output_asset: "USDC".to_string(),
            amount_units: 1_000_000_000,
            expected_out_amount_units: 150_000_000,
            min_out_amount_units: 149_250_000,
            slippage_bps: Some(50),
            relayer_url: None,
        },
    )
    .await
    .expect_err("CRIT-1: Flow C1 without SPL nullifier rent leftover must reject pre-flight");
    assert!(err.contains("nullifier rent"));
}
