//! Adversarial & security verification suite for `zk-wallet-core`.
//!
//! Tests negative/hostile scenarios across vault cryptography, Windows DPAPI,
//! secret redaction, Ghost Compartment isolation, Ledger Cold-Storage guardrails,
//! Ledger USB HID/APDU framing, public SQLite schema isolation, and live Win32
//! clipboard exclusion + auto-wipe.

use ed25519_dalek::{SigningKey, Verifier, VerifyingKey};
use std::collections::VecDeque;
use std::fs;
use std::sync::Mutex;
#[cfg(windows)]
use std::time::Duration;
use tempfile::tempdir;
#[cfg(windows)]
use zk_wallet_core::clipboard::SecureClipboard;
use zk_wallet_core::dpapi::default_os_key_protector;
use zk_wallet_core::ghost::{GhostExportRequest, GhostRiskBadge};
use zk_wallet_core::ledger::{
    decode_hid_apdu_frames, encode_hid_apdu_frames, ApduCommand, ApduResponse,
    ColdStorageGuardrails, LedgerSolanaClient, LedgerSolanaSigner, LedgerTransport,
    INS_GET_APP_CONFIGURATION, INS_GET_PUBKEY, INS_SIGN_MESSAGE, LEDGER_SOLANA_CLA, P2_EXTEND,
    P2_INIT, P2_MORE,
};
use zk_wallet_core::policy::{
    check_key_export_policy, InflowSource, KeyScope, OutflowDestination, PolicyViolation,
    TxWireVersion, LAMPORTS_PER_SOL,
};
use zk_wallet_core::public_cache::{CommitmentRecord, PublicSyncCache};
use zk_wallet_core::signer::{KeyProvider, LocalGhostSigner, SignerKind, WalletSigner};
use zk_wallet_core::types::{NetworkKind, SolanaDerivationPath, SolanaPubkey};
use zk_wallet_core::vault::{Argon2Params, VaultStorage};
use zk_wallet_core::WalletError;

fn test_vault_storage(dir: &std::path::Path) -> VaultStorage {
    VaultStorage::with_config(
        dir.join("zk_test.vault"),
        Argon2Params::fast_for_tests(),
        default_os_key_protector(),
    )
}

#[test]
fn vault_wrong_password_and_tamper_attacks_fail_closed() {
    let dir = tempdir().expect("tempdir");
    let storage = test_vault_storage(dir.path());

    // Weak password rejected.
    assert!(matches!(
        storage.create_new("short123", NetworkKind::Devnet),
        Err(WalletError::WeakPassword(_))
    ));

    let password = "Correct-Horse-Battery-Staple-2026!";
    let (vault, mnemonic) = storage
        .create_new(password, NetworkKind::Devnet)
        .expect("vault creation must succeed");
    let expected_pub = vault.shielded_public_keys();
    drop(vault);

    // Wrong password rejected.
    assert!(matches!(
        storage.unlock("Wrong-Horse-Battery-Staple-2026!"),
        Err(WalletError::VaultAuthenticationFailed)
    ));

    // Correct password unlocks and restores exact Shielded public keys.
    let unlocked = storage.unlock(password).expect("valid unlock");
    assert_eq!(unlocked.shielded_public_keys(), expected_pub);
    drop(unlocked);

    let original_raw = fs::read(storage.path()).expect("read vault");
    let original_str = String::from_utf8(original_raw.clone()).expect("utf8 json");

    // On-disk envelope MUST NOT contain plaintext mnemonic or any consecutive 2-word mnemonic
    // phrase (single BIP-39 words like "magic" can legitimately collide with VaultHeader's
    // `"magic"` JSON key name, so we also assert the JSON schema contains ONLY expected header
    // and ciphertext fields and zero extra/secret keys).
    assert!(
        !original_str.contains(mnemonic.as_str()),
        "full mnemonic leaked into encrypted vault file"
    );
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    assert_eq!(words.len(), 24);
    for pair in words.windows(2) {
        let bigram = format!("{} {}", pair[0], pair[1]);
        assert!(
            !original_str.contains(&bigram),
            "mnemonic phrase leaked into encrypted vault file"
        );
    }
    let env_schema: serde_json::Value = serde_json::from_slice(&original_raw).expect("parse json");
    let top_keys: std::collections::BTreeSet<&str> = env_schema
        .as_object()
        .expect("top-level object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        top_keys,
        std::collections::BTreeSet::from(["header", "ciphertext_b64"]),
        "unexpected top-level keys in encrypted vault file"
    );
    let header_keys: std::collections::BTreeSet<&str> = env_schema["header"]
        .as_object()
        .expect("header object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        header_keys,
        std::collections::BTreeSet::from([
            "magic",
            "version",
            "argon2",
            "salt_b64",
            "os_protector",
            "dpapi_wrapped_pepper_b64",
            "nonce_b64",
        ]),
        "unexpected header keys in encrypted vault file"
    );

    // Attack 1: Tamper ciphertext byte -> AEAD tag fails.
    let mut env_ct: serde_json::Value = serde_json::from_slice(&original_raw).expect("parse json");
    let ct_b64 = env_ct["ciphertext_b64"].as_str().expect("ct").to_string();
    let mut ct_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &ct_b64,
    )
    .expect("b64");
    ct_bytes[0] ^= 0x01;
    env_ct["ciphertext_b64"] = serde_json::Value::String(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        &ct_bytes,
    ));
    fs::write(storage.path(), serde_json::to_vec(&env_ct).expect("ser")).expect("write");
    assert!(
        matches!(
            storage.unlock(password),
            Err(WalletError::VaultAuthenticationFailed)
        ),
        "tampered ciphertext must fail authentication"
    );

    // Attack 2: Tamper authenticated header AAD (os_protector label) -> AEAD fails.
    let mut env_aad: serde_json::Value = serde_json::from_slice(&original_raw).expect("parse json");
    env_aad["header"]["os_protector"] = serde_json::Value::String("tampered-backend".to_string());
    fs::write(storage.path(), serde_json::to_vec(&env_aad).expect("ser")).expect("write");
    assert!(
        matches!(
            storage.unlock(password),
            Err(WalletError::VaultAuthenticationFailed)
        ),
        "tampered AAD header must fail authentication"
    );

    // Attack 3: Tamper DPAPI-wrapped device pepper -> fails before/during unlock.
    let mut env_dpapi: serde_json::Value =
        serde_json::from_slice(&original_raw).expect("parse json");
    let pep_b64 = env_dpapi["header"]["dpapi_wrapped_pepper_b64"]
        .as_str()
        .expect("pepper")
        .to_string();
    let mut pep_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &pep_b64,
    )
    .expect("b64");
    let mid = pep_bytes.len() / 2;
    pep_bytes[mid] ^= 0xFF;
    env_dpapi["header"]["dpapi_wrapped_pepper_b64"] = serde_json::Value::String(
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &pep_bytes),
    );
    fs::write(storage.path(), serde_json::to_vec(&env_dpapi).expect("ser")).expect("write");
    assert!(
        matches!(
            storage.unlock(password),
            Err(WalletError::VaultAuthenticationFailed)
        ),
        "tampered DPAPI pepper must fail authentication"
    );

    // Restore original and verify nonce rotates on save.
    fs::write(storage.path(), &original_raw).expect("restore");
    let v = storage.unlock(password).expect("unlock restored");
    let nonce_before = serde_json::from_slice::<serde_json::Value>(&original_raw).expect("json")
        ["header"]["nonce_b64"]
        .as_str()
        .expect("nonce")
        .to_string();
    v.save().expect("resave");
    let after_raw = fs::read(storage.path()).expect("read after");
    let nonce_after = serde_json::from_slice::<serde_json::Value>(&after_raw).expect("json")
        ["header"]["nonce_b64"]
        .as_str()
        .expect("nonce")
        .to_string();
    assert_ne!(
        nonce_before, nonce_after,
        "each vault save must rotate to a fresh random 24-byte XChaCha20 nonce"
    );
}

#[test]
fn debug_formatting_redacts_all_secrets() {
    let dir = tempdir().expect("tempdir");
    let storage = test_vault_storage(dir.path());
    let (mut vault, mnemonic) = storage
        .create_new("Zero-Secret-Logs-Password-2026!", NetworkKind::Mainnet)
        .expect("create vault");

    let ghost = vault
        .create_ghost_compartment("Axiom Burner".to_string(), 5 * LAMPORTS_PER_SOL, None)
        .expect("create ghost");
    let exported = vault
        .export_ghost_private_key(
            ghost.id,
            GhostExportRequest {
                acknowledged_same_account_warning: true,
            },
        )
        .expect("export ghost");

    let vault_debug = format!("{vault:?}");
    let shielded_debug = format!("{:?}", vault.shielded_keys());
    let spending_hex = hex::encode(vault.shielded_keys().spending_key_bytes());
    let viewing_hex = hex::encode(vault.shielded_keys().viewing_secret_bytes());
    let nullifier_hex = hex::encode(vault.shielded_keys().nullifier_key_bytes());

    assert!(vault_debug.contains("[REDACTED]"));
    assert!(shielded_debug.contains("[REDACTED]"));
    assert!(!vault_debug.contains(mnemonic.as_str()));
    assert!(!vault_debug.contains(exported.as_str()));
    assert!(!vault_debug.contains(&spending_hex));
    assert!(!vault_debug.contains(&viewing_hex));
    assert!(!vault_debug.contains(&nullifier_hex));
    assert!(!shielded_debug.contains(&spending_hex));
    assert!(!shielded_debug.contains(&viewing_hex));
    assert!(!shielded_debug.contains(&nullifier_hex));
}

#[test]
fn ghost_compartments_are_cryptographically_independent_and_enforce_all_guardrails() {
    let dir1 = tempdir().expect("dir1");
    let dir2 = tempdir().expect("dir2");
    let s1 = test_vault_storage(dir1.path());
    let s2 = test_vault_storage(dir2.path());

    let (mut v1, mnemonic) = s1
        .create_new("Independent-Ghost-Password-2026!", NetworkKind::Mainnet)
        .expect("create v1");
    let mut v2 = s2
        .import_mnemonic(
            "Independent-Ghost-Password-2026!",
            &mnemonic,
            NetworkKind::Mainnet,
        )
        .expect("import v2");

    // Same mnemonic deterministically recovers identical Shielded Vault keys,
    // while one-time Stealth Receive addresses are generated from independent OsRng entropy
    // stored encrypted inside `.vault` (ZERO derivation link to Master Vault, Ledger, or Ghosts!).
    assert_eq!(v1.shielded_public_keys(), v2.shielded_public_keys());
    let r1 = v1
        .generate_stealth_receive_address("CEX #1".to_string())
        .expect("r1");
    let r2 = v2
        .generate_stealth_receive_address("CEX #1".to_string())
        .expect("r2");
    assert_ne!(
        r1.address, r2.address,
        "one-time Stealth Receive addresses must use independent OsRng keys with zero Master Vault derivation link"
    );
    assert!(!r1.used);
    // Stealth Receive key can sign while active, then is permanently retired & wiped after sweep.
    let stealth_sig = v1
        .sign_with_stealth(r1.index, b"stealth-auto-shield-msg")
        .expect("active stealth signs");
    let r1_pk = SolanaPubkey::from_base58(&r1.address).expect("pk");
    let r1_vk = VerifyingKey::from_bytes(&r1_pk.to_bytes()).expect("vk");
    r1_vk
        .verify(
            b"stealth-auto-shield-msg",
            &ed25519_dalek::Signature::from_bytes(&stealth_sig.to_bytes()),
        )
        .expect("stealth signature must verify");
    let retired_r1 = v1
        .retire_stealth_receive_address(
            r1.index,
            "Auto-shielded to Privacy Cash".to_string(),
            Some("sim_stealth_sig_1".to_string()),
        )
        .expect("retire stealth");
    assert!(retired_r1.used);
    assert!(matches!(
        v1.sign_with_stealth(r1.index, b"reuse-attempt"),
        Err(WalletError::StealthAddressRetired)
    ));
    assert_eq!(
        check_key_export_policy(KeyScope::StealthReceive, None, true),
        Err(PolicyViolation::MasterOrColdKeyExportForbidden)
    );

    // Ghost Compartments generated from identical master mnemonic MUST be completely independent!
    let g1 = v1
        .create_ghost_compartment(
            "Jupiter".to_string(),
            10 * LAMPORTS_PER_SOL,
            Some("https://JUP.AG/".to_string()),
        )
        .expect("g1");
    let g2 = v2
        .create_ghost_compartment(
            "Jupiter".to_string(),
            10 * LAMPORTS_PER_SOL,
            Some("https://jup.ag".to_string()),
        )
        .expect("g2");
    assert_ne!(
        g1.pubkey, g2.pubkey,
        "Ghost Compartment keys must be independent OsRng Ed25519 keys with zero master derivation link"
    );
    assert_eq!(g1.bound_origin.as_deref(), Some("https://jup.ag"));
    assert_eq!(g1.risk_badge(), GhostRiskBadge::Isolated);

    // Duplicate active origin binding rejected inside same vault.
    assert!(matches!(
        v1.create_ghost_compartment(
            "Second Jupiter".to_string(),
            5 * LAMPORTS_PER_SOL,
            Some("https://jup.ag".to_string())
        ),
        Err(WalletError::PolicyViolation(
            PolicyViolation::OriginAlreadyBoundToAnotherGhost
        ))
    ));

    // Malformed origin with path rejected.
    assert!(matches!(
        v1.create_ghost_compartment(
            "Bad Origin".to_string(),
            5 * LAMPORTS_PER_SOL,
            Some("https://jup.ag/swap?input=SOL".to_string())
        ),
        Err(WalletError::InvalidOrigin(_))
    ));

    // Strict per-origin authorization.
    assert!(g1.authorize_origin("https://jup.ag").is_ok());
    assert!(matches!(
        g1.authorize_origin("https://raydium.io"),
        Err(WalletError::PolicyViolation(
            PolicyViolation::OriginBindingMismatch
        ))
    ));

    // Funding cap enforcement.
    assert!(matches!(
        v1.create_ghost_compartment("Zero Cap".to_string(), 0, None),
        Err(WalletError::PolicyViolation(
            PolicyViolation::MissingFundingCap
        ))
    ));
    let funded = v1
        .record_ghost_funding(g1.id, 10 * LAMPORTS_PER_SOL)
        .expect("funding up to exact cap succeeds");
    assert_eq!(funded.total_funded_lamports, 10 * LAMPORTS_PER_SOL);
    assert!(matches!(
        v1.record_ghost_funding(g1.id, 1),
        Err(WalletError::PolicyViolation(
            PolicyViolation::GhostFundingCapExceeded { .. }
        ))
    ));

    // Master Vault non-export invariant.
    assert_eq!(
        check_key_export_policy(KeyScope::MasterMnemonic, Some(g1.policy_state()), true),
        Err(PolicyViolation::MasterOrColdKeyExportForbidden)
    );

    // Ghost export requires explicit terminal warning acknowledgment.
    assert!(matches!(
        v1.export_ghost_private_key(
            g1.id,
            GhostExportRequest {
                acknowledged_same_account_warning: false,
            }
        ),
        Err(WalletError::PolicyViolation(
            PolicyViolation::TerminalWarningNotAcknowledged
        ))
    ));

    // Valid Ghost export returns 64-byte Solana base58 keypair matching `g1.pubkey` and raises risk badge.
    let keypair_b58 = v1
        .export_ghost_private_key(
            g1.id,
            GhostExportRequest {
                acknowledged_same_account_warning: true,
            },
        )
        .expect("acknowledged export succeeds");
    let raw_kp = bs58::decode(keypair_b58.as_str()).into_vec().expect("b58");
    assert_eq!(raw_kp.len(), 64);
    assert_eq!(&raw_kp[32..64], &g1.pubkey.to_bytes());
    let g1_after_export = v1.get_ghost_compartment(g1.id).expect("exists");
    assert_eq!(g1_after_export.risk_badge(), GhostRiskBadge::ExportedHighRisk);

    // LocalGhostSigner & KeyProvider produce valid verifiable Ed25519 signature.
    let msg = b"solana-tx-message-test-payload";
    let signer = LocalGhostSigner::new(&v1, g1.id).expect("signer");
    assert_eq!(signer.kind(), SignerKind::LocalGhost);
    let sig = signer
        .sign_transaction_message(msg, TxWireVersion::V0)
        .expect("sign");
    let vk = VerifyingKey::from_bytes(&g1.pubkey.to_bytes()).expect("vk");
    vk.verify(msg, &ed25519_dalek::Signature::from_bytes(&sig.to_bytes()))
        .expect("Ed25519 signature must verify");
    assert_eq!(v1.list_public_keys(), vec![(g1.pubkey, SignerKind::LocalGhost)]);

    // Retiring permanently locks Ghost and destroys its private key.
    let retired = v1
        .retire_ghost_compartment(g1.id, "Clean Sweep complete".to_string())
        .expect("retire");
    assert_eq!(retired.risk_badge(), GhostRiskBadge::RetiredLocked);

    assert!(matches!(
        v1.sign_with_ghost(g1.id, msg),
        Err(WalletError::GhostRetired)
    ));
    assert!(matches!(
        v1.export_ghost_private_key(
            g1.id,
            GhostExportRequest {
                acknowledged_same_account_warning: true,
            }
        ),
        Err(WalletError::GhostRetired)
    ));
    assert!(matches!(
        v1.record_ghost_funding(g1.id, LAMPORTS_PER_SOL),
        Err(WalletError::PolicyViolation(PolicyViolation::GhostRetired))
    ));
    assert!(matches!(
        retired.authorize_origin("https://jup.ag"),
        Err(WalletError::PolicyViolation(PolicyViolation::GhostRetired))
    ));
    assert!(v1.list_public_keys().is_empty());

    // Retirement persists across vault reload.
    drop(v1);
    let reloaded = s1
        .unlock("Independent-Ghost-Password-2026!")
        .expect("reload");
    assert!(matches!(
        reloaded.sign_with_ghost(g1.id, msg),
        Err(WalletError::GhostRetired)
    ));
}

struct MockLedgerTransport {
    recorded: Mutex<Vec<ApduCommand>>,
    responses: Mutex<VecDeque<ApduResponse>>,
}

impl MockLedgerTransport {
    fn with_responses(responses: Vec<ApduResponse>) -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        }
    }

    fn take_recorded(&self) -> Vec<ApduCommand> {
        self.recorded.lock().expect("lock").clone()
    }
}

impl LedgerTransport for MockLedgerTransport {
    fn exchange(&self, command: &ApduCommand) -> Result<ApduResponse, WalletError> {
        self.recorded.lock().expect("lock").push(command.clone());
        self.responses
            .lock()
            .expect("lock")
            .pop_front()
            .ok_or_else(|| WalletError::LedgerTransport("mock queue empty".to_string()))
    }
}

#[test]
fn ledger_cold_storage_guardrails_and_hid_apdu_protocol() {
    // Derivation path validation.
    let valid_path = SolanaDerivationPath::parse("m/44'/501'/0'/0'").expect("valid path");
    assert_eq!(valid_path.to_string(), "m/44'/501'/0'/0'");
    assert!(SolanaDerivationPath::parse("m/44'/501'/0/0").is_err()); // unhardened rejected
    assert!(SolanaDerivationPath::parse("m/44'/60'/0'/0'").is_err()); // ETH coin rejected
    assert!(SolanaDerivationPath::parse("m/44'/501'/0'/1'").is_err()); // non-zero change rejected

    // HID framing roundtrip for multi-frame APDU (> 64 bytes).
    let long_apdu: Vec<u8> = (0u8..=200).collect();
    let frames = encode_hid_apdu_frames(&long_apdu).expect("encode frames");
    assert!(frames.len() >= 4);
    let mut resp_payload = long_apdu.clone();
    resp_payload.extend_from_slice(&[0x90, 0x00]);
    let resp_frames = encode_hid_apdu_frames(&resp_payload).expect("encode resp");
    let decoded = decode_hid_apdu_frames(&resp_frames).expect("decode resp");
    assert_eq!(decoded.status_word, 0x9000);
    assert_eq!(decoded.data, long_apdu);

    // Ledger Solana APDU client tests: app config, get pubkey, multi-chunk sign, v1 rejection.
    let hw_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let hw_pub_bytes = hw_key.verifying_key().to_bytes();
    let fake_sig = [0x99u8; 64];

    let transport = MockLedgerTransport::with_responses(vec![
        // INS_GET_APP_CONFIGURATION
        ApduResponse {
            data: vec![1, 0, 1, 7, 2],
            status_word: 0x9000,
        },
        // INS_GET_PUBKEY
        ApduResponse {
            data: hw_pub_bytes.to_vec(),
            status_word: 0x9000,
        },
        // INS_SIGN_MESSAGE chunk 1 (intermediate ack)
        ApduResponse {
            data: vec![],
            status_word: 0x9000,
        },
        // INS_SIGN_MESSAGE chunk 2 (final signature)
        ApduResponse {
            data: fake_sig.to_vec(),
            status_word: 0x9000,
        },
        // User rejection status word 0x6985
        ApduResponse {
            data: vec![],
            status_word: 0x6985,
        },
    ]);

    let client = LedgerSolanaClient::new(transport);
    let cfg = client.get_app_config().expect("app config");
    assert!(cfg.blind_signing_enabled);
    assert_eq!((cfg.version_major, cfg.version_minor, cfg.version_patch), (1, 7, 2));

    let signer = LedgerSolanaSigner::connect(client, valid_path, true).expect("connect");
    assert_eq!(signer.pubkey(), SolanaPubkey::new(hw_pub_bytes));
    assert_eq!(signer.kind(), SignerKind::LedgerHardwareCold);

    // SIMD-0385 Transaction v1 MUST be rejected BEFORE sending any APDU!
    assert!(matches!(
        signer.sign_transaction_message(&[0x01; 64], TxWireVersion::V1Simd0385),
        Err(WalletError::PolicyViolation(
            PolicyViolation::LedgerUnsupportedTxV1
        ))
    ));

    // Multi-chunk v0 transaction (> 255 bytes payload) succeeds across 2 APDUs.
    let large_tx_msg = vec![0xABu8; 300];
    let sig = signer
        .sign_transaction_message(&large_tx_msg, TxWireVersion::V0)
        .expect("sign v0");
    assert_eq!(sig.to_bytes(), fake_sig);

    // User rejection on device returns LedgerApduStatus 0x6985.
    assert!(matches!(
        signer.sign_transaction_message(&[0x01; 32], TxWireVersion::Legacy),
        Err(WalletError::LedgerApduStatus { code: 0x6985, .. })
    ));

    // Verify exact APDU chunking headers on a standalone client check.
    let transport2 = MockLedgerTransport::with_responses(vec![
        ApduResponse {
            data: vec![],
            status_word: 0x9000,
        },
        ApduResponse {
            data: fake_sig.to_vec(),
            status_word: 0x9000,
        },
    ]);
    let client2 = LedgerSolanaClient::new(transport2);
    let _ = client2
        .sign_transaction_message(valid_path, &[0xCCu8; 300], TxWireVersion::V0)
        .expect("sign 2 chunks");
    // Ensure transport2 sent CLA 0xE0 INS 0x06 with P2_MORE then P2_EXTEND.
    let transport3 = MockLedgerTransport::with_responses(vec![
        ApduResponse {
            data: vec![],
            status_word: 0x9000,
        },
        ApduResponse {
            data: fake_sig.to_vec(),
            status_word: 0x9000,
        },
    ]);
    let sent_verify = {
        let c = LedgerSolanaClient::new(&transport3);
        let _ = c
            .sign_transaction_message(valid_path, &[0xDDu8; 300], TxWireVersion::V0)
            .expect("sign");
        transport3.take_recorded()
    };
    assert_eq!(sent_verify.len(), 2);
    assert_eq!(sent_verify[0].cla, LEDGER_SOLANA_CLA);
    assert_eq!(sent_verify[0].ins, INS_SIGN_MESSAGE);
    assert_eq!(sent_verify[0].p2, P2_INIT | P2_MORE);
    assert_eq!(sent_verify[1].p2, P2_EXTEND);
    assert_ne!(INS_GET_APP_CONFIGURATION, INS_GET_PUBKEY);

    // Vault-level Cold-Storage Guardrails (anti-mix, round chunks, re-shield before spend).
    let dir = tempdir().expect("dir");
    let storage = test_vault_storage(dir.path());
    let (mut vault, _) = storage
        .create_new("Ledger-Guardrails-Password-2026!", NetworkKind::Mainnet)
        .expect("vault");
    let acct = vault
        .register_ledger_cold_account(
            "Cold Savings #0".to_string(),
            valid_path,
            SolanaPubkey::new(hw_pub_bytes),
        )
        .expect("register ledger");

    // Anti-mix: reject PublicOrKyc, GhostWallet, UnknownExternal, and non-round chunks.
    assert!(matches!(
        ColdStorageGuardrails::check_inflow(&acct, InflowSource::PublicOrKyc, 10 * LAMPORTS_PER_SOL),
        Err(WalletError::PolicyViolation(
            PolicyViolation::LedgerAntiMixPublicInflow
        ))
    ));
    assert!(matches!(
        ColdStorageGuardrails::check_inflow(&acct, InflowSource::GhostWallet, 10 * LAMPORTS_PER_SOL),
        Err(WalletError::PolicyViolation(
            PolicyViolation::LedgerAntiMixGhostInflow
        ))
    ));
    assert!(matches!(
        ColdStorageGuardrails::check_inflow(
            &acct,
            InflowSource::UnknownExternal,
            10 * LAMPORTS_PER_SOL
        ),
        Err(WalletError::PolicyViolation(
            PolicyViolation::LedgerAntiMixUnknownInflow
        ))
    ));
    assert!(matches!(
        ColdStorageGuardrails::check_inflow(&acct, InflowSource::ShieldedPool, 9_959_000_000),
        Err(WalletError::PolicyViolation(
            PolicyViolation::NonRoundChunkAmount
        ))
    ));

    // Clean round 25 SOL chunk from Shielded Pool succeeds.
    let updated = vault
        .record_ledger_cold_inflow(acct.id, InflowSource::ShieldedPool, 25 * LAMPORTS_PER_SOL)
        .expect("clean round chunk succeeds");
    assert_eq!(updated.total_private_inflow_lamports, 25 * LAMPORTS_PER_SOL);

    // Direct public spend blocked; re-shielding into Privacy Cash allowed.
    assert!(matches!(
        vault.evaluate_ledger_cold_outflow(
            acct.id,
            OutflowDestination::DirectPublicSpend,
            5 * LAMPORTS_PER_SOL
        ),
        Err(WalletError::PolicyViolation(
            PolicyViolation::LedgerRequiresReShieldBeforeSpend
        ))
    ));
    assert!(vault
        .evaluate_ledger_cold_outflow(
            acct.id,
            OutflowDestination::ReShieldIntoPrivacyCash,
            5 * LAMPORTS_PER_SOL
        )
        .is_ok());
}

impl LedgerTransport for &MockLedgerTransport {
    fn exchange(&self, command: &ApduCommand) -> Result<ApduResponse, WalletError> {
        (*self).exchange(command)
    }
}

#[test]
fn public_sqlite_cache_schema_isolation_and_sequential_invariants() {
    let mut cache = PublicSyncCache::open_in_memory().expect("in-memory sqlite");

    // Schema audit: NO column may contain private/secret/ownership words.
    let forbidden_tokens = [
        "secret", "private", "mnemonic", "seed", "password", "viewing", "spending", "owner",
        "ghost", "wallet",
    ];
    let schema = cache.audit_schema_columns().expect("schema");
    assert!(!schema.is_empty());
    for (table, col) in &schema {
        let lower_t = table.to_ascii_lowercase();
        let lower_c = col.to_ascii_lowercase();
        for tok in forbidden_tokens {
            assert!(
                !lower_t.contains(tok) && !lower_c.contains(tok),
                "public SQLite schema must never include sensitive column/table ({table}.{col})"
            );
        }
    }

    let rail = "privacy-cash-devnet";
    assert_eq!(cache.next_expected_leaf_index(rail).expect("next"), 0);

    // Sequential leaves 0 and 1 succeed.
    let batch = vec![
        CommitmentRecord {
            rail_id: rail.to_string(),
            leaf_index: 0,
            commitment: [0x11u8; 32],
            encrypted_output: vec![1, 2, 3, 4],
            slot: 100,
            tx_signature: "sig0".to_string(),
        },
        CommitmentRecord {
            rail_id: rail.to_string(),
            leaf_index: 1,
            commitment: [0x22u8; 32],
            encrypted_output: vec![5, 6, 7, 8],
            slot: 101,
            tx_signature: "sig1".to_string(),
        },
    ];
    let next = cache
        .append_sequential_commitments(rail, &batch)
        .expect("append sequential");
    assert_eq!(next, 2);

    // Out-of-order gap (leaf 3 skipping 2) MUST be rejected atomically!
    let gap_batch = vec![CommitmentRecord {
        rail_id: rail.to_string(),
        leaf_index: 3,
        commitment: [0x33u8; 32],
        encrypted_output: vec![9, 10],
        slot: 102,
        tx_signature: "sig3".to_string(),
    }];
    assert!(matches!(
        cache.append_sequential_commitments(rail, &gap_batch),
        Err(WalletError::NonSequentialLeaf {
            expected: 2,
            actual: 3
        })
    ));

    // Local nullifier tracking (zero RPC).
    let nf = [0xAAu8; 32];
    assert!(!cache.is_nullifier_spent(rail, &nf).expect("check"));
    cache
        .record_spent_nullifier(rail, &nf, 105, "sig_spend")
        .expect("record nf");
    assert!(cache.is_nullifier_spent(rail, &nf).expect("check spent"));

    cache
        .upsert_checkpoint(rail, "devnet", 105, Some(1), "abcd")
        .expect("checkpoint");
    let stats = cache.stats().expect("stats");
    assert_eq!(stats.commitment_count, 2);
    assert_eq!(stats.spent_nullifier_count, 1);
    assert_eq!(stats.checkpoints.len(), 1);
}

#[cfg(windows)]
#[test]
fn windows_clipboard_sets_win_v_and_cloud_exclusion_flags_and_auto_wipes() {
    use zk_wallet_core::clipboard::win32_impl;

    let clip = SecureClipboard::new();
    let receipt = clip
        .copy_secret_with_ttl("ZK-EPHEMERAL-TEST-KEY-DO-NOT-STORE", Duration::from_millis(300))
        .expect("copy secret to Windows clipboard");

    assert!(receipt.clipboard_history_blocked);
    assert!(receipt.cloud_clipboard_blocked);
    assert!(receipt.monitor_processing_excluded);

    // Immediately verify live Win32 clipboard privacy formats.
    let flags = win32_impl::inspect_privacy_flags().expect("inspect Win32 clipboard");
    assert!(flags.has_unicode_text, "copied secret text should be present");
    assert_eq!(
        flags.exclude_monitor,
        Some(1),
        "ExcludeClipboardContentFromMonitorProcessing must be DWORD(1)"
    );
    assert_eq!(
        flags.include_history,
        Some(0),
        "CanIncludeInClipboardHistory must be DWORD(0)"
    );
    assert_eq!(
        flags.upload_cloud,
        Some(0),
        "CanUploadToCloudClipboard must be DWORD(0)"
    );

    // Wait past TTL and verify automatic clipboard wipe cleared the secret.
    std::thread::sleep(Duration::from_millis(550));
    let after = win32_impl::inspect_privacy_flags().expect("inspect after wipe");
    assert!(
        !after.has_unicode_text,
        "Windows clipboard must be automatically wiped after TTL expires"
    );
}

#[test]
fn vault_atomic_replace_preserves_integrity_across_repeated_overwrites() {
    let dir = tempdir().expect("dir");
    let storage = test_vault_storage(dir.path());
    let password = "Atomic-MoveFileExW-Password-2026!";

    let (mut vault, _mnemonic) = storage
        .create_new(password, NetworkKind::Devnet)
        .expect("create vault");
    let tmp_path = storage.path().with_extension("vault.tmp");
    assert!(storage.exists());
    assert!(!tmp_path.exists(), "temp file must not remain after atomic replace");

    // Repeatedly mutate & atomically overwrite the vault on disk (exercises Win32 MoveFileExW
    // MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH on Windows).
    let mut prev_bytes = fs::read(storage.path()).expect("read initial");
    for i in 0..5 {
        vault
            .generate_stealth_receive_address(format!("Stealth #{i}"))
            .expect("generate stealth");
        assert!(storage.exists(), "vault file must exist after overwrite #{i}");
        assert!(!tmp_path.exists(), "temp file must be consumed by atomic replace #{i}");
        let cur_bytes = fs::read(storage.path()).expect("read updated");
        assert_ne!(cur_bytes, prev_bytes, "each atomic save must rotate AEAD nonce & ciphertext");
        prev_bytes = cur_bytes;
    }

    drop(vault);
    let reopened = storage.unlock(password).expect("reopen after atomic overwrites");
    assert_eq!(reopened.list_stealth_receive_addresses().len(), 5);
}

#[test]
fn mullvad_vault_secrets_are_encrypted_redacted_zeroized_and_never_in_summary_or_sqlite() {
    use base64::Engine as _;
    use zeroize::{Zeroize, Zeroizing};
    use zk_wallet_core::{
        mask_mullvad_account_number, validate_mullvad_account_number, MullvadDeviceRegistration,
        MullvadSettingsUpdate, MullvadVaultConfig,
    };

    // Invalid account numbers rejected.
    assert!(validate_mullvad_account_number("1234").is_err());
    assert!(validate_mullvad_account_number("123456789012345a").is_err());
    assert!(validate_mullvad_account_number("12345678901234567").is_err());
    let norm = validate_mullvad_account_number("1234-5678 9012 3456").expect("valid 16 digits");
    assert_eq!(norm.as_str(), "1234567890123456");
    assert_eq!(
        mask_mullvad_account_number("1234567890123456").as_deref(),
        Some("•••• •••• •••• 3456")
    );

    let dir = tempdir().expect("dir");
    let storage = test_vault_storage(dir.path());
    let password = "Mullvad-Vault-Encryption-Test-2026!";

    let (mut vault, _mnemonic) = storage
        .create_new(password, NetworkKind::Mainnet)
        .expect("create vault");

    // Default state: unconfigured, disabled, DAITA on by default, Wintun OFF by default.
    let initial = vault.mullvad_summary();
    assert!(!initial.configured);
    assert!(!initial.enabled);
    assert!(initial.daita_enabled);
    assert!(!initial.multihop_enabled);
    assert!(!initial.system_wide_wintun_enabled);
    assert_eq!(initial.masked_account_number, None);

    let secret_account = "9876543210987654";
    let wg_priv = [0x5Au8; 32];
    let wg_priv_b64 = base64::engine::general_purpose::STANDARD.encode(wg_priv);
    let wg_priv_hex = hex::encode(wg_priv);

    let after_acct = vault
        .set_mullvad_account_number("9876 5432 1098 7654", Some(1_893_456_000))
        .expect("set account");
    assert!(after_acct.configured);
    assert_eq!(
        after_acct.masked_account_number.as_deref(),
        Some("•••• •••• •••• 7654")
    );

    let after_reg = vault
        .set_mullvad_device_registration(MullvadDeviceRegistration {
            wg_private_key: Zeroizing::new(wg_priv),
            wg_public_key_b64: "ylcRkwdcalOkZEf+v+jz2qBbw22X0v+wZdPmoa6w+FI=".to_string(),
            device_id: "dev-mullvad-001".to_string(),
            device_name: "Calm Ferret".to_string(),
            assigned_ipv4: "10.66.12.34/32".to_string(),
            assigned_ipv6: Some("fc00:bbbb:bbbb:bb01::1234/128".to_string()),
        })
        .expect("register wg device");
    assert_eq!(after_reg.device_id.as_deref(), Some("dev-mullvad-001"));

    let after_settings = vault
        .update_mullvad_settings(MullvadSettingsUpdate {
            enabled: Some(true),
            daita_enabled: Some(true),
            multihop_enabled: Some(true),
            entry_relay_hostname: Some(Some("se-got-wg-001".to_string())),
            exit_relay_hostname: Some(Some("ch-zrh-wg-001".to_string())),
            system_wide_wintun_enabled: Some(false),
        })
        .expect("update settings");
    assert!(after_settings.enabled);
    assert!(after_settings.multihop_enabled);
    assert_eq!(
        after_settings.entry_relay_hostname.as_deref(),
        Some("se-got-wg-001")
    );
    assert_eq!(
        after_settings.exit_relay_hostname.as_deref(),
        Some("ch-zrh-wg-001")
    );

    // Invalid relay hostname rejected.
    assert!(vault
        .update_mullvad_settings(MullvadSettingsUpdate {
            enabled: None,
            daita_enabled: None,
            multihop_enabled: None,
            entry_relay_hostname: Some(Some("../etc/passwd".to_string())),
            exit_relay_hostname: None,
            system_wide_wintun_enabled: None,
        })
        .is_err());

    // Public summary JSON and Debug MUST NEVER contain raw 16-digit account or WG private key.
    let summary_json = serde_json::to_string(&after_settings).expect("serialize summary");
    assert!(!summary_json.contains(secret_account));
    assert!(!summary_json.contains(&wg_priv_b64));
    assert!(!summary_json.contains(&wg_priv_hex));
    assert!(!summary_json.contains("98765432"));

    let vault_debug = format!("{vault:?}");
    assert!(!vault_debug.contains(secret_account));
    assert!(!vault_debug.contains(&wg_priv_b64));
    assert!(!vault_debug.contains(&wg_priv_hex));
    assert!(vault_debug.contains("[REDACTED]"));

    // Encrypted `.vault` bytes on disk MUST NEVER contain raw account or WG private key.
    let raw_vault = fs::read_to_string(storage.path()).expect("read encrypted vault");
    assert!(!raw_vault.contains(secret_account));
    assert!(!raw_vault.contains(&wg_priv_b64));
    assert!(!raw_vault.contains(&wg_priv_hex));

    // Reload from disk preserves encrypted Mullvad secrets accurately.
    drop(vault);
    let mut reopened = storage.unlock(password).expect("reopen vault");
    assert_eq!(
        reopened.mullvad_account_number().as_deref().map(String::as_str),
        Some(secret_account)
    );
    assert_eq!(
        reopened.mullvad_wg_private_key().as_deref(),
        Some(&wg_priv)
    );
    assert_eq!(
        reopened.mullvad_summary().entry_relay_hostname.as_deref(),
        Some("se-got-wg-001")
    );

    // Explicit zeroize check on MullvadVaultConfig.
    let mut direct_cfg = MullvadVaultConfig::default();
    direct_cfg.account_number = Some(secret_account.to_string());
    direct_cfg.wg_private_key = Some(wg_priv);
    direct_cfg.zeroize();
    assert!(direct_cfg.account_number.is_none());
    assert!(direct_cfg.wg_private_key.is_none());

    // Clearing Mullvad account wipes secrets and persists across reload.
    let cleared = reopened.clear_mullvad_account().expect("clear");
    assert!(!cleared.configured);
    assert!(!cleared.enabled);
    assert!(reopened.mullvad_account_number().is_none());
    assert!(reopened.mullvad_wg_private_key().is_none());

    drop(reopened);
    let reopened2 = storage.unlock(password).expect("reopen after clear");
    assert!(!reopened2.mullvad_summary().configured);
    assert!(reopened2.mullvad_account_number().is_none());
    assert!(reopened2.mullvad_wg_private_key().is_none());

    // Public SQLite cache remains completely free of Mullvad tables/secrets.
    let db_path = dir.path().join("public_sync_cache.sqlite");
    let _cache = PublicSyncCache::open(&db_path).expect("open sqlite");
    let db_raw = fs::read(&db_path).expect("read sqlite bytes");
    let db_lossy = String::from_utf8_lossy(&db_raw);
    assert!(!db_lossy.contains(secret_account));
    assert!(!db_lossy.contains("mullvad"));
}
