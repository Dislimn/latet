//! Milestone 2.4 Desktop Integration & Adversarial Tests:
//! - Encrypted Mullvad account / voucher / WireGuard key rotation / relay directory lifecycle
//!   with zero secret leakage in DTOs, SQLite, or plaintext disk files, and clean vault-lock teardown.
//! - Zero-VPS modes (`ZeroVpsMullvadTor` & `ZeroVpsSplitPlane`) fail-closed kill-switch wiring.
//! - Private Top-Up exact-output quoting, Monero address validation, and status polling over Tor.

use crate::commands::get_split_plane_health_inner;
use crate::mullvad_commands::{
    build_mullvad_full_status, check_mullvad_topup_status_inner, clear_mullvad_account_inner,
    disconnect_mullvad_vpn_inner, fetch_mullvad_relays_inner, quote_mullvad_private_topup_inner,
    redeem_mullvad_voucher_inner, rotate_mullvad_wg_key_inner, set_mullvad_account_inner,
    update_mullvad_settings_inner,
};
use crate::state::DesktopAppState;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use uuid::Uuid;
use zk_net_privacy::{
    validate_monero_mainnet_address, CompartmentIsolationKey, MullvadConnectionState,
    NetPrivacyError, NetworkPrivacyConfig, PrivacyHttpResponse, PrivateTopUpQuoteRequest,
    SwapProviderKind, TopUpSourceAsset, TorApiMethod, TorAuthHeader, TorAuthenticatedHttp,
    TransportMode,
};
use zk_wallet_core::types::NetworkKind;
use zk_wallet_core::vault::Argon2Params;
use zk_wallet_core::MullvadSettingsUpdate;

/// Official public Monero General Fund mainnet standard address (valid 95-char Base58 + Keccak-256 checksum).
const VALID_TEST_XMR_MAINNET_ADDRESS: &str =
    "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

#[derive(Debug, Clone)]
struct RecordedTorReq {
    method: TorApiMethod,
    url: String,
    isolation: CompartmentIsolationKey,
}

struct MockDesktopTorHttp {
    requests: Arc<Mutex<Vec<RecordedTorReq>>>,
}

impl MockDesktopTorHttp {
    fn new() -> (Self, Arc<Mutex<Vec<RecordedTorReq>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                requests: Arc::clone(&requests),
            },
            requests,
        )
    }
}

fn json_resp(status: u16, body: Vec<u8>) -> PrivacyHttpResponse {
    PrivacyHttpResponse {
        status,
        content_type: Some("application/json".to_string()),
        content_range: None,
        retry_after_secs: None,
        body,
    }
}

#[async_trait]
impl TorAuthenticatedHttp for MockDesktopTorHttp {
    async fn send_authenticated_tor_request(
        &self,
        isolation: CompartmentIsolationKey,
        method: TorApiMethod,
        url: &str,
        _content_type: Option<&str>,
        body: Vec<u8>,
        auth: Option<&TorAuthHeader>,
        _extra_headers: &BTreeMap<String, String>,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        self.requests.lock().unwrap().push(RecordedTorReq {
            method,
            url: url.to_string(),
            isolation,
        });

        if url == "https://api.mullvad.net/auth/v1/token" {
            return Ok(json_resp(
                200,
                br#"{"access_token":"test-bearer-token-24","expiry":"2099-01-01T00:00:00Z"}"#
                    .to_vec(),
            ));
        }
        if url == "https://api.mullvad.net/accounts/v1/accounts/me" {
            assert!(
                matches!(auth, Some(TorAuthHeader::Bearer(_))),
                "accounts/me must use Bearer auth"
            );
            return Ok(json_resp(
                200,
                br#"{"id":"acc-id-1","expiry":"2030-05-01T00:00:00Z","max_ports":5,"can_add_ports":true,"max_devices":5,"can_add_devices":true}"#.to_vec(),
            ));
        }
        if url == "https://api.mullvad.net/app/v1/submit-voucher" {
            assert!(matches!(auth, Some(TorAuthHeader::Bearer(_))));
            return Ok(json_resp(
                200,
                br#"{"time_added":2592000,"new_expiry":"2030-06-01T00:00:00Z"}"#.to_vec(),
            ));
        }
        if url == "https://api.mullvad.net/accounts/v1/devices" && method == TorApiMethod::Post {
            assert!(matches!(auth, Some(TorAuthHeader::Bearer(_))));
            let req_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let pubkey = req_json["pubkey"]
                .as_str()
                .unwrap_or("ylcRkwdcalOkZEf+v+jz2qBbw22X0v+wZdPmoa6w+FI=");
            let resp = serde_json::json!({
                "id": "dev-uuid-001",
                "name": "stealthy-otter",
                "pubkey": pubkey,
                "hijack_dns": false,
                "created": "2026-11-30T00:00:00Z",
                "ipv4_address": "10.66.42.99/32",
                "ipv6_address": "fc00:bbbb:bbbb:bb01::99/128"
            });
            return Ok(json_resp(201, serde_json::to_vec(&resp).unwrap()));
        }
        if url.starts_with("https://api.mullvad.net/accounts/v1/devices/")
            && method == TorApiMethod::Delete
        {
            assert!(matches!(auth, Some(TorAuthHeader::Bearer(_))));
            return Ok(PrivacyHttpResponse {
                status: 204,
                content_type: None,
                content_range: None,
                retry_after_secs: None,
                body: Vec::new(),
            });
        }
        if url == "https://api.mullvad.net/app/v1/relays" {
            return Ok(json_resp(
                200,
                br#"{
                    "locations": {
                        "se-got": {
                            "country": "Sweden",
                            "city": "Gothenburg",
                            "latitude": 57.7,
                            "longitude": 11.9
                        }
                    },
                    "wireguard": {
                        "port_ranges": [[53, 53], [51820, 51820]],
                        "ipv4_gateway": "10.64.0.1",
                        "relays": [
                            {
                                "hostname": "se-got-wg-001",
                                "location": "se-got",
                                "active": true,
                                "owned": true,
                                "provider": "31173",
                                "ipv4_addr_in": "198.51.100.10",
                                "ipv6_addr_in": "2001:db8::10",
                                "public_key": "ylcRkwdcalOkZEf+v+jz2qBbw22X0v+wZdPmoa6w+FI=",
                                "multihop_port": 3101,
                                "daita": true
                            }
                        ]
                    }
                }"#
                .to_vec(),
            ));
        }
        if url.starts_with("https://exolix.com/api/v2/rate?") {
            return Ok(json_resp(
                200,
                br#"{
                    "fromAmount": 1.35,
                    "toAmount": 0.15,
                    "rate": 0.111111,
                    "minAmount": 0.05,
                    "maxAmount": 100.0
                }"#
                .to_vec(),
            ));
        }
        if url == "https://exolix.com/api/v2/transactions/ex-trade-999" {
            return Ok(json_resp(
                200,
                br#"{
                    "id": "ex-trade-999",
                    "status": "success",
                    "amount": 1.35,
                    "amountTo": 0.15,
                    "hashOut": {"hash": "xmr_tx_hash_verified_001"}
                }"#
                .to_vec(),
            ));
        }

        Err(NetPrivacyError::TorFailed(format!(
            "unexpected mock Tor URL: {url}"
        )))
    }
}

const TEST_VAULT_PASS: &str = "correct-horse-battery-staple-24";

fn create_test_desktop_state() -> (tempfile::TempDir, DesktopAppState) {
    let dir = tempdir().expect("create tempdir");
    let state = DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests())
        .expect("open desktop state");
    let (vault, _mnemonic) = state
        .vault_storage
        .create_new(TEST_VAULT_PASS, NetworkKind::Devnet)
        .expect("create vault");
    state
        .install_unlocked_vault(vault)
        .expect("install unlocked vault");
    (dir, state)
}

#[tokio::test]
async fn mullvad_desktop_account_voucher_key_rotation_relays_and_lock_teardown() {
    let (dir, state) = create_test_desktop_state();
    let (mock_http, recorded) = MockDesktopTorHttp::new();
    state.install_test_mullvad_tor_http(Arc::new(mock_http));

    // 1. Save & verify 16-digit Mullvad account strictly over EphemeralOperation Tor circuit.
    let status = set_mullvad_account_inner(&state, "1234 5678 9012 3456".to_string(), true)
        .await
        .expect("set_mullvad_account_inner");
    assert!(status.account.configured);
    assert_eq!(
        status.account.masked_account_number.as_deref(),
        Some("•••• •••• •••• 3456")
    );
    assert!(status.account.expires_at_unix.is_some());
    assert!(!status.account.system_wide_wintun_enabled);

    // Ensure serialized IPC DTO NEVER leaks raw 16-digit account number.
    let dto_json = serde_json::to_string(&status).unwrap();
    assert!(!dto_json.contains("1234567890123456"));
    assert!(!dto_json.contains("1234 5678 9012 3456"));

    // 2. Redeem voucher over Tor.
    let voucher_res = redeem_mullvad_voucher_inner(&state, "ABCD-EFGH-IJKL-MNOP".to_string())
        .await
        .expect("redeem_mullvad_voucher_inner");
    assert_eq!(voucher_res.time_added_secs, 2_592_000);
    assert!(voucher_res.new_expiry_unix > status.account.expires_at_unix.unwrap());

    // 3. Register / rotate X25519 WireGuard key over Tor.
    let rotated = rotate_mullvad_wg_key_inner(&state)
        .await
        .expect("rotate_mullvad_wg_key_inner");
    assert!(rotated.account.wg_public_key_b64.is_some());
    assert_eq!(rotated.account.device_id.as_deref(), Some("dev-uuid-001"));
    assert_eq!(
        rotated.account.device_name.as_deref(),
        Some("stealthy-otter")
    );
    assert_eq!(
        rotated.account.assigned_ipv4.as_deref(),
        Some("10.66.42.99/32")
    );
    let rotated_json = serde_json::to_string(&rotated).unwrap();
    assert!(!rotated_json.contains("wg_private_key"));

    // Confirm plaintext vault file AND public SQLite cache on disk contain ZERO Mullvad secrets.
    let vault_bytes = fs::read(dir.path().join("zk_master.vault")).expect("read encrypted vault");
    let vault_lossy = String::from_utf8_lossy(&vault_bytes);
    assert!(!vault_lossy.contains("1234567890123456"));
    assert!(!vault_lossy.contains("stealthy-otter"));
    let sqlite_bytes =
        fs::read(dir.path().join("public_sync_cache.sqlite")).expect("read public sqlite cache");
    let sqlite_lossy = String::from_utf8_lossy(&sqlite_bytes);
    assert!(!sqlite_lossy.contains("1234567890123456"));
    assert!(!sqlite_lossy.contains("stealthy-otter"));

    // 4. Fetch WireGuard relay directory over Tor.
    let relays = fetch_mullvad_relays_inner(&state)
        .await
        .expect("fetch_mullvad_relays_inner");
    assert_eq!(relays.relays.len(), 1);
    assert!(relays.relays[0].daita_capable);
    assert_eq!(relays.relays[0].hostname, "se-got-wg-001");

    // 5. Enable Mullvad VPN + DAITA + Multihop settings (arms kill-switch).
    let updated = update_mullvad_settings_inner(
        &state,
        MullvadSettingsUpdate {
            enabled: Some(true),
            daita_enabled: Some(true),
            multihop_enabled: Some(true),
            entry_relay_hostname: Some(Some("se-got-wg-001".to_string())),
            exit_relay_hostname: None,
            system_wide_wintun_enabled: Some(false),
        },
    )
    .await
    .expect("update_mullvad_settings_inner");
    assert!(updated.account.enabled);
    assert!(updated.account.daita_enabled);
    assert!(updated.account.multihop_enabled);
    assert!(updated.tunnel.kill_switch_armed);

    // Every Mullvad API call MUST have used CompartmentIsolationKey::EphemeralOperation.
    {
        let reqs = recorded.lock().unwrap();
        assert!(!reqs.is_empty());
        for req in reqs.iter() {
            assert!(matches!(
                req.isolation,
                CompartmentIsolationKey::EphemeralOperation { .. }
            ));
            assert!(req.url.starts_with("https://api.mullvad.net/"));
        }
    }

    // 6. Lock vault -> verify Mullvad tunnel & kill-switch cleanly torn down and locked status fails.
    state.lock_vault_state().expect("lock_vault_state");
    assert_eq!(
        state.mullvad_slot.status().connection,
        MullvadConnectionState::Disconnected
    );
    assert!(!state.mullvad_slot.is_kill_switch_armed());
    assert!(build_mullvad_full_status(&state).is_err());

    // 7. Re-unlock vault -> verify Mullvad config persisted intact inside encrypted `.vault`.
    let reopened = state
        .vault_storage
        .unlock(TEST_VAULT_PASS)
        .expect("re-unlock vault");
    state
        .install_unlocked_vault(reopened)
        .expect("reinstall unlocked vault");
    let after_unlock = build_mullvad_full_status(&state).expect("status after re-unlock");
    assert!(after_unlock.account.configured);
    assert_eq!(
        after_unlock.account.masked_account_number.as_deref(),
        Some("•••• •••• •••• 3456")
    );
    assert_eq!(
        after_unlock.account.device_id.as_deref(),
        Some("dev-uuid-001")
    );
    assert!(after_unlock.account.daita_enabled);

    // 8. Disarm kill-switch (since tunnel is disconnected) then clear account with Tor device revocation.
    let _ = disconnect_mullvad_vpn_inner(&state)
        .await
        .expect("disconnect before revoke");
    let cleared = clear_mullvad_account_inner(&state, true)
        .await
        .expect("clear_mullvad_account_inner");
    assert!(!cleared.account.configured);
    assert!(cleared.account.wg_public_key_b64.is_none());
    assert!(cleared.account.device_id.is_none());
    let saw_delete = recorded.lock().unwrap().iter().any(|r| {
        r.method == TorApiMethod::Delete
            && r.url == "https://api.mullvad.net/accounts/v1/devices/dev-uuid-001"
    });
    assert!(
        saw_delete,
        "expected Tor DELETE /accounts/v1/devices/dev-uuid-001"
    );
}

#[tokio::test]
async fn zero_vps_modes_fail_closed_when_mullvad_disconnected() {
    let (_dir, state) = create_test_desktop_state();

    // 1. Switch to ZeroVpsMullvadTor while Mullvad tunnel is disconnected -> MUST fail closed.
    let mut cfg = NetworkPrivacyConfig {
        mode: TransportMode::ZeroVpsMullvadTor,
        ..Default::default()
    };
    state
        .apply_network_privacy_config(cfg.clone())
        .expect("apply ZeroVpsMullvadTor config");
    let health = get_split_plane_health_inner(&state);
    assert_eq!(health.mode, TransportMode::ZeroVpsMullvadTor);
    assert!(!health.overall_shield_ok);
    assert!(
        health
            .error_detail
            .as_deref()
            .unwrap_or_default()
            .to_lowercase()
            .contains("kill-switch"),
        "expected fail-closed kill-switch error, got: {:?}",
        health.error_detail
    );

    // 2. Switch to ZeroVpsSplitPlane while Mullvad tunnel is disconnected -> MUST fail closed.
    cfg.mode = TransportMode::ZeroVpsSplitPlane;
    state
        .apply_network_privacy_config(cfg)
        .expect("apply ZeroVpsSplitPlane config");
    let health2 = get_split_plane_health_inner(&state);
    assert_eq!(health2.mode, TransportMode::ZeroVpsSplitPlane);
    assert!(!health2.plane1_ohttp_ready);
    assert!(!health2.overall_shield_ok);
    assert!(
        health2
            .error_detail
            .as_deref()
            .unwrap_or_default()
            .to_lowercase()
            .contains("kill-switch"),
        "expected fail-closed kill-switch error in ZeroVpsSplitPlane, got: {:?}",
        health2.error_detail
    );

    // 3. While still in ZeroVpsSplitPlane, disconnecting Mullvad MUST keep kill-switch armed
    //    (Zero-VPS modes NEVER downgrade to clearnet).
    let still_armed = disconnect_mullvad_vpn_inner(&state)
        .await
        .expect("disconnect_mullvad_vpn_inner under ZeroVpsSplitPlane");
    assert!(
        still_armed.tunnel.kill_switch_armed,
        "Zero-VPS mode MUST keep Mullvad kill-switch armed even after disconnect"
    );

    // 4. Switching back to PlanASplitPlane and disconnecting cleanly disarms Mullvad kill-switch.
    let plan_a = NetworkPrivacyConfig {
        mode: TransportMode::PlanASplitPlane,
        ..Default::default()
    };
    state
        .apply_network_privacy_config(plan_a)
        .expect("switch back to PlanASplitPlane");
    let armed = update_mullvad_settings_inner(
        &state,
        MullvadSettingsUpdate {
            enabled: Some(true),
            daita_enabled: None,
            multihop_enabled: None,
            entry_relay_hostname: None,
            exit_relay_hostname: None,
            system_wide_wintun_enabled: None,
        },
    )
    .await
    .expect("enable mullvad");
    assert!(armed.tunnel.kill_switch_armed);

    let disarmed = disconnect_mullvad_vpn_inner(&state)
        .await
        .expect("disconnect_mullvad_vpn_inner");
    assert!(!disarmed.tunnel.kill_switch_armed);
    assert!(!disarmed.account.enabled);
}

#[tokio::test]
async fn private_topup_quote_validation_and_status_over_tor() {
    let (_dir, state) = create_test_desktop_state();
    let (mock_http, recorded) = MockDesktopTorHttp::new();
    state.install_test_mullvad_tor_http(Arc::new(mock_http));

    validate_monero_mainnet_address(VALID_TEST_XMR_MAINNET_ADDRESS)
        .expect("official Monero General Fund test vector must validate");

    // 0. Invalid XMR address is rejected BEFORE making any network request.
    let bad = quote_mullvad_private_topup_inner(
        &state,
        PrivateTopUpQuoteRequest {
            provider: SwapProviderKind::Exolix,
            source_asset: TopUpSourceAsset::Sol,
            exact_xmr_amount: "0.15".to_string(),
            mullvad_xmr_address: "not-a-valid-xmr-address".to_string(),
        },
        None,
        None,
    )
    .await;
    assert!(bad.is_err());
    assert!(
        recorded.lock().unwrap().is_empty(),
        "invalid XMR address must fail locally with zero network calls"
    );

    // 1. Exact-output quote over Tor (SOL -> 0.15 XMR on Exolix).
    let quote = quote_mullvad_private_topup_inner(
        &state,
        PrivateTopUpQuoteRequest {
            provider: SwapProviderKind::Exolix,
            source_asset: TopUpSourceAsset::Sol,
            exact_xmr_amount: "0.15".to_string(),
            mullvad_xmr_address: VALID_TEST_XMR_MAINNET_ADDRESS.to_string(),
        },
        None,
        None,
    )
    .await
    .expect("quote_mullvad_private_topup_inner");
    assert_eq!(quote.provider, SwapProviderKind::Exolix);
    assert_eq!(quote.source_asset, TopUpSourceAsset::Sol);
    assert_eq!(quote.exact_xmr_amount, "0.15");
    // 1.35 SOL exact deposit + gas buffer -> rounds cleanly up to 1.5 SOL (1_500_000_000 lamports).
    assert_eq!(quote.recommended_clean_round_funding_units, 1_500_000_000);

    // 2. Check trade status + tracked burner Ghost ID association.
    let burner_id = Uuid::new_v4();
    {
        let mut burners = state.active_topup_burners.lock().unwrap();
        burners.insert("ex-trade-999".to_string(), burner_id);
    }
    let st = check_mullvad_topup_status_inner(
        &state,
        SwapProviderKind::Exolix,
        "ex-trade-999".to_string(),
        None,
        None,
    )
    .await
    .expect("check_mullvad_topup_status_inner");
    assert_eq!(st.status.status, "success");
    assert!(st.status.is_terminal_success);
    assert_eq!(st.burner_ghost_id.as_deref(), Some(burner_id.to_string().as_str()));

    // Confirm every swap API call used EphemeralOperation isolation.
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    for r in reqs.iter() {
        assert!(matches!(
            r.isolation,
            CompartmentIsolationKey::EphemeralOperation { .. }
        ));
    }
}

#[tokio::test]
async fn red_team_crit3_high4_med6_kill_switch_on_mullvad_api_tampered_quote_and_zero_vps_onion() {
    use crate::commands::validate_optional_relayer_url;
    use crate::mullvad_commands::execute_mullvad_private_topup_inner;
    use zk_net_privacy::PrivateTopUpQuote;

    let (_dir, state) = create_test_desktop_state();
    let (mock_http, recorded) = MockDesktopTorHttp::new();
    state.install_test_mullvad_tor_http(Arc::new(mock_http));

    // 1. Red-Team CRIT-3: When Mullvad kill-switch is armed (or ZeroVpsMullvadTor / ZeroVpsSplitPlane
    //    is active) and tunnel is disconnected, ALL Mullvad/Top-Up API calls MUST fail closed
    //    with ZERO fallback Tor Guard dials!
    let _ = update_mullvad_settings_inner(
        &state,
        MullvadSettingsUpdate {
            enabled: Some(true),
            daita_enabled: None,
            multihop_enabled: None,
            entry_relay_hostname: None,
            exit_relay_hostname: None,
            system_wide_wintun_enabled: None,
        },
    )
    .await
    .expect("arm kill-switch");

    let ks_err = fetch_mullvad_relays_inner(&state)
        .await
        .expect_err("CRIT-3: armed kill-switch MUST block fetch_mullvad_relays when disconnected");
    assert!(
        ks_err.to_lowercase().contains("kill-switch"),
        "expected fail-closed kill-switch error, got: {ks_err}"
    );
    let topup_ks_err = quote_mullvad_private_topup_inner(
        &state,
        PrivateTopUpQuoteRequest {
            provider: SwapProviderKind::Exolix,
            source_asset: TopUpSourceAsset::Sol,
            exact_xmr_amount: "0.15".to_string(),
            mullvad_xmr_address: VALID_TEST_XMR_MAINNET_ADDRESS.to_string(),
        },
        None,
        None,
    )
    .await
    .expect_err("CRIT-3: armed kill-switch MUST block Private Top-Up quote when disconnected");
    assert!(topup_ks_err.to_lowercase().contains("kill-switch"));
    assert!(
        recorded.lock().unwrap().is_empty(),
        "CRIT-3: ZERO Tor HTTP requests may fire while kill-switch is armed & tunnel disconnected"
    );

    // Disarm kill-switch to test HIGH-4 tampered IPC quote rejection.
    let _ = disconnect_mullvad_vpn_inner(&state).await.expect("disarm");

    // 2. Red-Team HIGH-4: Tampered IPC `quote.recommended_clean_round_funding_units` (odd amount)
    //    MUST be rejected BEFORE creating any burner Ghost or making any network call!
    let ghosts_before = state
        .unlocked_vault
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .list_ghost_compartments()
        .len();
    let tampered_quote = PrivateTopUpQuote {
        provider: SwapProviderKind::Exolix,
        underlying_provider_name: "Exolix".to_string(),
        kyc_rating: "A".to_string(),
        source_asset: TopUpSourceAsset::Sol,
        exact_xmr_amount: "0.15".to_string(),
        mullvad_xmr_address: VALID_TEST_XMR_MAINNET_ADDRESS.to_string(),
        required_deposit_display: "1.35".to_string(),
        required_deposit_units: 1_350_000_000,
        // Tampered odd amount (canonical clean round for 1.35 SOL is 1_500_000_000)!
        recommended_clean_round_funding_units: 1_354_321_987,
        quote_id: "exolix-fixed-test".to_string(),
        expires_at_unix: chrono::Utc::now().timestamp() + 300,
    };
    let tamper_err = execute_mullvad_private_topup_inner(&state, tampered_quote, None, None, None)
        .await
        .expect_err("HIGH-4: tampered non-canonical clean round chunk MUST be rejected");
    assert!(tamper_err.to_lowercase().contains("non-canonical"));
    let ghosts_after = state
        .unlocked_vault
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .list_ghost_compartments()
        .len();
    assert_eq!(
        ghosts_before, ghosts_after,
        "HIGH-4: tampered quote MUST NOT orphan a burner Ghost"
    );
    assert!(recorded.lock().unwrap().is_empty());

    // 3. Red-Team MED-6: `.onion` relayer override is permitted in ZeroVpsMullvadTor & ZeroVpsSplitPlane.
    let onion_relayer = "http://zkrelayer222222222222222222222222222222222222222222222ad.onion";
    for mode in [TransportMode::ZeroVpsMullvadTor, TransportMode::ZeroVpsSplitPlane] {
        state
            .apply_network_privacy_config(NetworkPrivacyConfig {
                mode,
                ..Default::default()
            })
            .expect("apply Zero-VPS mode");
        let parsed = validate_optional_relayer_url(&state, Some(onion_relayer))
            .expect("MED-6: .onion relayer MUST be allowed in Zero-VPS modes");
        assert!(parsed.is_some());
    }
}
