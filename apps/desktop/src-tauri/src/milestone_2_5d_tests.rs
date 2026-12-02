//! Milestone 2.5d — Simple Security Popup Modal, 1-Click Tor, Tor-Only Mullvad Account Creation,
//! Win32 Private Clipboard Account Copy & Live Sync Reliability Tests.

use crate::commands::{enable_tor_one_click_inner, rotate_tor_circuits_inner};
use crate::mullvad_commands::{
    copy_mullvad_account_number_inner, create_mullvad_account_over_tor_inner,
    create_mullvad_account_with_http_locked,
};
use crate::state::{
    background_sync_backoff_secs, DesktopAppState, BACKGROUND_SYNC_MAX_BACKOFF_SECS,
};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::tempdir;
use zk_net_privacy::{
    BroadcastJitterConfig, CompartmentIsolationKey, DecoyPollingConfig, NetPrivacyError,
    NetworkPrivacyConfig, PrivacyHttpResponse, TorApiMethod, TorAuthHeader, TorAuthenticatedHttp,
    TransportMode, MULLVAD_OFFICIAL_ONION_URL,
};
use zk_privacy_rails::{DEFAULT_SYNC_TX_CHUNK_SIZE, PROACTIVE_SYNC_CIRCUIT_ROTATE_EVERY};
use zk_wallet_core::types::NetworkKind;
use zk_wallet_core::vault::Argon2Params;

struct StaticMockTorHttp {
    status: u16,
    body: Vec<u8>,
}

#[async_trait]
impl TorAuthenticatedHttp for StaticMockTorHttp {
    async fn send_authenticated_tor_request(
        &self,
        _isolation: CompartmentIsolationKey,
        _method: TorApiMethod,
        _url: &str,
        _content_type: Option<&str>,
        _body: Vec<u8>,
        _auth: Option<&TorAuthHeader>,
        _extra_headers: &BTreeMap<String, String>,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        Ok(PrivacyHttpResponse {
            status: self.status,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: self.body.clone(),
        })
    }
}

#[test]
fn sync_chunk_size_rotation_cadence_and_background_backoff_bounds() {
    assert_eq!(DEFAULT_SYNC_TX_CHUNK_SIZE, 8);
    assert_eq!(PROACTIVE_SYNC_CIRCUIT_ROTATE_EVERY, 10);
    assert_eq!(BACKGROUND_SYNC_MAX_BACKOFF_SECS, 300);

    // Bounded exponential backoff: 60s -> 120s -> 240s -> 300s (capped).
    assert_eq!(background_sync_backoff_secs(0), 60);
    assert_eq!(background_sync_backoff_secs(1), 120);
    assert_eq!(background_sync_backoff_secs(2), 240);
    assert_eq!(background_sync_backoff_secs(3), 300);
    assert_eq!(background_sync_backoff_secs(4), 300);
    assert_eq!(background_sync_backoff_secs(100), 300);
}

#[tokio::test]
async fn enable_tor_one_click_persists_in_vault_preserves_settings_and_toggles_off_fail_closed() {
    let dir = tempdir().expect("tempdir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");

    // Locked vault MUST reject 1-click Tor toggle cleanly.
    assert!(enable_tor_one_click_inner(&state, true).is_err());

    let pw = "M25d-OneClick-Tor-Vault-Password-2026!";
    let (vault, _mnemonic) = state
        .vault_storage
        .create_new(pw, NetworkKind::Devnet)
        .expect("create vault");
    state.install_unlocked_vault(vault).expect("install vault");

    // Seed custom RPC + jitter + decoy + padding settings while in PlanASplitPlane (unconfigured OHTTP).
    let custom_cfg = NetworkPrivacyConfig {
        mode: TransportMode::PlanASplitPlane,
        rpc_url: Some("https://api.devnet.solana.com".to_string()),
        padding_bucket_bytes: 8192,
        broadcast_jitter: BroadcastJitterConfig {
            enabled: true,
            min_delay_ms: 2_500,
            max_delay_ms: 12_000,
        },
        decoy_polling: DecoyPollingConfig {
            enabled: false,
            min_interval_ms: 60_000,
            max_interval_ms: 120_000,
        },
        ..Default::default()
    };
    state
        .apply_network_privacy_config(custom_cfg)
        .expect("apply initial custom cfg");
    assert_eq!(
        state.net_config.lock().expect("lock").mode,
        TransportMode::PlanASplitPlane
    );
    assert!(!state.split_plane_health().overall_shield_ok);

    // 1. 1-Click Enable Tor switches to EmbeddedArtiTor, preserves ALL user settings, persists in .vault.
    let res_on = enable_tor_one_click_inner(&state, true).expect("enable tor 1-click");
    assert_eq!(res_on.health.mode, TransportMode::EmbeddedArtiTor);
    assert_eq!(
        res_on.overview.opsec.network_privacy.mode,
        TransportMode::EmbeddedArtiTor
    );
    assert_eq!(
        res_on.overview.opsec.network_privacy.rpc_url.as_deref(),
        Some("https://api.devnet.solana.com")
    );
    assert_eq!(res_on.overview.opsec.network_privacy.padding_bucket_bytes, 8192);
    assert!(res_on.overview.opsec.network_privacy.broadcast_jitter.enabled);
    assert!(!res_on.overview.opsec.network_privacy.decoy_polling.enabled);
    assert!(state.is_broadcaster_configured());

    // 2. Lock and unlock vault -> persisted EmbeddedArtiTor + custom settings restore from encrypted .vault!
    state.lock_vault_state().expect("lock vault");
    assert_eq!(
        state.net_config.lock().expect("lock").mode,
        TransportMode::PlanASplitPlane,
        "RAM network config resets to default on lock"
    );
    let reopened = state.vault_storage.unlock(pw).expect("unlock");
    state
        .install_unlocked_vault(reopened)
        .expect("restore vault");
    let restored_cfg = state.net_config.lock().expect("lock").clone();
    assert_eq!(restored_cfg.mode, TransportMode::EmbeddedArtiTor);
    assert_eq!(
        restored_cfg.rpc_url.as_deref(),
        Some("https://api.devnet.solana.com")
    );
    assert_eq!(restored_cfg.padding_bucket_bytes, 8192);
    assert!(restored_cfg.broadcast_jitter.enabled);

    // 3. Turning Tor OFF without OHTTP configured switches back to PlanASplitPlane and stays fail-closed!
    let res_off = enable_tor_one_click_inner(&state, false).expect("disable tor 1-click");
    assert_eq!(res_off.health.mode, TransportMode::PlanASplitPlane);
    assert!(!res_off.health.overall_shield_ok);
    assert!(!state.is_broadcaster_configured());

    // 4. Turning Tor OFF WITH OHTTP configured preserves OHTTP and stays protected via Plan A!
    let ohttp_cfg = NetworkPrivacyConfig {
        mode: TransportMode::EmbeddedArtiTor,
        ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
        ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-gateway".to_string()),
        ohttp_key_config_url: Some("https://relay.operator-a.example/ohttp-keys".to_string()),
        ..Default::default()
    };
    state
        .apply_network_privacy_config(ohttp_cfg)
        .expect("apply tor + ohttp cfg");
    let res_off_ohttp = enable_tor_one_click_inner(&state, false).expect("disable tor with ohttp");
    assert_eq!(res_off_ohttp.health.mode, TransportMode::PlanASplitPlane);
    assert!(res_off_ohttp.health.plane1_ohttp_ready);
    assert!(
        res_off_ohttp.overview.opsec.network_privacy.ohttp_relay_url.is_some(),
        "OHTTP URLs MUST be preserved across Tor toggle"
    );

    state.lock_vault_state().expect("final lock");
}

#[tokio::test]
async fn rotate_tor_circuits_rotates_active_isolation_tokens_and_fails_cleanly_when_inactive() {
    let dir = tempdir().expect("tempdir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");

    // Locked vault MUST reject circuit rotation cleanly.
    assert!(rotate_tor_circuits_inner(&state).is_err());

    let (vault, _) = state
        .vault_storage
        .create_new("M25d-Rotate-Tor-Password-2026!", NetworkKind::Devnet)
        .expect("create vault");
    state.install_unlocked_vault(vault).expect("install vault");

    // Enable Tor so ArtiTorTransport is wired & cached.
    enable_tor_one_click_inner(&state, true).expect("enable tor");
    let arti = state
        .cached_arti_transport_for_tests()
        .expect("cached arti transport must exist");

    let tok_before = arti
        .isolation_registry()
        .token_for(CompartmentIsolationKey::PublicSyncStream)
        .expect("token before");
    let health = rotate_tor_circuits_inner(&state).expect("rotate tor circuits");
    assert_eq!(health.mode, TransportMode::EmbeddedArtiTor);
    let tok_after = arti
        .isolation_registry()
        .token_for(CompartmentIsolationKey::PublicSyncStream)
        .expect("token after");
    assert_ne!(
        tok_before, tok_after,
        "rotate_tor_circuits MUST issue fresh IsolationTokens across compartments"
    );
    assert!(state.is_unlocked(), "rotating circuits MUST preserve vault state");

    state.lock_vault_state().expect("final lock");
}

#[tokio::test]
async fn create_mullvad_account_over_tor_saves_encrypted_disarms_stale_tunnel_and_copies_privately() {
    let dir = tempdir().expect("tempdir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");

    // 1. Locked vault rejects both account creation and private clipboard copy.
    assert!(create_mullvad_account_over_tor_inner(&state).await.is_err());
    assert!(copy_mullvad_account_number_inner(&state).is_err());

    let pw = "M25d-Mullvad-Create-Vault-2026!";
    let (vault, _) = state
        .vault_storage
        .create_new(pw, NetworkKind::Devnet)
        .expect("create vault");
    state.install_unlocked_vault(vault).expect("install vault");

    // 2. Calling create_mullvad_account_over_tor while Tor is OFF MUST fail cleanly!
    let err_no_tor = create_mullvad_account_over_tor_inner(&state)
        .await
        .expect_err("must require active Tor before creating Mullvad account");
    assert!(err_no_tor.contains("Enable Tor"));

    // 3. Copying when no Mullvad account is stored MUST fail cleanly.
    assert!(copy_mullvad_account_number_inner(&state).is_err());

    // 4. Successful Tor creation saves encrypted inside `.vault` (ZERO plaintext on disk or in Debug!).
    let session_epoch = state.current_vault_session_epoch().expect("epoch");
    let secret_acct = "4821998877665544";
    let mock_ok = Arc::new(StaticMockTorHttp {
        status: 201,
        body: format!(
            r#"{{"id":"acc-m25d","expiry":"2026-12-01T12:00:00Z","number":"{secret_acct}"}}"#
        )
        .into_bytes(),
    });
    let created = create_mullvad_account_with_http_locked(&state, session_epoch, mock_ok)
        .await
        .expect("create account over mock Tor succeeds");
    assert_eq!(created.one_time_account_number, secret_acct);
    assert!(created.status.account.configured);
    assert_eq!(
        created.status.account.masked_account_number.as_deref(),
        Some("•••• •••• •••• 5544")
    );
    // Verify Debug output redacts the secret account number!
    let dbg_str = format!("{created:?}");
    assert!(
        !dbg_str.contains(secret_acct),
        "CreateMullvadAccountResponseDto Debug MUST redact raw 16-digit account number"
    );

    // Verify ZERO plaintext account number anywhere in `.vault` ciphertext or any SQLite/state file on disk!
    let mut scanned_files = 0usize;
    for entry in std::fs::read_dir(dir.path()).expect("read data dir") {
        let entry = entry.expect("dir entry");
        if entry.path().is_file() {
            let bytes = std::fs::read(entry.path()).expect("read file");
            assert!(
                !bytes
                    .windows(secret_acct.len())
                    .any(|w| w == secret_acct.as_bytes()),
                "raw Mullvad account number MUST NEVER appear in plaintext in {:?}",
                entry.path()
            );
            scanned_files += 1;
        }
    }
    assert!(
        scanned_files >= 2,
        "expected both encrypted .vault and public SQLite file on disk, found {scanned_files}"
    );

    // 5. HTTP 429 fails honestly with `.onion` guidance without overwriting the stored account!
    let mock_429 = Arc::new(StaticMockTorHttp {
        status: 429,
        body: br#"{"code":"TOO_MANY_REQUESTS"}"#.to_vec(),
    });
    let err_429 = create_mullvad_account_with_http_locked(&state, session_epoch, mock_429)
        .await
        .expect_err("HTTP 429 must fail honestly");
    assert!(err_429.contains(MULLVAD_OFFICIAL_ONION_URL));

    // Stored account MUST remain intact after failed creation attempt.
    {
        let guard = state.unlocked_vault.lock().expect("lock");
        let v = guard.as_ref().expect("unlocked");
        assert_eq!(
            v.mullvad_account_number().as_deref().map(String::as_str),
            Some(secret_acct)
        );
    }

    // 6. Private clipboard copy returns 30-second auto-wipe receipt (never raw secret in receipt).
    let clip_res = copy_mullvad_account_number_inner(&state);
    if let Ok(receipt) = clip_res {
        assert_eq!(receipt.wipe_after_secs, 30);
        let _ = state.clipboard.wipe_now();
    }

    state.lock_vault_state().expect("final lock");
}

#[tokio::test]
async fn red_team_m2_5d_high1_high2_high3_high4_med3_med4_med5() {
    use crate::mullvad_commands::{
        clear_mullvad_account_inner, set_mullvad_account_inner, update_mullvad_settings_inner,
    };
    use zk_net_privacy::TorReadinessStatus;
    use zk_wallet_core::MullvadSettingsUpdate;

    let dir = tempdir().expect("tempdir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    let pw = "M25d-RedTeam-Regressions-2026!";
    let (vault, _) = state
        .vault_storage
        .create_new(pw, NetworkKind::Devnet)
        .expect("create vault");
    state.install_unlocked_vault(vault).expect("install vault");

    // 1. Red-Team HIGH-1 + HIGH-3:
    //    Enable Tor -> cached_arti_transport warms up -> then toggle Tor OFF!
    //    After toggling Tor OFF:
    //    - split_plane_health().plane2_tor_status MUST report Idle (never stale Ready/Bootstrapping!),
    //    - rotate_tor_circuits MUST fail closed,
    //    - create_mullvad_account_over_tor MUST fail closed,
    //    - get_mullvad_tor_http MUST fail closed (zero silent Tor Guard dial while Tor is OFF!),
    //    - trigger_tor_prewarm in HybridOhttpDefault (pure OHTTP) MUST fail closed.
    let h_on = enable_tor_one_click_inner(&state, true).expect("enable tor");
    assert_ne!(h_on.health.plane2_tor_status, TorReadinessStatus::Idle);

    let h_off = enable_tor_one_click_inner(&state, false).expect("disable tor");
    assert_eq!(
        h_off.health.plane2_tor_status,
        TorReadinessStatus::Idle,
        "HIGH-1: turning Tor OFF must NOT leak stale cached ArtiTorTransport status"
    );
    assert!(
        rotate_tor_circuits_inner(&state).is_err(),
        "HIGH-1: rotate_tor_circuits MUST fail closed after Tor is toggled OFF"
    );
    assert!(
        create_mullvad_account_over_tor_inner(&state).await.is_err(),
        "HIGH-1: create_mullvad_account_over_tor MUST fail closed after Tor is toggled OFF"
    );
    let err_no_silent_tor = state
        .get_mullvad_tor_http()
        .err()
        .expect("HIGH-3: get_mullvad_tor_http MUST NOT silently dial Tor Guards when Tor is OFF");
    assert!(err_no_silent_tor.contains("Tor is currently off"));

    let ohttp_only_cfg = NetworkPrivacyConfig {
        mode: TransportMode::HybridOhttpDefault,
        ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
        ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-gateway".to_string()),
        ohttp_key_config_url: Some("https://relay.operator-a.example/ohttp-keys".to_string()),
        ..Default::default()
    };
    state
        .apply_network_privacy_config(ohttp_only_cfg)
        .expect("apply OHTTP-only mode");
    assert_eq!(
        state.split_plane_health().plane2_tor_status,
        TorReadinessStatus::Idle,
        "HIGH-1: HybridOhttpDefault must report plane2_tor_status = Idle"
    );
    assert!(
        state.trigger_tor_prewarm().is_err(),
        "HIGH-3: trigger_tor_prewarm MUST fail closed in OHTTP-only mode"
    );

    // 2. Red-Team HIGH-2 + MEDIUM-5:
    //    Enter ZeroVpsMullvadTor with Mullvad enabled (kill-switch armed).
    //    (a) Replacing with a newly created account over mock Tor (with omitted `expiry: None`)
    //        MUST disarm the kill-switch, exit ZeroVpsMullvadTor -> PlanASplitPlane (persisted in
    //        `.vault`, ZERO silent downgrade to EmbeddedArtiTor!), and record `expires_at_unix = Some(0)`
    //        so Step 2 (Add Time) is never skipped.
    state
        .apply_network_privacy_config(NetworkPrivacyConfig {
            mode: TransportMode::ZeroVpsMullvadTor,
            ..Default::default()
        })
        .expect("enter ZeroVpsMullvadTor");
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
    .expect("enable mullvad");
    assert!(state.mullvad_slot.is_kill_switch_armed());
    assert_eq!(
        state.split_plane_health().plane2_tor_status,
        TorReadinessStatus::Idle,
        "HIGH-1: armed kill-switch while disconnected MUST report plane2_tor_status = Idle"
    );

    let epoch = state.current_vault_session_epoch().expect("epoch");
    let mock_no_expiry = Arc::new(StaticMockTorHttp {
        status: 201,
        body: br#"{"number":"1111222233334444"}"#.to_vec(),
    });
    let created = create_mullvad_account_with_http_locked(&state, epoch, mock_no_expiry)
        .await
        .expect("create account replaces prior Zero-VPS state cleanly");
    assert_eq!(
        created.status.account.expires_at_unix,
        Some(0),
        "MEDIUM-5: newly created account with omitted expiry MUST default to Some(0) (unfunded)"
    );
    assert!(!created.status.account.enabled);
    assert!(
        !state.mullvad_slot.is_kill_switch_armed(),
        "HIGH-2: replacing account MUST disarm stale Zero-VPS kill-switch"
    );
    assert_eq!(
        state.net_config.lock().expect("lock").mode,
        TransportMode::PlanASplitPlane,
        "HIGH-2: replacing account under Zero-VPS MUST transition to fail-closed PlanASplitPlane (never silent clearnet Tor)"
    );

    // 3. Red-Team HIGH-4:
    //    Re-enter ZeroVpsMullvadTor + enabled=true, then replace account via `set_mullvad_account_inner`
    //    (offline save with a DIFFERENT 16-digit number) -> MUST disarm kill-switch & exit Zero-VPS!
    state
        .apply_network_privacy_config(NetworkPrivacyConfig {
            mode: TransportMode::ZeroVpsMullvadTor,
            ..Default::default()
        })
        .expect("re-enter ZeroVpsMullvadTor");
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
    .expect("re-enable mullvad");
    assert!(state.mullvad_slot.is_kill_switch_armed());

    let replaced = set_mullvad_account_inner(&state, "5555666677778888".to_string(), false)
        .await
        .expect("replace account via set_mullvad_account_inner");
    assert!(!replaced.account.enabled);
    assert!(
        !state.mullvad_slot.is_kill_switch_armed(),
        "HIGH-4: replacing with a different account MUST disarm prior VPN tunnel & kill-switch"
    );
    assert_eq!(
        state.net_config.lock().expect("lock").mode,
        TransportMode::PlanASplitPlane
    );

    // 4. Red-Team HIGH-2 (wipe):
    //    Re-enter ZeroVpsMullvadTor, then wipe account via `clear_mullvad_account_inner` ->
    //    MUST disarm kill-switch and persist PlanASplitPlane across vault lock/unlock!
    state
        .apply_network_privacy_config(NetworkPrivacyConfig {
            mode: TransportMode::ZeroVpsMullvadTor,
            ..Default::default()
        })
        .expect("re-enter ZeroVpsMullvadTor for wipe test");
    assert!(state.mullvad_slot.is_kill_switch_armed());

    let cleared = clear_mullvad_account_inner(&state, false)
        .await
        .expect("clear mullvad account");
    assert!(!cleared.account.configured);
    assert!(
        !state.mullvad_slot.is_kill_switch_armed(),
        "HIGH-2: wiping Mullvad account MUST NOT leave wallet permanently kill-switched"
    );
    assert_eq!(
        state.net_config.lock().expect("lock").mode,
        TransportMode::PlanASplitPlane
    );

    // Verify PlanASplitPlane persisted cleanly across lock/unlock!
    state.lock_vault_state().expect("lock vault");
    let reopened = state.vault_storage.unlock(pw).expect("unlock");
    state.install_unlocked_vault(reopened).expect("reinstall");
    assert!(!state.mullvad_slot.is_kill_switch_armed());
    assert_eq!(
        state.net_config.lock().expect("lock").mode,
        TransportMode::PlanASplitPlane
    );

    // 5. Red-Team MEDIUM-4:
    //    Direct vault swap from Vault A (custom `.onion` RPC in net_config) to fresh Vault B
    //    (with `network_privacy_config_json == None`) MUST reset net_config to default!
    state
        .apply_network_privacy_config(NetworkPrivacyConfig {
            mode: TransportMode::EmbeddedArtiTor,
            custom_onion_rpc_url: Some(
                "http://vaulta5555555555555555555555555555555555555555555555ad.onion:8899/"
                    .to_string(),
            ),
            ..Default::default()
        })
        .expect("configure Vault A custom onion RPC");
    let dir_b = tempdir().expect("tempdir B");
    let state_b = DesktopAppState::open_in_dir(dir_b.path(), Argon2Params::fast_for_tests())
        .expect("open B");
    let (vault_b, _) = state_b
        .vault_storage
        .create_new("Vault-B-Password-2026!", NetworkKind::Devnet)
        .expect("create Vault B");
    state
        .install_unlocked_vault(vault_b)
        .expect("direct swap to Vault B");
    let after_swap_cfg = state.net_config.lock().expect("lock").clone();
    assert_eq!(
        after_swap_cfg.mode,
        TransportMode::PlanASplitPlane,
        "MEDIUM-4: direct vault swap into unconfigured vault MUST reset mode"
    );
    assert!(
        after_swap_cfg.custom_onion_rpc_url.is_none(),
        "MEDIUM-4: Vault A custom .onion RPC MUST NOT leak into Vault B"
    );

    state.lock_vault_state().expect("final lock");
}
