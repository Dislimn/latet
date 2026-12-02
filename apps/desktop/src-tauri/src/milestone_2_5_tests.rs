//! Milestone 2.5 — Desktop Background Sync Scheduler, Sync Telemetry, and 1-Click Official
//! Circuit Download Resilience Tests.

use crate::commands::{
    download_circuit_artifacts_inner, download_official_circuit_artifacts_inner,
    get_circuit_status_inner, get_sync_status_inner, set_frontier_sync_mode_inner,
    sync_shielded_vault_inner,
};
use crate::state::{BackgroundSyncState, DesktopAppState};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use zk_net_privacy::{
    CompartmentIsolationKey, NetPrivacyError, NetworkPrivacyConfig, PrivacyHttpRequest,
    PrivacyHttpResponse, PrivacyTransport, TransportMode,
};
use zk_prover_client::{
    CircuitArtifactManager, CircuitArtifactSpec, CircuitArtifactState,
    OFFICIAL_PRIVACY_CASH_WASM_URL, OFFICIAL_PRIVACY_CASH_ZKEY_URL,
};
use zk_wallet_core::types::NetworkKind;
use zk_wallet_core::vault::Argon2Params;

struct FlakyCircuitTransport {
    files: HashMap<String, Vec<u8>>,
    fail_first_n_with_429: AtomicUsize,
    return_redirect_302: bool,
    seen_urls: Mutex<Vec<String>>,
}

#[async_trait]
impl PrivacyTransport for FlakyCircuitTransport {
    fn mode(&self) -> TransportMode {
        TransportMode::PlanASplitPlane
    }

    async fn send_request(
        &self,
        _isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        self.seen_urls
            .lock()
            .expect("lock")
            .push(request.url.clone());

        if self.return_redirect_302 {
            return Ok(PrivacyHttpResponse {
                status: 302,
                content_type: None,
                content_range: None,
                retry_after_secs: None,
                body: Vec::new(),
            });
        }

        let rem = self.fail_first_n_with_429.load(Ordering::SeqCst);
        if rem > 0 {
            self.fail_first_n_with_429.fetch_sub(1, Ordering::SeqCst);
            return Ok(PrivacyHttpResponse {
                status: 429,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: Some(0),
                body: br#"{"error":"rate limited"}"#.to_vec(),
            });
        }

        let Some(bytes) = self.files.get(&request.url) else {
            return Ok(PrivacyHttpResponse {
                status: 404,
                content_type: None,
                content_range: None,
                retry_after_secs: None,
                body: Vec::new(),
            });
        };

        if let Some(range) = request.extra_headers.get("range") {
            let spec = range.strip_prefix("bytes=").expect("bytes=");
            let (s, e) = spec.split_once('-').expect("start-end");
            let start: usize = s.parse().expect("start");
            let end_inc: usize = e.parse().expect("end");
            let slice_end = (end_inc + 1).min(bytes.len());
            let actual_end = slice_end.saturating_sub(1);
            return Ok(PrivacyHttpResponse {
                status: 206,
                content_type: Some("application/octet-stream".to_string()),
                content_range: Some(format!("bytes {start}-{actual_end}/{}", bytes.len())),
                retry_after_secs: None,
                body: bytes[start..slice_end].to_vec(),
            });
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

#[tokio::test]
async fn official_circuit_preset_retries_transient_429_rejects_302_redirects_and_verifies_sha256() {
    let dir = tempdir().expect("dir");
    let mut state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");

    let wasm_bytes = vec![0x11u8; 64 * 1024];
    let zkey_bytes = vec![0x22u8; 5 * 1024 * 1024]; // > 4 MiB -> exercises 2 Range chunks!
    let wasm_sha = hex::encode(Sha256::digest(&wasm_bytes));
    let zkey_sha = hex::encode(Sha256::digest(&zkey_bytes));

    state.set_test_circuit_manager(CircuitArtifactManager::with_spec(
        dir.path(),
        None,
        CircuitArtifactSpec {
            wasm_exact_bytes: wasm_bytes.len() as u64,
            wasm_sha256_hex: wasm_sha,
            zkey_exact_bytes: zkey_bytes.len() as u64,
            zkey_sha256_hex: zkey_sha,
        },
    ));

    // Status exposes exact canonical official Privacy Cash URLs from `zk-prover-client`.
    let initial_status = get_circuit_status_inner(&state);
    assert_eq!(initial_status.official_wasm_url, OFFICIAL_PRIVACY_CASH_WASM_URL);
    assert_eq!(initial_status.official_zkey_url, OFFICIAL_PRIVACY_CASH_ZKEY_URL);
    assert_eq!(initial_status.status, CircuitArtifactState::Missing);

    // 1. 302 redirect MUST be rejected cleanly (SSRF defense).
    let redirect_mock = Arc::new(FlakyCircuitTransport {
        files: HashMap::new(),
        fail_first_n_with_429: AtomicUsize::new(0),
        return_redirect_302: true,
        seen_urls: Mutex::new(Vec::new()),
    });
    state.install_test_privacy_transport(redirect_mock);
    let redir_err = download_circuit_artifacts_inner(
        &state,
        "https://mirror.example/transaction2.wasm".to_string(),
        "https://mirror.example/transaction2.zkey".to_string(),
    )
    .await
    .expect_err("HTTP 302 redirect must be rejected");
    assert!(
        redir_err.contains("redirect") && redir_err.contains("302"),
        "expected descriptive 302 redirect error, got: {redir_err}"
    );

    // 2. 1-click official preset recovers cleanly from transient HTTP 429 and commits verified pair!
    let mut files = HashMap::new();
    files.insert(OFFICIAL_PRIVACY_CASH_WASM_URL.to_string(), wasm_bytes);
    files.insert(OFFICIAL_PRIVACY_CASH_ZKEY_URL.to_string(), zkey_bytes);
    let flaky_mock = Arc::new(FlakyCircuitTransport {
        files,
        fail_first_n_with_429: AtomicUsize::new(2),
        return_redirect_302: false,
        seen_urls: Mutex::new(Vec::new()),
    });
    state.install_test_privacy_transport(Arc::clone(&flaky_mock) as _);

    let after = download_official_circuit_artifacts_inner(&state)
        .await
        .expect("1-click official circuit download must survive transient 429 and verify SHA-256");
    assert_eq!(after.status, CircuitArtifactState::Ready);

    let urls = flaky_mock.seen_urls.lock().expect("lock");
    assert!(urls.iter().any(|u| u == OFFICIAL_PRIVACY_CASH_WASM_URL));
    assert!(urls.iter().any(|u| u == OFFICIAL_PRIVACY_CASH_ZKEY_URL));
}

#[tokio::test]
async fn background_sync_scheduler_starts_with_configured_transport_and_aborts_cleanly_on_vault_lock()
{
    let dir = tempdir().expect("dir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    state.set_runtime_handle(tokio::runtime::Handle::current());

    let (vault, _mnemonic) = state
        .vault_storage
        .create_new("test-pass-m2-5", NetworkKind::Devnet)
        .expect("create vault");
    state.install_unlocked_vault(vault).expect("install");

    // Default unconfigured Plan A Split-Plane has no Plane 1 OHTTP -> background sync stays idle.
    assert!(!state.is_background_sync_running());
    let st0 = get_sync_status_inner(&state);
    assert_eq!(st0.state, BackgroundSyncState::Idle);
    assert!(!st0.background_enabled);

    // Switching to EmbeddedArtiTor wires a live client & starts the quiet background sync scheduler
    // (which waits quietly until Tor is Ready without spamming failed dials).
    let mut cfg = NetworkPrivacyConfig {
        mode: TransportMode::EmbeddedArtiTor,
        ..Default::default()
    };
    cfg.decoy_polling.enabled = false;
    state
        .apply_network_privacy_config(cfg)
        .expect("apply EmbeddedArtiTor");
    assert!(
        state.is_background_sync_running(),
        "background sync scheduler must start once fail-closed transport is wired"
    );
    let st1 = get_sync_status_inner(&state);
    assert!(st1.background_enabled);

    // Manual sync while locked fails closed cleanly after `lock_vault_state()` aborts scheduler.
    state.lock_vault_state().expect("lock vault");
    assert!(
        !state.is_background_sync_running(),
        "background sync scheduler MUST abort immediately on vault lock"
    );
    let st2 = get_sync_status_inner(&state);
    assert_eq!(st2.state, BackgroundSyncState::Idle);
    assert!(!st2.background_enabled);
    assert!(sync_shielded_vault_inner(&state, None).await.is_err());
}

#[tokio::test]
async fn red_team_medium2_network_config_epoch_advances_on_mode_change_and_lock() {
    let dir = tempdir().expect("dir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    state.set_runtime_handle(tokio::runtime::Handle::current());

    let (vault, _mnemonic) = state
        .vault_storage
        .create_new("test-pass-m2-5-m2", NetworkKind::Devnet)
        .expect("create vault");
    state.install_unlocked_vault(vault).expect("install");

    let e0 = state.network_config_epoch.load(Ordering::SeqCst);

    // Committing a valid transport mode swap MUST advance `network_config_epoch` so any in-flight
    // sync or download against the superseded transport aborts immediately.
    let mut cfg = NetworkPrivacyConfig {
        mode: TransportMode::EmbeddedArtiTor,
        ..Default::default()
    };
    cfg.decoy_polling.enabled = false;
    state
        .apply_network_privacy_config(cfg)
        .expect("apply EmbeddedArtiTor");
    let e1 = state.network_config_epoch.load(Ordering::SeqCst);
    assert!(
        e1 > e0,
        "network_config_epoch must advance on committed config swap"
    );

    // Switching back to unconfigured PlanASplitPlane stops background sync & advances epoch again.
    state
        .apply_network_privacy_config(NetworkPrivacyConfig::default())
        .expect("apply default PlanASplitPlane");
    let e2 = state.network_config_epoch.load(Ordering::SeqCst);
    assert!(e2 > e1, "network_config_epoch must advance again on swap");
    assert!(!state.is_background_sync_running());

    // Locking the vault advances both `vault_session_epoch` and `network_config_epoch`.
    state.lock_vault_state().expect("lock vault");
    let e3 = state.network_config_epoch.load(Ordering::SeqCst);
    assert!(e3 > e2, "network_config_epoch must advance on vault lock");
}

#[tokio::test]
async fn fresh_vault_wires_frontier_policy_while_imported_vault_defaults_full_genesis_and_toggle_resets_cache()
{
    use zk_privacy_rails::{cache_rail_id, SyncStartPolicy, PRIVACY_CASH_ASSETS};
    use zk_wallet_core::PRIVACY_CASH_FRONTIER_HEIGHT;

    let dir = tempdir().expect("dir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    state.set_runtime_handle(tokio::runtime::Handle::current());

    // 1. Freshly created vault -> `frontier_fast_sync_enabled == true` -> `FrontierFastForNewWallet`
    let (fresh_vault, mnemonic) = state
        .vault_storage
        .create_new("Fresh-Frontier-Test-2026!", NetworkKind::Mainnet)
        .expect("create_new");
    assert!(fresh_vault.frontier_fast_sync_enabled());
    state.install_unlocked_vault(fresh_vault).expect("install");

    let mut tor_cfg = NetworkPrivacyConfig {
        mode: TransportMode::EmbeddedArtiTor,
        ..Default::default()
    };
    tor_cfg.decoy_polling.enabled = false;
    state
        .apply_network_privacy_config(tor_cfg.clone())
        .expect("wire tor");
    let client_fresh = state.require_privacy_client().expect("live client");
    assert_eq!(
        client_fresh.sync_start_policy(),
        SyncStartPolicy::FrontierFastForNewWallet
    );

    // Seed a synthetic frontier in SQLite and confirm `get_sync_status` reflects it immediately.
    let sol_rail = cache_rail_id(NetworkKind::Mainnet, &PRIVACY_CASH_ASSETS[0]);
    {
        let mut cache = state.public_cache.lock().unwrap();
        cache
            .init_frontier_snapshot(
                &sol_rail,
                "mainnet",
                913_500,
                &[[0u8; 32]; PRIVACY_CASH_FRONTIER_HEIGHT],
                &[0x33u8; 32],
                310_000_000,
                Some("AnchorSig11111111111111111111111111111111111111111111111111111111111111"),
            )
            .expect("seed frontier");
    }
    let st_frontier = get_sync_status_inner(&state);
    assert_eq!(st_frontier.synced_leaf_count, 913_500);
    assert_eq!(st_frontier.frontier_base_index, Some(913_500));

    // Toggle to Full Historical Sync with `reset_cache = true` clears frontier & updates live client!
    let ov_full = set_frontier_sync_mode_inner(&state, false, true)
        .await
        .expect("switch to full historical");
    assert!(!ov_full.metadata.frontier_fast_sync_enabled);
    assert_eq!(
        client_fresh.sync_start_policy(),
        SyncStartPolicy::FullFromGenesis
    );
    assert!(state
        .public_cache
        .lock()
        .unwrap()
        .get_frontier_snapshot(&sol_rail)
        .unwrap()
        .is_none());
    state.lock_vault_state().expect("lock");

    // 2. Imported vault in a fresh directory -> defaults to `FullFromGenesis` (never hides old notes!)
    let dir2 = tempdir().expect("dir2");
    let state2 =
        DesktopAppState::open_in_dir(dir2.path(), Argon2Params::fast_for_tests()).expect("open2");
    state2.set_runtime_handle(tokio::runtime::Handle::current());
    let imported = state2
        .vault_storage
        .import_mnemonic("Import-Frontier-Test-2026!", &mnemonic, NetworkKind::Mainnet)
        .expect("import");
    assert!(!imported.frontier_fast_sync_enabled());
    state2.install_unlocked_vault(imported).expect("install2");
    state2
        .apply_network_privacy_config(tor_cfg)
        .expect("wire tor2");
    let client_import = state2.require_privacy_client().expect("live client2");
    assert_eq!(
        client_import.sync_start_policy(),
        SyncStartPolicy::FullFromGenesis
    );

    // Explicit opt-in toggle flips imported vault to `FrontierFastForNewWallet` cleanly.
    let ov_fast = set_frontier_sync_mode_inner(&state2, true, true)
        .await
        .expect("opt-in fast frontier");
    assert!(ov_fast.metadata.frontier_fast_sync_enabled);
    assert_eq!(
        client_import.sync_start_policy(),
        SyncStartPolicy::FrontierFastForNewWallet
    );
    state2.lock_vault_state().expect("lock2");
}

#[tokio::test]
async fn red_team_m2_5b_crit1_high1_high2_tx_lock_imported_frontier_clear_and_inflight_sync_cancel() {
    use zk_privacy_rails::{cache_rail_id, PRIVACY_CASH_ASSETS};
    use zk_wallet_core::PRIVACY_CASH_FRONTIER_HEIGHT;

    let dir = tempdir().expect("dir");
    let state = Arc::new(
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open"),
    );
    state.set_runtime_handle(tokio::runtime::Handle::current());

    let (fresh_vault, mnemonic) = state
        .vault_storage
        .create_new("RedTeam-M25b-Test-2026!", NetworkKind::Mainnet)
        .expect("create_new");
    state.install_unlocked_vault(fresh_vault).expect("install");

    let sol_rail = cache_rail_id(NetworkKind::Mainnet, &PRIVACY_CASH_ASSETS[0]);
    {
        let mut cache = state.public_cache.lock().unwrap();
        cache
            .init_frontier_snapshot(
                &sol_rail,
                "mainnet",
                913_640,
                &[[0u8; 32]; PRIVACY_CASH_FRONTIER_HEIGHT],
                &[0x55u8; 32],
                310_000_000,
                Some("AnchorSig11111111111111111111111111111111111111111111111111111111111111"),
            )
            .expect("seed frontier");
    }

    // 1. CRITICAL-1: holding `tx_execution_lock` MUST block `set_frontier_sync_mode_inner`!
    {
        let _tx_guard = state.tx_execution_lock.lock().await;
        let err = set_frontier_sync_mode_inner(&state, false, true)
            .await
            .expect_err("must refuse sync mode switch while tx_execution_lock is held");
        assert!(err.contains("in progress"));
    }

    // 2. HIGH-1B: switching to Full Historical Sync (`enabled = false`) even with `reset_cache = false`
    //    MUST still clear any active `merkle_frontiers` row so historical notes are never hidden!
    let ov_full = set_frontier_sync_mode_inner(&state, false, false)
        .await
        .expect("switch to full historical");
    assert!(!ov_full.metadata.frontier_fast_sync_enabled);
    assert!(
        state
            .public_cache
            .lock()
            .unwrap()
            .get_frontier_snapshot(&sol_rail)
            .unwrap()
            .is_none(),
        "HIGH-1B: active frontier MUST be cleared when switching to Full Historical Sync"
    );

    // 3. HIGH-2: switching to Fast Frontier Sync while a long genesis scan holds `sync_lock`
    //    MUST advance `network_config_epoch` to cancel it cleanly instead of hanging forever!
    let e_before = state.network_config_epoch.load(Ordering::SeqCst);
    let sync_lock_clone = Arc::clone(&state.sync_lock);
    let net_epoch_clone = Arc::clone(&state.network_config_epoch);
    let holder_started = Arc::new(tokio::sync::Notify::new());
    let holder_started_tx = Arc::clone(&holder_started);
    let bg_holder = tokio::spawn(async move {
        let _guard = sync_lock_clone.lock().await;
        holder_started_tx.notify_one();
        // Mirrors `PrivateSolanaRpcFeed::cancel_check`: polls `network_config_epoch` every 10ms.
        while net_epoch_clone.load(Ordering::SeqCst) == e_before {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    holder_started.notified().await;

    let switched = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        set_frontier_sync_mode_inner(&state, true, true),
    )
    .await
    .expect("HIGH-2: set_frontier_sync_mode MUST NOT hang behind running genesis sync")
    .expect("mode switch must succeed");
    assert!(switched.metadata.frontier_fast_sync_enabled);
    assert!(state.network_config_epoch.load(Ordering::SeqCst) > e_before);
    bg_holder.await.expect("bg holder exits cleanly");

    // 4. HIGH-1A: replacing the vault with an imported recovery phrase in the SAME data_dir
    //    where a `merkle_frontiers` row already exists in SQLite MUST auto-clear that frontier!
    {
        let mut cache = state.public_cache.lock().unwrap();
        cache
            .init_frontier_snapshot(
                &sol_rail,
                "mainnet",
                913_640,
                &[[0u8; 32]; PRIVACY_CASH_FRONTIER_HEIGHT],
                &[0x66u8; 32],
                310_000_100,
                Some("AnchorSig22222222222222222222222222222222222222222222222222222222222222"),
            )
            .expect("seed leftover frontier");
    }
    state.lock_vault_state().expect("lock");
    std::fs::remove_file(state.vault_storage.path()).expect("remove old vault");
    let imported = state
        .vault_storage
        .import_mnemonic("Import-Overwrite-2026!", &mnemonic, NetworkKind::Mainnet)
        .expect("import_mnemonic");
    state
        .install_unlocked_vault(imported)
        .expect("install imported vault");
    assert!(
        state
            .public_cache
            .lock()
            .unwrap()
            .get_frontier_snapshot(&sol_rail)
            .unwrap()
            .is_none(),
        "HIGH-1A: installing imported vault MUST auto-clear leftover frontier snapshots in SQLite"
    );
    state.lock_vault_state().expect("final lock");
}
