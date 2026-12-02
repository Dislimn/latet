//! Milestone 2.2 Desktop State Wiring, Split-Plane Health Telemetry, Tor Pre-Warming,
//! Hardened WebView CSP (`connect-src 'none'`), Zero-Fetch Frontend Audit, and Zero-Localhost-TCP
//! Desktop Runtime Invariant Tests.

use crate::commands::{get_split_plane_health_inner, trigger_tor_prewarm_inner};
use crate::state::DesktopAppState;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use zk_net_privacy::{
    BroadcastJitterConfig, DecoyPollingConfig, NetworkPrivacyConfig, TorReadinessStatus,
    TransportMode, BHTTP_PADDING_BUCKET_4K, BHTTP_PADDING_BUCKET_8K,
};
use zk_wallet_core::types::NetworkKind;
use zk_wallet_core::vault::Argon2Params;

fn collect_files_recursive(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(name, "node_modules" | "dist" | "target" | ".git") {
                continue;
            }
            collect_files_recursive(&path, exts, out);
        } else if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            if exts.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
                out.push(path);
            }
        }
    }
}

#[test]
fn static_audit_webview_zero_fetch_hardened_csp_and_zero_desktop_tcp_ports() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")); // apps/desktop/src-tauri
    let desktop_dir = manifest_dir
        .parent()
        .expect("apps/desktop parent directory");
    let frontend_src = desktop_dir.join("src");
    assert!(
        frontend_src.is_dir(),
        "expected frontend src dir at {}",
        frontend_src.display()
    );

    // 1. Scan EVERY frontend source file in `apps/desktop/src/` for forbidden direct networking APIs.
    let mut frontend_files = Vec::new();
    collect_files_recursive(&frontend_src, &["ts", "tsx", "js", "mjs", "cjs"], &mut frontend_files);
    assert!(
        !frontend_files.is_empty(),
        "frontend src audit must scan at least one file"
    );

    let forbidden_patterns = [
        "fetch(",
        "window.fetch",
        "globalThis.fetch",
        "XMLHttpRequest",
        "WebSocket",
        "navigator.sendBeacon",
        "sendBeacon(",
    ];
    for file in &frontend_files {
        let content = fs::read_to_string(file).expect("read frontend file");
        for pat in forbidden_patterns {
            assert!(
                !content.contains(pat),
                "PRIVACY VIOLATION: direct WebView networking call '{}' found in {} — ALL network I/O MUST route through Rust crates/net-privacy via Tauri IPC",
                pat,
                file.display()
            );
        }
    }

    // 2. Verify hardened WebView CSP in `apps/desktop/src-tauri/tauri.conf.json`.
    let tauri_conf_path = manifest_dir.join("tauri.conf.json");
    let tauri_conf_raw = fs::read_to_string(&tauri_conf_path).expect("read tauri.conf.json");
    let tauri_conf: serde_json::Value =
        serde_json::from_str(&tauri_conf_raw).expect("parse tauri.conf.json");
    let csp = tauri_conf
        .pointer("/app/security/csp")
        .and_then(serde_json::Value::as_str)
        .expect("app.security.csp must be set in tauri.conf.json");

    for required_directive in [
        "default-src 'self'",
        "connect-src 'none'",
        "form-action 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "object-src 'none'",
    ] {
        assert!(
            csp.contains(required_directive),
            "tauri.conf.json CSP missing mandatory directive '{required_directive}': {csp}"
        );
    }

    // 3. Preserve Zero-Localhost-TCP Invariant in Desktop App runtime (`apps/desktop/src-tauri/src/`).
    let desktop_rust_src = manifest_dir.join("src");
    let mut rust_files = Vec::new();
    collect_files_recursive(&desktop_rust_src, &["rs"], &mut rust_files);
    for file in &rust_files {
        let fname = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname.contains("_tests.rs") {
            continue;
        }
        let content = fs::read_to_string(file).expect("read rust src");
        assert!(
            !content.contains("TcpListener::bind"),
            "SECURITY REGRESSION: Desktop runtime file {} MUST NOT open localhost TCP ports",
            file.display()
        );
    }
}

#[tokio::test]
async fn desktop_plan_a_split_plane_wiring_zero_downgrade_health_and_tor_prewarm() {
    let dir = tempdir().expect("tempdir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");

    let (vault, _mnemonic) = state
        .vault_storage
        .create_new("Milestone-2-2-Split-Plane-Pass!", NetworkKind::Devnet)
        .expect("create");
    state
        .install_unlocked_vault(vault)
        .expect("install unlocked vault");

    // 1. Default Plan A Split-Plane with no endpoints stays strictly fail-closed.
    let h0 = get_split_plane_health_inner(&state);
    assert_eq!(h0.mode, TransportMode::PlanASplitPlane);
    assert!(!h0.plane1_ohttp_ready);
    assert!(!h0.onion_gateway_configured);
    assert!(!h0.custom_onion_rpc_active);
    assert_eq!(h0.padding_bucket_bytes, BHTTP_PADDING_BUCKET_4K);
    assert!(!h0.broadcast_jitter.enabled);
    assert!(!h0.overall_shield_ok);
    assert!(!state.is_broadcaster_configured());
    assert!(!state.is_decoy_poller_active());

    // 2. Plane 1 ONLY configured (no Plane 2 `.onion` Gateway / no custom `.onion` RPC):
    //    - Plane 1 OHTTP & decoy poller become active for global public reads;
    //    - Chrome Bridge `is_broadcaster_configured()` MUST remain `false` (ZERO downgrade to Plane 1!);
    //    - `overall_shield_ok` remains `false`.
    let plane1_only = NetworkPrivacyConfig {
        mode: TransportMode::PlanASplitPlane,
        ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
        ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-relay".to_string()),
        ohttp_key_config_url: Some("https://relay.operator-a.example/ohttp-keys".to_string()),
        rpc_url: Some("https://api.devnet.solana.com".to_string()),
        onion_gateway_url: None,
        onion_gateway_key_config_url: None,
        custom_onion_rpc_url: None,
        padding_bucket_bytes: BHTTP_PADDING_BUCKET_8K,
        broadcast_jitter: BroadcastJitterConfig {
            enabled: true,
            min_delay_ms: 2_000,
            max_delay_ms: 15_000,
        },
        decoy_polling: DecoyPollingConfig {
            enabled: true,
            min_interval_ms: 60_000,
            max_interval_ms: 120_000,
        },
    };
    state
        .apply_network_privacy_config(plane1_only)
        .expect("apply Plane 1 only");
    let h1 = get_split_plane_health_inner(&state);
    assert!(h1.plane1_ohttp_ready);
    assert!(!h1.onion_gateway_configured);
    assert!(!h1.custom_onion_rpc_active);
    assert_eq!(h1.padding_bucket_bytes, BHTTP_PADDING_BUCKET_8K);
    assert!(h1.broadcast_jitter.enabled);
    assert!(h1.decoy_poller_active);
    assert!(!h1.overall_shield_ok);
    assert!(
        !state.is_broadcaster_configured(),
        "Chrome Bridge broadcaster MUST remain fail-closed when Plane 2 is unconfigured"
    );

    // 3. Full Plan A (Plane 1 OHTTP + Plane 2 `.onion` Gateway) wires Plane 2 broadcaster and
    //    proactively triggers background Arti Tor pre-warming!
    let full_plan_a = NetworkPrivacyConfig {
        mode: TransportMode::PlanASplitPlane,
        ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
        ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-relay".to_string()),
        ohttp_key_config_url: Some("https://relay.operator-a.example/ohttp-keys".to_string()),
        rpc_url: Some("https://api.devnet.solana.com".to_string()),
        onion_gateway_url: Some(
            "http://zkplan2gateway2222222222222222222222222222222222222222ad.onion/ohttp-relay"
                .to_string(),
        ),
        onion_gateway_key_config_url: Some(
            "http://zkplan2gateway2222222222222222222222222222222222222222ad.onion/ohttp-keys"
                .to_string(),
        ),
        custom_onion_rpc_url: None,
        padding_bucket_bytes: BHTTP_PADDING_BUCKET_4K,
        broadcast_jitter: BroadcastJitterConfig::default(),
        decoy_polling: DecoyPollingConfig {
            enabled: false,
            min_interval_ms: 60_000,
            max_interval_ms: 120_000,
        },
    };
    state
        .apply_network_privacy_config(full_plan_a.clone())
        .expect("apply full Plan A");
    let h2 = get_split_plane_health_inner(&state);
    assert!(h2.plane1_ohttp_ready);
    assert!(h2.onion_gateway_configured);
    assert!(!h2.custom_onion_rpc_active);
    assert!(state.is_broadcaster_configured());
    assert_ne!(
        h2.plane2_tor_status,
        TorReadinessStatus::Idle,
        "wiring Plane 2 must proactively start non-blocking Arti Tor pre-warming"
    );

    // 4. Power-user custom `.onion` RPC override activates cleanly.
    let mut custom_rpc_cfg = full_plan_a.clone();
    custom_rpc_cfg.custom_onion_rpc_url =
        Some("http://myvalidator555555555555555555555555555555555555555555ad.onion:8899/".to_string());
    state
        .apply_network_privacy_config(custom_rpc_cfg)
        .expect("apply custom onion rpc");
    let h3 = get_split_plane_health_inner(&state);
    assert!(h3.custom_onion_rpc_active);
    assert!(h3.plane2_relayer_ready);
    assert!(state.is_broadcaster_configured());

    // L3: Custom `.onion` RPC WITHOUT `.onion` Gateway & with clearnet hosted relayer MUST set
    //     `plane2_relayer_ready == false`, `overall_shield_ok == false`, and clear `error_detail`!
    let mut custom_rpc_only_cfg = full_plan_a;
    custom_rpc_only_cfg.onion_gateway_url = None;
    custom_rpc_only_cfg.onion_gateway_key_config_url = None;
    custom_rpc_only_cfg.custom_onion_rpc_url =
        Some("http://myvalidator555555555555555555555555555555555555555555ad.onion:8899/".to_string());
    state
        .apply_network_privacy_config(custom_rpc_only_cfg)
        .expect("apply custom onion rpc only");
    let h_partial = get_split_plane_health_inner(&state);
    assert!(h_partial.custom_onion_rpc_active);
    assert!(!h_partial.onion_gateway_configured);
    assert!(!h_partial.plane2_relayer_ready);
    assert!(!h_partial.overall_shield_ok);
    assert!(
        h_partial
            .error_detail
            .as_deref()
            .is_some_and(|e| e.contains("custom .onion RPC")),
        "L3: must warn clearly when clearnet relayers cannot route without .onion Gateway"
    );

    // 5. Locking vault clears all active planes & broadcaster, while explicit `trigger_tor_prewarm`
    //    still works cleanly before unlock!
    state.lock_vault_state().expect("lock vault");
    let h_locked = get_split_plane_health_inner(&state);
    assert!(!h_locked.plane1_ohttp_ready);
    assert!(!h_locked.custom_onion_rpc_active);
    assert!(!h_locked.plane2_relayer_ready);
    assert!(!state.is_broadcaster_configured());
    let h_prewarm = trigger_tor_prewarm_inner(&state).expect("trigger prewarm while locked");
    assert_ne!(h_prewarm.plane2_tor_status, TorReadinessStatus::Idle);
}

#[tokio::test]
async fn red_team_m1_m3_desktop_immediate_jitter_on_first_update_and_full_compartment_eviction() {
    use std::time::Instant;
    use uuid::Uuid;
    use zk_net_privacy::CompartmentIsolationKey;

    let dir = tempdir().expect("tempdir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
    let (vault, _mnemonic) = state
        .vault_storage
        .create_new("RedTeam-M1-M3-Pass!", NetworkKind::Devnet)
        .expect("create");
    state.install_unlocked_vault(vault).expect("install");

    // M1: Enable broadcast_jitter (2_000ms..=2_000ms) in `EmbeddedArtiTor` on the VERY FIRST
    //     config update (when previous `self.net_config.broadcast_jitter.enabled == false`),
    //     launch a write call, lock the vault after 60ms, and assert it IMMEDIATELY aborts
    //     inside `apply_broadcast_jitter` (`"aborted during jitter delay"` in < 500ms)!
    //     If stale `enabled: false` jitter had been captured, this would NEVER enter jitter sleep.
    let tor_with_jitter = NetworkPrivacyConfig {
        mode: TransportMode::EmbeddedArtiTor,
        ohttp_relay_url: None,
        ohttp_gateway_url: None,
        ohttp_key_config_url: None,
        rpc_url: Some("https://api.devnet.solana.com".to_string()),
        onion_gateway_url: None,
        onion_gateway_key_config_url: None,
        custom_onion_rpc_url: None,
        padding_bucket_bytes: BHTTP_PADDING_BUCKET_4K,
        broadcast_jitter: BroadcastJitterConfig {
            enabled: true,
            min_delay_ms: 2_000,
            max_delay_ms: 2_000,
        },
        decoy_polling: DecoyPollingConfig {
            enabled: false,
            min_interval_ms: 60_000,
            max_interval_ms: 120_000,
        },
    };
    state
        .apply_network_privacy_config(tor_with_jitter)
        .expect("apply EmbeddedArtiTor with immediate jitter");

    let client = state.require_privacy_client().expect("live client");
    let t0 = Instant::now();
    let write_task = tokio::spawn(async move {
        client
            .relayer_transport()
            .submit_signed_deposit(
                &zk_privacy_rails::RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet),
                false,
                &zk_privacy_rails::RelayerSignedDepositRequest {
                    signed_transaction: "AAAA".to_string(),
                    sender_address: "11111111111111111111111111111111".to_string(),
                    mint_address: None,
                },
            )
            .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    // M3: Evict single compartment & lock vault (rotating ALL Arti compartment tokens + aborting jitter).
    let ghost_key = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    let stealth_key = CompartmentIsolationKey::StealthReceive { index: 0 };
    state.evict_compartment_network_state(ghost_key);
    state.evict_compartment_network_state(stealth_key);
    state.lock_vault_state().expect("lock rotates all compartments");

    let write_err = tokio::time::timeout(std::time::Duration::from_secs(2), write_task)
        .await
        .expect("write task must abort promptly on vault lock during jitter")
        .expect("join")
        .expect_err("write must fail closed after vault lock");
    let err_str = write_err.to_string();
    assert!(
        err_str.contains("jitter delay"),
        "M1: newly enabled broadcast_jitter MUST take effect immediately on first config update (got: {err_str})"
    );
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(800),
        "jitter cancellation must abort promptly (elapsed={:?})",
        t0.elapsed()
    );
}
