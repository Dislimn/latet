//! Tauri v2 application bootstrap for the ZK Full-Privacy Solana Wallet OS.
//!
//! Enforces native anti-screen-capture (`window.set_content_protected(true)`) at startup,
//! initializes split zero-OpenSSL storage in the OS app data directory, and exposes typed IPC commands.

pub mod commands;
pub mod mullvad_commands;
pub mod state;
pub mod swap_commands;

#[cfg(test)]
mod milestone_2_1_tests;
#[cfg(test)]
mod milestone_2_2_tests;
#[cfg(test)]
mod milestone_2_4_tests;
#[cfg(test)]
mod milestone_2_5_tests;
#[cfg(test)]
mod milestone_2_5c_tests;
#[cfg(test)]
mod milestone_2_5d_tests;
#[cfg(test)]
mod milestone_2_6a_tests;
#[cfg(test)]
mod milestone_2_6b_tests;

use crate::state::DesktopAppState;
#[cfg(feature = "browser-bridge")]
use std::sync::Arc;
#[cfg(feature = "browser-bridge")]
use tauri::Emitter;
use tauri::Manager;
#[cfg(feature = "browser-bridge")]
use zk_native_host::ipc::IpcEndpoint;
use zk_wallet_core::vault::Argon2Params;

/// Installs a secret-safe panic hook that emits only source file/line/column location,
/// never dumping panic payloads, environment variables, stack frames, or secret buffers.
pub(crate) fn install_secret_safe_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(loc) = info.location() {
            eprintln!(
                "LATET fatal panic at {}:{}:{} (payload redacted for secret safety)",
                loc.file(),
                loc.line(),
                loc.column()
            );
        } else {
            eprintln!("LATET fatal panic at unknown location (payload redacted for secret safety)");
        }
    }));
}

/// Launches the Tauri v2 desktop application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    install_secret_safe_panic_hook();
    tauri::Builder::default()
        .setup(|app| {
            // 1. Enforce native OS anti-screen-capture immediately on startup
            //    (Windows WDA_EXCLUDEFROMCAPTURE / macOS NSWindowSharingNone).
            let main_window = app
                .get_webview_window("main")
                .ok_or_else(|| "main webview window missing at startup".to_string())?;
            main_window
                .set_content_protected(true)
                .map_err(|e| format!("failed to enable native anti-screen-capture: {e}"))?;
            // Explicitly show & focus window so launching from terminals that inherit SW_HIDE
            // still presents the desktop window visibly.
            let _ = main_window.show();
            let _ = main_window.unminimize();
            let _ = main_window.set_focus();

            // 2. Initialize split zero-OpenSSL storage inside OS app data directory
            //    (+ optional Chrome Bridge prompt hook when compiled with `browser-bridge`).
            let data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("failed to resolve app data dir: {e}"))?;
            let resource_dir = app.path().resource_dir().ok();
            #[cfg(feature = "browser-bridge")]
            let prompt_hook = {
                let app_handle = app.handle().clone();
                Some(Arc::new(
                    move |req: &zk_native_host::bridge_service::BridgeApprovalRequest| {
                        let _ = app_handle.emit("bridge://approval-requested", req);
                    },
                ) as zk_native_host::bridge_service::PromptNotifyCallback)
            };
            #[cfg(not(feature = "browser-bridge"))]
            let prompt_hook = None;

            let state = DesktopAppState::open_in_dir_with_options(
                data_dir,
                resource_dir.as_deref(),
                Argon2Params::production(),
                prompt_hook,
            )
            .map_err(|e| format!("failed to initialize desktop state: {e}"))?;
            state.set_content_protected_flag(true);
            state.set_runtime_handle(tauri::async_runtime::handle().inner().clone());

            // 3. Optionally start local OS Named Pipe / Unix Domain Socket Chrome Bridge IPC server
            //    (Owner-only DACL, PIPE_REJECT_REMOTE_CLIENTS, FILE_FLAG_FIRST_PIPE_INSTANCE,
            //    ZERO open localhost TCP ports). Disabled by default in standalone production builds
            //    so zero OS Named Pipes are opened unless compiled with `--features browser-bridge`.
            #[cfg(feature = "browser-bridge")]
            match IpcEndpoint::default_for_current_user() {
                Ok(endpoint) => {
                    let _enter = tauri::async_runtime::handle().inner().enter();
                    if let Err(err) = state.start_bridge_ipc_server(endpoint) {
                        state.record_bridge_ipc_error(err);
                    }
                }
                Err(err) => {
                    state.record_bridge_ipc_error(format!(
                        "failed resolving secure Chrome Bridge IPC endpoint: {err}"
                    ));
                }
            }

            app.manage(state);

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_vault_status,
            commands::create_vault,
            commands::import_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::get_wallet_overview,
            commands::get_circuit_status,
            commands::install_circuit_artifacts_from_files,
            commands::download_circuit_artifacts,
            commands::download_official_circuit_artifacts,
            commands::sync_shielded_vault,
            commands::get_sync_status,
            commands::set_frontier_sync_mode,
            commands::refresh_compartment_balance,
            commands::get_shielded_receive_address,
            commands::list_relayers,
            commands::add_custom_relayer,
            commands::set_active_relayer,
            commands::preview_gross_up,
            commands::quote_withdrawal,
            commands::quote_max_withdrawal,
            commands::execute_private_send,
            commands::create_ghost_compartment,
            commands::record_ghost_funding,
            commands::copy_ghost_private_key,
            commands::retire_ghost_compartment,
            commands::wipe_clipboard_now,
            commands::get_clipboard_status,
            commands::generate_stealth_receive_address,
            commands::retire_stealth_receive_address,
            commands::preview_stealth_auto_shield,
            commands::execute_stealth_auto_shield,
            commands::preview_clean_sweep_plan,
            commands::preview_ghost_clean_sweep,
            commands::execute_ghost_clean_sweep_and_retire,
            commands::update_prewarm_config,
            commands::scan_ledger_devices,
            commands::get_ledger_app_config,
            commands::derive_ledger_pubkey_from_device,
            commands::verify_ledger_cold_address_on_device,
            commands::execute_ledger_cold_reshield,
            commands::register_ledger_cold_account,
            commands::rename_ledger_cold_account,
            commands::remove_ledger_cold_account,
            commands::record_ledger_cold_inflow,
            commands::evaluate_ledger_cold_outflow,
            commands::set_content_protection,
            commands::set_transport_mode,
            commands::update_network_privacy_config,
            commands::get_split_plane_health,
            commands::trigger_tor_prewarm,
            commands::enable_tor_one_click,
            commands::rotate_tor_circuits,
            commands::get_bridge_status,
            commands::list_pending_bridge_approvals,
            commands::resolve_bridge_approval,
            commands::generate_chrome_native_manifest,
            commands::install_chrome_native_host,
            commands::get_chrome_native_host_install_status,
            commands::uninstall_chrome_native_host,
            mullvad_commands::get_mullvad_status,
            mullvad_commands::set_mullvad_account,
            mullvad_commands::create_mullvad_account_over_tor,
            mullvad_commands::copy_mullvad_account_number,
            mullvad_commands::clear_mullvad_account,
            mullvad_commands::redeem_mullvad_voucher,
            mullvad_commands::rotate_mullvad_wg_key,
            mullvad_commands::fetch_mullvad_relays,
            mullvad_commands::update_mullvad_settings,
            mullvad_commands::connect_mullvad_vpn,
            mullvad_commands::disconnect_mullvad_vpn,
            mullvad_commands::quote_mullvad_private_topup,
            mullvad_commands::execute_mullvad_private_topup,
            mullvad_commands::check_mullvad_topup_status,
            swap_commands::quote_private_jupiter_swap,
            swap_commands::execute_private_jupiter_swap,
        ])
        .run(tauri::generate_context!())
        .expect("fatal error while running ZK Desktop Wallet OS");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::build_overview;
    use tempfile::tempdir;
    use zk_wallet_core::policy::{InflowSource, OutflowDestination, LAMPORTS_PER_SOL};
    use zk_wallet_core::types::{NetworkKind, SolanaDerivationPath, SolanaPubkey};

    #[test]
    fn desktop_state_split_storage_and_overview_flow() {
        let dir = tempdir().expect("tempdir");
        let state =
            DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");
        assert!(!state.vault_storage.exists());
        assert!(state.is_content_protected());

        let (mut vault, _mnemonic) = state
            .vault_storage
            .create_new("Desktop-State-Test-Password-2026!", NetworkKind::Devnet)
            .expect("create");
        let ghost = vault
            .create_ghost_compartment(
                "Jupiter Swap".to_string(),
                5 * LAMPORTS_PER_SOL,
                Some("https://jup.ag".to_string()),
            )
            .expect("ghost");
        vault
            .record_ghost_funding(ghost.id, 2 * LAMPORTS_PER_SOL)
            .expect("fund ghost");

        // Register a Ledger cold account and fund with clean 10 SOL shielded chunk.
        let sample_pub = SolanaPubkey::new(
            ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let acct = vault
            .register_ledger_cold_account(
                "Hardware Cold #0".to_string(),
                SolanaDerivationPath::hardened_account(0).expect("path"),
                sample_pub,
            )
            .expect("register cold");
        vault
            .record_ledger_cold_inflow(acct.id, InflowSource::ShieldedPool, 10 * LAMPORTS_PER_SOL)
            .expect("clean round inflow");
        assert!(vault
            .evaluate_ledger_cold_outflow(
                acct.id,
                OutflowDestination::DirectPublicSpend,
                LAMPORTS_PER_SOL
            )
            .is_err());

        {
            let mut guard = state.unlocked_vault.lock().expect("lock");
            *guard = Some(vault);
        }

        let overview = build_overview(&state).expect("overview");
        assert_eq!(overview.ledger_cold_lamports, 10 * LAMPORTS_PER_SOL);
        assert_eq!(overview.active_ghost_lamports, 2 * LAMPORTS_PER_SOL);
        assert_eq!(overview.unified_total_lamports, 12 * LAMPORTS_PER_SOL);
        assert!(overview.opsec.content_protected);
        assert_eq!(overview.privacy_rail.supported_assets.len(), 9);
    }

    #[tokio::test]
    async fn desktop_privacy_broadcaster_and_decoy_poller_fail_closed_and_wire_cleanly() {
        use zk_net_privacy::{DecoyPollingConfig, NetworkPrivacyConfig, TransportMode};

        let dir = tempdir().expect("tempdir");
        let state =
            DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");

        let (vault, _mnemonic) = state
            .vault_storage
            .create_new("Desktop-Net-Wiring-Test-2026!", NetworkKind::Devnet)
            .expect("create");
        {
            let mut guard = state.unlocked_vault.lock().expect("lock");
            *guard = Some(vault);
        }

        // 1. Default OHTTP config has no relay/key_config_url -> MUST stay fail-closed (`None`),
        //    zero broadcaster wired, zero decoy poller running.
        state.reconcile_privacy_network_on_unlock();
        assert!(!state.is_broadcaster_configured());
        assert!(!state.is_decoy_poller_active());

        // 2. Hostile OHTTP config where key_config_url dials the Gateway host directly MUST fail
        //    and leave state fail-closed.
        let hostile_cfg = NetworkPrivacyConfig {
            mode: TransportMode::HybridOhttpDefault,
            ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
            ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-gateway".to_string()),
            ohttp_key_config_url: Some("https://gateway.operator-b.example/ohttp-keys".to_string()),
            rpc_url: None,
            decoy_polling: DecoyPollingConfig {
                enabled: true,
                min_interval_ms: 60_000,
                max_interval_ms: 120_000,
            },
            ..Default::default()
        };
        assert!(state.apply_network_privacy_config(hostile_cfg).is_err());
        assert!(!state.is_broadcaster_configured());
        assert!(!state.is_decoy_poller_active());

        // 3. Valid OHTTP config with Relay-hosted key_config_url + decoy polling enabled MUST wire
        //    `PrivacyRpcBridgeBroadcaster` and start `DecoyPollerHandle`.
        let valid_ohttp = NetworkPrivacyConfig {
            mode: TransportMode::HybridOhttpDefault,
            ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
            ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-gateway".to_string()),
            ohttp_key_config_url: Some("https://relay.operator-a.example/ohttp-keys".to_string()),
            rpc_url: Some("https://api.devnet.solana.com".to_string()),
            decoy_polling: DecoyPollingConfig {
                enabled: true,
                min_interval_ms: 60_000,
                max_interval_ms: 120_000,
            },
            ..Default::default()
        };
        state
            .apply_network_privacy_config(valid_ohttp.clone())
            .expect("valid OHTTP config");
        assert!(state.is_broadcaster_configured());
        assert!(state.is_decoy_poller_active());

        // 4. Disabling decoy polling stops `DecoyPollerHandle` cleanly while keeping broadcaster wired.
        let mut ohttp_no_decoy = valid_ohttp.clone();
        ohttp_no_decoy.decoy_polling.enabled = false;
        state
            .apply_network_privacy_config(ohttp_no_decoy)
            .expect("disable decoy polling");
        assert!(state.is_broadcaster_configured());
        assert!(!state.is_decoy_poller_active());

        // 5. Switching to EmbeddedArtiTor wires Arti Tor broadcaster & restarts decoy poller.
        let tor_cfg = NetworkPrivacyConfig {
            mode: TransportMode::EmbeddedArtiTor,
            ohttp_relay_url: None,
            ohttp_gateway_url: None,
            ohttp_key_config_url: None,
            rpc_url: None,
            decoy_polling: DecoyPollingConfig {
                enabled: true,
                min_interval_ms: 60_000,
                max_interval_ms: 120_000,
            },
            ..Default::default()
        };
        state
            .apply_network_privacy_config(tor_cfg)
            .expect("switch to embedded Arti Tor");
        assert!(state.is_broadcaster_configured());
        assert!(state.is_decoy_poller_active());

        // 6. Partial OHTTP-over-Tor config MUST fail closed rather than silently falling back
        //    to direct Tor exit (M3).
        let partial_tor_relay_only = NetworkPrivacyConfig {
            mode: TransportMode::EmbeddedArtiTor,
            ohttp_relay_url: Some("http://relay7777777777777777.onion/ohttp-relay".to_string()),
            ohttp_gateway_url: None,
            ohttp_key_config_url: None,
            rpc_url: None,
            decoy_polling: DecoyPollingConfig::default(),
            ..Default::default()
        };
        assert!(state
            .apply_network_privacy_config(partial_tor_relay_only)
            .is_err());

        let partial_tor_keys_only = NetworkPrivacyConfig {
            mode: TransportMode::EmbeddedArtiTor,
            ohttp_relay_url: None,
            ohttp_gateway_url: None,
            ohttp_key_config_url: Some("http://keys7777777777777777.onion/ohttp-keys".to_string()),
            rpc_url: None,
            decoy_polling: DecoyPollingConfig::default(),
            ..Default::default()
        };
        assert!(state
            .apply_network_privacy_config(partial_tor_keys_only)
            .is_err());
        // Failed config MUST NOT clobber the previous live Arti Tor wiring.
        assert!(state.is_broadcaster_configured());
        assert!(state.is_decoy_poller_active());

        // 7. `lock_vault_state` atomically locks vault, clears broadcaster & decoy poller;
        //    calling `set_transport_mode` while locked keeps broadcaster & decoy stopped (H5);
        //    `install_unlocked_vault` restores live wiring cleanly on unlock.
        state.lock_vault_state().expect("lock vault");
        assert!(!state.is_unlocked());
        assert!(!state.is_broadcaster_configured());
        assert!(!state.is_decoy_poller_active());

        state
            .set_transport_mode(TransportMode::EmbeddedArtiTor)
            .expect("mode update while locked");
        assert!(!state.is_broadcaster_configured());
        assert!(!state.is_decoy_poller_active());

        let reopened = state
            .vault_storage
            .unlock("Desktop-Net-Wiring-Test-2026!")
            .expect("unlock");
        state
            .install_unlocked_vault(reopened)
            .expect("install unlocked vault");
        assert!(state.is_unlocked());
        assert!(state.is_broadcaster_configured());
        assert!(state.is_decoy_poller_active());

        // Cleanup background decoy task cleanly before tempdir drops.
        state.lock_vault_state().expect("final lock");
    }
}
