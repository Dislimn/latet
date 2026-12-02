//! Tauri IPC commands for Seamless In-App Mullvad VPN (`gotatun` + DAITA + `smoltcp` +
//! `Mullvad -> Arti Tor` + Optional `Wintun`) and Stateless 1-Click Private Top-Up (`SOL`/`USDC`
//! -> disposable `Mullvad Pay` burner Ghost -> Tor -> A-rated no-KYC XMR swap -> Mullvad invoice).
//!
//! Security & Lock-Ordering Guarantees:
//! - NEVER holds any `std::sync::Mutex` across `.await` points.
//! - NEVER exposes raw 16-digit Mullvad account numbers or X25519 WireGuard private keys to JS.
//! - Routes 100% of `api.mullvad.net`, Exolix, and Trocador calls over isolated `ArtiTorTransport`
//!   circuits (`CompartmentIsolationKey::EphemeralOperation`).
//! - Pins Private Top-Up refund addresses strictly to the disposable `Mullvad Pay` burner Ghost.

use crate::state::DesktopAppState;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;
use tauri::State;
use zeroize::{Zeroize, Zeroizing};
use zk_net_privacy::mullvad::api::generate_wireguard_keypair;
use zk_net_privacy::{
    compute_clean_round_funding_units, parse_mullvad_ipv4, CompartmentIsolationKey,
    MullvadApiClient, MullvadRelayDirectory, MullvadTunnelConfig, MullvadTunnelStatus,
    MullvadUserspaceTunnel, PrivateTopUpQuote, PrivateTopUpQuoteRequest, PrivateTopUpStatus,
    PrivateTopUpSwapClient, PrivateTopUpTrade, PrivateTopUpTradeRequest, SwapProviderKind,
    TopUpSourceAsset, TransportMode, WintunAvailabilityStatus, WintunSystemWideAdapter,
    DEFAULT_WIREGUARD_MTU, DEFAULT_WIREGUARD_PORT, MULLVAD_INTERNAL_DNS_IP,
    MULLVAD_OFFICIAL_ONION_URL,
};
use zk_privacy_rails::{
    build_system_transfer_ix, compile_and_sign_v0_tx, derive_associated_token_address,
    resolve_asset_by_symbol, spl_token_program_pubkey, system_program_pubkey, PublicChainFeed,
    SolanaAccountMeta, SolanaInstruction, UnshieldRequest,
};
use zk_wallet_core::clipboard::ClipboardCopyReceipt;
use zk_wallet_core::types::SolanaPubkey;
use zk_wallet_core::{
    MullvadAccountSummary, MullvadDeviceRegistration, MullvadSettingsUpdate,
};

/// Associated Token Account Program ID (`ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`).
const ASSOCIATED_TOKEN_PROGRAM_ID_STR: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

/// Safe public-only Mullvad VPN status DTO (ZERO raw account numbers or WG private keys!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadFullStatusDto {
    pub account: MullvadAccountSummary,
    pub tunnel: MullvadTunnelStatus,
    pub wintun: WintunAvailabilityStatus,
    pub cached_relay_count: usize,
    pub official_onion_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadVoucherRedeemResponseDto {
    pub time_added_secs: u64,
    pub new_expiry_unix: i64,
    pub status: MullvadFullStatusDto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadConnectResponseDto {
    pub status: MullvadFullStatusDto,
    pub wintun_warning: Option<String>,
}

/// One-time response returned ONLY immediately upon anonymous Mullvad account creation over Tor.
///
/// Redacts `one_time_account_number` in `Debug` so the raw 16-digit account number is never
/// written to logs. Subsequent `get_mullvad_status` calls expose only the masked summary, and
/// copying the account number uses `copy_mullvad_account_number` via Win32 private clipboard.
#[derive(Clone, Serialize, Deserialize)]
pub struct CreateMullvadAccountResponseDto {
    pub one_time_account_number: String,
    pub status: MullvadFullStatusDto,
}

impl fmt::Debug for CreateMullvadAccountResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateMullvadAccountResponseDto")
            .field("one_time_account_number", &"[REDACTED]")
            .field("status", &self.status)
            .finish()
    }
}

impl Drop for CreateMullvadAccountResponseDto {
    fn drop(&mut self) {
        self.one_time_account_number.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateTopUpExecutionReceiptDto {
    pub trade: PrivateTopUpTrade,
    pub burner_ghost_id: String,
    pub burner_ghost_address: String,
    pub shield_withdrawal_signature: String,
    pub deposit_tx_signature: String,
    pub clean_round_funded_units: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateTopUpStatusDto {
    pub status: PrivateTopUpStatus,
    pub burner_ghost_id: Option<String>,
}

pub(crate) fn build_mullvad_full_status(state: &DesktopAppState) -> Result<MullvadFullStatusDto, String> {
    let account = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault.mullvad_summary()
    };
    let cached_relay_count = state
        .mullvad_relays
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|d| d.relays.len()))
        .unwrap_or(0);
    Ok(MullvadFullStatusDto {
        account,
        tunnel: state.mullvad_slot.status(),
        wintun: state.inspect_mullvad_wintun(),
        cached_relay_count,
        official_onion_url: MULLVAD_OFFICIAL_ONION_URL.to_string(),
    })
}

/// Prepares a fail-closed `PlanASplitPlane` transition when replacing or wiping a Mullvad account
/// under `ZeroVpsMullvadTor` / `ZeroVpsSplitPlane` (Red-Team HIGH-2: never leave a deleted or
/// 0-day replacement account permanently bricked behind a Zero-VPS kill-switch, and NEVER silently
/// downgrade to clearnet-guard `EmbeddedArtiTor` without explicit user consent!).
fn prepare_fail_closed_transition_from_zero_vps_locked(
    state: &DesktopAppState,
) -> Result<Option<(zk_net_privacy::NetworkPrivacyConfig, Zeroizing<String>)>, String> {
    let cur = state
        .net_config
        .lock()
        .map_err(|_| "network config mutex poisoned".to_string())?
        .clone();
    if matches!(
        cur.mode,
        TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane
    ) {
        let mut next = cur;
        next.mode = TransportMode::PlanASplitPlane;
        let serialized = Zeroizing::new(
            serde_json::to_string(&next)
                .map_err(|e| format!("failed serializing fail-closed network config: {e}"))?,
        );
        Ok(Some((next, serialized)))
    } else {
        Ok(None)
    }
}

pub(crate) async fn set_mullvad_account_inner(
    state: &DesktopAppState,
    account_number: String,
    verify_over_tor: bool,
) -> Result<MullvadFullStatusDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let secret_acct = Zeroizing::new(account_number);
    let session_epoch = state.current_vault_session_epoch()?;

    let validated = zk_wallet_core::validate_mullvad_account_number(&secret_acct)
        .map_err(|e| e.to_string())?;

    let expires_at_unix = if verify_over_tor {
        let tor_http = state.get_mullvad_tor_http()?;
        let api = MullvadApiClient::new(tor_http);
        let info = api
            .get_account_info(&validated)
            .await
            .map_err(|e| e.to_string())?;
        Some(info.expires_at_unix)
    } else {
        None
    };

    let mut need_reconcile = false;
    {
        let _wiring = state
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        // Red-Team HIGH-5: verify session epoch atomically INSIDE `unlocked_vault` lock.
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;

        // Red-Team HIGH-4 / HIGH-2: if switching to a DIFFERENT account while a prior tunnel or
        // Mullvad kill-switch is active, atomically disarm the prior tunnel and exit Zero-VPS
        // mode (to fail-closed PlanASplitPlane) inside one atomic `.vault` commit.
        let replacing_different_acct = vault
            .mullvad_account_number()
            .is_some_and(|existing| existing.as_str() != validated.as_str());
        let had_active_vpn = vault.mullvad_summary().enabled || state.mullvad_slot.is_connected();
        let disarm_prior_vpn = replacing_different_acct && had_active_vpn;
        let next_net_transition = if disarm_prior_vpn {
            prepare_fail_closed_transition_from_zero_vps_locked(state)?
        } else {
            None
        };

        vault
            .replace_mullvad_account_atomic(
                &validated,
                expires_at_unix,
                disarm_prior_vpn,
                next_net_transition.as_ref().map(|(_, json)| json.clone()),
            )
            .map_err(|e| e.to_string())?;

        if disarm_prior_vpn {
            state.mullvad_slot.clear_tunnel(false);
            if let Ok(mut w) = state.mullvad_wintun.lock() {
                *w = None;
            }
            if let Some((next_cfg, _)) = next_net_transition {
                if let Ok(mut net_guard) = state.net_config.lock() {
                    *net_guard = next_cfg;
                }
            }
            need_reconcile = true;
        }
        if need_reconcile {
            drop(guard);
            state.reconcile_privacy_network_locked();
        }
    }
    build_mullvad_full_status(state)
}

/// Generates a fresh anonymous 16-digit Mullvad account strictly over an ephemeral Tor (or
/// Mullvad -> Tor) circuit, validates it, saves it atomically inside the encrypted `.vault`, and
/// returns it ONCE for immediate user backup alongside the updated public status DTO.
pub(crate) async fn create_mullvad_account_over_tor_inner(
    state: &DesktopAppState,
) -> Result<CreateMullvadAccountResponseDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;

    // Red-Team HIGH-1: strictly require Tor to be active in the current mode (zero clearnet
    // fallback and never fooled by a stale cached ArtiTorTransport after toggling Tor OFF).
    if !state.is_tor_active_for_current_mode() {
        return Err(
            "Enable Tor first in the Protection tab before creating an anonymous Mullvad account over Tor"
                .to_string(),
        );
    }

    let tor_http = state.get_mullvad_tor_http()?;
    create_mullvad_account_with_http_locked(state, session_epoch, tor_http).await
}

pub(crate) async fn create_mullvad_account_with_http_locked(
    state: &DesktopAppState,
    session_epoch: u64,
    tor_http: std::sync::Arc<dyn zk_net_privacy::TorAuthenticatedHttp>,
) -> Result<CreateMullvadAccountResponseDto, String> {
    let api = MullvadApiClient::new(tor_http);
    let created = api.create_account().await.map_err(|e| e.to_string())?;
    let validated = zk_wallet_core::validate_mullvad_account_number(&created.account_number)
        .map_err(|e| e.to_string())?;
    // Red-Team MEDIUM-5: a freshly created Mullvad account always has 0 time until topped up;
    // default omitted `expiry` to `Some(0)` (expired/unfunded) rather than `None` ("Saved offline")
    // so the guided VPN flow stays on Step 2 (Add Time).
    let effective_expiry = created.expires_at_unix.or(Some(0));

    {
        let _wiring = state
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;

        // Red-Team HIGH-2 / MEDIUM-3: a newly generated account has 0 time left. If replacing an
        // active/enabled prior account (or while in Zero-VPS mode), disarm the prior tunnel and
        // transition Zero-VPS -> fail-closed PlanASplitPlane in ONE atomic `.vault` commit!
        let disarm_prior_vpn = vault.mullvad_summary().enabled || state.mullvad_slot.is_connected();
        let next_net_transition = prepare_fail_closed_transition_from_zero_vps_locked(state)?;
        let need_reconcile = disarm_prior_vpn || next_net_transition.is_some();

        vault
            .replace_mullvad_account_atomic(
                &validated,
                effective_expiry,
                disarm_prior_vpn,
                next_net_transition.as_ref().map(|(_, json)| json.clone()),
            )
            .map_err(|e| e.to_string())?;

        if need_reconcile {
            state.mullvad_slot.clear_tunnel(false);
            if let Ok(mut w) = state.mullvad_wintun.lock() {
                *w = None;
            }
            if let Some((next_cfg, _)) = next_net_transition {
                if let Ok(mut net_guard) = state.net_config.lock() {
                    *net_guard = next_cfg;
                }
            }
            drop(guard);
            state.reconcile_privacy_network_locked();
        }
    }

    Ok(CreateMullvadAccountResponseDto {
        one_time_account_number: (*validated).clone(),
        status: build_mullvad_full_status(state)?,
    })
}

/// Copies the unlocked vault's stored 16-digit Mullvad account number directly from Rust into the
/// Win+V/Cloud-blocked 30-second auto-wipe clipboard (the raw account number never touches JS
/// `navigator.clipboard`).
pub(crate) fn copy_mullvad_account_number_inner(
    state: &DesktopAppState,
) -> Result<ClipboardCopyReceipt, String> {
    let secret_acct = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault
            .mullvad_account_number()
            .ok_or_else(|| "no Mullvad account number is stored in this vault".to_string())?
    };
    state
        .clipboard
        .copy_secret_30s(&secret_acct)
        .map_err(|e| e.to_string())
}

pub(crate) async fn clear_mullvad_account_inner(
    state: &DesktopAppState,
    revoke_device_over_tor: bool,
) -> Result<MullvadFullStatusDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;

    let (acct_opt, dev_id_opt) = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        (
            vault.mullvad_account_number(),
            vault.mullvad_summary().device_id,
        )
    };

    // Red-Team CRIT-3: Revoke the device key over Tor BEFORE disconnecting the active Mullvad
    // tunnel so revocation routes through `Mullvad -> Tor` rather than leaking a clearnet Tor dial.
    if revoke_device_over_tor {
        if let (Some(acct), Some(dev_id)) = (acct_opt, dev_id_opt) {
            if let Ok(tor_http) = state.get_mullvad_tor_http() {
                let api = MullvadApiClient::new(tor_http);
                let _ = api.remove_device(&acct, &dev_id).await;
            }
        }
    }

    // Atomically verify session epoch, tear down tunnel/Wintun, and wipe Mullvad secrets from `.vault`
    // under `network_wiring_lock` -> `unlocked_vault` (Red-Team HIGH-5).
    {
        let _wiring = state
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        let next_net_transition = prepare_fail_closed_transition_from_zero_vps_locked(state)?;
        vault
            .clear_mullvad_account_with_net_config(
                next_net_transition.as_ref().map(|(_, json)| json.clone()),
            )
            .map_err(|e| e.to_string())?;
        state.mullvad_slot.clear_tunnel(false);
        if let Ok(mut w) = state.mullvad_wintun.lock() {
            *w = None;
        }
        if let Some((next_cfg, _)) = next_net_transition {
            if let Ok(mut net_guard) = state.net_config.lock() {
                *net_guard = next_cfg;
            }
        }
        drop(guard);
        state.reconcile_privacy_network_locked();
    }
    build_mullvad_full_status(state)
}

pub(crate) async fn redeem_mullvad_voucher_inner(
    state: &DesktopAppState,
    voucher_code: String,
) -> Result<MullvadVoucherRedeemResponseDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let secret_voucher = Zeroizing::new(voucher_code);
    let session_epoch = state.current_vault_session_epoch()?;
    let acct = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault
            .mullvad_account_number()
            .ok_or_else(|| "configure a 16-digit Mullvad account number first".to_string())?
    };

    let tor_http = state.get_mullvad_tor_http()?;
    let api = MullvadApiClient::new(tor_http);
    let res = api
        .redeem_voucher(&acct, &secret_voucher)
        .await
        .map_err(|e| e.to_string())?;

    {
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault
            .set_mullvad_expiry(res.new_expiry_unix)
            .map_err(|e| e.to_string())?;
    }
    Ok(MullvadVoucherRedeemResponseDto {
        time_added_secs: res.time_added_secs,
        new_expiry_unix: res.new_expiry_unix,
        status: build_mullvad_full_status(state)?,
    })
}

pub(crate) async fn rotate_mullvad_wg_key_inner(
    state: &DesktopAppState,
) -> Result<MullvadFullStatusDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;

    let (acct, existing_device_id) = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let acct = vault
            .mullvad_account_number()
            .ok_or_else(|| "configure a 16-digit Mullvad account number first".to_string())?;
        (acct, vault.mullvad_summary().device_id)
    };

    let (new_priv, new_pub_b64) = generate_wireguard_keypair();
    let tor_http = state.get_mullvad_tor_http()?;
    let api = MullvadApiClient::new(tor_http);

    let dev = match existing_device_id {
        Some(ref dev_id) => match api.rotate_device_wg_key(&acct, dev_id, &new_pub_b64).await {
            Ok(d) => d,
            Err(_) => api
                .register_device(&acct, &new_pub_b64)
                .await
                .map_err(|e| e.to_string())?,
        },
        None => api
            .register_device(&acct, &new_pub_b64)
            .await
            .map_err(|e| e.to_string())?,
    };

    {
        let _wiring = state
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        let summary = vault
            .set_mullvad_device_registration(MullvadDeviceRegistration {
                wg_private_key: new_priv,
                wg_public_key_b64: dev.pubkey_b64,
                device_id: dev.id,
                device_name: dev.name,
                assigned_ipv4: dev.ipv4_address,
                assigned_ipv6: dev.ipv6_address,
            })
            .map_err(|e| e.to_string())?;
        // Disconnect any old session using the superseded key (keep kill-switch armed if enabled).
        state.mullvad_slot.clear_tunnel(summary.enabled);
    }
    state.reconcile_privacy_network();
    build_mullvad_full_status(state)
}

pub(crate) async fn fetch_mullvad_relays_inner(
    state: &DesktopAppState,
) -> Result<MullvadRelayDirectory, String> {
    let _epoch = state.current_vault_session_epoch()?;
    let tor_http = state.get_mullvad_tor_http()?;
    let api = MullvadApiClient::new(tor_http);
    let dir = api
        .fetch_wireguard_relays()
        .await
        .map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.mullvad_relays.lock() {
        *guard = Some(dir.clone());
    }
    Ok(dir)
}

pub(crate) async fn update_mullvad_settings_inner(
    state: &DesktopAppState,
    update: MullvadSettingsUpdate,
) -> Result<MullvadFullStatusDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    {
        let _wiring = state
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        let before = vault.mullvad_summary();
        let summary = vault
            .update_mullvad_settings(update)
            .map_err(|e| e.to_string())?;
        if !summary.system_wide_wintun_enabled {
            if let Ok(mut w) = state.mullvad_wintun.lock() {
                *w = None;
            }
        }
        // Red-Team MED-5: If tunnel-affecting parameters changed while a live tunnel is running,
        // tear down the stale session (keeping kill-switch armed if `enabled`) so the UI never
        // displays DAITA/Multihop/relay settings out of sync with the active WireGuard tunnel!
        let tunnel_params_changed = before.daita_enabled != summary.daita_enabled
            || before.multihop_enabled != summary.multihop_enabled
            || before.entry_relay_hostname != summary.entry_relay_hostname
            || before.exit_relay_hostname != summary.exit_relay_hostname;
        if !summary.enabled {
            state.mullvad_slot.clear_tunnel(false);
        } else if tunnel_params_changed && state.mullvad_slot.is_connected() {
            state.mullvad_slot.clear_tunnel(true);
            state.mullvad_slot.set_last_error(Some(
                "Mullvad tunnel settings changed; reconnect to apply new DAITA/Multihop/relay parameters (kill-switch armed)"
                    .to_string(),
            ));
        } else {
            state.mullvad_slot.set_kill_switch_armed(true);
        }
    }
    state.reconcile_privacy_network();
    build_mullvad_full_status(state)
}

pub(crate) async fn connect_mullvad_vpn_inner(
    state: &DesktopAppState,
) -> Result<MullvadConnectResponseDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;

    let (acct, mut wg_priv_opt, mut summary) = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let acct = vault
            .mullvad_account_number()
            .ok_or_else(|| "configure a 16-digit Mullvad account number before connecting".to_string())?;
        (acct, vault.mullvad_wg_private_key(), vault.mullvad_summary())
    };

    // 1. Auto-register a fresh WireGuard keypair over Tor if none is stored yet (bootstrap-only).
    if wg_priv_opt.is_none() || summary.assigned_ipv4.is_none() {
        let (new_priv, new_pub_b64) = generate_wireguard_keypair();
        let tor_http = state.get_mullvad_connect_bootstrap_tor_http()?;
        let api = MullvadApiClient::new(tor_http);
        let dev = api
            .register_device(&acct, &new_pub_b64)
            .await
            .map_err(|e| e.to_string())?;
        {
            let mut guard = state
                .unlocked_vault
                .lock()
                .map_err(|_| "vault mutex poisoned".to_string())?;
            state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
            let vault = guard
                .as_mut()
                .ok_or_else(|| "vault is locked".to_string())?;
            summary = vault
                .set_mullvad_device_registration(MullvadDeviceRegistration {
                    wg_private_key: new_priv.clone(),
                    wg_public_key_b64: dev.pubkey_b64,
                    device_id: dev.id,
                    device_name: dev.name,
                    assigned_ipv4: dev.ipv4_address,
                    assigned_ipv6: dev.ipv6_address,
                })
                .map_err(|e| e.to_string())?;
        }
        wg_priv_opt = Some(new_priv);
    }

    // 2. Ensure WireGuard relay directory is available (fetched over bootstrap Tor if uncached).
    let relays = {
        state
            .mullvad_relays
            .lock()
            .ok()
            .and_then(|g| g.clone())
    };
    let relays = match relays {
        Some(dir) if !dir.relays.is_empty() => dir,
        _ => {
            let tor_http = state.get_mullvad_connect_bootstrap_tor_http()?;
            let api = MullvadApiClient::new(tor_http);
            let dir = api
                .fetch_wireguard_relays()
                .await
                .map_err(|e| e.to_string())?;
            if let Ok(mut guard) = state.mullvad_relays.lock() {
                *guard = Some(dir.clone());
            }
            dir
        }
    };

    let entry_rec = summary
        .entry_relay_hostname
        .as_deref()
        .and_then(|h| relays.find_by_hostname(h))
        .or_else(|| relays.pick_default_entry(summary.daita_enabled))
        .ok_or_else(|| "no eligible Mullvad WireGuard entry relay found".to_string())?;
    let entry_ep = entry_rec.to_endpoint(DEFAULT_WIREGUARD_PORT);

    let exit_ep = if summary.multihop_enabled {
        let exit_rec = summary
            .exit_relay_hostname
            .as_deref()
            .and_then(|h| relays.find_by_hostname(h))
            .filter(|r| r.hostname != entry_ep.hostname)
            .or_else(|| relays.pick_default_exit(&entry_ep.hostname))
            .ok_or_else(|| "no distinct Mullvad WireGuard exit relay found for Multihop".to_string())?;
        Some(exit_rec.to_endpoint(DEFAULT_WIREGUARD_PORT))
    } else {
        None
    };

    let assigned_ipv4_str = summary
        .assigned_ipv4
        .as_deref()
        .ok_or_else(|| "missing assigned Mullvad tunnel IPv4".to_string())?;
    let assigned_ipv4 = parse_mullvad_ipv4(assigned_ipv4_str).map_err(|e| e.to_string())?;
    let wg_priv = wg_priv_opt.ok_or_else(|| "missing WireGuard private key".to_string())?;

    let tunnel_cfg = MullvadTunnelConfig {
        wg_private_key: wg_priv,
        assigned_ipv4,
        entry_relay: entry_ep.clone(),
        exit_relay: exit_ep.clone(),
        daita_enabled: summary.daita_enabled,
        mtu: DEFAULT_WIREGUARD_MTU,
        dns_server: MULLVAD_INTERNAL_DNS_IP,
        persistent_keepalive_secs: 25,
        handshake_timeout: Duration::from_secs(12),
        expires_at_unix: summary.expires_at_unix,
    };

    // 3. Connect pure-Rust userspace `gotatun` + DAITA + `smoltcp` tunnel (ZERO drivers, ZERO admin!).
    let tunnel = match MullvadUserspaceTunnel::connect(tunnel_cfg).await {
        Ok(t) => t,
        Err(e) => {
            state.mullvad_slot.set_last_error(Some(e.to_string()));
            return Err(e.to_string());
        }
    };

    // 4. Atomically verify vault session epoch INSIDE `network_wiring_lock` -> `unlocked_vault`
    //    BEFORE installing the live tunnel (Red-Team HIGH-5: guarantees a concurrent vault lock
    //    NEVER leaves an orphaned WireGuard UDP tunnel running!).
    let mut wintun_warning = None;
    {
        let _wiring = state
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        if let Err(err) = state.verify_vault_session_epoch_locked(session_epoch, &guard) {
            tunnel.disconnect();
            return Err(err);
        }
        let Some(vault) = guard.as_mut() else {
            tunnel.disconnect();
            return Err("vault is locked".to_string());
        };
        let live_wintun_requested = vault.mullvad_summary().system_wide_wintun_enabled;
        vault
            .update_mullvad_settings(MullvadSettingsUpdate {
                enabled: Some(true),
                daita_enabled: None,
                multihop_enabled: None,
                entry_relay_hostname: Some(Some(entry_ep.hostname)),
                exit_relay_hostname: Some(exit_ep.map(|e| e.hostname)),
                system_wide_wintun_enabled: None,
            })
            .map_err(|e| {
                tunnel.disconnect();
                e.to_string()
            })?;
        state.mullvad_slot.install_tunnel(tunnel);
        if live_wintun_requested {
            // Honest fail-closed gate (Red-Team CRIT-1 / CRIT-2): never falsely claims
            // Chrome/terminal coverage when full Win32 WFP routing is disabled.
            if let Err(e) = WintunSystemWideAdapter::start(&state.data_dir, None) {
                wintun_warning = Some(format!(
                    "Userspace wallet VPN is connected, but optional System-Wide Wintun is unavailable: {e}"
                ));
            }
        }
    }
    state.reconcile_privacy_network();

    Ok(MullvadConnectResponseDto {
        status: build_mullvad_full_status(state)?,
        wintun_warning,
    })
}

pub(crate) async fn disconnect_mullvad_vpn_inner(
    state: &DesktopAppState,
) -> Result<MullvadFullStatusDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;
    {
        let _wiring = state
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        state.mullvad_slot.clear_tunnel(false);
        if let Ok(mut w) = state.mullvad_wintun.lock() {
            *w = None;
        }
        vault
            .update_mullvad_settings(MullvadSettingsUpdate {
                enabled: Some(false),
                daita_enabled: None,
                multihop_enabled: None,
                entry_relay_hostname: None,
                exit_relay_hostname: None,
                system_wide_wintun_enabled: None,
            })
            .map_err(|e| e.to_string())?;
    }
    state.reconcile_privacy_network();
    build_mullvad_full_status(state)
}

pub(crate) async fn quote_mullvad_private_topup_inner(
    state: &DesktopAppState,
    request: PrivateTopUpQuoteRequest,
    exolix_api_key: Option<String>,
    trocador_api_key: Option<String>,
) -> Result<PrivateTopUpQuote, String> {
    let _epoch = state.current_vault_session_epoch()?;
    let tor_http = state.get_mullvad_tor_http()?;
    let client = PrivateTopUpSwapClient::new(
        tor_http,
        exolix_api_key
            .filter(|s| !s.trim().is_empty())
            .map(Zeroizing::new),
        trocador_api_key
            .filter(|s| !s.trim().is_empty())
            .map(Zeroizing::new),
    );
    client
        .fetch_quote(&request)
        .await
        .map_err(|e| e.to_string())
}

/// Builds a Solana SPL Token `TransferChecked` instruction (`tag = 12`).
fn build_spl_transfer_checked_ix(
    source_ata: SolanaPubkey,
    mint: SolanaPubkey,
    dest_ata: SolanaPubkey,
    owner: SolanaPubkey,
    amount: u64,
    decimals: u8,
) -> SolanaInstruction {
    let mut data = Vec::with_capacity(10);
    data.push(12u8); // SPL Token TransferChecked
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    SolanaInstruction {
        program_id: spl_token_program_pubkey(),
        accounts: vec![
            SolanaAccountMeta {
                pubkey: source_ata,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: mint,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: dest_ata,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: owner,
                is_signer: true,
                is_writable: false,
            },
        ],
        data,
    }
}

/// Builds an idempotent `CreateAssociatedTokenAccountIdempotent` instruction (`tag = 1`).
fn build_create_ata_idempotent_ix(
    payer: SolanaPubkey,
    ata: SolanaPubkey,
    owner: SolanaPubkey,
    mint: SolanaPubkey,
) -> Result<SolanaInstruction, String> {
    let ata_program = SolanaPubkey::from_base58(ASSOCIATED_TOKEN_PROGRAM_ID_STR)
        .map_err(|e| format!("invalid ATA program id: {e}"))?;
    Ok(SolanaInstruction {
        program_id: ata_program,
        accounts: vec![
            SolanaAccountMeta {
                pubkey: payer,
                is_signer: true,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: ata,
                is_signer: false,
                is_writable: true,
            },
            SolanaAccountMeta {
                pubkey: owner,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: mint,
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: system_program_pubkey(),
                is_signer: false,
                is_writable: false,
            },
            SolanaAccountMeta {
                pubkey: spl_token_program_pubkey(),
                is_signer: false,
                is_writable: false,
            },
        ],
        data: vec![1u8], // CreateIdempotent
    })
}

/// Computes the minimum strictly positive post-swap SOL leftover on a disposable Mullvad Pay
/// burner Ghost that is BOTH above Solana's live `rent(0)` AND strictly above `clean_sweep_plan.rs`'s
/// effective dust floor (`max(nullifier_pair_rent + tx_fee + 7_960, STEALTH_SOL_DUST_FLOOR_LAMPORTS) + 1`),
/// so any non-zero surplus is guaranteed rent-safe AND 100% sweepable back into Shielded Vault.
fn min_safe_nonzero_burner_leftover(
    tx_fee_lamports: u64,
    rent_0_lamports: u64,
    nullifier_pair_rent_lamports: u64,
) -> u64 {
    let sweepable_floor = nullifier_pair_rent_lamports
        .saturating_add(tx_fee_lamports)
        .saturating_add(7_960)
        .max(zk_wallet_core::clean_sweep_plan::STEALTH_SOL_DUST_FLOOR_LAMPORTS)
        .saturating_add(1);
    rent_0_lamports.max(sweepable_floor)
}

fn next_clean_round_sol_step(candidate: u64) -> Result<u64, String> {
    let step: u64 = if candidate < 1_000_000_000 {
        100_000_000 // +0.1 SOL
    } else if candidate < 5_000_000_000 {
        500_000_000 // +0.5 SOL
    } else {
        1_000_000_000 // +1.0 SOL
    };
    candidate
        .checked_add(step)
        .ok_or_else(|| "SOL burner clean-round step-up overflow".to_string())
}

/// Computes a clean round SOL funding amount for a disposable Mullvad Pay burner Ghost that
/// NEVER leaves the burner account in Solana's rent-exemption dead zone `(1..rent_0)` AND
/// guarantees any non-zero post-swap leftover is cleanly sweepable back into Shielded Vault
/// (`leftover == 0 || leftover > max(nullifier_pair_rent + tx_fee + 7_960, STEALTH_SOL_DUST_FLOOR)`).
///
/// If `+1%` fixed-rate slippage pushes `exact_deposit_units + tx_fee` into the rent dead zone
/// (or slightly above `base_clean_round`), steps up to the next clean round denomination
/// (`+0.1 / +0.5 / +1.0 SOL`) so the deposit tx never fails with `InsufficientFundsForRent`.
pub(crate) fn resolve_safe_sol_burner_funding_units(
    base_clean_round: u64,
    exact_deposit_units: u64,
    tx_fee_lamports: u64,
    rent_0_lamports: u64,
    nullifier_pair_rent_lamports: u64,
) -> Result<u64, String> {
    if exact_deposit_units == 0 {
        return Err("swap exact_deposit_units must be > 0".to_string());
    }
    let min_nonzero_leftover = min_safe_nonzero_burner_leftover(
        tx_fee_lamports,
        rent_0_lamports,
        nullifier_pair_rent_lamports,
    );
    let required_cost = exact_deposit_units
        .checked_add(tx_fee_lamports)
        .ok_or_else(|| "SOL burner deposit + tx fee overflow".to_string())?;

    let mut candidate = base_clean_round;
    for _ in 0..16 {
        if candidate >= required_cost {
            let leftover = candidate - required_cost;
            if leftover == 0 || leftover >= min_nonzero_leftover {
                return Ok(candidate);
            }
        }
        candidate = next_clean_round_sol_step(candidate)?;
    }
    Err("unable to compute rent-safe clean round SOL burner funding amount".to_string())
}

/// Computes the monotonic worst-case burner Ghost funding cap across ALL possible fixed-rate
/// deposits in `1..=max_slippage_units` (intentionally NOT using the `leftover == 0` shortcut so
/// a 0%-slippage trade that lands in the dead zone NEVER exceeds the pre-created Ghost's cap;
/// Red-Team HIGH-1).
pub(crate) fn compute_worst_case_sol_burner_cap(
    base_clean_round: u64,
    max_slippage_units: u64,
    tx_fee_lamports: u64,
    rent_0_lamports: u64,
    nullifier_pair_rent_lamports: u64,
) -> Result<u64, String> {
    if max_slippage_units == 0 {
        return Err("max_slippage_units must be > 0".to_string());
    }
    let min_nonzero_leftover = min_safe_nonzero_burner_leftover(
        tx_fee_lamports,
        rent_0_lamports,
        nullifier_pair_rent_lamports,
    );
    let worst_needed = max_slippage_units
        .checked_add(tx_fee_lamports)
        .and_then(|v| v.checked_add(min_nonzero_leftover))
        .ok_or_else(|| "SOL burner worst-case cap overflow".to_string())?;

    let mut candidate = base_clean_round;
    for _ in 0..16 {
        if candidate >= worst_needed {
            return Ok(candidate);
        }
        candidate = next_clean_round_sol_step(candidate)?;
    }
    Err("unable to compute worst-case SOL burner funding cap".to_string())
}

pub(crate) async fn execute_mullvad_private_topup_inner(
    state: &DesktopAppState,
    quote: PrivateTopUpQuote,
    relayer_url: Option<String>,
    exolix_api_key: Option<String>,
    trocador_api_key: Option<String>,
) -> Result<PrivateTopUpExecutionReceiptDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;

    // 0. Server-side validation BEFORE creating any burner Ghost or live swap order (Red-Team HIGH-4):
    //    - Recompute clean round funding chunk server-side (reject tampered IPC payloads).
    //    - Validate optional relayer URL via the hardened allowlist/SSRF validator.
    //    - Ensure local Groth16 prover is loaded before booking swap orders or spawning Ghosts.
    if quote.required_deposit_units == 0 {
        return Err("invalid Private Top-Up quote: required_deposit_units must be > 0".to_string());
    }
    let expected_clean_round =
        compute_clean_round_funding_units(quote.source_asset, quote.required_deposit_units);
    if quote.recommended_clean_round_funding_units != expected_clean_round {
        return Err(format!(
            "tampered or non-canonical clean round funding chunk (got {}, expected {expected_clean_round})",
            quote.recommended_clean_round_funding_units
        ));
    }
    let validated_relayer_override =
        crate::commands::validate_optional_relayer_url(state, relayer_url.as_deref())?;
    let tor_http = state.get_mullvad_tor_http()?;
    state.ensure_prover_loaded().await?;

    // Clean round SOL gas chunk for USDC swaps (0.1 SOL = 100_000_000 lamports: avoids micro
    // withdrawal fingerprinting and is 100% recoverable on Clean Sweep & Retire — MED-5).
    const USDC_BURNER_SOL_GAS_LAMPORTS: u64 = 100_000_000;
    const SOL_TX_FEE_MARGIN_LAMPORTS: u64 = 5_000;

    // Fetch live cluster rent (`rent(0)` and `2 * rent(9)`) for SOL top-ups so the burner Ghost's
    // post-deposit leftover NEVER lands in Solana's `(1..rent_0)` dead zone even under `+1%` slippage.
    let max_slippage_u128 = (u128::from(quote.required_deposit_units) * 101u128) / 100u128;
    let max_slippage_units = u64::try_from(max_slippage_u128)
        .map_err(|_| "Private Top-Up +1% slippage cap exceeds u64".to_string())?
        .max(quote.required_deposit_units);
    let (live_rent_0, live_nullifier_pair_rent, funding_cap_lamports) = match quote.source_asset {
        TopUpSourceAsset::Sol => {
            let base_client = state.require_privacy_client()?;
            let rent_0 = base_client
                .chain_feed()
                .fetch_rent_exemption_lamports(0)
                .await
                .map_err(|e| format!("failed to fetch live Solana rent(0) before top-up: {e}"))?;
            let nullifier_pair_rent = base_client
                .chain_feed()
                .fetch_nullifier_pair_rent_lamports()
                .await
                .map_err(|e| format!("failed to fetch live nullifier rent before top-up: {e}"))?;
            let worst_case_clean_round = compute_worst_case_sol_burner_cap(
                expected_clean_round,
                max_slippage_units,
                SOL_TX_FEE_MARGIN_LAMPORTS,
                rent_0,
                nullifier_pair_rent,
            )?;
            (rent_0, nullifier_pair_rent, worst_case_clean_round)
        }
        TopUpSourceAsset::UsdcSolana => (0, 0, USDC_BURNER_SOL_GAS_LAMPORTS),
    };

    // 1. Create fresh disposable `Mullvad Pay` burner Ghost (zero link to Master Vault/Ledger).
    let (burner_ghost, vault_network) = {
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        let net = vault.network();
        let ghost = vault
            .create_ghost_compartment(
                format!("Mullvad Pay ({})", quote.source_asset.symbol()),
                funding_cap_lamports.max(USDC_BURNER_SOL_GAS_LAMPORTS),
                None,
            )
            .map_err(|e| e.to_string())?;
        (ghost, net)
    };
    let burner_address = burner_ghost.pubkey.to_base58();

    // 2. Book exact-output fixed-rate swap strictly over ephemeral Tor, pinning refund == burner Ghost!
    let swap_client = PrivateTopUpSwapClient::new(
        tor_http,
        exolix_api_key
            .filter(|s| !s.trim().is_empty())
            .map(Zeroizing::new),
        trocador_api_key
            .filter(|s| !s.trim().is_empty())
            .map(Zeroizing::new),
    );
    let trade = swap_client
        .create_trade(&PrivateTopUpTradeRequest {
            quote: quote.clone(),
            refund_address: burner_address.clone(),
            expected_burner_ghost_pubkey: burner_address.clone(),
        })
        .await
        .map_err(|e| e.to_string())?;

    // Strict slippage cap (max +1% over user-approved quote) AND live rent-safe funding check (HIGH-4).
    if trade.exact_deposit_units == 0 || trade.exact_deposit_units > max_slippage_units {
        return Err(format!(
            "swap provider deposit ({}) exceeded +1% slippage limit over approved quote ({}); aborting before withdrawing",
            trade.exact_deposit_units, quote.required_deposit_units
        ));
    }
    let effective_clean_round = match quote.source_asset {
        TopUpSourceAsset::Sol => {
            let safe_funding = resolve_safe_sol_burner_funding_units(
                expected_clean_round,
                trade.exact_deposit_units,
                SOL_TX_FEE_MARGIN_LAMPORTS,
                live_rent_0,
                live_nullifier_pair_rent,
            )?;
            if safe_funding > funding_cap_lamports {
                return Err(format!(
                    "rent-safe SOL burner funding ({safe_funding}) exceeds burner Ghost funding cap ({funding_cap_lamports}); aborting before withdrawing"
                ));
            }
            safe_funding
        }
        TopUpSourceAsset::UsdcSolana => {
            if trade.exact_deposit_units > expected_clean_round {
                return Err(
                    "swap provider exact USDC deposit exceeds clean round funding chunk; aborting before withdrawing"
                        .to_string(),
                );
            }
            expected_clean_round
        }
    };

    // 3. Withdraw clean round chunk from Shielded Vault directly into the disposable burner Ghost.
    state.verify_vault_session_epoch(session_epoch)?;
    let pc_client = state.require_isolated_privacy_client(
        CompartmentIsolationKey::GhostCompartment {
            ghost_id: burner_ghost.id,
        },
    )?;

    let effective_relayer_url = match validated_relayer_override {
        Some(url) => url,
        None => pc_client
            .active_relayer()
            .map_err(|e| e.to_string())?
            .base_url,
    };

    let (shield_receipt, _quote_used, _bundle) = pc_client
        .unshield_via_relayer_detailed(UnshieldRequest {
            asset_symbol: quote.source_asset.symbol().to_string(),
            target_net_units: effective_clean_round,
            destination_pubkey: burner_ghost.pubkey,
            relayer_url: effective_relayer_url.clone(),
        })
        .await
        .map_err(|e| e.to_string())?;

    // Track burner Ghost IMMEDIATELY after unshield so any downstream step error retains
    // 1-click Clean Sweep & Retire visibility (Red-Team HIGH-4).
    if let Ok(mut map) = state.active_topup_burners.lock() {
        map.insert(trade.trade_id.clone(), burner_ghost.id);
    }

    if quote.source_asset == TopUpSourceAsset::UsdcSolana {
        let _ = pc_client
            .unshield_via_relayer_detailed(UnshieldRequest {
                asset_symbol: "SOL".to_string(),
                target_net_units: USDC_BURNER_SOL_GAS_LAMPORTS,
                destination_pubkey: burner_ghost.pubkey,
                relayer_url: effective_relayer_url,
            })
            .await
            .map_err(|e| {
                format!(
                    "burner Ghost {} funded with USDC, but 0.1 SOL gas withdrawal failed (use Clean Sweep & Retire to recover): {e}",
                    burner_ghost.id
                )
            })?;
    }

    {
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        if let Some(vault) = guard.as_mut() {
            let record_lamports = match quote.source_asset {
                TopUpSourceAsset::Sol => effective_clean_round,
                TopUpSourceAsset::UsdcSolana => USDC_BURNER_SOL_GAS_LAMPORTS,
            };
            let _ = vault.record_ghost_funding(burner_ghost.id, record_lamports);
        }
    }

    // 4. Poll isolated Plane 2 RPC until unshielded funds settle on the burner Ghost before
    //    broadcasting the deposit tx (prevents live-cluster preflight AccountNotFound — HIGH-4).
    let deposit_pubkey = SolanaPubkey::from_base58(&trade.deposit_address)
        .map_err(|e| format!("invalid swap deposit Solana address: {e}"))?;
    let rpc_feed = state.isolated_rpc_feed(CompartmentIsolationKey::GhostCompartment {
        ghost_id: burner_ghost.id,
    })?;

    let mut settled = false;
    for attempt in 0..15u32 {
        let lamports_ok = match rpc_feed.fetch_account_lamports(&burner_ghost.pubkey).await {
            Ok(bal) => match quote.source_asset {
                TopUpSourceAsset::Sol => bal >= effective_clean_round,
                TopUpSourceAsset::UsdcSolana => bal >= 5_000_000,
            },
            Err(_) => false,
        };
        let token_ok = if lamports_ok && quote.source_asset == TopUpSourceAsset::UsdcSolana {
            let usdc = resolve_asset_by_symbol("USDC").map_err(|e| e.to_string())?;
            let usdc_mint = usdc.mint_pubkey(vault_network);
            rpc_feed
                .fetch_owner_token_accounts(&burner_ghost.pubkey)
                .await
                .map(|accts| {
                    accts
                        .iter()
                        .filter(|a| a.mint == usdc_mint)
                        .map(|a| a.amount)
                        .sum::<u64>()
                        >= trade.exact_deposit_units
                })
                .unwrap_or(false)
        } else {
            lamports_ok
        };
        if lamports_ok && token_ok {
            settled = true;
            break;
        }
        if attempt + 1 < 15 {
            tokio::time::sleep(Duration::from_millis(1_500)).await;
        }
    }
    if !settled {
        return Err(format!(
            "unshield tx {} did not confirm on burner Ghost {} before deposit timeout; funds remain safely in burner Ghost (trade_id={}) — use Clean Sweep & Retire to recover",
            shield_receipt.signature, burner_ghost.id, trade.trade_id
        ));
    }

    let recent_blockhash = rpc_feed
        .fetch_latest_blockhash()
        .await
        .map_err(|e| format!("burner Ghost {} funded, but blockhash fetch failed: {e}", burner_ghost.id))?;

    let ixs: Vec<SolanaInstruction> = match quote.source_asset {
        TopUpSourceAsset::Sol => vec![build_system_transfer_ix(
            &burner_ghost.pubkey,
            &deposit_pubkey,
            trade.exact_deposit_units,
        )],
        TopUpSourceAsset::UsdcSolana => {
            let usdc = resolve_asset_by_symbol("USDC").map_err(|e| e.to_string())?;
            let usdc_mint = usdc.mint_pubkey(vault_network);
            let src_ata = derive_associated_token_address(&burner_ghost.pubkey, &usdc_mint)
                .map_err(|e| e.to_string())?;
            let dst_ata = derive_associated_token_address(&deposit_pubkey, &usdc_mint)
                .map_err(|e| e.to_string())?;
            vec![
                build_create_ata_idempotent_ix(
                    burner_ghost.pubkey,
                    dst_ata,
                    deposit_pubkey,
                    usdc_mint,
                )?,
                build_spl_transfer_checked_ix(
                    src_ata,
                    usdc_mint,
                    dst_ata,
                    burner_ghost.pubkey,
                    trade.exact_deposit_units,
                    usdc.decimals,
                ),
            ]
        }
    };

    let signing_key = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state.verify_vault_session_epoch_locked(session_epoch, &guard)?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault
            .ghost_signing_key_for_sweep(burner_ghost.id)
            .map_err(|e| e.to_string())?
    };

    let (signed_wire, _local_sig) = compile_and_sign_v0_tx(
        &signing_key,
        &recent_blockhash,
        &ixs,
        &[],
    )
    .map_err(|e| e.to_string())?;
    drop(signing_key);

    let deposit_tx_signature = rpc_feed
        .send_raw_transaction(&signed_wire)
        .await
        .map_err(|e| {
            format!(
                "burner Ghost {} funded (unshield {}), but swap deposit broadcast failed (use Clean Sweep & Retire to recover): {e}",
                burner_ghost.id, shield_receipt.signature
            )
        })?;

    // Refresh Shielded Vault balance immediately so the unshielded SOL/USDC debit reflects in UI (Red-Team LOW-3).
    let mut sync_assets = vec![quote.source_asset.symbol().to_string()];
    if quote.source_asset == TopUpSourceAsset::UsdcSolana {
        sync_assets.push("SOL".to_string());
    }
    crate::commands::best_effort_post_tx_sync(state, session_epoch, &sync_assets, true).await;

    Ok(PrivateTopUpExecutionReceiptDto {
        trade,
        burner_ghost_id: burner_ghost.id.to_string(),
        burner_ghost_address: burner_address,
        shield_withdrawal_signature: shield_receipt.signature,
        deposit_tx_signature,
        clean_round_funded_units: effective_clean_round,
    })
}

pub(crate) async fn check_mullvad_topup_status_inner(
    state: &DesktopAppState,
    provider: SwapProviderKind,
    trade_id: String,
    exolix_api_key: Option<String>,
    trocador_api_key: Option<String>,
) -> Result<PrivateTopUpStatusDto, String> {
    let _epoch = state.current_vault_session_epoch()?;
    let tor_http = state.get_mullvad_tor_http()?;
    let swap_client = PrivateTopUpSwapClient::new(
        tor_http,
        exolix_api_key
            .filter(|s| !s.trim().is_empty())
            .map(Zeroizing::new),
        trocador_api_key
            .filter(|s| !s.trim().is_empty())
            .map(Zeroizing::new),
    );
    let status = swap_client
        .check_trade_status(provider, &trade_id)
        .await
        .map_err(|e| e.to_string())?;
    let burner_ghost_id = state
        .active_topup_burners
        .lock()
        .ok()
        .and_then(|m| m.get(trade_id.trim()).map(ToString::to_string));
    Ok(PrivateTopUpStatusDto {
        status,
        burner_ghost_id,
    })
}

// --- Tauri IPC Command Wrappers ---

#[tauri::command]
pub fn get_mullvad_status(state: State<'_, DesktopAppState>) -> Result<MullvadFullStatusDto, String> {
    build_mullvad_full_status(&state)
}

#[tauri::command]
pub async fn set_mullvad_account(
    state: State<'_, DesktopAppState>,
    account_number: String,
    verify_over_tor: Option<bool>,
) -> Result<MullvadFullStatusDto, String> {
    set_mullvad_account_inner(&state, account_number, verify_over_tor.unwrap_or(true)).await
}

#[tauri::command]
pub async fn create_mullvad_account_over_tor(
    state: State<'_, DesktopAppState>,
) -> Result<CreateMullvadAccountResponseDto, String> {
    create_mullvad_account_over_tor_inner(&state).await
}

#[tauri::command]
pub fn copy_mullvad_account_number(
    state: State<'_, DesktopAppState>,
) -> Result<ClipboardCopyReceipt, String> {
    copy_mullvad_account_number_inner(&state)
}

#[tauri::command]
pub async fn clear_mullvad_account(
    state: State<'_, DesktopAppState>,
    revoke_device_over_tor: Option<bool>,
) -> Result<MullvadFullStatusDto, String> {
    clear_mullvad_account_inner(&state, revoke_device_over_tor.unwrap_or(true)).await
}

#[tauri::command]
pub async fn redeem_mullvad_voucher(
    state: State<'_, DesktopAppState>,
    voucher_code: String,
) -> Result<MullvadVoucherRedeemResponseDto, String> {
    redeem_mullvad_voucher_inner(&state, voucher_code).await
}

#[tauri::command]
pub async fn rotate_mullvad_wg_key(
    state: State<'_, DesktopAppState>,
) -> Result<MullvadFullStatusDto, String> {
    rotate_mullvad_wg_key_inner(&state).await
}

#[tauri::command]
pub async fn fetch_mullvad_relays(
    state: State<'_, DesktopAppState>,
) -> Result<MullvadRelayDirectory, String> {
    fetch_mullvad_relays_inner(&state).await
}

#[tauri::command]
pub async fn update_mullvad_settings(
    state: State<'_, DesktopAppState>,
    update: MullvadSettingsUpdate,
) -> Result<MullvadFullStatusDto, String> {
    update_mullvad_settings_inner(&state, update).await
}

#[tauri::command]
pub async fn connect_mullvad_vpn(
    state: State<'_, DesktopAppState>,
) -> Result<MullvadConnectResponseDto, String> {
    connect_mullvad_vpn_inner(&state).await
}

#[tauri::command]
pub async fn disconnect_mullvad_vpn(
    state: State<'_, DesktopAppState>,
) -> Result<MullvadFullStatusDto, String> {
    disconnect_mullvad_vpn_inner(&state).await
}

#[tauri::command]
pub async fn quote_mullvad_private_topup(
    state: State<'_, DesktopAppState>,
    request: PrivateTopUpQuoteRequest,
    exolix_api_key: Option<String>,
    trocador_api_key: Option<String>,
) -> Result<PrivateTopUpQuote, String> {
    quote_mullvad_private_topup_inner(&state, request, exolix_api_key, trocador_api_key).await
}

#[tauri::command]
pub async fn execute_mullvad_private_topup(
    state: State<'_, DesktopAppState>,
    quote: PrivateTopUpQuote,
    relayer_url: Option<String>,
    exolix_api_key: Option<String>,
    trocador_api_key: Option<String>,
) -> Result<PrivateTopUpExecutionReceiptDto, String> {
    execute_mullvad_private_topup_inner(&state, quote, relayer_url, exolix_api_key, trocador_api_key)
        .await
}

#[tauri::command]
pub async fn check_mullvad_topup_status(
    state: State<'_, DesktopAppState>,
    provider: SwapProviderKind,
    trade_id: String,
    exolix_api_key: Option<String>,
    trocador_api_key: Option<String>,
) -> Result<PrivateTopUpStatusDto, String> {
    check_mullvad_topup_status_inner(&state, provider, trade_id, exolix_api_key, trocador_api_key)
        .await
}
