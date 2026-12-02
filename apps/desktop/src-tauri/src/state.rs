//! Managed desktop application state holding split encrypted vault storage,
//! shared plain public SQLite sync cache, secure clipboard controller, circuit artifact manager
//! and lazy verified Groth16 prover cache, live `PrivacyCashClient`, active fail-closed
//! `HybridPrivacyTransport` and `DecoyPollerHandle`, zero-key Chrome Companion Bridge IPC server
//! (Owner-only Named Pipe / Unix Socket), and OPSEC flags.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zk_native_host::bridge_service::{
    BridgeTxBroadcaster, DesktopApprovalQueue, DesktopBridgeService, PrivacyRpcBridgeBroadcaster,
    PromptNotifyCallback, DEFAULT_APPROVAL_TIMEOUT,
};
use zk_native_host::ipc::IpcEndpoint;
use zk_native_host::BridgeIpcServerHandle;
use zk_net_privacy::{
    apply_broadcast_jitter, inspect_wintun_availability, is_broadcast_write_request,
    is_solana_json_rpc_request, validate_strict_onion_url, ArtiTorConfig, ArtiTorTransport,
    BroadcastJitterConfig, CompartmentIsolationKey, DecoyPollerHandle, HybridPrivacyTransport,
    MullvadHttpTransport, MullvadRelayDirectory, MullvadTunnelSlot, NetPrivacyError,
    NetworkPrivacyConfig, OhttpClientConfig, OhttpKeyConfigStore, OhttpTransport,
    PrivacyHttpRequest, PrivacyHttpResponse, PrivacyTransport, SplitPlanePrivacyTransport,
    TorAuthenticatedHttp, TorReadinessStatus, TransportMode, WintunAvailabilityStatus,
    WintunSystemWideAdapter,
};
use zk_privacy_rails::{
    PrivacyCashClient, PrivacyCashKeyBundle, PrivateRelayerTransport, PrivateSolanaRpcFeed,
    RelayerEndpointConfig, SyncStartPolicy,
};
use zk_prover_client::{
    CircuitArtifactInspection, CircuitArtifactManager, Groth16ProofBundle, LocalGroth16Prover,
    NativePrivacyCashProver, ProverError,
};
use zk_wallet_core::clipboard::SecureClipboard;
use zk_wallet_core::public_cache::PublicSyncCache;
use zk_wallet_core::types::NetworkKind;
use zk_wallet_core::vault::{Argon2Params, UnlockedVault, VaultStorage};
use zk_wallet_core::{default_os_key_protector, WalletError};

/// Default public Solana JSON-RPC endpoint per cluster (ALWAYS routed exclusively through the
/// active fail-closed `HybridPrivacyTransport` — never dialed directly over clearnet).
pub const fn default_rpc_url_for_network(network: NetworkKind) -> &'static str {
    match network {
        NetworkKind::Mainnet => "https://api.mainnet-beta.solana.com",
        NetworkKind::Devnet => "https://api.devnet.solana.com",
    }
}

/// Default periodic interval for the quiet automatic background sync scheduler (60 seconds).
pub const BACKGROUND_SYNC_INTERVAL_SECS: u64 = 60;

/// Maximum exponential backoff ceiling on consecutive background sync errors (5 minutes).
pub const BACKGROUND_SYNC_MAX_BACKOFF_SECS: u64 = 300;

/// Computes bounded exponential backoff delay (seconds) for the background sync scheduler:
/// `0 -> 60s`, `1 -> 120s`, `2 -> 240s`, `>= 3 -> 300s` max.
pub const fn background_sync_backoff_secs(consecutive_errors: u32) -> u64 {
    if consecutive_errors == 0 {
        return BACKGROUND_SYNC_INTERVAL_SECS;
    }
    let shift = if consecutive_errors > 10 {
        10
    } else {
        consecutive_errors
    };
    let doubled = BACKGROUND_SYNC_INTERVAL_SECS.saturating_mul(1u64 << shift);
    if doubled > BACKGROUND_SYNC_MAX_BACKOFF_SECS {
        BACKGROUND_SYNC_MAX_BACKOFF_SECS
    } else {
        doubled
    }
}

/// Live state of the local zero-leak shielded sync engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundSyncState {
    Idle,
    Syncing,
    Synced,
    Error,
}

/// Public-only sync progress telemetry surfaced to the desktop UI (`get_sync_status`).
///
/// Contains ZERO private keys, decrypted balances, or user addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundSyncStatusDto {
    pub state: BackgroundSyncState,
    pub active_asset: Option<String>,
    pub synced_leaf_count: u64,
    pub onchain_next_index: Option<u64>,
    #[serde(default)]
    pub frontier_base_index: Option<u64>,
    pub last_synced_at_unix: Option<i64>,
    pub last_error: Option<String>,
    pub background_enabled: bool,
}

impl Default for BackgroundSyncStatusDto {
    fn default() -> Self {
        Self {
            state: BackgroundSyncState::Idle,
            active_asset: None,
            synced_leaf_count: 0,
            onchain_next_index: None,
            frontier_base_index: None,
            last_synced_at_unix: None,
            last_error: None,
            background_enabled: false,
        }
    }
}

/// Structured Plan A Split-Plane network health & readiness telemetry for Desktop UI / IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitPlaneHealthDto {
    pub mode: TransportMode,
    pub plane1_ohttp_ready: bool,
    pub plane2_tor_status: TorReadinessStatus,
    pub onion_gateway_configured: bool,
    pub custom_onion_rpc_active: bool,
    /// `true` iff Privacy Cash relayer calls (`/config`, `/withdraw`, `/deposit`) can route on
    /// Plane 2 (either via configured `.onion` Gateway OR when active relayer is itself `.onion`).
    pub plane2_relayer_ready: bool,
    pub padding_bucket_bytes: usize,
    pub broadcast_jitter: BroadcastJitterConfig,
    pub decoy_poller_active: bool,
    pub overall_shield_ok: bool,
    pub error_detail: Option<String>,
}

struct PrivacyNetworkWiring {
    transport: Option<Arc<dyn PrivacyTransport>>,
    plane2_ohttp: Option<Arc<OhttpTransport>>,
    broadcaster: Option<Arc<dyn BridgeTxBroadcaster>>,
    decoy_poller: Option<DecoyPollerHandle>,
    privacy_client: Option<Arc<PrivacyCashClient>>,
    plane1_ready: bool,
    plane2_onion_gateway_ready: bool,
    custom_onion_rpc_active: bool,
    broadcaster_ready: bool,
}

/// Optional custom `.onion` RPC override wrapper for `EmbeddedArtiTor` mode (routes JSON-RPC
/// calls directly to user's self-hosted `.onion` node over `ArtiTorTransport` + `IsolationToken`).
struct CustomOnionRpcTorWrapper {
    inner: Arc<dyn PrivacyTransport>,
    arti_direct: Arc<ArtiTorTransport>,
    custom_onion_rpc_url: String,
}

#[async_trait::async_trait]
impl PrivacyTransport for CustomOnionRpcTorWrapper {
    fn mode(&self) -> TransportMode {
        TransportMode::EmbeddedArtiTor
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        if is_solana_json_rpc_request(&request) {
            let mut rewritten = request;
            rewritten.url = self.custom_onion_rpc_url.clone();
            return self.arti_direct.send_request(isolation, rewritten).await;
        }
        self.inner.send_request(isolation, request).await
    }

    fn rotate_circuit(&self, isolation: CompartmentIsolationKey) {
        let _ = self.arti_direct.rotate_compartment(isolation);
        self.inner.rotate_circuit(isolation);
    }
}

/// Thread-safe lazy prover slot injected into `PrivacyCashClient`.
///
/// Fails closed if `ensure_prover_loaded()` has not loaded and SHA-256 + on-chain-VK-verified
/// the native Rust prover into RAM.
struct DesktopProverSlot {
    cached: Arc<Mutex<Option<Arc<NativePrivacyCashProver>>>>,
    #[cfg(test)]
    test_override: Arc<Mutex<Option<Arc<dyn LocalGroth16Prover>>>>,
}

impl LocalGroth16Prover for DesktopProverSlot {
    fn verify_artifacts(&self) -> Result<(), ProverError> {
        #[cfg(test)]
        if let Ok(guard) = self.test_override.lock() {
            if let Some(ref mock) = *guard {
                return mock.verify_artifacts();
            }
        }
        let prover = {
            let guard = self
                .cached
                .lock()
                .map_err(|_| ProverError::ProvingFailed("prover cache lock poisoned".to_string()))?;
            guard.as_ref().map(Arc::clone)
        };
        match prover {
            Some(p) => p.verify_artifacts(),
            None => Err(ProverError::ProvingFailed(
                "local Groth16 prover is not loaded; install verified circuit artifacts first"
                    .to_string(),
            )),
        }
    }

    fn prove_transact_2in2out(
        &self,
        witness_json: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<Groth16ProofBundle, ProverError> {
        #[cfg(test)]
        if let Ok(guard) = self.test_override.lock() {
            if let Some(ref mock) = *guard {
                let cloned = Arc::clone(mock);
                drop(guard);
                return cloned.prove_transact_2in2out(witness_json);
            }
        }
        let prover = {
            let guard = self
                .cached
                .lock()
                .map_err(|_| ProverError::ProvingFailed("prover cache lock poisoned".to_string()))?;
            guard.as_ref().map(Arc::clone)
        };
        match prover {
            Some(p) => p.prove_transact_2in2out(witness_json),
            None => Err(ProverError::ProvingFailed(
                "local Groth16 prover is not loaded; install verified circuit artifacts first"
                    .to_string(),
            )),
        }
    }
}

/// Session-epoch guarded `PrivacyTransport` wrapper.
///
/// The instant `DesktopAppState::lock_vault_state()` increments `vault_session_epoch`, every
/// in-flight `PrivacyCashClient` or Chrome Bridge broadcaster bound to the previous unlocked
/// session immediately fails closed BEFORE sending any subsequent RPC or relayer HTTP request
/// (and aborts any pending CSPRNG broadcast jitter delay cleanly).
struct EpochGuardedTransport {
    inner: Arc<dyn PrivacyTransport>,
    session_epoch: Arc<AtomicU64>,
    expected_epoch: u64,
    legacy_broadcast_jitter: BroadcastJitterConfig,
}

#[async_trait::async_trait]
impl PrivacyTransport for EpochGuardedTransport {
    fn mode(&self) -> TransportMode {
        self.inner.mode()
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        if self.session_epoch.load(Ordering::SeqCst) != self.expected_epoch {
            return Err(NetPrivacyError::FailClosedUnavailable {
                mode: self.inner.mode(),
                reason: "vault locked during in-flight operation; aborting network request before broadcast"
                    .to_string(),
            });
        }
        // `SplitPlanePrivacyTransport` applies cancellable jitter internally on Plane 2 writes;
        // apply identical epoch-cancelled jitter here for legacy single-plane modes (`EmbeddedArtiTor`
        // / `HybridOhttpDefault`) so write/broadcast jitter works uniformly across all modes.
        if !matches!(
            self.inner.mode(),
            TransportMode::PlanASplitPlane | TransportMode::ZeroVpsSplitPlane
        ) && is_broadcast_write_request(&request)
        {
            apply_broadcast_jitter(self.legacy_broadcast_jitter, || {
                self.session_epoch.load(Ordering::SeqCst) != self.expected_epoch
            })
            .await?;
        }
        self.inner.send_request(isolation, request).await
    }

    fn rotate_circuit(&self, isolation: CompartmentIsolationKey) {
        if self.session_epoch.load(Ordering::SeqCst) == self.expected_epoch {
            self.inner.rotate_circuit(isolation);
        }
    }
}

/// Shared managed Tauri state.
///
/// Strict acyclic lock hierarchy:
/// 1. Async locks (`tx_execution_lock`, `prover_load_lock`, `sync_lock`) — NEVER acquired while holding any `std::sync::Mutex`.
/// 2. `network_wiring_lock` — ALWAYS acquired BEFORE `unlocked_vault` or sub-mutexes during wiring/lock transitions.
/// 3. `unlocked_vault`
/// 4. Leaf sub-mutexes (`public_cache`, `net_config`, `active_transport`, `privacy_client`,
///    `configured_relayers` -> `active_relayer_index`, `cached_prover`, `decoy_poller`,
///    `background_sync_task`, `sync_status`, etc.).
pub struct DesktopAppState {
    pub data_dir: PathBuf,
    pub vault_storage: VaultStorage,
    /// Circuit artifact manager resolving `<app_data_dir>/circuits/` with optional fallback to
    /// bundled Tauri `<resource_dir>/circuits/`.
    pub circuit_manager: CircuitArtifactManager,
    /// Serializes state-mutating private sends, sweeps, and Ledger re-shields (prevents concurrent
    /// UTXO double-spend selection and Ghost cap / Ledger inflow TOCTOU races).
    pub tx_execution_lock: tokio::sync::Mutex<()>,
    /// Serializes lazy `NativePrivacyCashProver::load_verified` invocations AND circuit artifact
    /// installation/downloads so file handles never race Windows `MoveFileExW` or `cached_prover`.
    pub(crate) prover_load_lock: tokio::sync::Mutex<()>,
    /// Serializes manual `sync_shielded_vault` and quiet automatic background sync so they never
    /// race on `PublicSyncCache` checkpoints or duplicate RPC scans.
    pub sync_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes vault lock/unlock transitions with privacy-network config updates and wiring
    /// swaps (eliminating lock-vs-update TOCTOU races and `set_transport_mode` lost updates).
    pub(crate) network_wiring_lock: Mutex<()>,
    /// Monotonic unlocked-session epoch incremented on every unlock and lock transition so
    /// in-flight async sends/sweeps/re-shields abort immediately if the vault is locked.
    pub vault_session_epoch: Arc<AtomicU64>,
    /// Monotonic privacy-network config epoch incremented on every committed network config /
    /// transport-mode swap or teardown so in-flight syncs/downloads on a superseded transport
    /// abort immediately and never overwrite `sync_status` (Red-Team MEDIUM-2).
    pub network_config_epoch: Arc<AtomicU64>,
    pub unlocked_vault: Arc<Mutex<Option<UnlockedVault>>>,
    /// Shared plain public SQLite sync cache (`Arc<Mutex<...>>` shared directly with `PrivacyCashClient`).
    pub public_cache: Arc<Mutex<PublicSyncCache>>,
    pub clipboard: SecureClipboard,
    pub net_config: Mutex<NetworkPrivacyConfig>,
    pub active_transport: Mutex<Option<Arc<dyn PrivacyTransport>>>,
    active_plane2_ohttp: Mutex<Option<Arc<OhttpTransport>>>,
    active_plane1_ready: AtomicBool,
    active_plane2_onion_gateway_ready: AtomicBool,
    active_custom_onion_rpc_ready: AtomicBool,
    active_broadcaster_ready: AtomicBool,
    cached_arti_transport: Mutex<Option<Arc<ArtiTorTransport>>>,
    cached_mullvad_arti_transport: Mutex<Option<Arc<ArtiTorTransport>>>,
    /// Shared userspace Mullvad WireGuard (+DAITA) tunnel slot & fail-closed kill-switch.
    pub mullvad_slot: Arc<MullvadTunnelSlot>,
    /// Cached Mullvad WireGuard relay directory fetched strictly over Tor.
    pub mullvad_relays: Mutex<Option<MullvadRelayDirectory>>,
    /// Optional opt-in Windows Wintun system-wide adapter (default `None` — zero drivers when OFF).
    pub mullvad_wintun: Mutex<Option<WintunSystemWideAdapter>>,
    /// Tracks disposable `Mullvad Pay` burner Ghost IDs by Private Top-Up `trade_id`.
    pub active_topup_burners: Mutex<HashMap<String, Uuid>>,
    #[cfg(test)]
    test_mullvad_tor_http: Mutex<Option<Arc<dyn TorAuthenticatedHttp>>>,
    pub decoy_poller: Mutex<Option<DecoyPollerHandle>>,
    background_sync_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    sync_status: Arc<Mutex<BackgroundSyncStatusDto>>,
    /// Monotonic counter incremented on every completed sync (manual, post-tx, or background)
    /// so exponential backoff resets cleanly even on same-second completions or NTP jumps (Red-Team LOW-3).
    sync_completion_seq: Arc<AtomicU64>,
    pub privacy_client: Mutex<Option<Arc<PrivacyCashClient>>>,
    configured_relayers: Mutex<Vec<RelayerEndpointConfig>>,
    active_relayer_index: Mutex<usize>,
    cached_prover: Arc<Mutex<Option<Arc<NativePrivacyCashProver>>>>,
    #[cfg(test)]
    test_prover_override: Arc<Mutex<Option<Arc<dyn LocalGroth16Prover>>>>,
    #[cfg(test)]
    test_transport_override: Mutex<Option<Arc<dyn PrivacyTransport>>>,
    #[cfg(test)]
    test_client_override_active: AtomicBool,
    pub network_wiring_error: Mutex<Option<String>>,
    runtime_handle: Mutex<Option<tokio::runtime::Handle>>,
    pub content_protected: AtomicBool,
    pub bridge_approvals: Arc<DesktopApprovalQueue>,
    pub bridge_service: Arc<DesktopBridgeService>,
    pub bridge_ipc_server: Mutex<Option<BridgeIpcServerHandle>>,
    pub bridge_ipc_endpoint: Mutex<Option<String>>,
    pub bridge_ipc_error: Mutex<Option<String>>,
}

impl DesktopAppState {
    /// Initializes split zero-OpenSSL storage inside `data_dir`:
    /// - `<data_dir>/zk_master.vault` (pure-Rust Argon2id + DPAPI + XChaCha20-Poly1305)
    /// - `<data_dir>/public_sync_cache.sqlite` (plain SQLite public on-chain commitments/nullifiers)
    pub fn open_in_dir(
        data_dir: impl AsRef<Path>,
        argon2_params: Argon2Params,
    ) -> Result<Self, WalletError> {
        Self::open_in_dir_with_options(data_dir, None, argon2_params, None)
    }

    /// Initializes desktop state with an optional UI notification callback invoked whenever a
    /// Chrome Bridge dApp triggers an explicit signing or connection approval prompt.
    pub fn open_in_dir_with_prompt_hook(
        data_dir: impl AsRef<Path>,
        argon2_params: Argon2Params,
        on_new_prompt: Option<PromptNotifyCallback>,
    ) -> Result<Self, WalletError> {
        Self::open_in_dir_with_options(data_dir, None, argon2_params, on_new_prompt)
    }

    /// Initializes desktop state with optional Tauri bundled `resource_dir` for pre-packaged
    /// SHA-256-verified circuit artifacts plus bridge approval notification callback.
    pub fn open_in_dir_with_options(
        data_dir: impl AsRef<Path>,
        bundled_resource_dir: Option<&Path>,
        argon2_params: Argon2Params,
        on_new_prompt: Option<PromptNotifyCallback>,
    ) -> Result<Self, WalletError> {
        let dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir).map_err(|e| WalletError::Io(e.to_string()))?;

        let vault_path = dir.join("zk_master.vault");
        let cache_path = dir.join("public_sync_cache.sqlite");

        let vault_storage = VaultStorage::with_config(
            vault_path,
            argon2_params,
            default_os_key_protector(),
        );
        let public_cache = Arc::new(Mutex::new(PublicSyncCache::open(cache_path)?));
        let circuit_manager =
            CircuitArtifactManager::privacy_cash_in_dirs(&dir, bundled_resource_dir);

        let unlocked_vault = Arc::new(Mutex::new(None));
        let bridge_approvals = Arc::new(DesktopApprovalQueue::new(
            DEFAULT_APPROVAL_TIMEOUT,
            on_new_prompt,
        ));
        let bridge_service = Arc::new(DesktopBridgeService::new(
            Arc::clone(&unlocked_vault),
            Arc::clone(&bridge_approvals) as _,
            None,
        ));

        Ok(Self {
            data_dir: dir,
            vault_storage,
            circuit_manager,
            tx_execution_lock: tokio::sync::Mutex::new(()),
            prover_load_lock: tokio::sync::Mutex::new(()),
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            network_wiring_lock: Mutex::new(()),
            vault_session_epoch: Arc::new(AtomicU64::new(1)),
            network_config_epoch: Arc::new(AtomicU64::new(1)),
            unlocked_vault,
            public_cache,
            clipboard: SecureClipboard::new(),
            net_config: Mutex::new(NetworkPrivacyConfig::default()),
            active_transport: Mutex::new(None),
            active_plane2_ohttp: Mutex::new(None),
            active_plane1_ready: AtomicBool::new(false),
            active_plane2_onion_gateway_ready: AtomicBool::new(false),
            active_custom_onion_rpc_ready: AtomicBool::new(false),
            active_broadcaster_ready: AtomicBool::new(false),
            cached_arti_transport: Mutex::new(None),
            cached_mullvad_arti_transport: Mutex::new(None),
            mullvad_slot: Arc::new(MullvadTunnelSlot::new()),
            mullvad_relays: Mutex::new(None),
            mullvad_wintun: Mutex::new(None),
            active_topup_burners: Mutex::new(HashMap::new()),
            #[cfg(test)]
            test_mullvad_tor_http: Mutex::new(None),
            decoy_poller: Mutex::new(None),
            background_sync_task: Mutex::new(None),
            sync_status: Arc::new(Mutex::new(BackgroundSyncStatusDto::default())),
            sync_completion_seq: Arc::new(AtomicU64::new(0)),
            privacy_client: Mutex::new(None),
            configured_relayers: Mutex::new(Vec::new()),
            active_relayer_index: Mutex::new(0),
            cached_prover: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            test_prover_override: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            test_transport_override: Mutex::new(None),
            #[cfg(test)]
            test_client_override_active: AtomicBool::new(false),
            network_wiring_error: Mutex::new(None),
            runtime_handle: Mutex::new(tokio::runtime::Handle::try_current().ok()),
            content_protected: AtomicBool::new(true),
            bridge_approvals,
            bridge_service,
            bridge_ipc_server: Mutex::new(None),
            bridge_ipc_endpoint: Mutex::new(None),
            bridge_ipc_error: Mutex::new(None),
        })
    }

    /// Records a completed manual or post-tx sync so the background sync scheduler resets any
    /// exponential error backoff immediately (immune to same-second timestamps or NTP jumps).
    pub fn record_sync_completed(&self) {
        self.sync_completion_seq.fetch_add(1, Ordering::SeqCst);
    }

    /// Returns whether Tor is enabled in `cfg` (standalone Tor, Zero-VPS Mullvad+Tor, or Plan A
    /// with Plane 2 `.onion` Gateway / custom `.onion` RPC configured).
    pub(crate) fn is_tor_enabled_in_config(cfg: &NetworkPrivacyConfig) -> bool {
        matches!(
            cfg.mode,
            TransportMode::EmbeddedArtiTor
                | TransportMode::ZeroVpsMullvadTor
                | TransportMode::ZeroVpsSplitPlane
        ) || (cfg.mode == TransportMode::PlanASplitPlane
            && ((cfg.onion_gateway_url.is_some() && cfg.onion_gateway_key_config_url.is_some())
                || cfg.custom_onion_rpc_url.is_some()))
    }

    /// Returns whether Tor is actively permitted under the current mode & Mullvad kill-switch state.
    pub(crate) fn is_tor_active_for_current_mode(&self) -> bool {
        let cfg = self
            .net_config
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let use_mullvad_arti = self.is_mullvad_enabled_in_vault()
            || matches!(
                cfg.mode,
                TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane
            );
        if use_mullvad_arti && !self.mullvad_slot.is_connected() {
            return false;
        }
        Self::is_tor_enabled_in_config(&cfg) || self.mullvad_slot.is_connected()
    }

    fn prover_slot(&self) -> Arc<dyn LocalGroth16Prover> {
        Arc::new(DesktopProverSlot {
            cached: Arc::clone(&self.cached_prover),
            #[cfg(test)]
            test_override: Arc::clone(&self.test_prover_override),
        })
    }

    /// Returns whether the verified `NativePrivacyCashProver` is currently loaded in RAM.
    pub fn is_prover_loaded(&self) -> bool {
        #[cfg(test)]
        if self
            .test_prover_override
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
        {
            return true;
        }
        self.cached_prover
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Invalidates any cached prover instance (e.g., after installing fresh circuit artifacts).
    pub fn clear_cached_prover(&self) {
        if let Ok(mut guard) = self.cached_prover.lock() {
            *guard = None;
        }
    }

    /// Inspects `<app_data_dir>/circuits/` (with optional bundled resource fallback).
    pub fn inspect_circuit_artifacts(&self) -> CircuitArtifactInspection {
        self.circuit_manager.inspect()
    }

    /// Lazily loads and caches `Arc<NativePrivacyCashProver>` on `tokio::task::spawn_blocking`,
    /// verifying both exact pinned SHA-256 digests and Privacy Cash's deployed on-chain
    /// `VERIFYING_KEY` before caching.
    pub async fn ensure_prover_loaded(&self) -> Result<(), String> {
        #[cfg(test)]
        if self
            .test_prover_override
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
        {
            return Ok(());
        }

        if self
            .cached_prover
            .lock()
            .map_err(|_| "prover cache lock poisoned".to_string())?
            .is_some()
        {
            return Ok(());
        }

        let _load_guard = self.prover_load_lock.lock().await;
        if self
            .cached_prover
            .lock()
            .map_err(|_| "prover cache lock poisoned".to_string())?
            .is_some()
        {
            return Ok(());
        }
        let expected_epoch = self.current_vault_session_epoch()?;

        let manifest = self
            .circuit_manager
            .resolve_verified_manifest()
            .map_err(|e| {
                format!(
                    "circuit artifacts unavailable or corrupted ({e}); install verified transaction2.wasm and transaction2.zkey first"
                )
            })?;

        let loaded = tokio::task::spawn_blocking(move || {
            NativePrivacyCashProver::load_verified(manifest)
        })
        .await
        .map_err(|e| format!("prover loader worker failed: {e}"))?
        .map_err(|e| format!("failed loading verified Groth16 prover: {e}"))?;

        let _wiring = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        self.verify_vault_session_epoch(expected_epoch)
            .map_err(|_| "vault was locked while loading local Groth16 prover".to_string())?;
        let mut cache_guard = self
            .cached_prover
            .lock()
            .map_err(|_| "prover cache lock poisoned".to_string())?;
        *cache_guard = Some(Arc::new(loaded));
        Ok(())
    }

    /// Records the Tauri/Tokio async runtime handle so synchronous IPC commands can spawn
    /// `DecoyPollerHandle` and initialize `ArtiTorTransport` cleanly.
    pub fn set_runtime_handle(&self, handle: tokio::runtime::Handle) {
        if let Ok(mut guard) = self.runtime_handle.lock() {
            *guard = Some(handle);
        }
    }

    fn resolve_runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime_handle.lock().ok().and_then(|g| g.clone()))
    }

    /// Returns whether an active fail-closed `PrivacyRpcBridgeBroadcaster` is currently wired.
    ///
    /// In `PlanASplitPlane` mode, Chrome Bridge broadcasts ALWAYS require Plane 2 (Arti Tor `.onion`
    /// Gateway or custom `.onion` RPC); if only Plane 1 OHTTP is configured, this returns `false`.
    pub fn is_broadcaster_configured(&self) -> bool {
        self.active_broadcaster_ready.load(Ordering::SeqCst)
    }

    /// Returns whether a live `PrivacyCashClient` is currently wired.
    pub fn is_privacy_client_ready(&self) -> bool {
        self.privacy_client
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Returns whether a background CSPRNG `DecoyPollerHandle` is currently active.
    pub fn is_decoy_poller_active(&self) -> bool {
        self.decoy_poller
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Returns the active fail-closed `PrivacyTransport` or fails closed with zero clearnet fallback.
    pub fn require_active_privacy_transport(&self) -> Result<Arc<dyn PrivacyTransport>, String> {
        #[cfg(test)]
        if let Ok(guard) = self.test_transport_override.lock() {
            if let Some(ref mock) = *guard {
                return Ok(Arc::clone(mock));
            }
        }
        let guard = self
            .active_transport
            .lock()
            .map_err(|_| "active transport mutex poisoned".to_string())?;
        guard
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| {
                "fail-closed: privacy network transport is not configured (configure Plan A Plane 1 OHTTP + Plane 2 .onion Gateway / custom .onion RPC, or switch to Embedded Arti Tor); direct clearnet calls are forbidden"
                    .to_string()
            })
    }

    /// Resolves the active Solana JSON-RPC endpoint URL for the unlocked vault's network.
    pub fn resolved_rpc_url(&self) -> Result<String, String> {
        let network = self
            .unlocked_network_kind()?
            .ok_or_else(|| "vault is locked".to_string())?;
        let cfg = self
            .net_config
            .lock()
            .map_err(|_| "network config mutex poisoned".to_string())?;
        Ok(cfg
            .rpc_url
            .clone()
            .unwrap_or_else(|| default_rpc_url_for_network(network).to_string()))
    }

    /// Returns the current unlocked vault session epoch, failing closed if the vault is locked.
    pub fn current_vault_session_epoch(&self) -> Result<u64, String> {
        if !self.is_unlocked() {
            return Err("vault is locked".to_string());
        }
        Ok(self.vault_session_epoch.load(Ordering::SeqCst))
    }

    /// Verifies that the vault is still unlocked in the exact same session epoch (no lock/re-unlock
    /// occurred while an async send, sweep, or hardware re-shield was in flight).
    pub fn verify_vault_session_epoch(&self, expected_epoch: u64) -> Result<(), String> {
        if !self.is_unlocked() || self.vault_session_epoch.load(Ordering::SeqCst) != expected_epoch {
            return Err(
                "vault was locked during in-flight operation; aborting before signing or broadcast"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Lock-safe variant of `verify_vault_session_epoch` for callers ALREADY holding
    /// `self.unlocked_vault.lock()` (avoids self-deadlock on non-reentrant `std::sync::Mutex`).
    pub(crate) fn verify_vault_session_epoch_locked(
        &self,
        expected_epoch: u64,
        guard: &Option<UnlockedVault>,
    ) -> Result<(), String> {
        if guard.is_none() || self.vault_session_epoch.load(Ordering::SeqCst) != expected_epoch {
            return Err(
                "vault was locked during in-flight operation; aborting before signing or broadcast"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn wrap_epoch_guarded_transport(
        &self,
        inner: Arc<dyn PrivacyTransport>,
        expected_epoch: u64,
    ) -> Arc<dyn PrivacyTransport> {
        let legacy_broadcast_jitter = self
            .net_config
            .lock()
            .map(|g| g.broadcast_jitter)
            .unwrap_or_default();
        self.wrap_epoch_guarded_transport_with_jitter(inner, expected_epoch, legacy_broadcast_jitter)
    }

    fn wrap_epoch_guarded_transport_with_jitter(
        &self,
        inner: Arc<dyn PrivacyTransport>,
        expected_epoch: u64,
        legacy_broadcast_jitter: BroadcastJitterConfig,
    ) -> Arc<dyn PrivacyTransport> {
        Arc::new(EpochGuardedTransport {
            inner,
            session_epoch: Arc::clone(&self.vault_session_epoch),
            expected_epoch,
            legacy_broadcast_jitter,
        })
    }

    /// Constructs a dedicated single-compartment fail-closed `PrivateSolanaRpcFeed` bound to
    /// `isolation` (never sharing circuits across compartments and never allowing `getMultipleAccounts`).
    pub fn isolated_rpc_feed(
        &self,
        isolation: CompartmentIsolationKey,
    ) -> Result<PrivateSolanaRpcFeed, String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let epoch = self.current_vault_session_epoch()?;
        let transport = self.wrap_epoch_guarded_transport(
            self.require_active_privacy_transport()?,
            epoch,
        );
        let rpc_url = self.resolved_rpc_url()?;
        let session_epoch_arc = Arc::clone(&self.vault_session_epoch);
        let cancel_check: Arc<dyn Fn() -> bool + Send + Sync> =
            Arc::new(move || session_epoch_arc.load(Ordering::SeqCst) != epoch);
        Ok(PrivateSolanaRpcFeed::new(rpc_url, transport, isolation).with_cancel_check(cancel_check))
    }

    /// Returns the live `PrivacyCashClient`, failing closed if the vault is locked or privacy
    /// transport is unconfigured.
    pub fn require_privacy_client(&self) -> Result<Arc<PrivacyCashClient>, String> {
        if !self.is_unlocked() {
            return Err("vault is locked".to_string());
        }
        let guard = self
            .privacy_client
            .lock()
            .map_err(|_| "privacy client mutex poisoned".to_string())?;
        guard.as_ref().map(Arc::clone).ok_or_else(|| {
            "fail-closed: PrivacyCashClient unavailable because privacy network transport is unconfigured (configure OHTTP relay + KeyConfig or switch to Embedded Arti Tor)"
                .to_string()
        })
    }

    /// Returns a compartment-isolated, session-epoch-guarded view of the live `PrivacyCashClient`
    /// bound to `isolation` (preserving shared local SQLite cache, hydrated Poseidon Merkle trees,
    /// prover slot, and relayer registry).
    ///
    /// Security invariant (H1): Snapshots `(base, transport, rpc_url, epoch)` atomically under
    /// `network_wiring_lock` and FAILS CLOSED if no active privacy transport is wired — NEVER
    /// falling back to a stale `PublicSyncStream` client in production.
    pub fn require_isolated_privacy_client(
        &self,
        isolation: CompartmentIsolationKey,
    ) -> Result<Arc<PrivacyCashClient>, String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let epoch = self.current_vault_session_epoch()?;
        let base = self.require_privacy_client()?;
        match self.require_active_privacy_transport() {
            Ok(raw_transport) => {
                let guarded = self.wrap_epoch_guarded_transport(raw_transport, epoch);
                let rpc_url = self.resolved_rpc_url()?;
                let session_epoch_arc = Arc::clone(&self.vault_session_epoch);
                let cancel_check: Arc<dyn Fn() -> bool + Send + Sync> =
                    Arc::new(move || session_epoch_arc.load(Ordering::SeqCst) != epoch);
                let isolated_feed = Arc::new(
                    PrivateSolanaRpcFeed::new(rpc_url, Arc::clone(&guarded), isolation)
                        .with_cancel_check(Arc::clone(&cancel_check)),
                );
                let isolated_relayer = Arc::new(
                    PrivateRelayerTransport::new(guarded, isolation)
                        .with_cancel_check(cancel_check),
                );
                Ok(Arc::new(base.with_transports(isolated_feed, isolated_relayer)))
            }
            Err(err) => {
                #[cfg(test)]
                if self.test_client_override_active.load(Ordering::SeqCst) {
                    return Ok(base);
                }
                Err(format!(
                    "fail-closed: cannot construct isolated PrivacyCashClient ({err}); refusing fallback to PublicSyncStream"
                ))
            }
        }
    }

    /// Lists configured Privacy Cash relayers and the active index (works even offline once unlocked).
    pub fn list_relayers_state(&self) -> Result<(Vec<RelayerEndpointConfig>, usize), String> {
        let network = self
            .unlocked_network_kind()?
            .ok_or_else(|| "vault is locked".to_string())?;
        let mut relayers = self
            .configured_relayers
            .lock()
            .map_err(|_| "relayers mutex poisoned".to_string())?;
        if relayers.is_empty() {
            relayers.push(RelayerEndpointConfig::privacy_cash_hosted(network));
        }
        let active_idx = *self
            .active_relayer_index
            .lock()
            .map_err(|_| "active relayer index mutex poisoned".to_string())?;
        let bounded_idx = active_idx.min(relayers.len().saturating_sub(1));
        Ok((relayers.clone(), bounded_idx))
    }

    /// Adds a validated custom non-custodial relayer and syncs it atomically into any live
    /// `PrivacyCashClient` (propagating errors cleanly so desktop state and client never drift).
    pub fn add_custom_relayer_state(
        &self,
        relayer: RelayerEndpointConfig,
        make_active: bool,
    ) -> Result<(Vec<RelayerEndpointConfig>, usize), String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let network = self
            .unlocked_network_kind()?
            .ok_or_else(|| "vault is locked".to_string())?;

        // Validate uniqueness first, then update any live client BEFORE mutating desktop state
        // so both registries stay 100% in sync on error.
        let norm_new = relayer.base_url.trim().trim_end_matches('/').to_string();
        {
            let mut relayers = self
                .configured_relayers
                .lock()
                .map_err(|_| "relayers mutex poisoned".to_string())?;
            if relayers.is_empty() {
                relayers.push(RelayerEndpointConfig::privacy_cash_hosted(network));
            }
            if relayers
                .iter()
                .any(|r| r.base_url.trim().trim_end_matches('/').eq_ignore_ascii_case(&norm_new))
            {
                return Err(format!(
                    "relayer with base URL '{}' is already configured",
                    relayer.base_url
                ));
            }
        }

        {
            let client_guard = self
                .privacy_client
                .lock()
                .map_err(|_| "privacy client mutex poisoned".to_string())?;
            if let Some(ref client) = *client_guard {
                client
                    .add_relayer(relayer.clone(), make_active)
                    .map_err(|e| format!("failed registering custom relayer on live client: {e}"))?;
            }
        }

        let has_custom_alt = relayer.lookup_table_address.is_some();
        let (list, active_idx) = {
            let mut relayers = self
                .configured_relayers
                .lock()
                .map_err(|_| "relayers mutex poisoned".to_string())?;
            relayers.push(relayer);
            let new_idx = relayers.len() - 1;
            let mut active = self
                .active_relayer_index
                .lock()
                .map_err(|_| "active relayer index mutex poisoned".to_string())?;
            if make_active {
                *active = new_idx;
            }
            (relayers.clone(), *active)
        };

        // If a custom relayer introduces a new Address Lookup Table while Plan A Split-Plane is
        // active, reconcile the live SplitPlanePrivacyTransport so Plane 1 `getAccountInfo`
        // allowlists the newly registered public ALT cleanly.
        if has_custom_alt {
            #[cfg(test)]
            let skip_reconcile = self.test_client_override_active.load(Ordering::SeqCst);
            #[cfg(not(test))]
            let skip_reconcile = false;
            let is_split_plane = self
                .net_config
                .lock()
                .map(|c| {
                    matches!(
                        c.mode,
                        TransportMode::PlanASplitPlane | TransportMode::ZeroVpsSplitPlane
                    )
                })
                .unwrap_or(false);
            if is_split_plane && !skip_reconcile {
                self.reconcile_privacy_network_locked();
            }
        }

        Ok((list, active_idx))
    }

    /// Switches the active Privacy Cash relayer index and syncs it into any live `PrivacyCashClient`.
    pub fn set_active_relayer_state(
        &self,
        index: usize,
    ) -> Result<(Vec<RelayerEndpointConfig>, usize), String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let network = self
            .unlocked_network_kind()?
            .ok_or_else(|| "vault is locked".to_string())?;

        let list = {
            let mut relayers = self
                .configured_relayers
                .lock()
                .map_err(|_| "relayers mutex poisoned".to_string())?;
            if relayers.is_empty() {
                relayers.push(RelayerEndpointConfig::privacy_cash_hosted(network));
            }
            if index >= relayers.len() {
                return Err(format!(
                    "relayer index {index} out of range (configured: {})",
                    relayers.len()
                ));
            }
            let mut active = self
                .active_relayer_index
                .lock()
                .map_err(|_| "active relayer index mutex poisoned".to_string())?;
            *active = index;
            relayers.clone()
        };

        if let Ok(client_guard) = self.privacy_client.lock() {
            if let Some(ref client) = *client_guard {
                client
                    .set_active_relayer(index)
                    .map_err(|e| e.to_string())?;
            }
        }

        Ok((list, index))
    }

    /// Rotates/evicts ALL Arti Tor compartment `IsolationToken`s and clears ALL Plane 2
    /// per-compartment OHTTP key stores (called on vault lock AND vault install/switch so zero
    /// circuits or tagged gateway keys are ever reused across vault sessions or distinct vaults).
    fn rotate_all_cached_network_compartments(&self) {
        if let Ok(guard) = self.cached_arti_transport.lock() {
            if let Some(ref arti) = *guard {
                let _ = arti.rotate_all_compartments();
            }
        }
        if let Ok(guard) = self.cached_mullvad_arti_transport.lock() {
            if let Some(ref arti) = *guard {
                let _ = arti.rotate_all_compartments();
            }
        }
        if let Ok(guard) = self.active_plane2_ohttp.lock() {
            if let Some(ref ohttp) = *guard {
                ohttp.clear_compartment_keys();
            }
        }
    }

    /// Evicts a single retired compartment's Tor `IsolationToken` and Plane 2 per-compartment
    /// OHTTP key store (called on Ghost retirement, Ghost Clean Sweep, and Stealth Auto-Shield).
    pub fn evict_compartment_network_state(&self, key: CompartmentIsolationKey) {
        if let Ok(guard) = self.cached_arti_transport.lock() {
            if let Some(ref arti) = *guard {
                let _ = arti.evict_compartment(key);
            }
        }
        if let Ok(guard) = self.cached_mullvad_arti_transport.lock() {
            if let Some(ref arti) = *guard {
                let _ = arti.evict_compartment(key);
            }
        }
        if let Ok(guard) = self.active_plane2_ohttp.lock() {
            if let Some(ref ohttp) = *guard {
                ohttp.evict_compartment_key(key);
            }
        }
    }

    /// Returns the latest non-blocking shielded sync progress & background scheduler telemetry.
    pub fn get_sync_status(&self) -> BackgroundSyncStatusDto {
        let mut dto = self
            .sync_status
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        // Hydrate `synced_leaf_count` and `frontier_base_index` from SQLite so unlocked UI
        // reflects cached leaves or frontier snapshots immediately on startup.
        if dto.synced_leaf_count == 0 || dto.frontier_base_index.is_none() {
            if let Ok(Some(network)) = self.unlocked_network_kind() {
                let sol_rail_id = zk_privacy_rails::cache_rail_id(
                    network,
                    &zk_privacy_rails::PRIVACY_CASH_ASSETS[0],
                );
                if let Ok(cache) = self.public_cache.lock() {
                    if dto.synced_leaf_count == 0 {
                        if let Ok(count) = cache.next_expected_leaf_index(&sol_rail_id) {
                            dto.synced_leaf_count = count;
                        }
                    }
                    if dto.frontier_base_index.is_none() {
                        if let Ok(Some(frontier)) = cache.get_frontier_snapshot(&sol_rail_id) {
                            dto.frontier_base_index = Some(frontier.base_index);
                        }
                    }
                }
            }
        }
        dto
    }

    pub(crate) fn sync_status_handle(&self) -> Arc<Mutex<BackgroundSyncStatusDto>> {
        Arc::clone(&self.sync_status)
    }

    /// Returns whether the background sync scheduler task is currently active.
    pub fn is_background_sync_running(&self) -> bool {
        self.background_sync_task
            .lock()
            .map(|g| g.as_ref().is_some_and(|h| !h.is_finished()))
            .unwrap_or(false)
    }

    pub(crate) fn stop_background_sync_locked(&self) {
        if let Ok(mut guard) = self.background_sync_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        if let Ok(mut status) = self.sync_status.lock() {
            *status = BackgroundSyncStatusDto::default();
        }
    }

    fn spawn_background_sync_scheduler_locked(
        &self,
        cfg: &NetworkPrivacyConfig,
        client: Arc<PrivacyCashClient>,
        plane1_ready: bool,
        expected_epoch: u64,
        expected_net_epoch: u64,
    ) {
        self.stop_background_sync_locked();
        let Some(rt) = self.resolve_runtime_handle() else {
            return;
        };
        if cfg.mode == TransportMode::PlanASplitPlane && !plane1_ready {
            // Plane 1 OHTTP is not configured; do not spin background public sync against an unconfigured plane.
            return;
        }

        let mullvad_enabled = self.is_mullvad_enabled_in_vault();
        let needs_mullvad = mullvad_enabled
            || matches!(
                cfg.mode,
                TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane
            );
        let needs_tor_for_sync = matches!(
            cfg.mode,
            TransportMode::EmbeddedArtiTor | TransportMode::ZeroVpsMullvadTor
        );
        let mullvad_slot = Arc::clone(&self.mullvad_slot);
        let arti_for_probe: Option<Arc<ArtiTorTransport>> = if needs_tor_for_sync {
            if needs_mullvad {
                self.cached_mullvad_arti_transport
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
            } else {
                self.cached_arti_transport
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
            }
        } else {
            None
        };

        let readiness_probe: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            if needs_mullvad && !mullvad_slot.is_connected() {
                return false;
            }
            if needs_tor_for_sync {
                return match arti_for_probe.as_ref() {
                    Some(arti) => matches!(arti.readiness_status(), TorReadinessStatus::Ready),
                    None => false,
                };
            }
            true
        });

        let sync_lock = Arc::clone(&self.sync_lock);
        let sync_status = Arc::clone(&self.sync_status);
        let sync_completion_seq = Arc::clone(&self.sync_completion_seq);
        let session_epoch = Arc::clone(&self.vault_session_epoch);
        let net_epoch = Arc::clone(&self.network_config_epoch);
        let is_stale = move || {
            session_epoch.load(Ordering::SeqCst) != expected_epoch
                || net_epoch.load(Ordering::SeqCst) != expected_net_epoch
        };

        if let Ok(mut st) = sync_status.lock() {
            st.background_enabled = true;
            st.state = BackgroundSyncState::Idle;
            st.last_error = None;
        }

        let handle = rt.spawn(async move {
            // Brief settle window after unlock/config change, checking session & network epochs frequently.
            for _ in 0..10 {
                if is_stale() {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }

            let mut consecutive_errors: u32 = 0;
            let mut last_observed_sync_seq: u64 = sync_completion_seq.load(Ordering::SeqCst);

            loop {
                if is_stale() {
                    return;
                }

                // Wait quietly until the fail-closed privacy transport (Mullvad/Tor) is ready.
                if !readiness_probe() {
                    for _ in 0..4 {
                        if is_stale() {
                            return;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                    continue;
                }

                // Never race a manual `Sync` call — if `sync_lock` is busy, skip this tick quietly.
                if let Ok(_guard) = sync_lock.try_lock() {
                    if is_stale() {
                        return;
                    }
                    if let Ok(mut st) = sync_status.lock() {
                        st.state = BackgroundSyncState::Syncing;
                        st.active_asset = Some("SOL".to_string());
                        st.background_enabled = true;
                    }
                    let status_cb = Arc::clone(&sync_status);
                    let is_stale_cb = is_stale.clone();
                    let sync_res = client
                        .sync_asset_with_progress("SOL", move |progress| {
                            if is_stale_cb() {
                                return;
                            }
                            if let Ok(mut st) = status_cb.lock() {
                                st.state = BackgroundSyncState::Syncing;
                                st.active_asset = Some(progress.asset_symbol);
                                st.synced_leaf_count = progress.synced_leaf_count;
                                st.onchain_next_index = Some(progress.onchain_next_index);
                            }
                        })
                        .await;

                    if is_stale() {
                        return;
                    }
                    if let Ok(mut st) = sync_status.lock() {
                        match sync_res {
                            Ok(report) => {
                                let now_unix = chrono::Utc::now().timestamp();
                                st.state = BackgroundSyncState::Synced;
                                st.active_asset = Some(report.asset_symbol);
                                st.synced_leaf_count = report.total_commitments;
                                st.onchain_next_index = Some(report.onchain_next_index);
                                st.frontier_base_index = (report.frontier_base_index > 0)
                                    .then_some(report.frontier_base_index);
                                st.last_synced_at_unix = Some(now_unix);
                                st.last_error = None;
                                last_observed_sync_seq = sync_completion_seq
                                    .fetch_add(1, Ordering::SeqCst)
                                    .wrapping_add(1);
                                consecutive_errors = 0;
                            }
                            Err(err) => {
                                st.state = BackgroundSyncState::Error;
                                st.last_error = Some(err.to_string());
                                consecutive_errors = consecutive_errors.saturating_add(1);
                            }
                        }
                    }
                }

                // Bounded exponential backoff (`60s -> 120s -> 240s -> 300s` max on consecutive
                // errors), resetting immediately to `60s` whenever a manual `Sync` or post-tx sync
                // increments `sync_completion_seq` (Red-Team LOW-3).
                let mut elapsed_ticks: u64 = 0;
                loop {
                    if is_stale() {
                        return;
                    }
                    let latest_seq = sync_completion_seq.load(Ordering::SeqCst);
                    if latest_seq != last_observed_sync_seq {
                        last_observed_sync_seq = latest_seq;
                        consecutive_errors = 0;
                        elapsed_ticks = 0;
                    }
                    let target_ticks = background_sync_backoff_secs(consecutive_errors) * 2;
                    if elapsed_ticks >= target_ticks {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    elapsed_ticks += 1;
                }
            }
        });

        if let Ok(mut guard) = self.background_sync_task.lock() {
            *guard = Some(handle);
        }
    }

    fn clear_privacy_network_wiring_locked(&self) {
        self.network_config_epoch.fetch_add(1, Ordering::SeqCst);
        self.stop_background_sync_locked();
        self.bridge_service.set_broadcaster(None);
        self.active_broadcaster_ready.store(false, Ordering::SeqCst);
        self.active_plane1_ready.store(false, Ordering::SeqCst);
        self.active_plane2_onion_gateway_ready
            .store(false, Ordering::SeqCst);
        self.active_custom_onion_rpc_ready
            .store(false, Ordering::SeqCst);
        if let Ok(mut poller) = self.decoy_poller.lock() {
            // Dropping `DecoyPollerHandle` signals `stop_tx` and aborts the background task.
            *poller = None;
        }
        if let Ok(mut client) = self.privacy_client.lock() {
            // Dropping `PrivacyCashClient` drops `Arc<PrivacyCashKeyBundle>` so zero shielded keys linger.
            *client = None;
        }
        if let Ok(mut p2) = self.active_plane2_ohttp.lock() {
            if let Some(ref ohttp) = *p2 {
                ohttp.clear_compartment_keys();
            }
            *p2 = None;
        }
        if let Ok(mut transport) = self.active_transport.lock() {
            *transport = None;
        }
    }

    /// Immediately clears the bridge broadcaster, stops any active decoy poller, and drops the
    /// live `PrivacyCashClient` and active privacy transport.
    pub fn clear_privacy_network_wiring(&self) {
        let _wiring_guard = self.network_wiring_lock.lock();
        self.clear_privacy_network_wiring_locked();
    }

    /// Atomically installs a newly created/imported/unlocked vault under `network_wiring_lock`,
    /// rejecting any stale pending approvals, clearing stale dApp sessions, resetting relayers
    /// for the vault's cluster, clearing any stale cached prover, rotating the Arti
    /// `PublicSyncStream` isolation token, and reconciling the live privacy network wiring.
    pub fn install_unlocked_vault(&self, vault: UnlockedVault) -> Result<(), String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        self.vault_session_epoch.fetch_add(1, Ordering::SeqCst);
        let network = vault.network();
        let frontier_fast_sync = vault.frontier_fast_sync_enabled();
        let mullvad_enabled_in_vault = vault.mullvad_summary().enabled;
        let persisted_net_cfg = vault
            .network_privacy_config_json()
            .and_then(|raw| serde_json::from_str::<NetworkPrivacyConfig>(raw).ok())
            .filter(|cfg| cfg.validate().is_ok());
        // Red-Team HIGH-1: if an imported recovery phrase or legacy vault (`frontier_fast_sync == false`)
        // opens against a shared `public_sync_cache.sqlite` containing a leftover `merkle_frontiers`
        // row from a previous fresh wallet, automatically clear those frontier rails so older
        // historical shielded notes are NEVER silently hidden (pure genesis caches stay untouched!).
        if !frontier_fast_sync {
            let mut cache = self
                .public_cache
                .lock()
                .map_err(|_| "public cache mutex poisoned".to_string())?;
            for asset in zk_privacy_rails::PRIVACY_CASH_ASSETS {
                let rail_id = zk_privacy_rails::cache_rail_id(network, asset);
                if cache
                    .get_frontier_snapshot(&rail_id)
                    .map_err(|e| e.to_string())?
                    .is_some()
                {
                    cache
                        .reset_rail_for_full_resync(&rail_id)
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        self.mullvad_slot
            .set_kill_switch_armed(mullvad_enabled_in_vault);
        self.bridge_approvals.reject_all();
        self.bridge_service.clear_all_sessions();
        self.clear_cached_prover();
        self.rotate_all_cached_network_compartments();
        #[cfg(test)]
        self.test_client_override_active
            .store(false, Ordering::SeqCst);
        {
            let mut relayers = self
                .configured_relayers
                .lock()
                .map_err(|_| "relayers mutex poisoned".to_string())?;
            *relayers = vec![RelayerEndpointConfig::privacy_cash_hosted(network)];
            let mut active = self
                .active_relayer_index
                .lock()
                .map_err(|_| "active relayer index mutex poisoned".to_string())?;
            *active = 0;
        }
        let had_prev_vault = {
            let mut guard = self
                .unlocked_vault
                .lock()
                .map_err(|_| "vault mutex poisoned".to_string())?;
            let had_prev = guard.is_some();
            *guard = Some(vault);
            had_prev
        };
        if let Ok(mut net_guard) = self.net_config.lock() {
            if let Some(saved_net) = persisted_net_cfg {
                *net_guard = saved_net;
            } else if had_prev_vault {
                // Red-Team MEDIUM-4: direct vault swap into a vault with no saved config MUST NOT
                // inherit the previous vault's custom `.onion` or transport settings.
                *net_guard = NetworkPrivacyConfig::default();
            }
        }
        self.reconcile_privacy_network_locked();
        Ok(())
    }

    /// Atomically locks the vault under `network_wiring_lock`, zeroizing in-memory keys,
    /// rejecting all pending bridge approvals, clearing active sessions, tearing down the
    /// live `PrivacyCashClient`, cached prover, privacy broadcaster & decoy poller, rotating
    /// the Arti `PublicSyncStream` circuit token, and wiping the clipboard.
    pub fn lock_vault_state(&self) -> Result<(), String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        // Advance session epoch FIRST so any in-flight EpochGuardedTransport or Hardware Signer
        // aborts immediately before issuing any subsequent RPC/relayer request or Ledger prompt.
        self.vault_session_epoch.fetch_add(1, Ordering::SeqCst);
        {
            let mut guard = self
                .unlocked_vault
                .lock()
                .map_err(|_| "vault mutex poisoned".to_string())?;
            // Dropping UnlockedVault triggers ZeroizeOnDrop for all in-memory keys.
            *guard = None;
        }
        self.bridge_approvals.reject_all();
        self.bridge_service.clear_all_sessions();
        self.clear_privacy_network_wiring_locked();
        if let Ok(mut net_guard) = self.net_config.lock() {
            *net_guard = NetworkPrivacyConfig::default();
        }
        self.mullvad_slot.clear_tunnel(false);
        if let Ok(mut w) = self.mullvad_wintun.lock() {
            *w = None;
        }
        if let Ok(mut b) = self.active_topup_burners.lock() {
            b.clear();
        }
        self.clear_cached_prover();
        if let Ok(mut relayers) = self.configured_relayers.lock() {
            relayers.clear();
            if let Ok(mut active) = self.active_relayer_index.lock() {
                *active = 0;
            }
        }
        #[cfg(test)]
        {
            if let Ok(mut tp) = self.test_prover_override.lock() {
                *tp = None;
            }
            if let Ok(mut tt) = self.test_transport_override.lock() {
                *tt = None;
            }
            self.test_client_override_active
                .store(false, Ordering::SeqCst);
        }
        self.rotate_all_cached_network_compartments();
        let _ = self.clipboard.wipe_now();
        Ok(())
    }

    fn unlocked_network_kind(&self) -> Result<Option<NetworkKind>, String> {
        let guard = self
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        Ok(guard.as_ref().map(UnlockedVault::network))
    }

    fn unlocked_network_and_pc_keys(
        &self,
    ) -> Result<Option<(NetworkKind, PrivacyCashKeyBundle, bool)>, String> {
        let guard = self
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        match guard.as_ref() {
            Some(vault) => {
                let keys = PrivacyCashKeyBundle::derive_from_vault_keys(vault.shielded_keys())
                    .map_err(|e| e.to_string())?;
                Ok(Some((
                    vault.network(),
                    keys,
                    vault.frontier_fast_sync_enabled(),
                )))
            }
            None => Ok(None),
        }
    }

    fn is_mullvad_enabled_in_vault(&self) -> bool {
        self.unlocked_vault
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|v| v.mullvad_summary().enabled))
            .unwrap_or(false)
    }

    pub fn inspect_mullvad_wintun(&self) -> WintunAvailabilityStatus {
        let active = self
            .mullvad_wintun
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        inspect_wintun_availability(&self.data_dir, None, active)
    }

    /// Returns a strict kill-switch-enforcing Tor-only `TorAuthenticatedHttp` transport for
    /// Mullvad REST API & Private Top-Up swap API calls (Red-Team CRIT-3 hardened):
    /// - When Mullvad is connected -> routes strictly via `Mullvad -> Arti Tor`.
    /// - When Mullvad kill-switch is armed OR a Zero-VPS mode is active and Mullvad is NOT
    ///   connected -> **FAILS CLOSED** (NEVER dials clearnet Tor guards!).
    /// - Only when Mullvad is disabled (`!kill_switch_armed` and non-Zero-VPS mode) -> routes via
    ///   standalone `ArtiTorTransport`.
    pub fn get_mullvad_tor_http(&self) -> Result<Arc<dyn TorAuthenticatedHttp>, String> {
        let cfg = self
            .net_config
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();
        let zero_vps_active = matches!(
            cfg.mode,
            TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane
        );
        let kill_switch_armed = self.mullvad_slot.is_kill_switch_armed() || zero_vps_active;
        if kill_switch_armed && !self.mullvad_slot.is_connected() {
            return Err(
                "fail-closed Mullvad kill-switch active: refusing direct Tor Guard dial while Mullvad tunnel is disconnected (connect Mullvad VPN first or switch out of Zero-VPS mode)"
                    .to_string(),
            );
        }

        #[cfg(test)]
        if let Ok(guard) = self.test_mullvad_tor_http.lock() {
            if let Some(ref mock) = *guard {
                return Ok(Arc::clone(mock));
            }
        }

        // Red-Team HIGH-3: never silently dial clearnet Tor Guard nodes when Tor is turned OFF
        // (e.g., fail-closed Plan A without Tor or OHTTP-only HybridOhttpDefault mode).
        if !Self::is_tor_enabled_in_config(&cfg) && !self.mullvad_slot.is_connected() {
            return Err(
                "Tor is currently off: enable Arti Tor in the Protection tab before contacting Mullvad or swap APIs (zero silent Tor Guard dials)"
                    .to_string(),
            );
        }

        let rt = self.resolve_runtime_handle().ok_or_else(|| {
            "fail-closed: Tokio async runtime unavailable for Tor-isolated Mullvad API".to_string()
        })?;
        let arti = if self.mullvad_slot.is_connected() {
            self.get_or_init_mullvad_arti_transport(&rt)?
        } else {
            self.get_or_init_arti_transport(&rt)?
        };
        Ok(arti as Arc<dyn TorAuthenticatedHttp>)
    }

    /// Returns a strict kill-switch-enforcing Tor-only `TorAuthenticatedHttp` transport for
    /// Jupiter Swap API V2 (`https://api.jup.ag/swap/v2/*`).
    ///
    /// Routes strictly through `Mullvad -> Arti Tor` (when Mullvad VPN is connected) or standalone
    /// `ArtiTorTransport` (when Tor is enabled), failing closed with ZERO clearnet fallback and
    /// ZERO Plane 1 OHTTP downgrade.
    pub fn get_jupiter_tor_http(&self) -> Result<Arc<dyn TorAuthenticatedHttp>, String> {
        self.get_mullvad_tor_http()
    }

    /// Explicit bootstrap-only Tor HTTP accessor used strictly during `connect_mullvad_vpn_inner`
    /// when a user has not yet registered a WireGuard key or fetched relays to establish the
    /// Mullvad tunnel itself (never used for Private Top-Up, vouchers, or general account calls).
    pub fn get_mullvad_connect_bootstrap_tor_http(
        &self,
    ) -> Result<Arc<dyn TorAuthenticatedHttp>, String> {
        #[cfg(test)]
        if let Ok(guard) = self.test_mullvad_tor_http.lock() {
            if let Some(ref mock) = *guard {
                return Ok(Arc::clone(mock));
            }
        }
        let rt = self.resolve_runtime_handle().ok_or_else(|| {
            "fail-closed: Tokio async runtime unavailable for Mullvad connect bootstrap".to_string()
        })?;
        let arti = if self.mullvad_slot.is_connected() {
            self.get_or_init_mullvad_arti_transport(&rt)?
        } else {
            self.get_or_init_arti_transport(&rt)?
        };
        Ok(arti as Arc<dyn TorAuthenticatedHttp>)
    }

    #[cfg(test)]
    pub fn install_test_mullvad_tor_http(&self, mock: Arc<dyn TorAuthenticatedHttp>) {
        if let Ok(mut guard) = self.test_mullvad_tor_http.lock() {
            *guard = Some(mock);
        }
    }

    fn get_or_init_arti_transport(
        &self,
        rt: &tokio::runtime::Handle,
    ) -> Result<Arc<ArtiTorTransport>, String> {
        let mut guard = self
            .cached_arti_transport
            .lock()
            .map_err(|_| "arti transport cache mutex poisoned".to_string())?;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let _enter = rt.enter();
        let arti_cfg = ArtiTorConfig::in_data_dir(&self.data_dir);
        let created = Arc::new(ArtiTorTransport::new(&arti_cfg).map_err(|e| e.to_string())?);
        *guard = Some(Arc::clone(&created));
        Ok(created)
    }

    /// Returns an `ArtiTorTransport` whose Tor Guard connections route strictly INSIDE
    /// `self.mullvad_slot` via `tor_rtcompat::CompoundRuntime` (zero clearnet fallback!).
    fn get_or_init_mullvad_arti_transport(
        &self,
        rt: &tokio::runtime::Handle,
    ) -> Result<Arc<ArtiTorTransport>, String> {
        let mut guard = self
            .cached_mullvad_arti_transport
            .lock()
            .map_err(|_| "mullvad-arti transport cache mutex poisoned".to_string())?;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let _enter = rt.enter();
        let arti_cfg = ArtiTorConfig::in_data_dir(self.data_dir.join("mullvad_arti"));
        let created = Arc::new(
            ArtiTorTransport::new_over_mullvad(&arti_cfg, Arc::clone(&self.mullvad_slot))
                .map_err(|e| e.to_string())?,
        );
        *guard = Some(Arc::clone(&created));
        Ok(created)
    }

    /// Reconciles live privacy network wiring under `network_wiring_lock` (e.g. after Mullvad
    /// connect/disconnect or settings update).
    pub fn reconcile_privacy_network(&self) {
        let _wiring_guard = self.network_wiring_lock.lock();
        self.reconcile_privacy_network_locked();
    }

    #[allow(clippy::too_many_arguments)]
    fn build_privacy_client_for_transport(
        &self,
        network: NetworkKind,
        pc_keys: PrivacyCashKeyBundle,
        frontier_fast_sync: bool,
        rpc_url: String,
        transport: Arc<dyn PrivacyTransport>,
        broadcast_jitter: BroadcastJitterConfig,
        expected_net_epoch: u64,
    ) -> Result<Arc<PrivacyCashClient>, String> {
        let (relayers_snapshot, active_idx) = {
            let mut relayers = self
                .configured_relayers
                .lock()
                .map_err(|_| "relayers mutex poisoned".to_string())?;
            if relayers.is_empty() {
                relayers.push(RelayerEndpointConfig::privacy_cash_hosted(network));
            }
            let active = *self
                .active_relayer_index
                .lock()
                .map_err(|_| "active relayer index mutex poisoned".to_string())?;
            (relayers.clone(), active.min(relayers.len().saturating_sub(1)))
        };

        let epoch = self.vault_session_epoch.load(Ordering::SeqCst);
        let guarded_transport =
            self.wrap_epoch_guarded_transport_with_jitter(transport, epoch, broadcast_jitter);
        let session_epoch_arc = Arc::clone(&self.vault_session_epoch);
        let net_epoch_arc = Arc::clone(&self.network_config_epoch);
        let cancel_check: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            session_epoch_arc.load(Ordering::SeqCst) != epoch
                || net_epoch_arc.load(Ordering::SeqCst) != expected_net_epoch
        });
        let feed = Arc::new(
            PrivateSolanaRpcFeed::new(
                rpc_url,
                Arc::clone(&guarded_transport),
                CompartmentIsolationKey::PublicSyncStream,
            )
            .with_cancel_check(Arc::clone(&cancel_check)),
        );
        let relayer_tx = Arc::new(
            PrivateRelayerTransport::new(
                guarded_transport,
                CompartmentIsolationKey::PublicSyncStream,
            )
            .with_cancel_check(cancel_check),
        );

        let initial_relayer = relayers_snapshot
            .first()
            .cloned()
            .unwrap_or_else(|| RelayerEndpointConfig::privacy_cash_hosted(network));
        let sync_policy = if frontier_fast_sync {
            SyncStartPolicy::FrontierFastForNewWallet
        } else {
            SyncStartPolicy::FullFromGenesis
        };
        let client = PrivacyCashClient::with_key_bundle(
            network,
            pc_keys,
            self.prover_slot(),
            feed,
            relayer_tx,
            Arc::clone(&self.public_cache),
            initial_relayer,
        )
        .map_err(|e| e.to_string())?
        .with_sync_start_policy(sync_policy);

        for extra in relayers_snapshot.iter().skip(1) {
            client
                .add_relayer(extra.clone(), false)
                .map_err(|e| e.to_string())?;
        }
        if active_idx > 0 {
            client
                .set_active_relayer(active_idx)
                .map_err(|e| e.to_string())?;
        }

        Ok(Arc::new(client))
    }

    /// Builds the fail-closed `SplitPlanePrivacyTransport` / `HybridPrivacyTransport`,
    /// `PrivacyRpcBridgeBroadcaster`, live `PrivacyCashClient`, and optional `DecoyPollerHandle`
    /// for `(cfg, network)`.
    ///
    /// Security invariants:
    /// - **Plan A Split-Plane (`TransportMode::PlanASplitPlane`):**
    ///   - Plane 1 (global public reads ONLY) routes strictly via clearnet OHTTP Relay -> Gateway.
    ///   - Plane 2 (EVERY address-touching read & write, including Chrome Bridge `GhostCompartment`
    ///     broadcasts) routes strictly via pre-warmed `Arti Tor (6-hop .onion) -> .onion Gateway`
    ///     (or user's self-hosted `custom_onion_rpc_url`) with per-compartment `IsolationToken`.
    ///   - **Zero Downgrade:** If Plane 2 is unconfigured, `PrivacyRpcBridgeBroadcaster` stays
    ///     `None` (fail closed) and all Plane 2 requests return `FailClosedUnavailable`.
    ///   - Proactively triggers idempotent non-blocking `ArtiTorTransport::start_background_bootstrap()`.
    /// - **ZERO clearnet fallback** in any mode.
    fn build_privacy_network_wiring(
        &self,
        cfg: &NetworkPrivacyConfig,
        network: NetworkKind,
        pc_keys: PrivacyCashKeyBundle,
        frontier_fast_sync: bool,
        expected_net_epoch: u64,
    ) -> Result<PrivacyNetworkWiring, String> {
        let rpc_url = cfg
            .rpc_url
            .clone()
            .unwrap_or_else(|| default_rpc_url_for_network(network).to_string());

        let expected_epoch = self.vault_session_epoch.load(Ordering::SeqCst);
        let session_epoch_arc = Arc::clone(&self.vault_session_epoch);
        let net_epoch_arc = Arc::clone(&self.network_config_epoch);
        let cancel_check: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            session_epoch_arc.load(Ordering::SeqCst) != expected_epoch
                || net_epoch_arc.load(Ordering::SeqCst) != expected_net_epoch
        });

        let extra_public_alts: Vec<String> = self
            .configured_relayers
            .lock()
            .map(|relayers| {
                relayers
                    .iter()
                    .filter_map(|r| r.lookup_table_address.map(|pk| pk.to_base58()))
                    .collect()
            })
            .unwrap_or_default();

        struct BuiltTransportPlan {
            transport_opt: Option<Arc<dyn PrivacyTransport>>,
            plane2_ohttp_handle: Option<Arc<OhttpTransport>>,
            plane1_ready: bool,
            plane2_onion_gateway_ready: bool,
            custom_onion_rpc_active: bool,
            allow_broadcaster: bool,
            allow_decoy_poller: bool,
        }

        let mullvad_enabled = self.is_mullvad_enabled_in_vault();
        let use_mullvad_layer = mullvad_enabled
            || matches!(
                cfg.mode,
                TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane
            );
        self.mullvad_slot.set_kill_switch_armed(use_mullvad_layer);

        let plan = match cfg.mode {
            TransportMode::PlanASplitPlane => {
                // Plane 1: Fast OHTTP Relay -> Stateless Gateway (global public reads ONLY;
                // automatically tunneled inside Mullvad (+DAITA) when `mullvad.enabled == true`).
                let plane1_ohttp: Option<Arc<dyn PrivacyTransport>> =
                    match (&cfg.ohttp_relay_url, &cfg.ohttp_key_config_url) {
                        (Some(relay_url), Some(key_config_url)) => {
                            let mut ohttp_cfg = OhttpClientConfig::new(
                                relay_url.clone(),
                                Some(key_config_url.clone()),
                            )
                            .with_padding_bucket_bytes(cfg.padding_bucket_bytes);
                            if let Some(ref gw_url) = cfg.ohttp_gateway_url {
                                ohttp_cfg = ohttp_cfg.with_gateway_url(gw_url.clone());
                            }
                            let ohttp = if use_mullvad_layer {
                                let mullvad_sender = Arc::new(
                                    MullvadHttpTransport::new(
                                        Arc::clone(&self.mullvad_slot),
                                        TransportMode::PlanASplitPlane,
                                    )
                                    .map_err(|e| e.to_string())?,
                                );
                                Arc::new(
                                    OhttpTransport::with_sender(
                                        ohttp_cfg,
                                        Arc::new(OhttpKeyConfigStore::empty()),
                                        mullvad_sender,
                                        TransportMode::PlanASplitPlane,
                                    )
                                    .map_err(|e| e.to_string())?
                                    .with_cancel_check(Arc::clone(&cancel_check)),
                                )
                            } else {
                                Arc::new(
                                    OhttpTransport::new(
                                        ohttp_cfg,
                                        Arc::new(OhttpKeyConfigStore::empty()),
                                    )
                                    .map_err(|e| e.to_string())?
                                    .with_cancel_check(Arc::clone(&cancel_check)),
                                )
                            };
                            Some(ohttp as Arc<dyn PrivacyTransport>)
                        }
                        (None, None) => None,
                        (Some(_), None) | (None, Some(_)) => {
                            return Err(
                                "fail-closed: partial Plane 1 OHTTP configuration requires both ohttp_relay_url and ohttp_key_config_url"
                                    .to_string(),
                            );
                        }
                    };

                // Plane 2: Pre-warmed Arti Tor (6-hop .onion) -> Stateless .onion Gateway
                // (automatically dialed inside Mullvad (+DAITA) when `mullvad.enabled == true`).
                let wants_plane2 =
                    cfg.onion_gateway_url.is_some() || cfg.custom_onion_rpc_url.is_some();
                let (plane2_onion_gw, plane2_ohttp_ref, plane2_arti_direct) = if wants_plane2 {
                    let rt = self.resolve_runtime_handle().ok_or_else(|| {
                        "fail-closed: Tokio async runtime unavailable for Plan A Plane 2 Arti Tor"
                            .to_string()
                    })?;
                    let arti = if use_mullvad_layer {
                        self.get_or_init_mullvad_arti_transport(&rt)?
                    } else {
                        self.get_or_init_arti_transport(&rt)?
                    };
                    if !use_mullvad_layer || self.mullvad_slot.is_connected() {
                        arti.start_background_bootstrap();
                    }

                    let onion_gw_arc: Option<Arc<OhttpTransport>> = match (
                        &cfg.onion_gateway_url,
                        &cfg.onion_gateway_key_config_url,
                    ) {
                        (Some(gw_url), Some(keys_url)) => {
                            let mut p2_cfg =
                                OhttpClientConfig::new(gw_url.clone(), Some(keys_url.clone()))
                                    .with_padding_bucket_bytes(cfg.padding_bucket_bytes);
                            p2_cfg.allow_onion_http = true;
                            // H1: Strictly partition KeyConfig stores per compartment (and one-shot
                            // uncached for EphemeralOperation) to defeat RFC 9458 §8.1 key-tagging!
                            let ohttp_tor = Arc::new(
                                OhttpTransport::with_sender(
                                    p2_cfg,
                                    Arc::new(OhttpKeyConfigStore::empty()),
                                    Arc::clone(&arti) as _,
                                    TransportMode::EmbeddedArtiTor,
                                )
                                .map_err(|e| e.to_string())?
                                .with_compartment_isolated_keys(true)
                                .with_cancel_check(Arc::clone(&cancel_check)),
                            );
                            Some(ohttp_tor)
                        }
                        (None, None) => None,
                        (Some(_), None) | (None, Some(_)) => {
                            return Err(
                                "fail-closed: Plane 2 .onion gateway requires both onion_gateway_url and onion_gateway_key_config_url"
                                    .to_string(),
                            );
                        }
                    };
                    let onion_gw_dyn = onion_gw_arc
                        .as_ref()
                        .map(|a| Arc::clone(a) as Arc<dyn PrivacyTransport>);
                    (onion_gw_dyn, onion_gw_arc, Some(arti))
                } else {
                    (None, None, None)
                };

                let p1_ok = plane1_ohttp.is_some();
                let p2_gw_ok = plane2_onion_gw.is_some();
                let custom_rpc_ok =
                    cfg.custom_onion_rpc_url.is_some() && plane2_arti_direct.is_some();
                let p2_ok = p2_gw_ok || custom_rpc_ok;

                if !p1_ok && !p2_ok {
                    BuiltTransportPlan {
                        transport_opt: None,
                        plane2_ohttp_handle: None,
                        plane1_ready: false,
                        plane2_onion_gateway_ready: false,
                        custom_onion_rpc_active: false,
                        allow_broadcaster: false,
                        allow_decoy_poller: false,
                    }
                } else {
                    let sp = SplitPlanePrivacyTransport::new(
                        plane1_ohttp,
                        plane2_onion_gw,
                        plane2_arti_direct,
                        cfg.custom_onion_rpc_url.clone(),
                        cfg.broadcast_jitter,
                    )
                    .map_err(|e| e.to_string())?
                    .with_extra_public_global_accounts(extra_public_alts)
                    .with_cancel_check(cancel_check);

                    BuiltTransportPlan {
                        transport_opt: Some(Arc::new(sp) as Arc<dyn PrivacyTransport>),
                        plane2_ohttp_handle: plane2_ohttp_ref,
                        plane1_ready: p1_ok,
                        plane2_onion_gateway_ready: p2_gw_ok,
                        custom_onion_rpc_active: custom_rpc_ok,
                        // Chrome Bridge broadcasts are strictly Plane 2 (`GhostCompartment`):
                        // NEVER wire broadcaster when only Plane 1 is configured!
                        allow_broadcaster: p2_ok,
                        // Decoys run on Plane 1 `PublicSyncStream`:
                        allow_decoy_poller: p1_ok,
                    }
                }
            }
            TransportMode::HybridOhttpDefault => {
                match (&cfg.ohttp_relay_url, &cfg.ohttp_key_config_url) {
                    (Some(relay_url), Some(key_config_url)) => {
                        let mut ohttp_cfg = OhttpClientConfig::new(
                            relay_url.clone(),
                            Some(key_config_url.clone()),
                        )
                        .with_padding_bucket_bytes(cfg.padding_bucket_bytes);
                        if let Some(ref gw_url) = cfg.ohttp_gateway_url {
                            ohttp_cfg = ohttp_cfg.with_gateway_url(gw_url.clone());
                        }
                        let ohttp = if use_mullvad_layer {
                            let mullvad_sender = Arc::new(
                                MullvadHttpTransport::new(
                                    Arc::clone(&self.mullvad_slot),
                                    TransportMode::HybridOhttpDefault,
                                )
                                .map_err(|e| e.to_string())?,
                            );
                            Arc::new(
                                OhttpTransport::with_sender(
                                    ohttp_cfg,
                                    Arc::new(OhttpKeyConfigStore::empty()),
                                    mullvad_sender,
                                    TransportMode::HybridOhttpDefault,
                                )
                                .map_err(|e| e.to_string())?
                                .with_cancel_check(cancel_check),
                            )
                        } else {
                            Arc::new(
                                OhttpTransport::new(
                                    ohttp_cfg,
                                    Arc::new(OhttpKeyConfigStore::empty()),
                                )
                                .map_err(|e| e.to_string())?
                                .with_cancel_check(cancel_check),
                            )
                        };
                        let hybrid = Arc::new(HybridPrivacyTransport::new(
                            TransportMode::HybridOhttpDefault,
                            Some(ohttp as Arc<dyn PrivacyTransport>),
                            None,
                        ));
                        BuiltTransportPlan {
                            transport_opt: Some(hybrid as Arc<dyn PrivacyTransport>),
                            plane2_ohttp_handle: None,
                            plane1_ready: true,
                            plane2_onion_gateway_ready: false,
                            custom_onion_rpc_active: false,
                            allow_broadcaster: true,
                            allow_decoy_poller: true,
                        }
                    }
                    // Fail closed when OHTTP relay or key config URL is not yet configured.
                    _ => BuiltTransportPlan {
                        transport_opt: None,
                        plane2_ohttp_handle: None,
                        plane1_ready: false,
                        plane2_onion_gateway_ready: false,
                        custom_onion_rpc_active: false,
                        allow_broadcaster: false,
                        allow_decoy_poller: false,
                    },
                }
            }
            TransportMode::EmbeddedArtiTor => {
                let rt = self.resolve_runtime_handle().ok_or_else(|| {
                    "fail-closed: Tokio async runtime unavailable for Embedded Arti Tor".to_string()
                })?;
                let arti = if use_mullvad_layer {
                    self.get_or_init_mullvad_arti_transport(&rt)?
                } else {
                    self.get_or_init_arti_transport(&rt)?
                };
                if !use_mullvad_layer || self.mullvad_slot.is_connected() {
                    arti.start_background_bootstrap();
                }

                let (tor_inner, tor_ohttp_ref, onion_gw_ok): (
                    Arc<dyn PrivacyTransport>,
                    Option<Arc<OhttpTransport>>,
                    bool,
                ) = match (
                    &cfg.onion_gateway_url,
                    &cfg.onion_gateway_key_config_url,
                    &cfg.ohttp_relay_url,
                    &cfg.ohttp_key_config_url,
                ) {
                    (Some(gw_url), Some(keys_url), _, _) => {
                        let mut ohttp_cfg =
                            OhttpClientConfig::new(gw_url.clone(), Some(keys_url.clone()))
                                .with_padding_bucket_bytes(cfg.padding_bucket_bytes);
                        ohttp_cfg.allow_onion_http = true;
                        let ohttp = Arc::new(
                            OhttpTransport::with_sender(
                                ohttp_cfg,
                                Arc::new(OhttpKeyConfigStore::empty()),
                                Arc::clone(&arti) as _,
                                TransportMode::EmbeddedArtiTor,
                            )
                            .map_err(|e| e.to_string())?
                            .with_compartment_isolated_keys(true)
                            .with_cancel_check(cancel_check),
                        );
                        (
                            Arc::clone(&ohttp) as Arc<dyn PrivacyTransport>,
                            Some(ohttp),
                            true,
                        )
                    }
                    (None, None, Some(relay_url), Some(key_config_url)) => {
                        let mut ohttp_cfg = OhttpClientConfig::new(
                            relay_url.clone(),
                            Some(key_config_url.clone()),
                        )
                        .with_padding_bucket_bytes(cfg.padding_bucket_bytes);
                        if let Some(ref gw_url) = cfg.ohttp_gateway_url {
                            ohttp_cfg = ohttp_cfg.with_gateway_url(gw_url.clone());
                        }
                        ohttp_cfg.allow_onion_http = true;
                        let ohttp = Arc::new(
                            OhttpTransport::with_sender(
                                ohttp_cfg,
                                Arc::new(OhttpKeyConfigStore::empty()),
                                Arc::clone(&arti) as _,
                                TransportMode::EmbeddedArtiTor,
                            )
                            .map_err(|e| e.to_string())?
                            .with_compartment_isolated_keys(true)
                            .with_cancel_check(cancel_check),
                        );
                        (
                            Arc::clone(&ohttp) as Arc<dyn PrivacyTransport>,
                            Some(ohttp),
                            false,
                        )
                    }
                    (None, None, None, None) => {
                        (Arc::clone(&arti) as Arc<dyn PrivacyTransport>, None, false)
                    }
                    _ => {
                        return Err(
                            "fail-closed: partial OHTTP-over-Tor configuration requires both relay/gateway and key_config URLs (refusing silent fallback to direct Tor exit)"
                                .to_string(),
                        );
                    }
                };

                let (final_tor, custom_rpc_ok): (Arc<dyn PrivacyTransport>, bool) =
                    if let Some(ref custom_rpc) = cfg.custom_onion_rpc_url {
                        (
                            Arc::new(CustomOnionRpcTorWrapper {
                                inner: tor_inner,
                                arti_direct: Arc::clone(&arti),
                                custom_onion_rpc_url: custom_rpc.clone(),
                            }),
                            true,
                        )
                    } else {
                        (tor_inner, false)
                    };

                let hybrid = Arc::new(HybridPrivacyTransport::new(
                    TransportMode::EmbeddedArtiTor,
                    None,
                    Some(final_tor),
                ));
                BuiltTransportPlan {
                    transport_opt: Some(hybrid as Arc<dyn PrivacyTransport>),
                    plane2_ohttp_handle: tor_ohttp_ref,
                    plane1_ready: false,
                    plane2_onion_gateway_ready: onion_gw_ok,
                    custom_onion_rpc_active: custom_rpc_ok,
                    allow_broadcaster: true,
                    allow_decoy_poller: true,
                }
            }
            TransportMode::ZeroVpsMullvadTor => {
                let rt = self.resolve_runtime_handle().ok_or_else(|| {
                    "fail-closed: Tokio async runtime unavailable for Zero-VPS Mullvad -> Tor"
                        .to_string()
                })?;
                let mullvad_arti = self.get_or_init_mullvad_arti_transport(&rt)?;
                if self.mullvad_slot.is_connected() {
                    mullvad_arti.start_background_bootstrap();
                }
                let (final_tor, custom_rpc_ok): (Arc<dyn PrivacyTransport>, bool) =
                    if let Some(ref custom_rpc) = cfg.custom_onion_rpc_url {
                        (
                            Arc::new(CustomOnionRpcTorWrapper {
                                inner: Arc::clone(&mullvad_arti) as Arc<dyn PrivacyTransport>,
                                arti_direct: Arc::clone(&mullvad_arti),
                                custom_onion_rpc_url: custom_rpc.clone(),
                            }),
                            true,
                        )
                    } else {
                        (Arc::clone(&mullvad_arti) as Arc<dyn PrivacyTransport>, false)
                    };
                let hybrid = Arc::new(HybridPrivacyTransport::new_zero_vps_mullvad_tor(final_tor));
                BuiltTransportPlan {
                    transport_opt: Some(hybrid as Arc<dyn PrivacyTransport>),
                    plane2_ohttp_handle: None,
                    plane1_ready: self.mullvad_slot.is_connected(),
                    plane2_onion_gateway_ready: false,
                    custom_onion_rpc_active: custom_rpc_ok,
                    allow_broadcaster: true,
                    allow_decoy_poller: self.mullvad_slot.is_connected(),
                }
            }
            TransportMode::ZeroVpsSplitPlane => {
                let rt = self.resolve_runtime_handle().ok_or_else(|| {
                    "fail-closed: Tokio async runtime unavailable for Zero-VPS Split-Plane"
                        .to_string()
                })?;
                let plane1_mullvad = Arc::new(
                    MullvadHttpTransport::new(
                        Arc::clone(&self.mullvad_slot),
                        TransportMode::ZeroVpsSplitPlane,
                    )
                    .map_err(|e| e.to_string())?,
                ) as Arc<dyn PrivacyTransport>;
                let mullvad_arti = self.get_or_init_mullvad_arti_transport(&rt)?;
                if self.mullvad_slot.is_connected() {
                    mullvad_arti.start_background_bootstrap();
                }
                let custom_rpc_ok = cfg.custom_onion_rpc_url.is_some();
                let sp = SplitPlanePrivacyTransport::new_zero_vps(
                    Some(plane1_mullvad),
                    Some(Arc::clone(&mullvad_arti) as Arc<dyn PrivacyTransport>),
                    Some(mullvad_arti),
                    cfg.custom_onion_rpc_url.clone(),
                    cfg.broadcast_jitter,
                )
                .map_err(|e| e.to_string())?
                .with_extra_public_global_accounts(extra_public_alts)
                .with_cancel_check(cancel_check);

                BuiltTransportPlan {
                    transport_opt: Some(Arc::new(sp) as Arc<dyn PrivacyTransport>),
                    plane2_ohttp_handle: None,
                    plane1_ready: self.mullvad_slot.is_connected(),
                    plane2_onion_gateway_ready: false,
                    custom_onion_rpc_active: custom_rpc_ok,
                    allow_broadcaster: true,
                    allow_decoy_poller: self.mullvad_slot.is_connected(),
                }
            }
        };

        let BuiltTransportPlan {
            transport_opt,
            plane2_ohttp_handle,
            plane1_ready,
            plane2_onion_gateway_ready,
            custom_onion_rpc_active,
            allow_broadcaster,
            allow_decoy_poller,
        } = plan;

        let Some(active) = transport_opt else {
            return Ok(PrivacyNetworkWiring {
                transport: None,
                plane2_ohttp: None,
                broadcaster: None,
                decoy_poller: None,
                privacy_client: None,
                plane1_ready: false,
                plane2_onion_gateway_ready: false,
                custom_onion_rpc_active: false,
                broadcaster_ready: false,
            });
        };

        // M1: Always pass `cfg.broadcast_jitter` explicitly instead of reading stale `self.net_config`!
        let guarded_for_bridge = self.wrap_epoch_guarded_transport_with_jitter(
            Arc::clone(&active),
            expected_epoch,
            cfg.broadcast_jitter,
        );
        let broadcaster: Option<Arc<dyn BridgeTxBroadcaster>> = if allow_broadcaster {
            let feed = PrivateSolanaRpcFeed::new(
                rpc_url.clone(),
                guarded_for_bridge,
                CompartmentIsolationKey::PublicSyncStream,
            );
            Some(Arc::new(PrivacyRpcBridgeBroadcaster::new(feed)))
        } else {
            None
        };

        let privacy_client = self.build_privacy_client_for_transport(
            network,
            pc_keys,
            frontier_fast_sync,
            rpc_url.clone(),
            Arc::clone(&active),
            cfg.broadcast_jitter,
            expected_net_epoch,
        )?;

        let decoy = if cfg.decoy_polling.enabled && allow_decoy_poller {
            let rt = self.resolve_runtime_handle().ok_or_else(|| {
                "fail-closed: Tokio async runtime unavailable for decoy poller".to_string()
            })?;
            let _enter = rt.enter();
            let handle = DecoyPollerHandle::spawn(
                cfg.decoy_polling,
                rpc_url,
                Arc::clone(&active),
                false,
            )
            .map_err(|e| e.to_string())?;
            Some(handle)
        } else {
            None
        };

        Ok(PrivacyNetworkWiring {
            transport: Some(active),
            plane2_ohttp: plane2_ohttp_handle,
            broadcaster_ready: broadcaster.is_some(),
            broadcaster,
            decoy_poller: decoy,
            privacy_client: Some(privacy_client),
            plane1_ready,
            plane2_onion_gateway_ready,
            custom_onion_rpc_active,
        })
    }

    fn apply_network_privacy_config_locked(
        &self,
        candidate: NetworkPrivacyConfig,
        persist_to_vault: bool,
    ) -> Result<NetworkPrivacyConfig, String> {
        candidate.validate().map_err(|e| e.to_string())?;

        if let Some((network, pc_keys, frontier_fast_sync)) = self.unlocked_network_and_pc_keys()? {
            let target_net_epoch = self.network_config_epoch.load(Ordering::SeqCst).wrapping_add(1);
            let wiring = self.build_privacy_network_wiring(
                &candidate,
                network,
                pc_keys,
                frontier_fast_sync,
                target_net_epoch,
            )?;

            if persist_to_vault {
                let serialized = zeroize::Zeroizing::new(
                    serde_json::to_string(&candidate)
                        .map_err(|e| format!("failed serializing network privacy config: {e}"))?,
                );
                let mut vault_guard = self
                    .unlocked_vault
                    .lock()
                    .map_err(|_| "vault mutex poisoned".to_string())?;
                if let Some(ref mut vault) = *vault_guard {
                    vault
                        .set_network_privacy_config_json(Some(serialized))
                        .map_err(|e| format!("failed persisting network privacy config in .vault: {e}"))?;
                }
            }

            // Commit `target_net_epoch` atomically under `network_wiring_lock` so any in-flight
            // sync or download running against the superseded transport aborts immediately
            // (Red-Team MEDIUM-2).
            self.network_config_epoch
                .store(target_net_epoch, Ordering::SeqCst);

            // Commit validated config & swap live wiring cleanly (drop old poller BEFORE storing new).
            {
                let mut poller_guard = self
                    .decoy_poller
                    .lock()
                    .map_err(|_| "decoy poller mutex poisoned".to_string())?;
                *poller_guard = None;
                *poller_guard = wiring.decoy_poller;
            }
            self.bridge_service.set_broadcaster(wiring.broadcaster);
            self.active_broadcaster_ready
                .store(wiring.broadcaster_ready, Ordering::SeqCst);
            self.active_plane1_ready
                .store(wiring.plane1_ready, Ordering::SeqCst);
            self.active_plane2_onion_gateway_ready
                .store(wiring.plane2_onion_gateway_ready, Ordering::SeqCst);
            self.active_custom_onion_rpc_ready
                .store(wiring.custom_onion_rpc_active, Ordering::SeqCst);
            {
                let mut client_guard = self
                    .privacy_client
                    .lock()
                    .map_err(|_| "privacy client mutex poisoned".to_string())?;
                *client_guard = wiring.privacy_client.clone();
            }
            {
                let mut p2_guard = self
                    .active_plane2_ohttp
                    .lock()
                    .map_err(|_| "plane2 ohttp mutex poisoned".to_string())?;
                *p2_guard = wiring.plane2_ohttp;
            }
            {
                let mut transport_guard = self
                    .active_transport
                    .lock()
                    .map_err(|_| "active transport mutex poisoned".to_string())?;
                *transport_guard = wiring.transport;
            }
            {
                let mut net_guard = self
                    .net_config
                    .lock()
                    .map_err(|_| "network config mutex poisoned".to_string())?;
                *net_guard = candidate.clone();
            }
            if let Some(bg_client) = wiring.privacy_client {
                let epoch = self.vault_session_epoch.load(Ordering::SeqCst);
                self.spawn_background_sync_scheduler_locked(
                    &candidate,
                    bg_client,
                    wiring.plane1_ready,
                    epoch,
                    target_net_epoch,
                );
            } else {
                self.stop_background_sync_locked();
            }
            if let Ok(mut err_guard) = self.network_wiring_error.lock() {
                *err_guard = None;
            }
        } else {
            // Vault is locked: persist validated config, keep client, broadcaster & decoy poller stopped.
            {
                let mut net_guard = self
                    .net_config
                    .lock()
                    .map_err(|_| "network config mutex poisoned".to_string())?;
                *net_guard = candidate.clone();
            }
            self.clear_privacy_network_wiring_locked();
        }

        Ok(candidate)
    }

    /// Returns structured Plan A Split-Plane health, Tor pre-warming readiness, padding, and
    /// broadcast jitter status for the desktop UI / IPC (`get_split_plane_health`).
    pub fn split_plane_health(&self) -> SplitPlaneHealthDto {
        let cfg = self
            .net_config
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let use_mullvad_arti = self.is_mullvad_enabled_in_vault()
            || matches!(
                cfg.mode,
                TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane
            );
        let mullvad_connected = self.mullvad_slot.is_connected();
        let tor_enabled_by_mode = Self::is_tor_enabled_in_config(&cfg);
        let is_unlocked = self.is_unlocked();
        // Red-Team HIGH-1: never leak stale `Ready` / `Bootstrapping` status from a cached
        // ArtiTorTransport after Tor is toggled OFF, while in pure OHTTP mode, or while the
        // Mullvad kill-switch is armed with the tunnel disconnected.
        let plane2_tor_status = if use_mullvad_arti {
            if mullvad_connected {
                self.cached_mullvad_arti_transport
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(|a| a.readiness_status()))
                    .unwrap_or(TorReadinessStatus::Idle)
            } else {
                TorReadinessStatus::Idle
            }
        } else if cfg.mode == TransportMode::HybridOhttpDefault
            || (is_unlocked && !tor_enabled_by_mode)
        {
            TorReadinessStatus::Idle
        } else {
            self.cached_arti_transport
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|a| a.readiness_status()))
                .unwrap_or(TorReadinessStatus::Idle)
        };
        let plane1_ohttp_ready = match cfg.mode {
            TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane => {
                mullvad_connected
            }
            _ => {
                self.active_plane1_ready.load(Ordering::SeqCst)
                    && (!use_mullvad_arti || mullvad_connected)
            }
        };
        let onion_gateway_configured =
            cfg.onion_gateway_url.is_some() && cfg.onion_gateway_key_config_url.is_some();
        let custom_onion_rpc_active = self.active_custom_onion_rpc_ready.load(Ordering::SeqCst);
        let active_relayer_is_onion = self
            .configured_relayers
            .lock()
            .ok()
            .and_then(|relayers| {
                let idx = self
                    .active_relayer_index
                    .lock()
                    .ok()
                    .map(|g| *g)
                    .unwrap_or(0);
                relayers
                    .get(idx)
                    .or_else(|| relayers.first())
                    .map(|r| validate_strict_onion_url(&r.base_url).is_ok())
            })
            .unwrap_or(false);
        let plane2_relayer_ready = match cfg.mode {
            TransportMode::PlanASplitPlane => {
                self.active_plane2_onion_gateway_ready.load(Ordering::SeqCst)
                    || (custom_onion_rpc_active && active_relayer_is_onion)
            }
            TransportMode::EmbeddedArtiTor => self.is_broadcaster_configured(),
            TransportMode::HybridOhttpDefault => plane1_ohttp_ready,
            TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane => {
                mullvad_connected && self.is_broadcaster_configured()
            }
        };
        let decoy_poller_active = self.is_decoy_poller_active();
        let mut error_detail = self
            .network_wiring_error
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if error_detail.is_none()
            && cfg.mode == TransportMode::PlanASplitPlane
            && custom_onion_rpc_active
            && !plane2_relayer_ready
        {
            error_detail = Some(
                "custom .onion RPC is active without an .onion Gateway or .onion relayer; clearnet Privacy Cash relayer calls will fail closed"
                    .to_string(),
            );
        }
        if error_detail.is_none() && use_mullvad_arti && !mullvad_connected {
            error_detail = Some(
                "Mullvad VPN kill-switch armed: connect Mullvad WireGuard tunnel to route traffic (clearnet fallback blocked)"
                    .to_string(),
            );
        }

        let tor_ready = matches!(plane2_tor_status, TorReadinessStatus::Ready);
        let overall_shield_ok = error_detail.is_none()
            && match cfg.mode {
                TransportMode::PlanASplitPlane => {
                    plane1_ohttp_ready
                        && (self.active_plane2_onion_gateway_ready.load(Ordering::SeqCst)
                            || custom_onion_rpc_active)
                        && plane2_relayer_ready
                        && tor_ready
                }
                TransportMode::EmbeddedArtiTor => {
                    self.is_broadcaster_configured()
                        && tor_ready
                        && (!use_mullvad_arti || mullvad_connected)
                }
                TransportMode::HybridOhttpDefault => plane1_ohttp_ready,
                TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane => {
                    mullvad_connected && self.is_broadcaster_configured() && tor_ready
                }
            };

        SplitPlaneHealthDto {
            mode: cfg.mode,
            plane1_ohttp_ready,
            plane2_tor_status,
            onion_gateway_configured,
            custom_onion_rpc_active,
            plane2_relayer_ready,
            padding_bucket_bytes: cfg.padding_bucket_bytes,
            broadcast_jitter: cfg.broadcast_jitter,
            decoy_poller_active,
            overall_shield_ok,
            error_detail,
        }
    }

    /// Proactively initializes (if needed) and starts non-blocking background Arti Tor
    /// pre-warming (`ArtiTorTransport::start_background_bootstrap`), returning fresh telemetry.
    ///
    /// Serialized under `network_wiring_lock` (Red-Team HIGH-3) so concurrent Mullvad kill-switch
    /// or mode transitions can never race a standalone Tor Guard dial.
    pub fn trigger_tor_prewarm(&self) -> Result<SplitPlaneHealthDto, String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        self.trigger_tor_prewarm_inner_locked()
    }

    fn trigger_tor_prewarm_inner_locked(&self) -> Result<SplitPlaneHealthDto, String> {
        let rt = self.resolve_runtime_handle().ok_or_else(|| {
            "fail-closed: Tokio async runtime unavailable for Arti Tor pre-warming".to_string()
        })?;
        let mode = self
            .net_config
            .lock()
            .map(|g| g.mode)
            .unwrap_or(TransportMode::PlanASplitPlane);
        if mode == TransportMode::HybridOhttpDefault {
            return Err(
                "Tor is disabled in OHTTP-only mode — enable Arti Tor on the Protection tab first"
                    .to_string(),
            );
        }
        let use_mullvad_arti = self.is_mullvad_enabled_in_vault()
            || matches!(
                mode,
                TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane
            );
        let arti = if use_mullvad_arti {
            if !self.mullvad_slot.is_connected() {
                return Err(
                    "Mullvad VPN kill-switch is armed: connect Mullvad VPN before pre-warming Tor"
                        .to_string(),
                );
            }
            self.get_or_init_mullvad_arti_transport(&rt)?
        } else {
            self.get_or_init_arti_transport(&rt)?
        };
        arti.start_background_bootstrap();
        Ok(self.split_plane_health())
    }

    /// 1-click Tor toggle:
    /// - `enabled == true`: atomically switches `NetworkPrivacyConfig.mode` to
    ///   `ZeroVpsMullvadTor` if Mullvad is currently connected, else `EmbeddedArtiTor`; preserves
    ///   all user URLs/padding/jitter/decoy settings, persists into encrypted `.vault`, reconciles
    ///   privacy wiring, and immediately starts background Arti Tor pre-warming.
    /// - `enabled == false`: switches back to `PlanASplitPlane` (preserving any configured OHTTP
    ///   relay, or staying strictly fail-closed with zero clearnet traffic when OHTTP is not set).
    pub fn enable_tor_one_click(&self, enabled: bool) -> Result<SplitPlaneHealthDto, String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        if !self.is_unlocked() {
            return Err("vault is locked".to_string());
        }
        let mut candidate = self
            .net_config
            .lock()
            .map_err(|_| "network config mutex poisoned".to_string())?
            .clone();
        candidate.mode = if enabled {
            if self.mullvad_slot.is_connected() {
                TransportMode::ZeroVpsMullvadTor
            } else {
                TransportMode::EmbeddedArtiTor
            }
        } else {
            TransportMode::PlanASplitPlane
        };
        self.apply_network_privacy_config_locked(candidate, true)?;
        if enabled {
            let use_mullvad_layer =
                self.is_mullvad_enabled_in_vault() || self.mullvad_slot.is_connected();
            if !use_mullvad_layer || self.mullvad_slot.is_connected() {
                return self.trigger_tor_prewarm_inner_locked();
            }
        }
        Ok(self.split_plane_health())
    }

    /// Rotates all compartment Tor `IsolationToken`s on active standalone `ArtiTorTransport` and
    /// `Mullvad -> Arti` transports (plus any Plane 2 per-compartment OHTTP key stores) in 1 click
    /// without locking or losing vault state.
    pub fn rotate_tor_circuits(&self) -> Result<SplitPlaneHealthDto, String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        if !self.is_unlocked() {
            return Err("vault is locked".to_string());
        }
        let cfg = self
            .net_config
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        if !Self::is_tor_enabled_in_config(&cfg) {
            return Err(
                "Tor is currently off — enable Tor first before requesting a new circuit"
                    .to_string(),
            );
        }
        let use_mullvad_arti = self.is_mullvad_enabled_in_vault()
            || matches!(
                cfg.mode,
                TransportMode::ZeroVpsMullvadTor | TransportMode::ZeroVpsSplitPlane
            );
        if use_mullvad_arti && !self.mullvad_slot.is_connected() {
            return Err(
                "Mullvad VPN kill-switch is armed — reconnect Mullvad VPN before rotating Tor circuits"
                    .to_string(),
            );
        }
        let mut rotated_any = false;
        if use_mullvad_arti {
            if let Ok(guard) = self.cached_mullvad_arti_transport.lock() {
                if let Some(ref arti) = *guard {
                    arti.rotate_all_compartments().map_err(|e| e.to_string())?;
                    rotated_any = true;
                }
            }
        } else if let Ok(guard) = self.cached_arti_transport.lock() {
            if let Some(ref arti) = *guard {
                arti.rotate_all_compartments().map_err(|e| e.to_string())?;
                rotated_any = true;
            }
        }
        if let Ok(guard) = self.active_plane2_ohttp.lock() {
            if let Some(ref ohttp) = *guard {
                ohttp.clear_compartment_keys();
            }
        }
        if !rotated_any {
            return Err(
                "Tor is not active yet — enable Tor first before requesting a new circuit"
                    .to_string(),
            );
        }
        Ok(self.split_plane_health())
    }

    /// Atomically validates `candidate`, constructs the active fail-closed `HybridPrivacyTransport`,
    /// wires `PrivacyCashClient` and `PrivacyRpcBridgeBroadcaster`, and starts/restarts
    /// `DecoyPollerHandle` cleanly when `decoy_polling.enabled == true`.
    ///
    /// Serialized under `network_wiring_lock` with `lock_vault_state` and `set_transport_mode` so
    /// a concurrent vault lock can NEVER be raced by a late config apply.
    pub fn apply_network_privacy_config(
        &self,
        candidate: NetworkPrivacyConfig,
    ) -> Result<NetworkPrivacyConfig, String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        self.apply_network_privacy_config_locked(candidate, true)
    }

    /// Atomically updates only `TransportMode` under `network_wiring_lock` (eliminating lost
    /// updates against concurrent `update_network_privacy_config` calls).
    pub fn set_transport_mode(&self, mode: TransportMode) -> Result<NetworkPrivacyConfig, String> {
        let _wiring_guard = self
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let mut candidate = self
            .net_config
            .lock()
            .map_err(|_| "network config mutex poisoned".to_string())?
            .clone();
        candidate.mode = mode;
        self.apply_network_privacy_config_locked(candidate, true)
    }

    pub(crate) fn reconcile_privacy_network_locked(&self) {
        let cfg = match self.net_config.lock() {
            Ok(g) => g.clone(),
            Err(_) => {
                self.clear_privacy_network_wiring_locked();
                return;
            }
        };
        if let Err(err) = self.apply_network_privacy_config_locked(cfg, false) {
            self.clear_privacy_network_wiring_locked();
            if let Ok(mut err_guard) = self.network_wiring_error.lock() {
                *err_guard = Some(err);
            }
        }
    }

    /// Reconciles live privacy client, broadcaster, and decoy poller immediately after vault unlock.
    ///
    /// Always fails closed: if transport construction fails, clears client & broadcaster to `None`,
    /// stops decoy polling, and records the error without opening any clearnet fallback.
    pub fn reconcile_privacy_network_on_unlock(&self) {
        let _wiring_guard = self.network_wiring_lock.lock();
        self.reconcile_privacy_network_locked();
    }

    /// Starts the local OS Named Pipe / Unix Domain Socket Chrome Companion Bridge server
    /// (zero open localhost TCP ports) and records any bind/anti-squatting failure for UI display.
    pub fn start_bridge_ipc_server(&self, endpoint: IpcEndpoint) -> Result<String, String> {
        match BridgeIpcServerHandle::spawn(endpoint.clone(), Arc::clone(&self.bridge_service)) {
            Ok(handle) => {
                let addr = handle.endpoint().address.clone();
                if let Ok(mut guard) = self.bridge_ipc_server.lock() {
                    *guard = Some(handle);
                }
                if let Ok(mut ep) = self.bridge_ipc_endpoint.lock() {
                    *ep = Some(addr.clone());
                }
                if let Ok(mut err_guard) = self.bridge_ipc_error.lock() {
                    *err_guard = None;
                }
                Ok(addr)
            }
            Err(e) => {
                let msg = format!("failed to bind secure Chrome Bridge IPC: {e}");
                self.record_bridge_ipc_error(msg.clone());
                Err(msg)
            }
        }
    }

    pub fn record_bridge_ipc_error(&self, err: String) {
        if let Ok(mut err_guard) = self.bridge_ipc_error.lock() {
            *err_guard = Some(err);
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked_vault
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    pub fn is_content_protected(&self) -> bool {
        self.content_protected.load(Ordering::SeqCst)
    }

    pub fn set_content_protected_flag(&self, enabled: bool) {
        self.content_protected.store(enabled, Ordering::SeqCst);
    }

    /// Test-only helper injecting a custom `CircuitArtifactManager` spec.
    #[cfg(test)]
    pub fn set_test_circuit_manager(&mut self, manager: CircuitArtifactManager) {
        self.circuit_manager = manager;
    }

    /// Test-only helper injecting a mock `LocalGroth16Prover` for fast deterministic E2E tests.
    #[cfg(test)]
    pub fn install_test_prover(&self, prover: Arc<dyn LocalGroth16Prover>) {
        if let Ok(mut guard) = self.test_prover_override.lock() {
            *guard = Some(prover);
        }
    }

    /// Test-only helper injecting a mock `PrivacyTransport` for fail-closed circuit download &
    /// single-compartment RPC isolation tests.
    #[cfg(test)]
    pub fn install_test_privacy_transport(&self, transport: Arc<dyn PrivacyTransport>) {
        if let Ok(mut guard) = self.test_transport_override.lock() {
            *guard = Some(transport);
        }
    }

    /// Test-only helper installing a live `PrivacyCashClient` backed by mock `PublicChainFeed` &
    /// `RelayerTransport`.
    #[cfg(test)]
    pub fn install_test_privacy_client(&self, client: Arc<PrivacyCashClient>) {
        if let Ok(mut guard) = self.privacy_client.lock() {
            *guard = Some(client);
            self.test_client_override_active
                .store(true, Ordering::SeqCst);
        }
    }
    /// Test-only helper reading the cached standalone `ArtiTorTransport` for circuit rotation assertions.
    #[cfg(test)]
    pub fn cached_arti_transport_for_tests(&self) -> Option<Arc<ArtiTorTransport>> {
        self.cached_arti_transport.lock().ok().and_then(|g| g.clone())
    }
}

impl Drop for DesktopAppState {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.background_sync_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}
