//! Typed Tauri v2 IPC commands with zero secret logging, fail-closed privacy transport,
//! live local shielded balance decryption, lazy SHA-256-verified Groth16 proving, hardware
//! Ledger Versioned v0 re-shielding, Clean Sweep & Burn, and 1-click Chrome Native Host install.

use crate::state::{
    BackgroundSyncState, BackgroundSyncStatusDto, DesktopAppState, SplitPlaneHealthDto,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::{State, WebviewWindow};
use uuid::Uuid;
use zk_native_host::manifest::{
    default_native_host_executable_path, inspect_chrome_native_host_install_status,
    install_chrome_native_host as install_native_host_impl,
    uninstall_chrome_native_host as uninstall_native_host_impl, ChromiumBrowserTarget,
    NativeHostInstallStatus,
};
use zk_net_privacy::{
    validate_privacy_url, CompartmentIsolationKey, NetworkPrivacyConfig, PrivacyHttpMethod,
    PrivacyHttpRequest, PrivacyTransport, TransportMode,
};
use zk_privacy_rails::{
    cache_rail_id, compute_gross_up, default_ghost_retirement_reason,
    default_stealth_retirement_reason, execute_wallet_clean_sweep_with_signer,
    preview_wallet_clean_sweep, privacy_cash_program_id, privacy_cash_supported_assets,
    resolve_asset_by_mint, resolve_asset_by_symbol, scan_local_unspent_utxos, AssetSyncReport,
    CleanSweepExecutionOptions, FeeBasis, GrossUpError, GrossUpQuote, MaxWithdrawalQuote,
    PrivacyCashKeyBundle, PublicChainFeed, RailError, RelayerEndpointConfig,
    ShieldedTransferRequest, SignatureConfirmationState, SolanaTxWireVersion, SupportedAsset,
    SyncStartPolicy, UnshieldRequest, WithdrawalFeeSchedule, CLIENT_MAX_ALLOWED_FEE_BPS,
    PRIVACY_CASH_ASSETS, PRIVACY_CASH_DEFAULT_RELAYER_URL, PRIVACY_CASH_MERKLE_HEIGHT,
    STEALTH_SOL_DUST_FLOOR_LAMPORTS,
};
use zk_prover_client::{
    CircuitArtifactInspection, CircuitArtifactSource, CircuitArtifactState, StagedArtifactFile,
    EXPECTED_WASM_APPROX_BYTES, EXPECTED_ZKEY_APPROX_BYTES, OFFICIAL_PRIVACY_CASH_WASM_URL,
    OFFICIAL_PRIVACY_CASH_ZKEY_URL,
};
use zk_wallet_core::clean_sweep_plan::{
    plan_clean_sweep, AccountAction, AccountSweepInput, CleanSweepPlan, SolDisposition,
    SweepContext, TrappedRentWarning,
};
use zk_wallet_core::clipboard::{ClipboardCopyReceipt, ClipboardStatus};
use zk_wallet_core::ghost::{
    ExportState, GhostCompartment, GhostExportRequest, GhostRiskBadge, GhostStatus,
    TERMINAL_SAME_ACCOUNT_WARNING,
};
use zk_wallet_core::keys::StealthReceiveSummary;
use zk_wallet_core::ledger::{
    HidLedgerTransport, LedgerAppConfig, LedgerColdAccount, LedgerDeviceInfo, LedgerSolanaClient,
    LedgerTransport,
};
use zk_wallet_core::policy::{
    apply_ghost_funding, apply_ledger_cold_inflow, check_ghost_sign, ColdAccountProvenance,
    InflowSource, OutflowDestination, PreWarmBudgetState, PreWarmPolicyConfig, TxWireVersion,
    LAMPORTS_PER_SOL,
};
use zk_wallet_core::public_cache::PublicCacheStats;
use zk_wallet_core::types::{NetworkKind, SolanaDerivationPath, SolanaPubkey};
use zk_wallet_core::vault::VaultMetadataSummary;

/// Chunk size (4 MiB) used when downloading large circuit artifacts (such as 16.46 MB
/// `transaction2.zkey`) over `HybridPrivacyTransport` so every single response stays safely
/// below both `MAX_OHTTP_RESPONSE_BYTES` (8 MiB) and `MAX_TOR_RESPONSE_BYTES` (8 MiB).
pub const ARTIFACT_DOWNLOAD_CHUNK_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatusDto {
    pub vault_exists: bool,
    pub unlocked: bool,
    pub os_protector_backend: String,
    pub content_protected: bool,
    pub clipboard_privacy_supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhostCompartmentDto {
    pub id: String,
    pub label: String,
    pub address: String,
    pub bound_origin: Option<String>,
    pub funding_cap_lamports: u64,
    pub total_funded_lamports: u64,
    pub status: GhostStatus,
    pub export_state: ExportState,
    pub risk_badge: GhostRiskBadge,
    pub prewarmed: bool,
    pub created_at_unix: i64,
}

impl From<&GhostCompartment> for GhostCompartmentDto {
    fn from(g: &GhostCompartment) -> Self {
        Self {
            id: g.id.to_string(),
            label: g.label.clone(),
            address: g.pubkey.to_base58(),
            bound_origin: g.bound_origin.clone(),
            funding_cap_lamports: g.funding_cap_lamports,
            total_funded_lamports: g.total_funded_lamports,
            status: g.status.clone(),
            export_state: g.export_state.clone(),
            risk_badge: g.risk_badge(),
            prewarmed: g.prewarmed,
            created_at_unix: g.created_at_unix,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerColdAccountDto {
    pub id: String,
    pub label: String,
    pub derivation_path: String,
    pub address: String,
    pub provenance: ColdAccountProvenance,
    pub total_private_inflow_lamports: u64,
    pub total_reshielded_lamports: u64,
    pub net_tracked_lamports: u64,
    pub created_at_unix: i64,
}

impl From<&LedgerColdAccount> for LedgerColdAccountDto {
    fn from(a: &LedgerColdAccount) -> Self {
        Self {
            id: a.id.to_string(),
            label: a.label.clone(),
            derivation_path: a.derivation_path.to_string(),
            address: a.pubkey.to_base58(),
            provenance: a.provenance,
            total_private_inflow_lamports: a.total_private_inflow_lamports,
            total_reshielded_lamports: a.total_reshielded_lamports,
            net_tracked_lamports: a.net_tracked_lamports(),
            created_at_unix: a.created_at_unix,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyRailInfoDto {
    pub rail_name: String,
    pub program_id: String,
    pub default_relayer_url: String,
    pub merkle_height: u8,
    pub stealth_sol_dust_floor_lamports: u64,
    pub prover_wasm_approx_bytes: u64,
    pub prover_zkey_approx_bytes: u64,
    pub supported_assets: Vec<SupportedAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpsecStatusDto {
    pub content_protected: bool,
    pub os_protector_backend: String,
    pub storage_architecture: String,
    pub clipboard: ClipboardStatus,
    pub network_privacy: NetworkPrivacyConfig,
    pub decoy_poller_active: bool,
    pub network_wiring_error: Option<String>,
    pub terminal_same_account_warning: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletOverviewDto {
    pub metadata: VaultMetadataSummary,
    pub unified_total_lamports: u64,
    pub shielded_vault_lamports: u64,
    /// Locally decrypted unspent shielded balances in base units across all 9 Privacy Cash assets.
    pub shielded_balances: BTreeMap<String, u64>,
    pub ledger_cold_lamports: u64,
    pub active_ghost_lamports: u64,
    pub ghost_compartments: Vec<GhostCompartmentDto>,
    pub ledger_cold_accounts: Vec<LedgerColdAccountDto>,
    pub stealth_receive_addresses: Vec<StealthReceiveSummary>,
    pub prewarm_config: PreWarmPolicyConfig,
    pub prewarm_budget: PreWarmBudgetState,
    pub ready_prewarmed_ghosts: u32,
    pub public_cache: PublicCacheStats,
    pub privacy_rail: PrivacyRailInfoDto,
    pub opsec: OpsecStatusDto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVaultResponseDto {
    /// Displayed ONCE in UI for user paper backup; NEVER written to logs or SQLite.
    pub recovery_mnemonic: String,
    pub overview: WalletOverviewDto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardrailDecisionDto {
    pub allowed: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitStatusDto {
    pub status: CircuitArtifactState,
    pub source: CircuitArtifactSource,
    pub circuits_dir: String,
    pub wasm_path: String,
    pub zkey_path: String,
    pub wasm_state: CircuitArtifactState,
    pub zkey_state: CircuitArtifactState,
    pub wasm_actual_bytes: Option<u64>,
    pub zkey_actual_bytes: Option<u64>,
    pub wasm_expected_bytes: u64,
    pub zkey_expected_bytes: u64,
    pub wasm_expected_sha256: String,
    pub zkey_expected_sha256: String,
    pub official_wasm_url: String,
    pub official_zkey_url: String,
    pub prover_loaded: bool,
    pub error_detail: Option<String>,
}

impl CircuitStatusDto {
    fn from_inspection(info: CircuitArtifactInspection, prover_loaded: bool) -> Self {
        Self {
            status: info.status,
            source: info.source,
            circuits_dir: info.circuits_dir.to_string_lossy().to_string(),
            wasm_path: info.wasm_path.to_string_lossy().to_string(),
            zkey_path: info.zkey_path.to_string_lossy().to_string(),
            wasm_state: info.wasm_state,
            zkey_state: info.zkey_state,
            wasm_actual_bytes: info.wasm_actual_bytes,
            zkey_actual_bytes: info.zkey_actual_bytes,
            wasm_expected_bytes: info.wasm_expected_bytes,
            zkey_expected_bytes: info.zkey_expected_bytes,
            wasm_expected_sha256: info.wasm_expected_sha256,
            zkey_expected_sha256: info.zkey_expected_sha256,
            official_wasm_url: OFFICIAL_PRIVACY_CASH_WASM_URL.to_string(),
            official_zkey_url: OFFICIAL_PRIVACY_CASH_ZKEY_URL.to_string(),
            prover_loaded,
            error_detail: info.error_detail,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetSyncReportDto {
    pub asset_symbol: String,
    pub rail_id: String,
    pub new_commitments: u64,
    pub new_nullifiers: u64,
    pub total_commitments: u64,
    pub total_nullifiers: u64,
    pub onchain_next_index: u64,
    pub frontier_base_index: u64,
    pub last_signature: Option<String>,
    pub local_root_hex: String,
    pub onchain_root_hex: String,
    pub root_verified: bool,
    pub max_deposit_amount: u64,
}

impl From<AssetSyncReport> for AssetSyncReportDto {
    fn from(r: AssetSyncReport) -> Self {
        Self {
            asset_symbol: r.asset_symbol,
            rail_id: r.rail_id,
            new_commitments: r.new_commitments,
            new_nullifiers: r.new_nullifiers,
            total_commitments: r.total_commitments,
            total_nullifiers: r.total_nullifiers,
            onchain_next_index: r.onchain_next_index,
            frontier_base_index: r.frontier_base_index,
            last_signature: r.last_signature,
            local_root_hex: hex::encode(r.local_root),
            onchain_root_hex: hex::encode(r.onchain_root),
            root_verified: r.root_verified,
            max_deposit_amount: r.max_deposit_amount,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncShieldedVaultResponseDto {
    pub reports: Vec<AssetSyncReportDto>,
    pub shielded_vault_lamports: u64,
    pub shielded_balances: BTreeMap<String, u64>,
    pub overview: WalletOverviewDto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompartmentKind {
    Ghost,
    Stealth,
    LedgerCold,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenAccountBalanceDto {
    pub address: String,
    pub mint: String,
    pub symbol: Option<String>,
    pub program_id: String,
    pub amount_units: u64,
    pub rent_lamports: u64,
    pub is_frozen: bool,
    pub is_native_wsol: bool,
    pub is_token_2022: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompartmentBalanceDto {
    pub kind: CompartmentKind,
    pub id: String,
    pub address: String,
    pub sol_lamports: u64,
    pub token_accounts: Vec<TokenAccountBalanceDto>,
    pub fetched_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldedReceiveAddressDto {
    pub utxo_pubkey_hex: String,
    pub viewing_pubkey_hex: String,
    pub utxo_pubkey_decimal: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayerListDto {
    pub relayers: Vec<RelayerEndpointConfig>,
    pub active_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddCustomRelayerRequest {
    pub name: String,
    pub base_url: String,
    pub fee_recipient: String,
    pub fee_basis: FeeBasis,
    pub lookup_table_address: Option<String>,
    pub max_allowed_fee_bps: Option<u16>,
    pub supports_micro_merge: bool,
    pub flash_sponsor_pubkey: Option<String>,
    pub make_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrivateSendDestination {
    ExternalAddress {
        address: String,
    },
    ShieldedRecipient {
        recipient_utxo_pubkey_hex: String,
        recipient_viewing_pubkey_hex: String,
    },
    GhostCompartment {
        ghost_id: String,
    },
    LedgerColdAccount {
        account_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateSendRequest {
    pub asset_symbol: String,
    pub amount_units: u64,
    pub destination: PrivateSendDestination,
    pub relayer_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateSendReceiptDto {
    pub signature: String,
    pub slot: Option<u64>,
    pub asset_symbol: String,
    pub net_amount_units: u64,
    pub quote: Option<GrossUpQuote>,
    pub updated_ghost: Option<GhostCompartmentDto>,
    pub updated_ledger_account: Option<LedgerColdAccountDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanSweepCommandOptions {
    pub submit_self_funded_via_relayer: bool,
    pub retirement_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepPreviewDto {
    pub address: String,
    pub sol_lamports: u64,
    pub token_account_count: usize,
    pub plan: CleanSweepPlan,
    pub warnings: Vec<TrappedRentWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldedSplDepositDto {
    pub asset_symbol: String,
    pub amount_units: u64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StealthAutoShieldReportDto {
    pub stealth_index: u64,
    pub stealth_address: String,
    pub plan: CleanSweepPlan,
    pub warnings: Vec<TrappedRentWarning>,
    pub executed_tx_signatures: Vec<String>,
    pub tx_wire_versions: Vec<(SolanaTxWireVersion, usize)>,
    pub shielded_spl_deposits: Vec<ShieldedSplDepositDto>,
    pub shielded_sol_deposit_lamports: u64,
    pub post_sweep_sol_lamports: u64,
    pub retired_permanently: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanSweepExecutionReportDto {
    pub ghost_id: String,
    pub ghost_address: String,
    pub plan: CleanSweepPlan,
    pub warnings: Vec<TrappedRentWarning>,
    pub executed_tx_signatures: Vec<String>,
    pub tx_wire_versions: Vec<(SolanaTxWireVersion, usize)>,
    pub shielded_spl_deposits: Vec<ShieldedSplDepositDto>,
    pub shielded_sol_deposit_lamports: u64,
    pub post_sweep_sol_lamports: u64,
    pub retired_permanently: bool,
    pub bridge_sessions_revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerReshieldReceiptDto {
    pub account_id: String,
    pub address: String,
    pub asset_symbol: String,
    pub amount_units: u64,
    pub signature: String,
    pub wire_version: SolanaTxWireVersion,
    pub wire_bytes_len: usize,
    pub submitted_via_relayer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerAddressVerificationDto {
    pub account_id: String,
    pub derivation_path: String,
    pub address: String,
    pub confirmed_on_device: bool,
    pub matched_stored_pubkey: bool,
}

/// Computes locally decrypted unspent shielded balances in volatile RAM across all 9 supported
/// Privacy Cash assets from `PublicSyncCache` + `PrivacyCashKeyBundle` (ZERO RPC calls, ZERO
/// secrets written to SQLite).
pub(crate) fn compute_local_shielded_balances(
    state: &DesktopAppState,
    network: NetworkKind,
    pc_keys: &PrivacyCashKeyBundle,
) -> Result<(u64, BTreeMap<String, u64>), String> {
    let cache = state
        .public_cache
        .lock()
        .map_err(|_| "public cache mutex poisoned".to_string())?;
    let mut balances = BTreeMap::new();
    for asset in PRIVACY_CASH_ASSETS {
        let notes = scan_local_unspent_utxos(&cache, pc_keys, network, asset)
            .map_err(|e| e.to_string())?;
        let total = notes.iter().try_fold(0u64, |acc, n| {
            acc.checked_add(n.amount)
                .ok_or_else(|| format!("shielded balance overflow for {}", asset.symbol))
        })?;
        balances.insert(asset.symbol.to_string(), total);
    }
    let sol_lamports = *balances.get("SOL").unwrap_or(&0);
    Ok((sol_lamports, balances))
}

pub(crate) fn build_overview(state: &DesktopAppState) -> Result<WalletOverviewDto, String> {
    let (
        metadata,
        network,
        pc_keys,
        ghost_compartments,
        ledger_cold_accounts,
        stealth_receive_addresses,
        prewarm_config,
        prewarm_budget,
        ready_prewarmed_ghosts,
        ledger_cold_lamports,
        active_ghost_lamports,
    ) = {
        let vault_guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = vault_guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;

        let metadata = vault.metadata_summary();
        let network = vault.network();
        let pc_keys = PrivacyCashKeyBundle::derive_from_vault_keys(vault.shielded_keys())
            .map_err(|e| e.to_string())?;
        let ghost_compartments: Vec<GhostCompartmentDto> = vault
            .list_ghost_compartments()
            .iter()
            .map(GhostCompartmentDto::from)
            .collect();
        let ledger_cold_accounts: Vec<LedgerColdAccountDto> = vault
            .list_ledger_cold_accounts()
            .iter()
            .map(LedgerColdAccountDto::from)
            .collect();
        let stealth_receive_addresses = vault.list_stealth_receive_addresses();
        let prewarm_config = vault.prewarm_config();
        let prewarm_budget = vault.prewarm_budget();
        let ready_prewarmed_ghosts = vault.count_ready_prewarmed_ghosts();

        let ledger_cold_lamports: u64 = vault
            .list_ledger_cold_accounts()
            .iter()
            .fold(0u64, |acc, a| acc.saturating_add(a.net_tracked_lamports()));
        let active_ghost_lamports: u64 = vault
            .list_ghost_compartments()
            .iter()
            .filter(|g| matches!(g.status, GhostStatus::Active))
            .fold(0u64, |acc, g| acc.saturating_add(g.total_funded_lamports));

        (
            metadata,
            network,
            pc_keys,
            ghost_compartments,
            ledger_cold_accounts,
            stealth_receive_addresses,
            prewarm_config,
            prewarm_budget,
            ready_prewarmed_ghosts,
            ledger_cold_lamports,
            active_ghost_lamports,
        )
    };

    // Real locally decrypted shielded balances strictly in volatile RAM (zero SQLite secret leakage).
    let (shielded_vault_lamports, shielded_balances) =
        compute_local_shielded_balances(state, network, &pc_keys)?;
    let unified_total_lamports = shielded_vault_lamports
        .saturating_add(ledger_cold_lamports)
        .saturating_add(active_ghost_lamports);

    let public_cache = state
        .public_cache
        .lock()
        .map_err(|_| "public cache mutex poisoned".to_string())?
        .stats()
        .map_err(|e| e.to_string())?;

    let network_privacy = state
        .net_config
        .lock()
        .map_err(|_| "network config mutex poisoned".to_string())?
        .clone();

    let privacy_rail = PrivacyRailInfoDto {
        rail_name: "Privacy Cash (Native Rust Client)".to_string(),
        program_id: privacy_cash_program_id(network).to_string(),
        default_relayer_url: PRIVACY_CASH_DEFAULT_RELAYER_URL.to_string(),
        merkle_height: PRIVACY_CASH_MERKLE_HEIGHT,
        stealth_sol_dust_floor_lamports: STEALTH_SOL_DUST_FLOOR_LAMPORTS,
        prover_wasm_approx_bytes: EXPECTED_WASM_APPROX_BYTES,
        prover_zkey_approx_bytes: EXPECTED_ZKEY_APPROX_BYTES,
        supported_assets: privacy_cash_supported_assets(),
    };

    let network_wiring_error = state
        .network_wiring_error
        .lock()
        .ok()
        .and_then(|g| g.clone());

    let opsec = OpsecStatusDto {
        content_protected: state.is_content_protected(),
        os_protector_backend: state.vault_storage.os_protector_backend().to_string(),
        storage_architecture:
            "Split Zero-OpenSSL (XChaCha20-Poly1305 + Argon2id + DPAPI Vault | Plain SQLite Public Cache)"
                .to_string(),
        clipboard: state.clipboard.status(),
        network_privacy,
        decoy_poller_active: state.is_decoy_poller_active(),
        network_wiring_error,
        terminal_same_account_warning: TERMINAL_SAME_ACCOUNT_WARNING.to_string(),
    };

    Ok(WalletOverviewDto {
        metadata,
        unified_total_lamports,
        shielded_vault_lamports,
        shielded_balances,
        ledger_cold_lamports,
        active_ghost_lamports,
        ghost_compartments,
        ledger_cold_accounts,
        stealth_receive_addresses,
        prewarm_config,
        prewarm_budget,
        ready_prewarmed_ghosts,
        public_cache,
        privacy_rail,
        opsec,
    })
}

const FORBIDDEN_RELAYER_BASE_PATH_FRAGMENTS: &[&str] = &[
    "/utxos/indices",
    "/merkle/proofv2",
    "/utxos/check",
];

pub(crate) fn validate_optional_relayer_url(
    state: &DesktopAppState,
    relayer_url: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(raw) = relayer_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mode = state
        .net_config
        .lock()
        .map_err(|_| "network config mutex poisoned".to_string())?
        .mode;
    let allow_onion = matches!(
        mode,
        TransportMode::EmbeddedArtiTor
            | TransportMode::PlanASplitPlane
            | TransportMode::ZeroVpsMullvadTor
            | TransportMode::ZeroVpsSplitPlane
    );
    let parsed = validate_privacy_url(raw, false, allow_onion)
        .map_err(|e| format!("invalid relayer URL: {e}"))?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("invalid relayer URL: query strings and URL fragments are forbidden".to_string());
    }
    let lower_path = parsed.path().to_ascii_lowercase();
    for forbidden in FORBIDDEN_RELAYER_BASE_PATH_FRAGMENTS {
        if lower_path.contains(forbidden) {
            return Err(format!(
                "invalid relayer URL: leaky SDK endpoint path '{forbidden}' is forbidden"
            ));
        }
    }
    Ok(Some(raw.trim_end_matches('/').to_string()))
}

fn validate_content_range_header(
    content_range: &str,
    expected_start: u64,
    expected_end_inclusive: u64,
    expected_total: u64,
) -> Result<(), String> {
    let trimmed = content_range.trim();
    let rest = trimmed
        .strip_prefix("bytes ")
        .or_else(|| trimmed.strip_prefix("BYTES "))
        .ok_or_else(|| format!("malformed Content-Range header '{trimmed}'"))?;
    let (range_part, total_part) = rest
        .split_once('/')
        .ok_or_else(|| format!("malformed Content-Range header '{trimmed}'"))?;
    let (start_s, end_s) = range_part
        .split_once('-')
        .ok_or_else(|| format!("malformed Content-Range byte range '{trimmed}'"))?;
    let actual_start = start_s
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid Content-Range start in '{trimmed}'"))?;
    let actual_end = end_s
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid Content-Range end in '{trimmed}'"))?;
    let actual_total = total_part
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid Content-Range total in '{trimmed}'"))?;

    if actual_start != expected_start
        || actual_end != expected_end_inclusive
        || actual_total != expected_total
    {
        return Err(format!(
            "circuit download Content-Range mismatch: got bytes {actual_start}-{actual_end}/{actual_total}, expected bytes {expected_start}-{expected_end_inclusive}/{expected_total}"
        ));
    }
    Ok(())
}

fn plan_requires_groth16_prover(plan: &CleanSweepPlan) -> bool {
    let has_sol_deposit = matches!(
        plan.sol_disposition,
        SolDisposition::SweepExactZeroToPrivacyCash { .. }
    );
    let has_spl_deposit = plan
        .account_actions
        .iter()
        .any(|a| matches!(a, AccountAction::ShieldSupportedSplThenClose { .. }));
    has_sol_deposit || has_spl_deposit
}

const CIRCUIT_CHUNK_MAX_RETRIES: usize = 3;

async fn sleep_circuit_retry(
    delay: std::time::Duration,
    cancel_check: &(dyn Fn() -> bool + Send + Sync),
) -> Result<(), String> {
    if cancel_check() {
        return Err("circuit download aborted: vault was locked".to_string());
    }
    let deadline = std::time::Instant::now() + delay;
    loop {
        if cancel_check() {
            return Err("circuit download aborted: vault was locked".to_string());
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(std::time::Duration::from_millis(25));
        tokio::time::sleep(step).await;
    }
    if cancel_check() {
        return Err("circuit download aborted: vault was locked".to_string());
    }
    Ok(())
}

async fn download_single_artifact_via_transport(
    transport: &dyn PrivacyTransport,
    url: &str,
    mut stage: StagedArtifactFile,
    cancel_check: &(dyn Fn() -> bool + Send + Sync),
) -> Result<StagedArtifactFile, String> {
    let expected = stage.expected_bytes();
    let use_range = expected > ARTIFACT_DOWNLOAD_CHUNK_BYTES as u64;
    let max_requests = expected
        .div_ceil(ARTIFACT_DOWNLOAD_CHUNK_BYTES as u64)
        .saturating_mul((CIRCUIT_CHUNK_MAX_RETRIES as u64).saturating_add(1))
        .saturating_mul(2)
        .saturating_add(4);
    let mut requests_made = 0u64;

    while stage.written_bytes() < expected {
        if cancel_check() {
            return Err("circuit download aborted: vault was locked".to_string());
        }
        let start = stage.written_bytes();
        let remaining = expected - start;
        let chunk_len = remaining.min(ARTIFACT_DOWNLOAD_CHUNK_BYTES as u64);
        let end_inclusive = start + chunk_len - 1;

        let mut extra_headers = BTreeMap::new();
        extra_headers.insert("accept".to_string(), "application/octet-stream".to_string());
        if use_range {
            extra_headers.insert(
                "range".to_string(),
                format!("bytes={start}-{end_inclusive}"),
            );
        }

        let mut retry_attempt = 0usize;
        let resp = loop {
            if cancel_check() {
                return Err("circuit download aborted: vault was locked".to_string());
            }
            // Count every actual transport request (including inner transient retries) against the
            // strict slow-drip DoS cap (Red-Team LOW-3).
            requests_made = requests_made.saturating_add(1);
            if requests_made > max_requests {
                return Err(format!(
                    "circuit download exceeded maximum chunk request cap ({max_requests}); aborting potential slow-drip DoS"
                ));
            }
            let req = PrivacyHttpRequest {
                method: PrivacyHttpMethod::Get,
                url: url.to_string(),
                content_type: None,
                body: Vec::new(),
                extra_headers: extra_headers.clone(),
            };
            match transport
                .send_request(CompartmentIsolationKey::PublicSyncStream, req)
                .await
            {
                Ok(r) if matches!(r.status, 408 | 429 | 502 | 503 | 504)
                    && retry_attempt < CIRCUIT_CHUNK_MAX_RETRIES =>
                {
                    let base_ms = 500u64.saturating_mul(1u64 << retry_attempt).min(5_000);
                    let ra_ms = r
                        .retry_after_secs
                        .map(|s| s.min(15).saturating_mul(1_000))
                        .unwrap_or(0);
                    retry_attempt += 1;
                    sleep_circuit_retry(
                        std::time::Duration::from_millis(base_ms.max(ra_ms)),
                        cancel_check,
                    )
                    .await?;
                }
                Ok(r) => break r,
                Err(e)
                    if matches!(
                        e,
                        zk_net_privacy::NetPrivacyError::TorFailed(_)
                            | zk_net_privacy::NetPrivacyError::RequestFailed(_)
                    ) && retry_attempt < CIRCUIT_CHUNK_MAX_RETRIES =>
                {
                    let base_ms = 500u64.saturating_mul(1u64 << retry_attempt).min(5_000);
                    retry_attempt += 1;
                    sleep_circuit_retry(std::time::Duration::from_millis(base_ms), cancel_check)
                        .await?;
                }
                Err(e) => {
                    return Err(format!("privacy circuit artifact download failed: {e}"));
                }
            }
        };

        match resp.status {
            206 => {
                if !use_range {
                    return Err(
                        "circuit download received unsolicited HTTP 206 Partial Content without Range request"
                            .to_string(),
                    );
                }
                if resp.body.is_empty() {
                    return Err(
                        "circuit download returned empty 206 Partial Content chunk".to_string()
                    );
                }
                if (resp.body.len() as u64) > chunk_len {
                    return Err(format!(
                        "circuit download chunk ({} bytes) exceeded requested byte range ({chunk_len} bytes)",
                        resp.body.len()
                    ));
                }
                let actual_end_inclusive = start + (resp.body.len() as u64) - 1;
                if let Some(ref cr) = resp.content_range {
                    validate_content_range_header(cr, start, actual_end_inclusive, expected)?;
                }
                let body = resp.body;
                stage = tokio::task::spawn_blocking(move || -> Result<StagedArtifactFile, String> {
                    stage
                        .write_chunk(&body)
                        .map_err(|e| format!("circuit download size cap failed: {e}"))?;
                    Ok(stage)
                })
                .await
                .map_err(|e| format!("circuit download disk writer failed: {e}"))??;
            }
            200 => {
                if start != 0 || (resp.body.len() as u64) != expected {
                    return Err(format!(
                        "circuit download HTTP 200 body size ({} bytes) does not match exact expected {expected} bytes",
                        resp.body.len()
                    ));
                }
                let body = resp.body;
                stage = tokio::task::spawn_blocking(move || -> Result<StagedArtifactFile, String> {
                    stage
                        .write_chunk(&body)
                        .map_err(|e| format!("circuit download size cap failed: {e}"))?;
                    Ok(stage)
                })
                .await
                .map_err(|e| format!("circuit download disk writer failed: {e}"))??;
                break;
            }
            300..=399 => {
                return Err(format!(
                    "circuit download endpoint returned HTTP {} redirect (automatic redirects are blocked for SSRF safety; use the direct raw file URL)",
                    resp.status
                ));
            }
            other => {
                return Err(format!(
                    "circuit download endpoint returned HTTP {other} (expected 200 or 206)"
                ));
            }
        }
    }

    Ok(stage)
}

// ============================================================================
// Internal testable command implementations (`*_inner`)
// ============================================================================

pub(crate) fn get_circuit_status_inner(state: &DesktopAppState) -> CircuitStatusDto {
    CircuitStatusDto::from_inspection(state.inspect_circuit_artifacts(), state.is_prover_loaded())
}

pub(crate) async fn install_circuit_artifacts_from_files_inner(
    state: &DesktopAppState,
    wasm_src: String,
    zkey_src: String,
) -> Result<CircuitStatusDto, String> {
    let _prover_guard = state.prover_load_lock.lock().await;
    let wasm_path = PathBuf::from(wasm_src.trim());
    let zkey_path = PathBuf::from(zkey_src.trim());
    let mgr = state.circuit_manager.clone();
    let inspection = tokio::task::spawn_blocking(move || {
        mgr.install_from_local_files(&wasm_path, &zkey_path)
    })
    .await
    .map_err(|e| format!("circuit artifact installer task failed: {e}"))?
    .map_err(|e| e.to_string())?;
    state.clear_cached_prover();
    Ok(CircuitStatusDto::from_inspection(
        inspection,
        state.is_prover_loaded(),
    ))
}

pub(crate) async fn download_circuit_artifacts_inner(
    state: &DesktopAppState,
    wasm_url: String,
    zkey_url: String,
) -> Result<CircuitStatusDto, String> {
    let _prover_guard = state.prover_load_lock.lock().await;
    // Capture BOTH vault-session & network-config epochs BEFORE acquiring the active transport
    // so a concurrent vault lock or transport swap can never slip into the TOCTOU gap
    // (Red-Team LOW-1 / MEDIUM-2).
    let initial_epoch = state.vault_session_epoch.load(Ordering::SeqCst);
    let initial_net_epoch = state.network_config_epoch.load(Ordering::SeqCst);
    let session_epoch_arc = Arc::clone(&state.vault_session_epoch);
    let net_epoch_arc = Arc::clone(&state.network_config_epoch);
    let cancel_check = move || {
        session_epoch_arc.load(Ordering::SeqCst) != initial_epoch
            || net_epoch_arc.load(Ordering::SeqCst) != initial_net_epoch
    };

    // 1. Fail closed immediately if no privacy transport is active (ZERO clearnet fallback!).
    let transport = state.require_active_privacy_transport()?;
    if cancel_check() {
        return Err("circuit download aborted: vault locked or network config changed".to_string());
    }
    let allow_onion = matches!(
        transport.mode(),
        TransportMode::EmbeddedArtiTor | TransportMode::ZeroVpsMullvadTor
    );

    let wasm_clean = validate_privacy_url(wasm_url.trim(), false, allow_onion)
        .map_err(|e| format!("invalid wasm_url: {e}"))?
        .to_string();
    let zkey_clean = validate_privacy_url(zkey_url.trim(), false, allow_onion)
        .map_err(|e| format!("invalid zkey_url: {e}"))?
        .to_string();

    // 2. Stage both downloads into unique RAII temp files (auto-deleted on any error/mismatch).
    let (wasm_stage, zkey_stage) = state
        .circuit_manager
        .begin_staged_pair()
        .map_err(|e| e.to_string())?;

    let wasm_stage = download_single_artifact_via_transport(
        transport.as_ref(),
        &wasm_clean,
        wasm_stage,
        &cancel_check,
    )
    .await?;
    let zkey_stage = download_single_artifact_via_transport(
        transport.as_ref(),
        &zkey_clean,
        zkey_stage,
        &cancel_check,
    )
    .await?;

    if cancel_check() {
        return Err("circuit download aborted: vault locked or network config changed".to_string());
    }

    // 3. Verify exact byte sizes & streaming SHA-256 of BOTH files BEFORE atomic rename of EITHER.
    let mgr = state.circuit_manager.clone();
    let inspection = tokio::task::spawn_blocking(move || mgr.commit_staged_pair(wasm_stage, zkey_stage))
        .await
        .map_err(|e| format!("circuit commit task failed: {e}"))?
        .map_err(|e| e.to_string())?;

    state.clear_cached_prover();
    Ok(CircuitStatusDto::from_inspection(
        inspection,
        state.is_prover_loaded(),
    ))
}

pub(crate) async fn download_official_circuit_artifacts_inner(
    state: &DesktopAppState,
) -> Result<CircuitStatusDto, String> {
    download_circuit_artifacts_inner(
        state,
        OFFICIAL_PRIVACY_CASH_WASM_URL.to_string(),
        OFFICIAL_PRIVACY_CASH_ZKEY_URL.to_string(),
    )
    .await
}

pub(crate) fn get_sync_status_inner(state: &DesktopAppState) -> BackgroundSyncStatusDto {
    state.get_sync_status()
}

pub(crate) async fn sync_shielded_vault_inner(
    state: &DesktopAppState,
    assets: Option<Vec<String>>,
) -> Result<SyncShieldedVaultResponseDto, String> {
    let _sync_guard = state.sync_lock.lock().await;
    let expected_epoch = state.current_vault_session_epoch()?;
    let expected_net_epoch = state.network_config_epoch.load(Ordering::SeqCst);
    let client = state.require_privacy_client()?;
    let target_assets: Vec<String> = match assets {
        Some(list) if !list.is_empty() => list,
        _ => vec!["SOL".to_string()],
    };

    let sync_status = state.sync_status_handle();
    let session_epoch = Arc::clone(&state.vault_session_epoch);
    let net_epoch = Arc::clone(&state.network_config_epoch);
    let is_still_current = || {
        session_epoch.load(Ordering::SeqCst) == expected_epoch
            && net_epoch.load(Ordering::SeqCst) == expected_net_epoch
    };
    if !is_still_current() {
        return Err("shielded sync aborted: vault locked or network config changed".to_string());
    }
    if let Ok(mut st) = sync_status.lock() {
        st.state = BackgroundSyncState::Syncing;
        st.active_asset = target_assets.first().cloned();
        st.last_error = None;
    }

    let multi_asset_sync = target_assets.len() > 1;
    let mut reports = Vec::with_capacity(target_assets.len());
    for sym in target_assets {
        state.verify_vault_session_epoch(expected_epoch)?;
        if net_epoch.load(Ordering::SeqCst) != expected_net_epoch {
            return Err("shielded sync aborted: privacy network config changed".to_string());
        }
        let status_cb = Arc::clone(&sync_status);
        let epoch_cb = Arc::clone(&session_epoch);
        let net_epoch_cb = Arc::clone(&net_epoch);
        let update_primary_status = !multi_asset_sync || sym.eq_ignore_ascii_case("SOL");
        let report = match client
            .sync_asset_with_progress(&sym, move |progress| {
                if epoch_cb.load(Ordering::SeqCst) != expected_epoch
                    || net_epoch_cb.load(Ordering::SeqCst) != expected_net_epoch
                {
                    return;
                }
                if let Ok(mut st) = status_cb.lock() {
                    st.state = BackgroundSyncState::Syncing;
                    st.active_asset = Some(progress.asset_symbol);
                    if update_primary_status {
                        st.synced_leaf_count = progress.synced_leaf_count;
                        st.onchain_next_index = Some(progress.onchain_next_index);
                    }
                }
            })
            .await
        {
            Ok(r) => r,
            Err(e) => {
                if is_still_current() {
                    if let Ok(mut st) = sync_status.lock() {
                        st.state = BackgroundSyncState::Error;
                        st.last_error = Some(format!("shielded sync failed for {sym}: {e}"));
                    }
                }
                return Err(format!("shielded sync failed for {sym}: {e}"));
            }
        };
        if is_still_current() && update_primary_status {
            if let Ok(mut st) = sync_status.lock() {
                st.synced_leaf_count = report.total_commitments;
                st.onchain_next_index = Some(report.onchain_next_index);
                st.frontier_base_index =
                    (report.frontier_base_index > 0).then_some(report.frontier_base_index);
            }
        }
        reports.push(AssetSyncReportDto::from(report));
    }

    state.verify_vault_session_epoch(expected_epoch)?;
    if net_epoch.load(Ordering::SeqCst) != expected_net_epoch {
        return Err("shielded sync aborted: privacy network config changed".to_string());
    }
    if let Ok(mut st) = sync_status.lock() {
        st.state = BackgroundSyncState::Synced;
        st.last_synced_at_unix = Some(Utc::now().timestamp());
        st.last_error = None;
    }
    state.record_sync_completed();

    let overview = build_overview(state)?;
    Ok(SyncShieldedVaultResponseDto {
        reports,
        shielded_vault_lamports: overview.shielded_vault_lamports,
        shielded_balances: overview.shielded_balances.clone(),
        overview,
    })
}

/// Best-effort bounded incremental sync executed immediately after a confirmed money flow
/// (Stealth Auto-Shield, Ghost Clean Sweep, Private Send, or Ledger Cold Re-Shield) so local
/// SQLite commitments/nullifiers and the Desktop UI balance update right away without requiring a
/// manual Sync click.
///
/// Concurrency & fail-safe guarantees:
/// - Acquires `state.sync_lock` strictly AFTER `tx_execution_lock` (preserving the acyclic lock
///   hierarchy `tx_execution_lock -> sync_lock`).
/// - Holds ZERO `std::sync::Mutex` across `.await`.
/// - Hard-bounded to 20 seconds; NEVER turns a confirmed on-chain transaction into an error if the
///   follow-up sync RPC call fails, times out, or is cancelled.
pub(crate) async fn best_effort_post_tx_sync(
    state: &DesktopAppState,
    expected_epoch: u64,
    assets: &[String],
    poll_for_new_leaf: bool,
) {
    let mut unique_assets: Vec<String> = Vec::new();
    for sym in assets {
        let trimmed = sym.trim();
        if !trimmed.is_empty()
            && !unique_assets
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            unique_assets.push(trimmed.to_string());
        }
    }
    if unique_assets.is_empty() {
        return;
    }

    let expected_net_epoch = state.network_config_epoch.load(Ordering::SeqCst);
    let sync_status_outer = state.sync_status_handle();
    let prev_state_outer = sync_status_outer
        .lock()
        .map(|st| st.state)
        .unwrap_or(BackgroundSyncState::Idle);
    let any_synced_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let any_synced_inner = Arc::clone(&any_synced_flag);

    let sync_fut = async {
        let _sync_guard = state.sync_lock.lock().await;
        if state.vault_session_epoch.load(Ordering::SeqCst) != expected_epoch
            || state.network_config_epoch.load(Ordering::SeqCst) != expected_net_epoch
        {
            return;
        }
        let Ok(client) = state.require_privacy_client() else {
            return;
        };
        let sync_status = state.sync_status_handle();
        let session_epoch = Arc::clone(&state.vault_session_epoch);
        let net_epoch = Arc::clone(&state.network_config_epoch);
        let is_still_current = || {
            session_epoch.load(Ordering::SeqCst) == expected_epoch
                && net_epoch.load(Ordering::SeqCst) == expected_net_epoch
        };

        let multi_asset_sync = unique_assets.len() > 1;
        let retry_delay_ms: u64 = if cfg!(test) { 10 } else { 2_500 };
        let max_passes: usize = if poll_for_new_leaf { 3 } else { 1 };

        for sym in unique_assets {
            if !is_still_current() {
                return;
            }
            let update_primary_status = !multi_asset_sync || sym.eq_ignore_ascii_case("SOL");
            let mut last_report = None;
            for pass in 0..max_passes {
                if !is_still_current() {
                    return;
                }
                let status_cb = Arc::clone(&sync_status);
                let epoch_cb = Arc::clone(&session_epoch);
                let net_epoch_cb = Arc::clone(&net_epoch);
                match client
                    .sync_asset_with_progress(&sym, move |progress| {
                        if epoch_cb.load(Ordering::SeqCst) != expected_epoch
                            || net_epoch_cb.load(Ordering::SeqCst) != expected_net_epoch
                        {
                            return;
                        }
                        if let Ok(mut st) = status_cb.lock() {
                            st.state = BackgroundSyncState::Syncing;
                            st.active_asset = Some(progress.asset_symbol);
                            if update_primary_status {
                                st.synced_leaf_count = progress.synced_leaf_count;
                                st.onchain_next_index = Some(progress.onchain_next_index);
                            }
                        }
                    })
                    .await
                {
                    Ok(report) => {
                        let saw_change =
                            report.new_commitments > 0 || report.new_nullifiers > 0;
                        last_report = Some(report);
                        if saw_change || pass + 1 >= max_passes {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(retry_delay_ms)).await;
                    }
                    Err(_) => {
                        // Best-effort: swallow RPC failure without failing a confirmed tx.
                        break;
                    }
                }
            }
            if let Some(report) = last_report {
                any_synced_inner.store(true, Ordering::SeqCst);
                if is_still_current() && update_primary_status {
                    if let Ok(mut st) = sync_status.lock() {
                        st.synced_leaf_count = report.total_commitments;
                        st.onchain_next_index = Some(report.onchain_next_index);
                        st.frontier_base_index =
                            (report.frontier_base_index > 0).then_some(report.frontier_base_index);
                    }
                }
            }
        }
    };

    let _ = tokio::time::timeout(std::time::Duration::from_secs(20), sync_fut).await;

    // ALWAYS reconcile `sync_status.state` AFTER `timeout(...)` completes or expires so a 20s
    // timeout mid-sync NEVER leaves the UI spinner stuck in `BackgroundSyncState::Syncing`
    // (Red-Team MEDIUM-1).
    if state.vault_session_epoch.load(Ordering::SeqCst) == expected_epoch
        && state.network_config_epoch.load(Ordering::SeqCst) == expected_net_epoch
    {
        if let Ok(mut st) = sync_status_outer.lock() {
            if any_synced_flag.load(Ordering::SeqCst) {
                st.state = BackgroundSyncState::Synced;
                st.last_synced_at_unix = Some(Utc::now().timestamp());
                st.last_error = None;
                state.record_sync_completed();
            } else if st.state == BackgroundSyncState::Syncing {
                st.state = prev_state_outer;
            }
        }
    }
}

/// Persists an explicit user toggle between **Fast Frontier Sync (New Funds Only)** and
/// **Full Historical Sync (Imported Notes)**, safely cancelling any running background genesis
/// scan, refusing to race in-flight transactions (`tx_execution_lock`), and resetting frontier
/// rails cleanly whenever switching to Full Historical Sync or when `reset_cache == true`.
pub(crate) async fn set_frontier_sync_mode_inner(
    state: &DesktopAppState,
    enabled: bool,
    reset_cache: bool,
) -> Result<WalletOverviewDto, String> {
    // Red-Team CRITICAL-1: NEVER wipe SQLite or clear in-memory Merkle trees while a private send,
    // stealth auto-shield, clean sweep, or Ledger re-shield is in flight.
    let _tx_guard = state.tx_execution_lock.try_lock().map_err(|_| {
        "cannot change sync mode while a private send, sweep, or hardware re-shield is in progress"
            .to_string()
    })?;
    let expected_epoch = state.current_vault_session_epoch()?;

    // Red-Team HIGH-2: if a background genesis scan currently holds `sync_lock`, cancel it
    // promptly (`<= 25ms` via `network_config_epoch`) before awaiting `sync_lock` so switching
    // to Fast Frontier Sync never hangs behind a multi-hour historical scan.
    let mut cancelled_inflight_sync = false;
    let _sync_guard = match state.sync_lock.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            {
                let _wiring_guard = state
                    .network_wiring_lock
                    .lock()
                    .map_err(|_| "network wiring lock poisoned".to_string())?;
                state.network_config_epoch.fetch_add(1, Ordering::SeqCst);
                state.stop_background_sync_locked();
            }
            cancelled_inflight_sync = true;
            state.sync_lock.lock().await
        }
    };

    {
        let _wiring_guard = state
            .network_wiring_lock
            .lock()
            .map_err(|_| "network wiring lock poisoned".to_string())?;
        let network = {
            let mut guard = state
                .unlocked_vault
                .lock()
                .map_err(|_| "vault mutex poisoned".to_string())?;
            state.verify_vault_session_epoch_locked(expected_epoch, &guard)?;
            let vault = guard
                .as_mut()
                .ok_or_else(|| "vault is locked".to_string())?;
            vault
                .set_frontier_fast_sync_enabled(enabled)
                .map_err(|e| e.to_string())?;
            vault.network()
        };

        // Red-Team HIGH-1 + LOW-3: when switching to Full Historical Sync (`!enabled`), ALWAYS
        // clear any active `merkle_frontiers` rail even if `reset_cache == false` so historical
        // notes are never hidden; drop `public_cache` BEFORE acquiring `sync_status`.
        let did_reset_any_rail = {
            let mut cache = state
                .public_cache
                .lock()
                .map_err(|_| "public cache mutex poisoned".to_string())?;
            let mut reset_any = false;
            for asset in PRIVACY_CASH_ASSETS {
                let rail_id = cache_rail_id(network, asset);
                let should_reset = reset_cache
                    || (!enabled
                        && cache
                            .get_frontier_snapshot(&rail_id)
                            .map_err(|e| e.to_string())?
                            .is_some());
                if should_reset {
                    cache
                        .reset_rail_for_full_resync(&rail_id)
                        .map_err(|e| e.to_string())?;
                    reset_any = true;
                }
            }
            reset_any
        };

        if did_reset_any_rail {
            if let Ok(mut st) = state.sync_status_handle().lock() {
                st.state = BackgroundSyncState::Idle;
                st.synced_leaf_count = 0;
                st.onchain_next_index = None;
                st.frontier_base_index = None;
                st.last_error = None;
            }
        }

        if cancelled_inflight_sync {
            state.reconcile_privacy_network_locked();
        } else {
            let policy = if enabled {
                SyncStartPolicy::FrontierFastForNewWallet
            } else {
                SyncStartPolicy::FullFromGenesis
            };
            if let Ok(client_guard) = state.privacy_client.lock() {
                if let Some(ref client) = *client_guard {
                    if did_reset_any_rail {
                        client.clear_cached_local_trees();
                    }
                    client
                        .set_sync_start_policy(policy)
                        .map_err(|e| e.to_string())?;
                }
            }
        }
    }

    build_overview(state)
}

pub(crate) async fn refresh_compartment_balance_inner(
    state: &DesktopAppState,
    kind: CompartmentKind,
    id: String,
) -> Result<CompartmentBalanceDto, String> {
    let (network, pubkey, isolation) = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let network = vault.network();
        match kind {
            CompartmentKind::Ghost => {
                let ghost_id =
                    Uuid::parse_str(&id).map_err(|e| format!("invalid ghost UUID: {e}"))?;
                let ghost = vault
                    .get_ghost_compartment(ghost_id)
                    .ok_or_else(|| "ghost compartment not found".to_string())?;
                (
                    network,
                    ghost.pubkey,
                    CompartmentIsolationKey::GhostCompartment { ghost_id },
                )
            }
            CompartmentKind::Stealth => {
                let index: u64 = id
                    .trim()
                    .parse()
                    .map_err(|e| format!("invalid stealth address index: {e}"))?;
                let rec = vault
                    .get_stealth_receive_record(index)
                    .ok_or_else(|| "stealth receive address not found".to_string())?;
                (
                    network,
                    rec.pubkey,
                    CompartmentIsolationKey::StealthReceive { index },
                )
            }
            CompartmentKind::LedgerCold => {
                let account_id =
                    Uuid::parse_str(&id).map_err(|e| format!("invalid ledger UUID: {e}"))?;
                let acct = vault
                    .get_ledger_cold_account(account_id)
                    .ok_or_else(|| "ledger cold account not found".to_string())?;
                (
                    network,
                    acct.pubkey,
                    CompartmentIsolationKey::LedgerCold { account_id },
                )
            }
        }
    };

    // Dedicated single-compartment fail-closed RPC feed (NEVER batches multiple user addresses,
    // NEVER calls `getMultipleAccounts`, isolated onto its own `CompartmentIsolationKey`).
    let feed = state.isolated_rpc_feed(isolation)?;
    let sol_lamports = feed
        .fetch_account_lamports(&pubkey)
        .await
        .map_err(|e| format!("failed fetching compartment SOL balance: {e}"))?;
    let parsed_tokens = feed
        .fetch_owner_token_accounts(&pubkey)
        .await
        .map_err(|e| format!("failed fetching compartment SPL/Token-2022 balances: {e}"))?;

    let token_accounts: Vec<TokenAccountBalanceDto> = parsed_tokens
        .into_iter()
        .map(|t| {
            let symbol = resolve_asset_by_mint(&t.mint, network)
                .ok()
                .map(|a| a.symbol.to_string());
            let is_token_2022 = t.program_id.to_base58() == zk_privacy_rails::TOKEN_2022_PROGRAM_ID_STR;
            TokenAccountBalanceDto {
                address: t.address.to_base58(),
                mint: t.mint.to_base58(),
                symbol,
                program_id: t.program_id.to_base58(),
                amount_units: t.amount,
                rent_lamports: t.lamports,
                is_frozen: t.state == zk_privacy_rails::SplTokenAccountState::Frozen,
                is_native_wsol: t.is_native.is_some(),
                is_token_2022,
            }
        })
        .collect();

    Ok(CompartmentBalanceDto {
        kind,
        id,
        address: pubkey.to_base58(),
        sol_lamports,
        token_accounts,
        fetched_at_unix: Utc::now().timestamp(),
    })
}

pub(crate) fn get_shielded_receive_address_inner(
    state: &DesktopAppState,
) -> Result<ShieldedReceiveAddressDto, String> {
    let guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_ref()
        .ok_or_else(|| "vault is locked".to_string())?;
    let pc_keys = PrivacyCashKeyBundle::derive_from_vault_keys(vault.shielded_keys())
        .map_err(|e| e.to_string())?;
    let addr = pc_keys
        .shielded_recipient_address()
        .map_err(|e| e.to_string())?;
    Ok(ShieldedReceiveAddressDto {
        utxo_pubkey_hex: addr.utxo_pubkey_hex(),
        viewing_pubkey_hex: addr.viewing_pubkey_hex(),
        utxo_pubkey_decimal: pc_keys.utxo_keypair_v2().pubkey_decimal(),
    })
}

pub(crate) fn list_relayers_inner(state: &DesktopAppState) -> Result<RelayerListDto, String> {
    let (relayers, active_index) = state.list_relayers_state()?;
    Ok(RelayerListDto {
        relayers,
        active_index,
    })
}

pub(crate) fn add_custom_relayer_inner(
    state: &DesktopAppState,
    req: AddCustomRelayerRequest,
) -> Result<RelayerListDto, String> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err("relayer name must not be empty".to_string());
    }
    let validated_url = validate_optional_relayer_url(state, Some(&req.base_url))?
        .ok_or_else(|| "relayer base_url must not be empty".to_string())?;
    let fee_recipient = SolanaPubkey::from_base58(req.fee_recipient.trim())
        .map_err(|e| format!("invalid fee_recipient pubkey: {e}"))?;
    let lookup_table_address = match req.lookup_table_address.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => Some(
            SolanaPubkey::from_base58(s)
                .map_err(|e| format!("invalid lookup_table_address pubkey: {e}"))?,
        ),
        _ => None,
    };
    let flash_sponsor_pubkey = match req.flash_sponsor_pubkey.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => Some(
            SolanaPubkey::from_base58(s)
                .map_err(|e| format!("invalid flash_sponsor_pubkey: {e}"))?,
        ),
        _ => None,
    };
    let max_allowed_fee_bps = req.max_allowed_fee_bps.unwrap_or(CLIENT_MAX_ALLOWED_FEE_BPS);
    if max_allowed_fee_bps > 10_000 {
        return Err(format!(
            "max_allowed_fee_bps ({max_allowed_fee_bps}) exceeds 10,000 bps"
        ));
    }

    let mut cfg = RelayerEndpointConfig::custom_independent(
        name.to_string(),
        validated_url,
        fee_recipient,
        req.fee_basis,
        lookup_table_address,
        req.supports_micro_merge,
    );
    cfg.max_allowed_fee_bps = max_allowed_fee_bps;
    if let Some(sponsor) = flash_sponsor_pubkey {
        cfg = cfg.with_flash_sponsor(sponsor);
    }

    let (relayers, active_index) = state.add_custom_relayer_state(cfg, req.make_active)?;
    Ok(RelayerListDto {
        relayers,
        active_index,
    })
}

pub(crate) fn set_active_relayer_inner(
    state: &DesktopAppState,
    index: usize,
) -> Result<RelayerListDto, String> {
    let (relayers, active_index) = state.set_active_relayer_state(index)?;
    Ok(RelayerListDto {
        relayers,
        active_index,
    })
}

fn format_units_human(units: u64, decimals: u8) -> String {
    let Some(scale) = 10u64.checked_pow(u32::from(decimals)) else {
        return units.to_string();
    };
    if decimals == 0 {
        return units.to_string();
    }
    let whole = units / scale;
    let rem = units % scale;
    if rem == 0 {
        return whole.to_string();
    }
    let width = usize::from(decimals);
    let frac = format!("{rem:0width$}");
    let trimmed = frac.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

fn format_withdrawal_rail_error(asset_symbol: &str, err: RailError) -> String {
    if let RailError::GrossUp(GrossUpError::BelowMinimumWithdrawal { target, minimum }) = &err {
        if let Ok(spec) = resolve_asset_by_symbol(asset_symbol) {
            return format!(
                "Amount {} {} is below Privacy Cash's minimum withdrawal of {} {}",
                format_units_human(*target, spec.decimals),
                spec.symbol,
                format_units_human(*minimum, spec.decimals),
                spec.symbol
            );
        }
    }
    err.to_string()
}

pub(crate) async fn quote_withdrawal_inner(
    state: &DesktopAppState,
    asset_symbol: String,
    target_net_units: u64,
    relayer_url: Option<String>,
) -> Result<GrossUpQuote, String> {
    let client = state.require_isolated_privacy_client(
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        },
    )?;
    let relayer = match validate_optional_relayer_url(state, relayer_url.as_deref())? {
        Some(url) => client
            .resolve_relayer_by_url(&url)
            .map_err(|e| e.to_string())?,
        None => client.active_relayer().map_err(|e| e.to_string())?,
    };
    client
        .quote_withdrawal(&asset_symbol, target_net_units, &relayer)
        .await
        .map_err(|e| format_withdrawal_rail_error(&asset_symbol, e))
}

pub(crate) async fn quote_max_withdrawal_inner(
    state: &DesktopAppState,
    asset_symbol: String,
    relayer_url: Option<String>,
) -> Result<MaxWithdrawalQuote, String> {
    let client = state.require_isolated_privacy_client(
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        },
    )?;
    let relayer = match validate_optional_relayer_url(state, relayer_url.as_deref())? {
        Some(url) => client
            .resolve_relayer_by_url(&url)
            .map_err(|e| e.to_string())?,
        None => client.active_relayer().map_err(|e| e.to_string())?,
    };
    client
        .quote_max_withdrawal(&asset_symbol, &relayer)
        .await
        .map_err(|e| format_withdrawal_rail_error(&asset_symbol, e))
}

pub(crate) async fn execute_private_send_inner(
    state: &DesktopAppState,
    req: PrivateSendRequest,
) -> Result<PrivateSendReceiptDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;
    let asset = resolve_asset_by_symbol(&req.asset_symbol).map_err(|e| e.to_string())?;
    let validated_relayer_url =
        validate_optional_relayer_url(state, req.relayer_url.as_deref())?;

    // Resolve and validate the registered relayer upfront (rejecting unregistered relayer URLs
    // BEFORE proving or dialing any endpoint).
    let base_client = state.require_privacy_client()?;
    let resolved_relayer = match validated_relayer_url {
        Some(u) => base_client
            .resolve_relayer_by_url(&u)
            .map_err(|e| e.to_string())?,
        None => base_client.active_relayer().map_err(|e| e.to_string())?,
    };
    let effective_relayer_url = resolved_relayer.base_url.clone();

    match req.destination {
        PrivateSendDestination::ExternalAddress { address } => {
            let dest_pk = SolanaPubkey::from_base58(address.trim())
                .map_err(|e| format!("invalid destination Solana address: {e}"))?;
            // Guardrail (H3): NEVER let ExternalAddress bypass Ghost/Ledger policy guardrails or
            // burn funds into a retired Ghost or retired Stealth Receive address!
            {
                let guard = state
                    .unlocked_vault
                    .lock()
                    .map_err(|_| "vault mutex poisoned".to_string())?;
                let vault = guard
                    .as_ref()
                    .ok_or_else(|| "vault is locked".to_string())?;
                if let Some(g) = vault
                    .list_ghost_compartments()
                    .iter()
                    .find(|g| g.pubkey == dest_pk)
                {
                    if matches!(g.status, GhostStatus::Retired { .. }) {
                        return Err(format!(
                            "blocked: destination {} belongs to permanently retired Ghost compartment '{}' whose private key has been destroyed",
                            dest_pk.to_base58(),
                            g.label
                        ));
                    }
                    return Err(format!(
                        "blocked: destination {} belongs to active Ghost compartment '{}'; use destination kind 'ghost_compartment' so funding caps, compartment isolation, and vault accounting are enforced",
                        dest_pk.to_base58(),
                        g.label
                    ));
                }
                let dest_b58 = dest_pk.to_base58();
                if let Some(s) = vault
                    .list_stealth_receive_addresses()
                    .iter()
                    .find(|s| s.address == dest_b58)
                {
                    return Err(format!(
                        "blocked: destination {} belongs to internal Stealth Receive slot #{} ('{}'); external sends cannot target your own one-time stealth receive addresses",
                        dest_pk.to_base58(),
                        s.index,
                        s.label
                    ));
                }
                if let Some(a) = vault
                    .list_ledger_cold_accounts()
                    .iter()
                    .find(|a| a.pubkey == dest_pk)
                {
                    return Err(format!(
                        "blocked: destination {} belongs to registered Ledger Cold account '{}'; use destination kind 'ledger_cold_account' so clean round-chunk inflow policy and provenance tracking are enforced",
                        dest_pk.to_base58(),
                        a.label
                    ));
                }
            }

            // Enforce live minimum withdrawal & fee guardrails BEFORE loading or running the
            // Groth16 prover, isolating onto a fresh ephemeral circuit (H1).
            state.verify_vault_session_epoch(session_epoch)?;
            let isolated_client = state.require_isolated_privacy_client(
                CompartmentIsolationKey::EphemeralOperation {
                    op_id: Uuid::new_v4(),
                },
            )?;
            let pre_quote = isolated_client
                .quote_withdrawal(asset.symbol, req.amount_units, &resolved_relayer)
                .await
                .map_err(|e| format_withdrawal_rail_error(asset.symbol, e))?;

            state.ensure_prover_loaded().await?;
            state.verify_vault_session_epoch(session_epoch)?;
            let (receipt, quote, _proven) = isolated_client
                .unshield_via_relayer_detailed_with_quote(
                    UnshieldRequest {
                        asset_symbol: asset.symbol.to_string(),
                        target_net_units: req.amount_units,
                        destination_pubkey: dest_pk,
                        relayer_url: effective_relayer_url,
                    },
                    Some(pre_quote),
                )
                .await
                .map_err(|e| format_withdrawal_rail_error(asset.symbol, e))?;
            best_effort_post_tx_sync(
                state,
                session_epoch,
                &[asset.symbol.to_string()],
                true,
            )
            .await;
            Ok(PrivateSendReceiptDto {
                signature: receipt.signature,
                slot: receipt.slot,
                asset_symbol: asset.symbol.to_string(),
                net_amount_units: req.amount_units,
                quote: Some(quote),
                updated_ghost: None,
                updated_ledger_account: None,
            })
        }
        PrivateSendDestination::ShieldedRecipient {
            recipient_utxo_pubkey_hex,
            recipient_viewing_pubkey_hex,
        } => {
            state.ensure_prover_loaded().await?;
            state.verify_vault_session_epoch(session_epoch)?;
            // Isolate every shielded transfer onto a fresh ephemeral circuit (H1) and honor
            // explicit `relayer_url` selection (M3).
            let isolated_client = state.require_isolated_privacy_client(
                CompartmentIsolationKey::EphemeralOperation {
                    op_id: Uuid::new_v4(),
                },
            )?;
            let receipt = isolated_client
                .shielded_transfer_via_relayer(
                    ShieldedTransferRequest {
                        asset_symbol: asset.symbol.to_string(),
                        amount_units: req.amount_units,
                        recipient_utxo_pubkey_hex,
                        recipient_viewing_pubkey_hex,
                    },
                    Some(&effective_relayer_url),
                )
                .await
                .map_err(|e| e.to_string())?;
            best_effort_post_tx_sync(
                state,
                session_epoch,
                &[asset.symbol.to_string()],
                true,
            )
            .await;
            Ok(PrivateSendReceiptDto {
                signature: receipt.signature,
                slot: receipt.slot,
                asset_symbol: asset.symbol.to_string(),
                net_amount_units: req.amount_units,
                quote: None,
                updated_ghost: None,
                updated_ledger_account: None,
            })
        }
        PrivateSendDestination::GhostCompartment { ghost_id } => {
            let id = Uuid::parse_str(&ghost_id).map_err(|e| format!("invalid ghost UUID: {e}"))?;
            // Enforce verified `policy.rs` Ghost retirement & funding cap BEFORE proving/submitting!
            let ghost_pk = {
                let guard = state
                    .unlocked_vault
                    .lock()
                    .map_err(|_| "vault mutex poisoned".to_string())?;
                let vault = guard
                    .as_ref()
                    .ok_or_else(|| "vault is locked".to_string())?;
                let ghost = vault
                    .get_ghost_compartment(id)
                    .ok_or_else(|| "ghost compartment not found".to_string())?;
                let policy_state = ghost.policy_state();
                if asset.is_native_sol {
                    let _ = apply_ghost_funding(policy_state, req.amount_units)
                        .map_err(|e| e.to_string())?;
                } else {
                    check_ghost_sign(policy_state).map_err(|e| e.to_string())?;
                    if req.amount_units == 0 {
                        return Err("amount must be strictly greater than zero".to_string());
                    }
                }
                ghost.pubkey
            };

            // Enforce live minimum withdrawal & fee guardrails BEFORE loading or running prover.
            state.verify_vault_session_epoch(session_epoch)?;
            let isolated_client = state.require_isolated_privacy_client(
                CompartmentIsolationKey::GhostCompartment { ghost_id: id },
            )?;
            let pre_quote = isolated_client
                .quote_withdrawal(asset.symbol, req.amount_units, &resolved_relayer)
                .await
                .map_err(|e| format_withdrawal_rail_error(asset.symbol, e))?;

            state.ensure_prover_loaded().await?;
            state.verify_vault_session_epoch(session_epoch)?;
            let (receipt, quote, _proven) = isolated_client
                .unshield_via_relayer_detailed_with_quote(
                    UnshieldRequest {
                        asset_symbol: asset.symbol.to_string(),
                        target_net_units: req.amount_units,
                        destination_pubkey: ghost_pk,
                        relayer_url: effective_relayer_url,
                    },
                    Some(pre_quote),
                )
                .await
                .map_err(|e| format_withdrawal_rail_error(asset.symbol, e))?;

            let updated_ghost = {
                let mut guard = state
                    .unlocked_vault
                    .lock()
                    .map_err(|_| "vault mutex poisoned".to_string())?;
                let vault = guard.as_mut().ok_or_else(|| {
                    format!(
                        "Ghost funding tx {} succeeded on-chain, but vault was locked before recording funding",
                        receipt.signature
                    )
                })?;
                if asset.is_native_sol {
                    let g = vault
                        .record_ghost_funding(id, req.amount_units)
                        .map_err(|e| e.to_string())?;
                    Some(GhostCompartmentDto::from(&g))
                } else {
                    vault
                        .get_ghost_compartment(id)
                        .map(GhostCompartmentDto::from)
                }
            };

            best_effort_post_tx_sync(
                state,
                session_epoch,
                &[asset.symbol.to_string()],
                true,
            )
            .await;

            Ok(PrivateSendReceiptDto {
                signature: receipt.signature,
                slot: receipt.slot,
                asset_symbol: asset.symbol.to_string(),
                net_amount_units: req.amount_units,
                quote: Some(quote),
                updated_ghost,
                updated_ledger_account: None,
            })
        }
        PrivateSendDestination::LedgerColdAccount { account_id } => {
            if !asset.is_native_sol {
                return Err(
                    "blocked: Ledger cold-storage inflow guardrails currently require clean round whole-SOL chunks from the shielded pool"
                        .to_string(),
                );
            }
            let id =
                Uuid::parse_str(&account_id).map_err(|e| format!("invalid ledger UUID: {e}"))?;
            // Enforce verified `policy.rs::apply_ledger_cold_inflow` BEFORE proving/submitting!
            let cold_pk = {
                let guard = state
                    .unlocked_vault
                    .lock()
                    .map_err(|_| "vault mutex poisoned".to_string())?;
                let vault = guard
                    .as_ref()
                    .ok_or_else(|| "vault is locked".to_string())?;
                let acct = vault
                    .get_ledger_cold_account(id)
                    .ok_or_else(|| "ledger cold account not found".to_string())?;
                let _ = apply_ledger_cold_inflow(
                    acct.policy_state(),
                    InflowSource::ShieldedPool,
                    req.amount_units,
                )
                .map_err(|e| e.to_string())?;
                acct.pubkey
            };

            // Enforce live minimum withdrawal & fee guardrails BEFORE loading or running prover.
            state.verify_vault_session_epoch(session_epoch)?;
            let isolated_client = state.require_isolated_privacy_client(
                CompartmentIsolationKey::LedgerCold { account_id: id },
            )?;
            let pre_quote = isolated_client
                .quote_withdrawal(asset.symbol, req.amount_units, &resolved_relayer)
                .await
                .map_err(|e| format_withdrawal_rail_error(asset.symbol, e))?;

            state.ensure_prover_loaded().await?;
            state.verify_vault_session_epoch(session_epoch)?;
            let (receipt, quote, _proven) = isolated_client
                .unshield_via_relayer_detailed_with_quote(
                    UnshieldRequest {
                        asset_symbol: asset.symbol.to_string(),
                        target_net_units: req.amount_units,
                        destination_pubkey: cold_pk,
                        relayer_url: effective_relayer_url,
                    },
                    Some(pre_quote),
                )
                .await
                .map_err(|e| format_withdrawal_rail_error(asset.symbol, e))?;

            let updated_ledger = {
                let mut guard = state
                    .unlocked_vault
                    .lock()
                    .map_err(|_| "vault mutex poisoned".to_string())?;
                let vault = guard.as_mut().ok_or_else(|| {
                    format!(
                        "Ledger cold inflow tx {} succeeded on-chain, but vault was locked before recording inflow",
                        receipt.signature
                    )
                })?;
                let updated = vault
                    .record_ledger_cold_inflow(id, InflowSource::ShieldedPool, req.amount_units)
                    .map_err(|e| e.to_string())?;
                LedgerColdAccountDto::from(&updated)
            };

            best_effort_post_tx_sync(
                state,
                session_epoch,
                &[asset.symbol.to_string()],
                true,
            )
            .await;

            Ok(PrivateSendReceiptDto {
                signature: receipt.signature,
                slot: receipt.slot,
                asset_symbol: asset.symbol.to_string(),
                net_amount_units: req.amount_units,
                quote: Some(quote),
                updated_ghost: None,
                updated_ledger_account: Some(updated_ledger),
            })
        }
    }
}

pub(crate) async fn preview_stealth_auto_shield_inner(
    state: &DesktopAppState,
    stealth_index: u64,
) -> Result<SweepPreviewDto, String> {
    let pubkey = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let rec = vault
            .get_stealth_receive_record(stealth_index)
            .ok_or_else(|| "stealth receive address not found".to_string())?;
        // Validate active lifecycle before querying on-chain.
        let _ = vault
            .stealth_signing_key_for_sweep(stealth_index)
            .map_err(|e| e.to_string())?;
        rec.pubkey
    };

    let client = state.require_isolated_privacy_client(CompartmentIsolationKey::StealthReceive {
        index: stealth_index,
    })?;
    let preview = preview_wallet_clean_sweep(&client, pubkey, &CleanSweepExecutionOptions::default())
        .await
        .map_err(|e| e.to_string())?;

    Ok(SweepPreviewDto {
        address: preview.wallet_address.to_base58(),
        sol_lamports: preview.sol_lamports,
        token_account_count: preview.token_account_count,
        plan: preview.plan,
        warnings: preview.warnings,
    })
}

pub(crate) async fn execute_stealth_auto_shield_inner(
    state: &DesktopAppState,
    stealth_index: u64,
    options: Option<CleanSweepCommandOptions>,
) -> Result<StealthAutoShieldReportDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;
    let opts = options.unwrap_or_default();
    let exec_options = CleanSweepExecutionOptions {
        submit_self_funded_via_relayer: opts.submit_self_funded_via_relayer,
        retirement_reason: opts.retirement_reason,
        ..Default::default()
    };

    // Validate active Stealth address first WITHOUT extracting raw SigningKey across preview/prover load.
    let pubkey = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let rec = vault
            .get_stealth_receive_record(stealth_index)
            .ok_or_else(|| "stealth receive address not found".to_string())?;
        let _ = vault
            .stealth_signing_key_for_sweep(stealth_index)
            .map_err(|e| e.to_string())?;
        rec.pubkey
    };

    let client = state.require_isolated_privacy_client(CompartmentIsolationKey::StealthReceive {
        index: stealth_index,
    })?;

    // Preview FIRST so if a Groth16 deposit proof is needed, we fail closed before broadcasting any tx.
    let preview = preview_wallet_clean_sweep(&client, pubkey, &exec_options)
        .await
        .map_err(|e| e.to_string())?;
    if plan_requires_groth16_prover(&preview.plan) {
        state.ensure_prover_loaded().await?;
    }

    // Re-verify vault session epoch & extract zeroize-on-drop SigningKey right before execution (H2).
    state.verify_vault_session_epoch(session_epoch)?;
    let signing_key = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault
            .stealth_signing_key_for_sweep(stealth_index)
            .map_err(|e| e.to_string())?
    };

    let inner = execute_wallet_clean_sweep_with_signer(&client, &signing_key, pubkey, &exec_options)
        .await
        .map_err(|e| e.to_string())?;
    drop(signing_key);

    let reason = exec_options
        .retirement_reason
        .unwrap_or_else(|| default_stealth_retirement_reason(&inner.plan));
    let primary_sig = inner.executed_tx_signatures.last().cloned();
    {
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard.as_mut().ok_or_else(|| {
            "stealth auto-shield completed on-chain, but vault was locked before retiring address"
                .to_string()
        })?;
        vault
            .retire_stealth_receive_address(stealth_index, reason, primary_sig)
            .map_err(|e| e.to_string())?;
    }
    state.evict_compartment_network_state(CompartmentIsolationKey::StealthReceive {
        index: stealth_index,
    });

    let mut assets_to_sync: Vec<String> = Vec::new();
    if inner.shielded_sol_deposit_lamports > 0 {
        assets_to_sync.push("SOL".to_string());
    }
    for (sym, _, _) in &inner.shielded_spl_deposits {
        assets_to_sync.push(sym.clone());
    }
    if !assets_to_sync.is_empty() {
        best_effort_post_tx_sync(state, session_epoch, &assets_to_sync, true).await;
    }

    Ok(StealthAutoShieldReportDto {
        stealth_index,
        stealth_address: pubkey.to_base58(),
        plan: inner.plan,
        warnings: inner.warnings,
        executed_tx_signatures: inner.executed_tx_signatures,
        tx_wire_versions: inner.tx_wire_versions,
        shielded_spl_deposits: inner
            .shielded_spl_deposits
            .into_iter()
            .map(|(asset_symbol, amount_units, signature)| ShieldedSplDepositDto {
                asset_symbol,
                amount_units,
                signature,
            })
            .collect(),
        shielded_sol_deposit_lamports: inner.shielded_sol_deposit_lamports,
        post_sweep_sol_lamports: inner.post_sweep_sol_lamports,
        retired_permanently: true,
    })
}

pub(crate) async fn preview_ghost_clean_sweep_inner(
    state: &DesktopAppState,
    ghost_id: String,
) -> Result<SweepPreviewDto, String> {
    let id = Uuid::parse_str(&ghost_id).map_err(|e| format!("invalid ghost UUID: {e}"))?;
    let pubkey = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let ghost = vault
            .get_ghost_compartment(id)
            .ok_or_else(|| "ghost compartment not found".to_string())?;
        let _ = vault
            .ghost_signing_key_for_sweep(id)
            .map_err(|e| e.to_string())?;
        ghost.pubkey
    };

    let client = state.require_isolated_privacy_client(CompartmentIsolationKey::GhostCompartment {
        ghost_id: id,
    })?;
    let preview = preview_wallet_clean_sweep(&client, pubkey, &CleanSweepExecutionOptions::default())
        .await
        .map_err(|e| e.to_string())?;

    Ok(SweepPreviewDto {
        address: preview.wallet_address.to_base58(),
        sol_lamports: preview.sol_lamports,
        token_account_count: preview.token_account_count,
        plan: preview.plan,
        warnings: preview.warnings,
    })
}

pub(crate) async fn execute_ghost_clean_sweep_and_retire_inner(
    state: &DesktopAppState,
    ghost_id: String,
    options: Option<CleanSweepCommandOptions>,
) -> Result<CleanSweepExecutionReportDto, String> {
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;
    let id = Uuid::parse_str(&ghost_id).map_err(|e| format!("invalid ghost UUID: {e}"))?;
    let opts = options.unwrap_or_default();
    let exec_options = CleanSweepExecutionOptions {
        submit_self_funded_via_relayer: opts.submit_self_funded_via_relayer,
        retirement_reason: opts.retirement_reason,
        ..Default::default()
    };

    // Validate active Ghost first WITHOUT extracting raw SigningKey across preview/prover load.
    let pubkey = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let ghost = vault
            .get_ghost_compartment(id)
            .ok_or_else(|| "ghost compartment not found".to_string())?;
        let _ = vault
            .ghost_signing_key_for_sweep(id)
            .map_err(|e| e.to_string())?;
        ghost.pubkey
    };

    // IMMEDIATELY revoke Chrome Bridge sessions & reject queued approvals BEFORE previewing or
    // sweeping so no connected dApp can sign/mutate Ghost balances mid-sweep (H2).
    state.bridge_approvals.reject_for_ghost(id);
    state.bridge_service.revoke_ghost(id);

    let client = state.require_isolated_privacy_client(CompartmentIsolationKey::GhostCompartment {
        ghost_id: id,
    })?;

    let preview = preview_wallet_clean_sweep(&client, pubkey, &exec_options)
        .await
        .map_err(|e| e.to_string())?;
    if plan_requires_groth16_prover(&preview.plan) {
        state.ensure_prover_loaded().await?;
    }

    // Re-verify vault session epoch & extract zeroize-on-drop SigningKey right before execution (H2).
    state.verify_vault_session_epoch(session_epoch)?;
    let signing_key = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault
            .ghost_signing_key_for_sweep(id)
            .map_err(|e| e.to_string())?
    };

    let inner = execute_wallet_clean_sweep_with_signer(&client, &signing_key, pubkey, &exec_options)
        .await
        .map_err(|e| e.to_string())?;
    drop(signing_key);

    let reason = exec_options
        .retirement_reason
        .unwrap_or_else(|| default_ghost_retirement_reason(&inner.warnings));
    let retire_res = {
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        match guard.as_mut() {
            Some(vault) => vault
                .retire_ghost_compartment(id, reason)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            None => Err(
                "Ghost Clean Sweep completed on-chain, but vault was locked before retiring Ghost"
                    .to_string(),
            ),
        }
    };

    // ALWAYS revoke active Chrome Bridge sessions, reject pending approvals, and evict
    // compartment Tor IsolationToken + Plane 2 OHTTP key state atomically upon sweep/retirement.
    state.bridge_approvals.reject_for_ghost(id);
    state.bridge_service.revoke_ghost(id);
    state.evict_compartment_network_state(CompartmentIsolationKey::GhostCompartment {
        ghost_id: id,
    });

    retire_res?;

    let mut assets_to_sync: Vec<String> = Vec::new();
    if inner.shielded_sol_deposit_lamports > 0 {
        assets_to_sync.push("SOL".to_string());
    }
    for (sym, _, _) in &inner.shielded_spl_deposits {
        assets_to_sync.push(sym.clone());
    }
    if !assets_to_sync.is_empty() {
        best_effort_post_tx_sync(state, session_epoch, &assets_to_sync, true).await;
    }

    Ok(CleanSweepExecutionReportDto {
        ghost_id: id.to_string(),
        ghost_address: pubkey.to_base58(),
        plan: inner.plan,
        warnings: inner.warnings,
        executed_tx_signatures: inner.executed_tx_signatures,
        tx_wire_versions: inner.tx_wire_versions,
        shielded_spl_deposits: inner
            .shielded_spl_deposits
            .into_iter()
            .map(|(asset_symbol, amount_units, signature)| ShieldedSplDepositDto {
                asset_symbol,
                amount_units,
                signature,
            })
            .collect(),
        shielded_sol_deposit_lamports: inner.shielded_sol_deposit_lamports,
        post_sweep_sol_lamports: inner.post_sweep_sol_lamports,
        retired_permanently: true,
        bridge_sessions_revoked: true,
    })
}

/// Core hardware-signed Ledger Cold re-shield flow parameterized over `LedgerTransport` so both
/// live USB HID (`HidLedgerTransport`) and deterministic mock hardware transports run the exact
/// same policy, Versioned v0 compilation, pubkey cross-check, and signature verification code.
pub(crate) async fn execute_ledger_cold_reshield_with_transport<T, F>(
    state: &DesktopAppState,
    account_id: String,
    asset_symbol: String,
    amount_units: u64,
    submit_via_relayer: bool,
    open_ledger_transport: F,
) -> Result<LedgerReshieldReceiptDto, String>
where
    T: LedgerTransport + 'static,
    F: FnOnce() -> Result<T, zk_wallet_core::WalletError> + Send + 'static,
{
    let _exec_guard = state.tx_execution_lock.lock().await;
    let session_epoch = state.current_vault_session_epoch()?;
    let epoch_counter = Arc::clone(&state.vault_session_epoch);
    let id = Uuid::parse_str(&account_id).map_err(|e| format!("invalid ledger UUID: {e}"))?;
    let asset = resolve_asset_by_symbol(&asset_symbol).map_err(|e| e.to_string())?;

    // 1. Enforce formally verified `policy.rs::check_ledger_cold_outflow` FIRST!
    let (derivation_path, expected_pubkey) = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault
            .evaluate_ledger_cold_outflow(
                id,
                OutflowDestination::ReShieldIntoPrivacyCash,
                amount_units,
            )
            .map_err(|e| e.to_string())?;
        let acct = vault
            .get_ledger_cold_account(id)
            .ok_or_else(|| "ledger cold account not found".to_string())?;
        (acct.derivation_path, acct.pubkey)
    };

    state.ensure_prover_loaded().await?;
    state.verify_vault_session_epoch(session_epoch)?;
    let client = state.require_isolated_privacy_client(CompartmentIsolationKey::LedgerCold {
        account_id: id,
    })?;

    // 2. Compile STRICTLY Versioned v0 (`TxWireVersion::V0`) and sign on the physical Ledger
    //    via `spawn_blocking` (NEVER SIMD-0385 v1!).
    let (receipt, _proven, _ix, signed_tx) = client
        .shield_with_external_signer(
            asset.symbol,
            amount_units,
            expected_pubkey,
            TxWireVersion::V0,
            submit_via_relayer,
            move |message| async move {
                // Re-verify vault session epoch right BEFORE opening USB HID / prompting hardware (H2).
                if epoch_counter.load(Ordering::SeqCst) != session_epoch {
                    return Err(zk_privacy_rails::RailError::Crypto(
                        "vault was locked during Groth16 proving; aborting before prompting Ledger device"
                            .to_string(),
                    ));
                }
                tokio::task::spawn_blocking(move || -> Result<zk_wallet_core::SolanaSignature, String> {
                    let transport = open_ledger_transport().map_err(|e| e.to_string())?;
                    let ledger = LedgerSolanaClient::new(transport);
                    let device_pk = ledger
                        .get_public_key(derivation_path, false)
                        .map_err(|e| e.to_string())?;
                    if device_pk != expected_pubkey {
                        return Err(format!(
                            "connected Ledger device public key mismatch at {}: expected {}, device returned {} (check recovery phrase / passphrase)",
                            derivation_path,
                            expected_pubkey.to_base58(),
                            device_pk.to_base58()
                        ));
                    }
                    ledger
                        .sign_transaction_message(derivation_path, &message, TxWireVersion::V0)
                        .map_err(|e| e.to_string())
                })
                .await
                .map_err(|e| zk_privacy_rails::RailError::Internal(format!("Ledger worker task failed: {e}")))?
                .map_err(zk_privacy_rails::RailError::Crypto)
            },
        )
        .await
        .map_err(|e| e.to_string())?;

    // 3. Poll bounded on-chain confirmation over Plane 2 (`LedgerCold` isolated circuit) BEFORE
    //    recording completed re-shield in `.vault`, so failed or dropped txs NEVER desync local
    //    Ledger cold accounting!
    const LEDGER_CONFIRM_MAX_ATTEMPTS: usize = 15;
    const LEDGER_CONFIRM_POLL_MS: u64 = if cfg!(test) { 10 } else { 2_000 };
    let mut tx_confirmed = false;
    for attempt in 0..LEDGER_CONFIRM_MAX_ATTEMPTS {
        state.verify_vault_session_epoch(session_epoch)?;
        match client
            .chain_feed()
            .fetch_signature_status(&receipt.signature)
            .await
        {
            Ok(SignatureConfirmationState::Confirmed { .. }) => {
                tx_confirmed = true;
                break;
            }
            Ok(SignatureConfirmationState::Failed { err_json, .. }) => {
                return Err(format!(
                    "Ledger re-shield transaction {} failed on-chain ({err_json}); vault cold balance was NOT modified",
                    receipt.signature
                ));
            }
            Ok(SignatureConfirmationState::NotFound | SignatureConfirmationState::Processed { .. })
            | Err(_) => {
                if attempt + 1 < LEDGER_CONFIRM_MAX_ATTEMPTS {
                    tokio::time::sleep(std::time::Duration::from_millis(LEDGER_CONFIRM_POLL_MS))
                        .await;
                }
            }
        }
    }
    if !tx_confirmed {
        return Err(format!(
            "Ledger re-shield transaction {} was broadcast but did not reach 'confirmed' status within 30s; vault cold balance was NOT modified — sync or verify on-chain before retrying",
            receipt.signature
        ));
    }

    // 4. Record confirmed SOL re-shield in `.vault` so unified totals do not double-count (L2).
    //    Fail explicitly if vault locked before persistence (consistent with Private Send — Red-Team HIGH-2).
    if asset.is_native_sol {
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        state
            .verify_vault_session_epoch_locked(session_epoch, &guard)
            .map_err(|_| {
                format!(
                    "Ledger re-shield tx {} confirmed on-chain, but vault was locked before recording cold balance",
                    receipt.signature
                )
            })?;
        let vault = guard.as_mut().ok_or_else(|| {
            format!(
                "Ledger re-shield tx {} confirmed on-chain, but vault was locked before recording cold balance",
                receipt.signature
            )
        })?;
        vault
            .record_ledger_cold_reshield(id, amount_units)
            .map_err(|e| e.to_string())?;
    }

    // 5. Immediately refresh local Shielded Vault commitments/balance via best-effort incremental sync.
    best_effort_post_tx_sync(state, session_epoch, &[asset.symbol.to_string()], true).await;

    Ok(LedgerReshieldReceiptDto {
        account_id: id.to_string(),
        address: expected_pubkey.to_base58(),
        asset_symbol: asset.symbol.to_string(),
        amount_units,
        signature: receipt.signature,
        wire_version: SolanaTxWireVersion::V0,
        wire_bytes_len: signed_tx.len(),
        submitted_via_relayer: submit_via_relayer,
    })
}

pub(crate) async fn verify_ledger_cold_address_with_transport<T, F>(
    state: &DesktopAppState,
    account_id: String,
    open_ledger_transport: F,
) -> Result<LedgerAddressVerificationDto, String>
where
    T: LedgerTransport + 'static,
    F: FnOnce() -> Result<T, zk_wallet_core::WalletError> + Send + 'static,
{
    let id = Uuid::parse_str(&account_id).map_err(|e| format!("invalid ledger UUID: {e}"))?;
    let (derivation_path, expected_pubkey) = {
        let guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let acct = vault
            .get_ledger_cold_account(id)
            .ok_or_else(|| "ledger cold account not found".to_string())?;
        (acct.derivation_path, acct.pubkey)
    };

    let device_pubkey = tokio::task::spawn_blocking(move || {
        let transport = open_ledger_transport().map_err(|e| e.to_string())?;
        let ledger = LedgerSolanaClient::new(transport);
        ledger
            .get_public_key(derivation_path, true)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Ledger verification worker failed: {e}"))??;

    if device_pubkey != expected_pubkey {
        return Err(format!(
            "SECURITY ALERT: Ledger OLED address mismatch at {}! Stored account is {}, but connected Ledger returned {}",
            derivation_path,
            expected_pubkey.to_base58(),
            device_pubkey.to_base58()
        ));
    }

    Ok(LedgerAddressVerificationDto {
        account_id: id.to_string(),
        derivation_path: derivation_path.to_string(),
        address: expected_pubkey.to_base58(),
        confirmed_on_device: true,
        matched_stored_pubkey: true,
    })
}

pub(crate) fn rename_ledger_cold_account_inner(
    state: &DesktopAppState,
    account_id: String,
    new_label: String,
) -> Result<LedgerColdAccountDto, String> {
    let id = Uuid::parse_str(&account_id).map_err(|e| format!("invalid ledger UUID: {e}"))?;
    let mut guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let updated = vault
        .rename_ledger_cold_account(id, new_label)
        .map_err(|e| e.to_string())?;
    Ok(LedgerColdAccountDto::from(&updated))
}

pub(crate) fn remove_ledger_cold_account_inner(
    state: &DesktopAppState,
    account_id: String,
) -> Result<LedgerColdAccountDto, String> {
    let _tx_guard = state.tx_execution_lock.try_lock().map_err(|_| {
        "cannot remove Ledger Cold account while another transaction is in flight".to_string()
    })?;
    let id = Uuid::parse_str(&account_id).map_err(|e| format!("invalid ledger UUID: {e}"))?;
    let mut guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let removed = vault
        .remove_ledger_cold_account(id)
        .map_err(|e| e.to_string())?;
    Ok(LedgerColdAccountDto::from(&removed))
}

pub(crate) fn require_bridge_enabled_and_unlocked(state: &DesktopAppState) -> Result<(), String> {
    if !cfg!(feature = "browser-bridge") {
        return Err(
            "Chrome Companion Bridge is paused in this build (compile with --features browser-bridge to enable)"
                .to_string(),
        );
    }
    if !state.is_unlocked() {
        return Err(
            "vault must be unlocked before accessing Chrome Companion Bridge controls".to_string(),
        );
    }
    Ok(())
}

pub(crate) fn install_chrome_native_host_inner(
    state: &DesktopAppState,
    extension_id: String,
    host_executable_path: Option<String>,
    browsers: Option<Vec<ChromiumBrowserTarget>>,
) -> Result<NativeHostInstallStatus, String> {
    require_bridge_enabled_and_unlocked(state)?;
    let exe_path = match host_executable_path.as_deref().map(str::trim) {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => default_native_host_executable_path().ok_or_else(|| {
            "unable to auto-locate zk-native-host executable next to desktop app; provide an explicit absolute host_executable_path"
                .to_string()
        })?,
    };
    let targets = browsers.unwrap_or_else(|| vec![ChromiumBrowserTarget::Chrome]);
    install_native_host_impl(
        &state.data_dir,
        &exe_path,
        &[extension_id.trim()],
        &targets,
    )
    .map_err(|e| e.to_string())
}

pub(crate) fn get_chrome_native_host_install_status_inner(
    state: &DesktopAppState,
) -> NativeHostInstallStatus {
    if !cfg!(feature = "browser-bridge") || !state.is_unlocked() {
        return NativeHostInstallStatus {
            manifest_path: String::new(),
            manifest_exists: false,
            manifest_valid: false,
            host_executable_path: None,
            host_executable_exists: false,
            allowed_origins: Vec::new(),
            browsers: Vec::new(),
            installed: false,
            error_detail: None,
        };
    }
    inspect_chrome_native_host_install_status(&state.data_dir)
}

pub(crate) fn uninstall_chrome_native_host_inner(
    state: &DesktopAppState,
    browsers: Option<Vec<ChromiumBrowserTarget>>,
    remove_manifest_file: Option<bool>,
) -> Result<NativeHostInstallStatus, String> {
    require_bridge_enabled_and_unlocked(state)?;
    let targets = browsers.unwrap_or_default();
    let remove_file = remove_manifest_file.unwrap_or(true);
    uninstall_native_host_impl(&state.data_dir, &targets, remove_file).map_err(|e| e.to_string())
}

pub(crate) fn get_bridge_status_inner(state: &DesktopAppState) -> BridgeStatusDto {
    let feature_enabled = cfg!(feature = "browser-bridge");
    let ipc_transport = if cfg!(windows) {
        "Windows Named Pipe (Owner-only DACL + PIPE_REJECT_REMOTE_CLIENTS)".to_string()
    } else {
        "Unix Domain Socket (0600)".to_string()
    };
    if !feature_enabled {
        return BridgeStatusDto {
            feature_enabled: false,
            active: false,
            broadcaster_configured: false,
            native_host_name: zk_native_host::protocol::NATIVE_HOST_NAME.to_string(),
            ipc_transport,
            ipc_endpoint: None,
            ipc_error: None,
            zero_tcp_ports: true,
            pending_approval_count: 0,
            windows_registry_path: zk_native_host::manifest::CHROME_WINDOWS_HKCU_REGISTRY_PATH
                .to_string(),
        };
    }
    let endpoint = state
        .bridge_ipc_endpoint
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let ipc_error = state.bridge_ipc_error.lock().ok().and_then(|g| g.clone());
    let active = state
        .bridge_ipc_server
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false);
    BridgeStatusDto {
        feature_enabled: true,
        active,
        broadcaster_configured: state.is_broadcaster_configured(),
        native_host_name: zk_native_host::protocol::NATIVE_HOST_NAME.to_string(),
        ipc_transport,
        ipc_endpoint: endpoint,
        ipc_error,
        zero_tcp_ports: true,
        pending_approval_count: state.bridge_approvals.list_pending().len(),
        windows_registry_path: zk_native_host::manifest::CHROME_WINDOWS_HKCU_REGISTRY_PATH
            .to_string(),
    }
}

pub(crate) fn resolve_bridge_approval_inner(
    state: &DesktopAppState,
    approval_id: String,
    approved: bool,
) -> Result<bool, String> {
    require_bridge_enabled_and_unlocked(state)?;
    Ok(state.bridge_approvals.resolve(&approval_id, approved))
}

pub(crate) fn generate_chrome_native_manifest_inner(
    state: &DesktopAppState,
    host_executable_path: String,
    extension_id: String,
) -> Result<zk_native_host::manifest::ChromeNativeMessagingManifest, String> {
    require_bridge_enabled_and_unlocked(state)?;
    zk_native_host::manifest::build_chrome_native_manifest(
        Path::new(&host_executable_path),
        &[extension_id.as_str()],
    )
    .map_err(|e| e.to_string())
}

// ============================================================================
// Tauri v2 IPC Command Entrypoints
// ============================================================================

#[tauri::command]
pub fn get_vault_status(state: State<'_, DesktopAppState>) -> VaultStatusDto {
    VaultStatusDto {
        vault_exists: state.vault_storage.exists(),
        unlocked: state.is_unlocked(),
        os_protector_backend: state.vault_storage.os_protector_backend().to_string(),
        content_protected: state.is_content_protected(),
        clipboard_privacy_supported: cfg!(windows),
    }
}

#[tauri::command]
pub async fn create_vault(
    state: State<'_, DesktopAppState>,
    password: String,
    network: NetworkKind,
) -> Result<CreateVaultResponseDto, String> {
    let password = zeroize::Zeroizing::new(password);
    let (vault, mnemonic) = state
        .vault_storage
        .create_new(&password, network)
        .map_err(|e| e.to_string())?;
    state.install_unlocked_vault(vault)?;
    let overview = build_overview(&state)?;
    Ok(CreateVaultResponseDto {
        recovery_mnemonic: mnemonic.to_string(),
        overview,
    })
}

#[tauri::command]
pub async fn import_vault(
    state: State<'_, DesktopAppState>,
    password: String,
    mnemonic: String,
    network: NetworkKind,
) -> Result<WalletOverviewDto, String> {
    let password = zeroize::Zeroizing::new(password);
    let mnemonic = zeroize::Zeroizing::new(mnemonic);
    let vault = state
        .vault_storage
        .import_mnemonic(&password, &mnemonic, network)
        .map_err(|e| e.to_string())?;
    state.install_unlocked_vault(vault)?;
    build_overview(&state)
}

#[tauri::command]
pub async fn unlock_vault(
    state: State<'_, DesktopAppState>,
    password: String,
) -> Result<WalletOverviewDto, String> {
    let password = zeroize::Zeroizing::new(password);
    let vault = state
        .vault_storage
        .unlock(&password)
        .map_err(|e| e.to_string())?;
    state.install_unlocked_vault(vault)?;
    build_overview(&state)
}

#[tauri::command]
pub fn lock_vault(state: State<'_, DesktopAppState>) -> Result<VaultStatusDto, String> {
    state.lock_vault_state()?;
    Ok(get_vault_status(state))
}

#[tauri::command]
pub async fn get_wallet_overview(state: State<'_, DesktopAppState>) -> Result<WalletOverviewDto, String> {
    build_overview(&state)
}

#[tauri::command]
pub fn get_circuit_status(state: State<'_, DesktopAppState>) -> CircuitStatusDto {
    get_circuit_status_inner(&state)
}

#[tauri::command]
pub async fn install_circuit_artifacts_from_files(
    state: State<'_, DesktopAppState>,
    wasm_src: String,
    zkey_src: String,
) -> Result<CircuitStatusDto, String> {
    install_circuit_artifacts_from_files_inner(&state, wasm_src, zkey_src).await
}

#[tauri::command]
pub async fn download_circuit_artifacts(
    state: State<'_, DesktopAppState>,
    wasm_url: String,
    zkey_url: String,
) -> Result<CircuitStatusDto, String> {
    download_circuit_artifacts_inner(&state, wasm_url, zkey_url).await
}

#[tauri::command]
pub async fn sync_shielded_vault(
    state: State<'_, DesktopAppState>,
    assets: Option<Vec<String>>,
) -> Result<SyncShieldedVaultResponseDto, String> {
    sync_shielded_vault_inner(&state, assets).await
}

#[tauri::command]
pub async fn set_frontier_sync_mode(
    state: State<'_, DesktopAppState>,
    enabled: bool,
    reset_cache: Option<bool>,
) -> Result<WalletOverviewDto, String> {
    set_frontier_sync_mode_inner(&state, enabled, reset_cache.unwrap_or(false)).await
}

#[tauri::command]
pub async fn refresh_compartment_balance(
    state: State<'_, DesktopAppState>,
    kind: CompartmentKind,
    id: String,
) -> Result<CompartmentBalanceDto, String> {
    refresh_compartment_balance_inner(&state, kind, id).await
}

#[tauri::command]
pub async fn get_shielded_receive_address(
    state: State<'_, DesktopAppState>,
) -> Result<ShieldedReceiveAddressDto, String> {
    get_shielded_receive_address_inner(&state)
}

#[tauri::command]
pub fn list_relayers(state: State<'_, DesktopAppState>) -> Result<RelayerListDto, String> {
    list_relayers_inner(&state)
}

#[tauri::command]
pub fn add_custom_relayer(
    state: State<'_, DesktopAppState>,
    request: AddCustomRelayerRequest,
) -> Result<RelayerListDto, String> {
    add_custom_relayer_inner(&state, request)
}

#[tauri::command]
pub fn set_active_relayer(
    state: State<'_, DesktopAppState>,
    index: usize,
) -> Result<RelayerListDto, String> {
    set_active_relayer_inner(&state, index)
}

#[tauri::command]
pub fn preview_gross_up(target_lamports: u64) -> Result<GrossUpQuote, String> {
    compute_gross_up(
        target_lamports,
        WithdrawalFeeSchedule::privacy_cash_sol_default(),
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn quote_withdrawal(
    state: State<'_, DesktopAppState>,
    asset_symbol: String,
    target_net_units: u64,
    relayer_url: Option<String>,
) -> Result<GrossUpQuote, String> {
    quote_withdrawal_inner(&state, asset_symbol, target_net_units, relayer_url).await
}

#[tauri::command]
pub async fn quote_max_withdrawal(
    state: State<'_, DesktopAppState>,
    asset_symbol: String,
    relayer_url: Option<String>,
) -> Result<MaxWithdrawalQuote, String> {
    quote_max_withdrawal_inner(&state, asset_symbol, relayer_url).await
}

#[tauri::command]
pub async fn execute_private_send(
    state: State<'_, DesktopAppState>,
    request: PrivateSendRequest,
) -> Result<PrivateSendReceiptDto, String> {
    execute_private_send_inner(&state, request).await
}

#[tauri::command]
pub fn create_ghost_compartment(
    state: State<'_, DesktopAppState>,
    label: String,
    funding_cap_lamports: u64,
    bound_origin: Option<String>,
) -> Result<GhostCompartmentDto, String> {
    let mut guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let ghost = vault
        .create_ghost_compartment(label, funding_cap_lamports, bound_origin)
        .map_err(|e| e.to_string())?;
    Ok(GhostCompartmentDto::from(&ghost))
}

#[tauri::command]
pub fn record_ghost_funding(
    state: State<'_, DesktopAppState>,
    ghost_id: String,
    additional_lamports: u64,
) -> Result<GhostCompartmentDto, String> {
    let _tx_guard = state.tx_execution_lock.try_lock().map_err(|_| {
        "cannot modify Ghost funding while another transaction is in flight".to_string()
    })?;
    let id = Uuid::parse_str(&ghost_id).map_err(|e| format!("invalid ghost UUID: {e}"))?;
    let mut guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let updated = vault
        .record_ghost_funding(id, additional_lamports)
        .map_err(|e| e.to_string())?;
    Ok(GhostCompartmentDto::from(&updated))
}

/// Exports a disposable Ghost Compartment private key straight from Rust into the
/// Win+V/Cloud-blocked 30-second auto-wipe Windows clipboard.
///
/// The raw private key NEVER crosses IPC into JavaScript/WebView memory.
#[tauri::command]
pub fn copy_ghost_private_key(
    state: State<'_, DesktopAppState>,
    ghost_id: String,
    acknowledged_same_account_warning: bool,
) -> Result<ClipboardCopyReceipt, String> {
    let id = Uuid::parse_str(&ghost_id).map_err(|e| format!("invalid ghost UUID: {e}"))?;
    let secret_b58 = {
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault
            .export_ghost_private_key(
                id,
                GhostExportRequest {
                    acknowledged_same_account_warning,
                },
            )
            .map_err(|e| e.to_string())?
    };

    state
        .clipboard
        .copy_secret_30s(&secret_b58)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn retire_ghost_compartment(
    state: State<'_, DesktopAppState>,
    ghost_id: String,
    reason: String,
) -> Result<GhostCompartmentDto, String> {
    let _tx_guard = state.tx_execution_lock.try_lock().map_err(|_| {
        "cannot retire Ghost compartment while another transaction is in flight".to_string()
    })?;
    let id = Uuid::parse_str(&ghost_id).map_err(|e| format!("invalid ghost UUID: {e}"))?;
    let retired = {
        let mut guard = state
            .unlocked_vault
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault
            .retire_ghost_compartment(id, reason)
            .map_err(|e| e.to_string())?
    };
    // Immediately cancel pending prompts, revoke active sessions, and evict Tor/OHTTP
    // compartment isolation state for this retired Ghost (H2 + M3).
    state.bridge_approvals.reject_for_ghost(id);
    state.bridge_service.revoke_ghost(id);
    state.evict_compartment_network_state(CompartmentIsolationKey::GhostCompartment {
        ghost_id: id,
    });
    Ok(GhostCompartmentDto::from(&retired))
}

#[tauri::command]
pub fn wipe_clipboard_now(state: State<'_, DesktopAppState>) -> Result<bool, String> {
    state.clipboard.wipe_now().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_clipboard_status(state: State<'_, DesktopAppState>) -> ClipboardStatus {
    state.clipboard.status()
}

#[tauri::command]
pub fn generate_stealth_receive_address(
    state: State<'_, DesktopAppState>,
    label: String,
) -> Result<StealthReceiveSummary, String> {
    let mut guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    vault
        .generate_stealth_receive_address(label)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn retire_stealth_receive_address(
    state: State<'_, DesktopAppState>,
    index: u64,
    reason: String,
) -> Result<StealthReceiveSummary, String> {
    let _tx_guard = state.tx_execution_lock.try_lock().map_err(|_| {
        "cannot retire Stealth Receive address while another transaction is in flight".to_string()
    })?;
    let mut guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    vault
        .retire_stealth_receive_address(index, reason, None)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn preview_stealth_auto_shield(
    state: State<'_, DesktopAppState>,
    stealth_index: u64,
) -> Result<SweepPreviewDto, String> {
    preview_stealth_auto_shield_inner(&state, stealth_index).await
}

#[tauri::command]
pub async fn execute_stealth_auto_shield(
    state: State<'_, DesktopAppState>,
    stealth_index: u64,
    options: Option<CleanSweepCommandOptions>,
) -> Result<StealthAutoShieldReportDto, String> {
    execute_stealth_auto_shield_inner(&state, stealth_index, options).await
}

#[tauri::command]
pub fn preview_clean_sweep_plan(
    ctx: SweepContext,
    accounts: Vec<AccountSweepInput>,
) -> Result<CleanSweepPlan, String> {
    plan_clean_sweep(ctx, &accounts).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn preview_ghost_clean_sweep(
    state: State<'_, DesktopAppState>,
    ghost_id: String,
) -> Result<SweepPreviewDto, String> {
    preview_ghost_clean_sweep_inner(&state, ghost_id).await
}

#[tauri::command]
pub async fn execute_ghost_clean_sweep_and_retire(
    state: State<'_, DesktopAppState>,
    ghost_id: String,
    options: Option<CleanSweepCommandOptions>,
) -> Result<CleanSweepExecutionReportDto, String> {
    execute_ghost_clean_sweep_and_retire_inner(&state, ghost_id, options).await
}

#[tauri::command]
pub fn update_prewarm_config(
    state: State<'_, DesktopAppState>,
    config: PreWarmPolicyConfig,
) -> Result<PreWarmPolicyConfig, String> {
    let mut guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    vault
        .update_prewarm_config(config)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn scan_ledger_devices() -> Result<Vec<LedgerDeviceInfo>, String> {
    tokio::task::spawn_blocking(HidLedgerTransport::enumerate_devices)
        .await
        .map_err(|e| format!("Ledger HID scan worker failed: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_ledger_app_config() -> Result<LedgerAppConfig, String> {
    tokio::task::spawn_blocking(|| {
        let transport = HidLedgerTransport::open_first().map_err(|e| e.to_string())?;
        let client = LedgerSolanaClient::new(transport);
        client.get_app_config().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Ledger app config worker failed: {e}"))?
}

#[tauri::command]
pub async fn derive_ledger_pubkey_from_device(
    account_index: u32,
    confirm_on_device: bool,
) -> Result<String, String> {
    let path = SolanaDerivationPath::hardened_account(account_index).map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let transport = HidLedgerTransport::open_first().map_err(|e| e.to_string())?;
        let client = LedgerSolanaClient::new(transport);
        let pubkey = client
            .get_public_key(path, confirm_on_device)
            .map_err(|e| e.to_string())?;
        Ok(pubkey.to_base58())
    })
    .await
    .map_err(|e| format!("Ledger pubkey derivation worker failed: {e}"))?
}

#[tauri::command]
pub async fn verify_ledger_cold_address_on_device(
    state: State<'_, DesktopAppState>,
    account_id: String,
) -> Result<LedgerAddressVerificationDto, String> {
    verify_ledger_cold_address_with_transport(&state, account_id, HidLedgerTransport::open_first)
        .await
}

#[tauri::command]
pub async fn execute_ledger_cold_reshield(
    state: State<'_, DesktopAppState>,
    account_id: String,
    asset_symbol: String,
    amount_units: u64,
    submit_via_relayer: bool,
) -> Result<LedgerReshieldReceiptDto, String> {
    execute_ledger_cold_reshield_with_transport(
        &state,
        account_id,
        asset_symbol,
        amount_units,
        submit_via_relayer,
        HidLedgerTransport::open_first,
    )
    .await
}

#[tauri::command]
pub fn register_ledger_cold_account(
    state: State<'_, DesktopAppState>,
    label: String,
    account_index: u32,
    pubkey_base58: String,
) -> Result<LedgerColdAccountDto, String> {
    let path = SolanaDerivationPath::hardened_account(account_index).map_err(|e| e.to_string())?;
    let pubkey = SolanaPubkey::from_base58(&pubkey_base58).map_err(|e| e.to_string())?;
    let mut guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let account = vault
        .register_ledger_cold_account(label, path, pubkey)
        .map_err(|e| e.to_string())?;
    Ok(LedgerColdAccountDto::from(&account))
}

#[tauri::command]
pub fn rename_ledger_cold_account(
    state: State<'_, DesktopAppState>,
    account_id: String,
    new_label: String,
) -> Result<LedgerColdAccountDto, String> {
    rename_ledger_cold_account_inner(&state, account_id, new_label)
}

#[tauri::command]
pub fn remove_ledger_cold_account(
    state: State<'_, DesktopAppState>,
    account_id: String,
) -> Result<LedgerColdAccountDto, String> {
    remove_ledger_cold_account_inner(&state, account_id)
}

#[tauri::command]
pub fn record_ledger_cold_inflow(
    state: State<'_, DesktopAppState>,
    account_id: String,
    source: InflowSource,
    amount_lamports: u64,
) -> Result<LedgerColdAccountDto, String> {
    let _tx_guard = state.tx_execution_lock.try_lock().map_err(|_| {
        "cannot record Ledger Cold inflow while another transaction is in flight".to_string()
    })?;
    let id = Uuid::parse_str(&account_id).map_err(|e| format!("invalid ledger UUID: {e}"))?;
    let mut guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let updated = vault
        .record_ledger_cold_inflow(id, source, amount_lamports)
        .map_err(|e| e.to_string())?;
    Ok(LedgerColdAccountDto::from(&updated))
}

#[tauri::command]
pub fn evaluate_ledger_cold_outflow(
    state: State<'_, DesktopAppState>,
    account_id: String,
    destination: OutflowDestination,
    amount_lamports: u64,
) -> Result<GuardrailDecisionDto, String> {
    let id = Uuid::parse_str(&account_id).map_err(|e| format!("invalid ledger UUID: {e}"))?;
    let guard = state
        .unlocked_vault
        .lock()
        .map_err(|_| "vault mutex poisoned".to_string())?;
    let vault = guard
        .as_ref()
        .ok_or_else(|| "vault is locked".to_string())?;

    match vault.evaluate_ledger_cold_outflow(id, destination, amount_lamports) {
        Ok(()) => Ok(GuardrailDecisionDto {
            allowed: true,
            message: format!(
                "Allowed: re-shielding {:.4} SOL into Privacy Cash preserves full cold-storage anonymity.",
                amount_lamports as f64 / LAMPORTS_PER_SOL as f64
            ),
        }),
        Err(err) => Ok(GuardrailDecisionDto {
            allowed: false,
            message: err.to_string(),
        }),
    }
}

#[tauri::command]
pub fn set_content_protection(
    window: WebviewWindow,
    state: State<'_, DesktopAppState>,
    enabled: bool,
) -> Result<bool, String> {
    window
        .set_content_protected(enabled)
        .map_err(|e| format!("failed to update window content protection: {e}"))?;
    state.set_content_protected_flag(enabled);
    Ok(enabled)
}

#[tauri::command]
pub fn set_transport_mode(
    state: State<'_, DesktopAppState>,
    mode: TransportMode,
) -> Result<NetworkPrivacyConfig, String> {
    state.set_transport_mode(mode)
}

#[tauri::command]
pub fn update_network_privacy_config(
    state: State<'_, DesktopAppState>,
    config: NetworkPrivacyConfig,
) -> Result<NetworkPrivacyConfig, String> {
    state.apply_network_privacy_config(config)
}

pub(crate) fn get_split_plane_health_inner(state: &DesktopAppState) -> SplitPlaneHealthDto {
    state.split_plane_health()
}

pub(crate) fn trigger_tor_prewarm_inner(
    state: &DesktopAppState,
) -> Result<SplitPlaneHealthDto, String> {
    state.trigger_tor_prewarm()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorToggleResponseDto {
    pub health: SplitPlaneHealthDto,
    pub overview: WalletOverviewDto,
}

pub(crate) fn enable_tor_one_click_inner(
    state: &DesktopAppState,
    enabled: bool,
) -> Result<TorToggleResponseDto, String> {
    let health = state.enable_tor_one_click(enabled)?;
    let overview = build_overview(state)?;
    Ok(TorToggleResponseDto { health, overview })
}

pub(crate) fn rotate_tor_circuits_inner(
    state: &DesktopAppState,
) -> Result<SplitPlaneHealthDto, String> {
    state.rotate_tor_circuits()
}

#[tauri::command]
pub fn get_sync_status(state: State<'_, DesktopAppState>) -> BackgroundSyncStatusDto {
    get_sync_status_inner(&state)
}

#[tauri::command]
pub async fn download_official_circuit_artifacts(
    state: State<'_, DesktopAppState>,
) -> Result<CircuitStatusDto, String> {
    download_official_circuit_artifacts_inner(&state).await
}

#[tauri::command]
pub fn get_split_plane_health(state: State<'_, DesktopAppState>) -> SplitPlaneHealthDto {
    get_split_plane_health_inner(&state)
}

#[tauri::command]
pub fn trigger_tor_prewarm(
    state: State<'_, DesktopAppState>,
) -> Result<SplitPlaneHealthDto, String> {
    trigger_tor_prewarm_inner(&state)
}

#[tauri::command]
pub fn enable_tor_one_click(
    state: State<'_, DesktopAppState>,
    enabled: Option<bool>,
) -> Result<TorToggleResponseDto, String> {
    enable_tor_one_click_inner(&state, enabled.unwrap_or(true))
}

#[tauri::command]
pub fn rotate_tor_circuits(
    state: State<'_, DesktopAppState>,
) -> Result<SplitPlaneHealthDto, String> {
    rotate_tor_circuits_inner(&state)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeStatusDto {
    pub feature_enabled: bool,
    pub active: bool,
    pub broadcaster_configured: bool,
    pub native_host_name: String,
    pub ipc_transport: String,
    pub ipc_endpoint: Option<String>,
    pub ipc_error: Option<String>,
    pub zero_tcp_ports: bool,
    pub pending_approval_count: usize,
    pub windows_registry_path: String,
}

#[tauri::command]
pub fn get_bridge_status(state: State<'_, DesktopAppState>) -> BridgeStatusDto {
    get_bridge_status_inner(&state)
}

#[tauri::command]
pub fn list_pending_bridge_approvals(
    state: State<'_, DesktopAppState>,
) -> Vec<zk_native_host::bridge_service::BridgeApprovalRequest> {
    if !cfg!(feature = "browser-bridge") || !state.is_unlocked() {
        return Vec::new();
    }
    state.bridge_approvals.list_pending()
}

#[tauri::command]
pub fn resolve_bridge_approval(
    state: State<'_, DesktopAppState>,
    approval_id: String,
    approved: bool,
) -> Result<bool, String> {
    resolve_bridge_approval_inner(&state, approval_id, approved)
}

#[tauri::command]
pub fn generate_chrome_native_manifest(
    state: State<'_, DesktopAppState>,
    host_executable_path: String,
    extension_id: String,
) -> Result<zk_native_host::manifest::ChromeNativeMessagingManifest, String> {
    generate_chrome_native_manifest_inner(&state, host_executable_path, extension_id)
}

#[tauri::command]
pub fn install_chrome_native_host(
    state: State<'_, DesktopAppState>,
    extension_id: String,
    host_executable_path: Option<String>,
    browsers: Option<Vec<ChromiumBrowserTarget>>,
) -> Result<NativeHostInstallStatus, String> {
    install_chrome_native_host_inner(&state, extension_id, host_executable_path, browsers)
}

#[tauri::command]
pub fn get_chrome_native_host_install_status(
    state: State<'_, DesktopAppState>,
) -> NativeHostInstallStatus {
    get_chrome_native_host_install_status_inner(&state)
}

#[tauri::command]
pub fn uninstall_chrome_native_host(
    state: State<'_, DesktopAppState>,
    browsers: Option<Vec<ChromiumBrowserTarget>>,
    remove_manifest_file: Option<bool>,
) -> Result<NativeHostInstallStatus, String> {
    uninstall_chrome_native_host_inner(&state, browsers, remove_manifest_file)
}
