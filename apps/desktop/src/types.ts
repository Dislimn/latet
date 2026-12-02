export type NetworkKind = 'mainnet' | 'devnet';
export type TransportMode =
  | 'plan_a_split_plane'
  | 'hybrid_ohttp_default'
  | 'embedded_arti_tor'
  | 'zero_vps_mullvad_tor'
  | 'zero_vps_split_plane';
export type GhostRiskBadge = 'isolated' | 'exported_high_risk' | 'retired_locked';
export type InflowSource = 'ShieldedPool' | 'PublicOrKyc' | 'GhostWallet' | 'UnknownExternal';
export type OutflowDestination = 'ReShieldIntoPrivacyCash' | 'DirectPublicSpend';

export interface VaultStatusDto {
  vault_exists: boolean;
  unlocked: boolean;
  os_protector_backend: string;
  content_protected: boolean;
  clipboard_privacy_supported: boolean;
}

export interface ShieldedPublicKeys {
  viewing_public_key_hex: string;
  shielded_vault_id_hex: string;
}

export interface VaultMetadataSummary {
  network: NetworkKind;
  os_protector_backend: string;
  shielded_public_keys: ShieldedPublicKeys;
  active_ghost_count: number;
  retired_ghost_count: number;
  ledger_cold_account_count: number;
  stealth_address_count: number;
  frontier_fast_sync_enabled: boolean;
  created_at_unix: number;
  updated_at_unix: number;
}

export interface GhostCompartmentDto {
  id: string;
  label: string;
  address: string;
  bound_origin: string | null;
  funding_cap_lamports: number;
  total_funded_lamports: number;
  status:
    | { state: 'active' }
    | { state: 'retired'; retired_at_unix: number; reason: string };
  export_state:
    | { state: 'never_exported' }
    | {
        state: 'exported';
        first_exported_at_unix: number;
        last_exported_at_unix: number;
        export_count: number;
        acknowledged_terminal_warning: boolean;
      };
  risk_badge: GhostRiskBadge;
  prewarmed: boolean;
  created_at_unix: number;
}

export interface LedgerColdAccountDto {
  id: string;
  label: string;
  derivation_path: string;
  address: string;
  provenance: 'FreshPrivateCold' | 'PrivatelyFundedFromShieldedPool';
  total_private_inflow_lamports: number;
  total_reshielded_lamports: number;
  net_tracked_lamports: number;
  created_at_unix: number;
}

export type StealthReceiveStatus =
  | { state: 'active' }
  | {
      state: 'retired';
      retired_at_unix: number;
      reason: string;
      sweep_tx_signature: string | null;
    };

export interface StealthReceiveSummary {
  index: number;
  address: string;
  label: string;
  created_at_unix: number;
  used: boolean;
  status: StealthReceiveStatus;
}

export interface PreWarmPolicyConfig {
  enabled: boolean;
  max_ready_ghosts: number;
  max_fee_budget_lamports: number;
  chunk_lamports: number;
  per_ghost_funding_cap_lamports: number;
}

export interface PreWarmBudgetState {
  fee_spent_lamports: number;
  total_prewarmed_count: number;
}

export interface SyncCheckpoint {
  rail_id: string;
  network: string;
  last_slot: number;
  last_leaf_index: number | null;
  last_root_hex: string;
  last_signature?: string | null;
  updated_at_unix: number;
}

export type BackgroundSyncState = 'idle' | 'syncing' | 'synced' | 'error';

export interface BackgroundSyncStatusDto {
  state: BackgroundSyncState;
  active_asset: string | null;
  synced_leaf_count: number;
  onchain_next_index: number | null;
  frontier_base_index: number | null;
  last_synced_at_unix: number | null;
  last_error: string | null;
  background_enabled: boolean;
}

export interface PublicCacheStats {
  commitment_count: number;
  spent_nullifier_count: number;
  merkle_root_count: number;
  checkpoints: SyncCheckpoint[];
}

export interface SupportedAsset {
  symbol: string;
  name: string;
  decimals: number;
  yield_bearing: boolean;
  notes: string;
}

export interface PrivacyRailInfoDto {
  rail_name: string;
  program_id: string;
  default_relayer_url: string;
  merkle_height: number;
  stealth_sol_dust_floor_lamports: number;
  prover_wasm_approx_bytes: number;
  prover_zkey_approx_bytes: number;
  supported_assets: SupportedAsset[];
}

export interface ClipboardStatus {
  active_secret_pending_wipe: boolean;
  expires_at_unix: number | null;
  privacy_flags_supported: boolean;
}

export interface ClipboardCopyReceipt {
  generation: number;
  clipboard_history_blocked: boolean;
  cloud_clipboard_blocked: boolean;
  monitor_processing_excluded: boolean;
  wipe_after_secs: number;
  expires_at_unix: number;
}

export interface BroadcastJitterConfig {
  enabled: boolean;
  min_delay_ms: number;
  max_delay_ms: number;
}

export type TorReadinessStatus =
  | { state: 'idle' }
  | { state: 'bootstrapping'; progress_pct: number }
  | { state: 'ready' }
  | { state: 'failed'; reason: string };

export interface NetworkPrivacyConfig {
  mode: TransportMode;
  ohttp_relay_url: string | null;
  ohttp_gateway_url: string | null;
  ohttp_key_config_url?: string | null;
  rpc_url?: string | null;
  onion_gateway_url?: string | null;
  onion_gateway_key_config_url?: string | null;
  custom_onion_rpc_url?: string | null;
  padding_bucket_bytes?: number;
  broadcast_jitter?: BroadcastJitterConfig;
  decoy_polling: {
    enabled: boolean;
    min_interval_ms: number;
    max_interval_ms: number;
  };
}

export interface SplitPlaneHealthDto {
  mode: TransportMode;
  plane1_ohttp_ready: boolean;
  plane2_tor_status: TorReadinessStatus;
  onion_gateway_configured: boolean;
  custom_onion_rpc_active: boolean;
  plane2_relayer_ready: boolean;
  padding_bucket_bytes: number;
  broadcast_jitter: BroadcastJitterConfig;
  decoy_poller_active: boolean;
  overall_shield_ok: boolean;
  error_detail: string | null;
}

export interface TorToggleResponseDto {
  health: SplitPlaneHealthDto;
  overview: WalletOverviewDto;
}

export interface OpsecStatusDto {
  content_protected: boolean;
  os_protector_backend: string;
  storage_architecture: string;
  clipboard: ClipboardStatus;
  network_privacy: NetworkPrivacyConfig;
  decoy_poller_active: boolean;
  network_wiring_error: string | null;
  terminal_same_account_warning: string;
}

export interface WalletOverviewDto {
  metadata: VaultMetadataSummary;
  unified_total_lamports: number;
  shielded_vault_lamports: number;
  /** Locally decrypted unspent shielded balances in base units across all 9 Privacy Cash assets. */
  shielded_balances: Record<string, number>;
  ledger_cold_lamports: number;
  active_ghost_lamports: number;
  ghost_compartments: GhostCompartmentDto[];
  ledger_cold_accounts: LedgerColdAccountDto[];
  stealth_receive_addresses: StealthReceiveSummary[];
  prewarm_config: PreWarmPolicyConfig;
  prewarm_budget: PreWarmBudgetState;
  ready_prewarmed_ghosts: number;
  public_cache: PublicCacheStats;
  privacy_rail: PrivacyRailInfoDto;
  opsec: OpsecStatusDto;
}

export interface CreateVaultResponseDto {
  recovery_mnemonic: string;
  overview: WalletOverviewDto;
}

export type FeeBasis = 'GrossDebit' | 'NetOutput';

export interface GrossUpQuote {
  recipient_net_units: number;
  variable_fee_units: number;
  flat_fee_units: number;
  total_fee_units: number;
  total_shielded_debit_units: number;
  fee_basis: FeeBasis;
}

export interface WithdrawalFeeSchedule {
  fee_bps: number;
  flat_fee_units: number;
  min_withdrawal_units: number;
  max_allowed_fee_bps: number;
  fee_basis: FeeBasis;
}

export interface MaxWithdrawalQuote {
  asset_symbol: string;
  decimals: number;
  total_balance_units: number;
  max_two_input_units: number;
  utxo_count: number;
  requires_consolidation: boolean;
  min_withdrawal_units: number;
  fee_schedule: WithdrawalFeeSchedule;
  exact_max_net_units: number | null;
  exact_max_quote: GrossUpQuote | null;
  remaining_after_exact_max_units: number;
  clean_round_max_net_units: number | null;
  clean_round_max_quote: GrossUpQuote | null;
  remaining_after_clean_round_units: number;
}

export interface LedgerDeviceInfo {
  path: string;
  product_name: string;
  vendor_id: number;
  product_id: number;
  interface_number: number;
}

export interface LedgerAppConfig {
  blind_signing_enabled: boolean;
  pubkey_display_mode: number;
  version_major: number;
  version_minor: number;
  version_patch: number;
}

export interface LedgerAddressVerificationDto {
  account_id: string;
  derivation_path: string;
  address: string;
  confirmed_on_device: boolean;
  matched_stored_pubkey: boolean;
}

export type SolanaTxWireVersion = 'legacy' | 'v0' | 'v1';

export interface LedgerReshieldReceiptDto {
  account_id: string;
  address: string;
  asset_symbol: string;
  amount_units: number;
  signature: string;
  wire_version: SolanaTxWireVersion;
  wire_bytes_len: number;
  submitted_via_relayer: boolean;
}

export interface GuardrailDecisionDto {
  allowed: boolean;
  message: string;
}

export type CircuitArtifactState = 'ready' | 'missing' | 'corrupted';
export type CircuitArtifactSource = 'app_data_dir' | 'bundled_resource_dir' | 'none';

export interface CircuitStatusDto {
  status: CircuitArtifactState;
  source: CircuitArtifactSource;
  circuits_dir: string;
  wasm_path: string;
  zkey_path: string;
  wasm_state: CircuitArtifactState;
  zkey_state: CircuitArtifactState;
  wasm_actual_bytes: number | null;
  zkey_actual_bytes: number | null;
  wasm_expected_bytes: number;
  zkey_expected_bytes: number;
  wasm_expected_sha256: string;
  zkey_expected_sha256: string;
  official_wasm_url: string;
  official_zkey_url: string;
  prover_loaded: boolean;
  error_detail: string | null;
}

export interface AssetSyncReportDto {
  asset_symbol: string;
  rail_id: string;
  new_commitments: number;
  new_nullifiers: number;
  total_commitments: number;
  total_nullifiers: number;
  onchain_next_index: number;
  frontier_base_index: number;
  last_signature: string | null;
  local_root_hex: string;
  onchain_root_hex: string;
  root_verified: boolean;
  max_deposit_amount: number;
}

export interface SyncShieldedVaultResponseDto {
  reports: AssetSyncReportDto[];
  shielded_vault_lamports: number;
  shielded_balances: Record<string, number>;
  overview: WalletOverviewDto;
}

export type CompartmentKind = 'ghost' | 'stealth' | 'ledger_cold';

export interface TokenAccountBalanceDto {
  address: string;
  mint: string;
  symbol: string | null;
  program_id: string;
  amount_units: number;
  rent_lamports: number;
  is_frozen: boolean;
  is_native_wsol: boolean;
  is_token_2022: boolean;
}

export interface CompartmentBalanceDto {
  kind: CompartmentKind;
  id: string;
  address: string;
  sol_lamports: number;
  token_accounts: TokenAccountBalanceDto[];
  fetched_at_unix: number;
}

export interface ShieldedReceiveAddressDto {
  utxo_pubkey_hex: string;
  viewing_pubkey_hex: string;
  utxo_pubkey_decimal: string;
}

export interface RelayerEndpointConfig {
  name: string;
  base_url: string;
  fee_recipient: string;
  fee_basis: FeeBasis;
  lookup_table_address: string | null;
  max_allowed_fee_bps: number;
  supports_micro_merge: boolean;
  flash_sponsor_pubkey: string | null;
}

export interface RelayerListDto {
  relayers: RelayerEndpointConfig[];
  active_index: number;
}

export interface AddCustomRelayerRequest {
  name: string;
  base_url: string;
  fee_recipient: string;
  fee_basis: FeeBasis;
  lookup_table_address: string | null;
  max_allowed_fee_bps: number | null;
  supports_micro_merge: boolean;
  flash_sponsor_pubkey: string | null;
  make_active: boolean;
}

export type PrivateSendDestination =
  | { kind: 'external_address'; address: string }
  | {
      kind: 'shielded_recipient';
      recipient_utxo_pubkey_hex: string;
      recipient_viewing_pubkey_hex: string;
    }
  | { kind: 'ghost_compartment'; ghost_id: string }
  | { kind: 'ledger_cold_account'; account_id: string };

export interface PrivateSendRequest {
  asset_symbol: string;
  amount_units: number;
  destination: PrivateSendDestination;
  relayer_url: string | null;
}

export interface PrivateSendReceiptDto {
  signature: string;
  slot: number | null;
  asset_symbol: string;
  net_amount_units: number;
  quote: GrossUpQuote | null;
  updated_ghost: GhostCompartmentDto | null;
  updated_ledger_account: LedgerColdAccountDto | null;
}

export type SkipReason =
  | 'FrozenNonZeroAccount'
  | 'ExternalCloseAuthority'
  | 'BurnBlockedByMintExtension'
  | 'NonEmptyConfidentialBalanceWithoutProof'
  | 'ConfidentialWithheldFeeHarvestDisabled'
  | 'SupportedSplNeedsSolForNullifierRent'
  | 'InsufficientSolForCleanupTx'
  | 'AbandonedWithSubDustWallet';

export interface TrappedRentWarning {
  account_index: number;
  reason: SkipReason;
  trapped_rent_lamports: number;
  stranded_token_balance: number;
}

export type ReclaimedRentDestination = 'SelfForPrivacyCashSweep' | 'AtomicFlashSponsorRelayer';

export type AccountAction =
  | {
      ShieldSupportedSplThenClose: {
        account_index: number;
        token_amount: number;
        deposit_fee_units: number;
        reclaimed_rent_lamports: number;
        rent_destination: ReclaimedRentDestination;
        via_flash_sponsor: boolean;
      };
    }
  | {
      UnwrapNativeWsolClose: {
        account_index: number;
        reclaimed_lamports: number;
      };
    }
  | {
      CleanupAndClose: {
        account_index: number;
        harvest_transfer_fee: boolean;
        harvest_confidential_fee: boolean;
        apply_confidential_pending: boolean;
        empty_confidential_account: boolean;
        burn_amount: number;
        reclaimed_rent_lamports: number;
      };
    }
  | {
      SkipWithTrappedRent: {
        account_index: number;
        reason: SkipReason;
        trapped_rent_lamports: number;
        stranded_token_balance: number;
      };
    };

export type SolDisposition =
  | {
      SweepExactZeroToPrivacyCash: {
        deposit_lamports: number;
        deposit_fee_lamports: number;
        nullifier_rent_lamports: number;
        total_wallet_tx_fees_lamports: number;
        spl_self_funded_nullifier_rents_lamports: number;
      };
    }
  | {
      FlashSponsoredZeroSolSplOnly: {
        sponsored_spl_count: number;
        sponsor_advance_lamports: number;
        sponsor_reclaimed_rent_lamports: number;
        sponsor_tx_fee_lamports: number;
        sponsor_net_surplus_lamports: number;
      };
    }
  | {
      AbandonSubDustInPlace: {
        abandoned_lamports: number;
        effective_dust_floor_lamports: number;
        total_wallet_tx_fees_lamports: number;
        spl_self_funded_nullifier_rents_lamports: number;
      };
    }
  | 'AlreadyExactZero';

export interface CleanSweepPlan {
  account_actions: AccountAction[];
  warnings: TrappedRentWarning[];
  reclaimed_rent_to_self_lamports: number;
  reclaimed_rent_to_sponsor_lamports: number;
  trapped_rent_lamports: number;
  sol_disposition: SolDisposition;
  expected_post_sweep_sol_lamports: number;
  external_rent_topup_lamports: number;
  dust_sent_to_other_user_wallet_lamports: number;
  retire_wallet_permanently: boolean;
}

export interface CleanSweepCommandOptions {
  submit_self_funded_via_relayer: boolean;
  retirement_reason: string | null;
}

export interface SweepPreviewDto {
  address: string;
  sol_lamports: number;
  token_account_count: number;
  plan: CleanSweepPlan;
  warnings: TrappedRentWarning[];
}

export interface ShieldedSplDepositDto {
  asset_symbol: string;
  amount_units: number;
  signature: string;
}

export interface StealthAutoShieldReportDto {
  stealth_index: number;
  stealth_address: string;
  plan: CleanSweepPlan;
  warnings: TrappedRentWarning[];
  executed_tx_signatures: string[];
  tx_wire_versions: [SolanaTxWireVersion, number][];
  shielded_spl_deposits: ShieldedSplDepositDto[];
  shielded_sol_deposit_lamports: number;
  post_sweep_sol_lamports: number;
  retired_permanently: boolean;
}

export interface CleanSweepExecutionReportDto {
  ghost_id: string;
  ghost_address: string;
  plan: CleanSweepPlan;
  warnings: TrappedRentWarning[];
  executed_tx_signatures: string[];
  tx_wire_versions: [SolanaTxWireVersion, number][];
  shielded_spl_deposits: ShieldedSplDepositDto[];
  shielded_sol_deposit_lamports: number;
  post_sweep_sol_lamports: number;
  retired_permanently: boolean;
  bridge_sessions_revoked: boolean;
}

export interface BridgeStatusDto {
  feature_enabled: boolean;
  active: boolean;
  broadcaster_configured: boolean;
  native_host_name: string;
  ipc_transport: string;
  ipc_endpoint: string | null;
  ipc_error: string | null;
  zero_tcp_ports: boolean;
  pending_approval_count: number;
  windows_registry_path: string;
}

export interface TxInspectionSummary {
  version: 'Legacy' | 'V0' | 'V1Simd0385';
  wire_len: number;
  fee_payer: string;
  required_signers: string[];
  ghost_signer_index: number;
  instruction_count: number;
  static_program_ids: string[];
  address_lookup_table_count: number;
  recent_blockhash: string;
  estimated_max_priority_fee_lamports: number | null;
  compute_unit_limit: number | null;
}

export type BridgeApprovalOperation =
  | { kind: 'connect' }
  | {
      kind: 'sign_message';
      message_len: number;
      utf8_preview: string | null;
      message_sha256_hex: string;
    }
  | { kind: 'sign_transaction'; summary: TxInspectionSummary }
  | { kind: 'sign_all_transactions'; summaries: TxInspectionSummary[] }
  | { kind: 'sign_and_send_transaction'; summary: TxInspectionSummary };

export interface BridgeApprovalRequest {
  approval_id: string;
  request_id: string;
  canonical_origin: string;
  ghost_id: string;
  ghost_label: string;
  ghost_pubkey: string;
  operation: BridgeApprovalOperation;
}

export interface ChromeNativeMessagingManifest {
  name: string;
  description: string;
  path: string;
  type: 'stdio';
  allowed_origins: string[];
}

export type ChromiumBrowserTarget = 'chrome' | 'edge' | 'brave';

export interface BrowserRegistrationStatus {
  browser: ChromiumBrowserTarget;
  registration_location: string;
  registered: boolean;
  registered_manifest_path: string | null;
  matches_expected_manifest: boolean;
}

export interface NativeHostInstallStatus {
  manifest_path: string;
  manifest_exists: boolean;
  manifest_valid: boolean;
  host_executable_path: string | null;
  host_executable_exists: boolean;
  allowed_origins: string[];
  browsers: BrowserRegistrationStatus[];
  installed: boolean;
  error_detail: string | null;
}

// --- Milestone 2.4: In-App Mullvad VPN & Private Top-Up ---

export interface MullvadAccountSummary {
  configured: boolean;
  masked_account_number: string | null;
  wg_public_key_b64: string | null;
  device_id: string | null;
  device_name: string | null;
  assigned_ipv4: string | null;
  assigned_ipv6: string | null;
  expires_at_unix: number | null;
  enabled: boolean;
  daita_enabled: boolean;
  multihop_enabled: boolean;
  entry_relay_hostname: string | null;
  exit_relay_hostname: string | null;
  system_wide_wintun_enabled: boolean;
}

export type MullvadConnectionState =
  | { state: 'disconnected' }
  | { state: 'connecting' }
  | { state: 'connected' }
  | { state: 'failed'; reason: string };

export interface MullvadTunnelStatus {
  connection: MullvadConnectionState;
  kill_switch_armed: boolean;
  daita_active: boolean;
  multihop_active: boolean;
  entry_relay_hostname: string | null;
  exit_relay_hostname: string | null;
  assigned_ipv4: string | null;
  tx_packets: number;
  rx_packets: number;
  daita_tx_padded_bytes: number;
  daita_tx_decoy_packets: number;
  daita_rx_decoy_packets: number;
}

export interface WintunAvailabilityStatus {
  supported_platform: boolean;
  dll_present: boolean;
  dll_path: string | null;
  is_elevated_admin: boolean;
  active: boolean;
  detail: string;
}

export interface MullvadFullStatusDto {
  account: MullvadAccountSummary;
  tunnel: MullvadTunnelStatus;
  wintun: WintunAvailabilityStatus;
  cached_relay_count: number;
  official_onion_url: string;
}

export interface MullvadSettingsUpdate {
  enabled: boolean | null;
  daita_enabled: boolean | null;
  multihop_enabled: boolean | null;
  entry_relay_hostname: string | null | undefined;
  exit_relay_hostname: string | null | undefined;
  system_wide_wintun_enabled: boolean | null;
}

export interface MullvadRelayRecord {
  hostname: string;
  country: string;
  country_code: string;
  city: string;
  city_code: string;
  ipv4_addr: string;
  public_key_b64: string;
  daita_capable: boolean;
  owned: boolean;
  provider: string;
  weight: number;
}

export interface MullvadRelayDirectory {
  ipv4_gateway: string;
  port_ranges: [number, number][];
  relays: MullvadRelayRecord[];
  fetched_at_unix: number;
}

export interface MullvadVoucherRedeemResponseDto {
  time_added_secs: number;
  new_expiry_unix: number;
  status: MullvadFullStatusDto;
}

export interface MullvadConnectResponseDto {
  status: MullvadFullStatusDto;
  wintun_warning: string | null;
}

export interface CreateMullvadAccountResponseDto {
  one_time_account_number: string;
  status: MullvadFullStatusDto;
}

export type TopUpSourceAsset = 'sol' | 'usdc_solana';
export type SwapProviderKind = 'exolix' | 'trocador';

export interface PrivateTopUpQuoteRequest {
  provider: SwapProviderKind;
  source_asset: TopUpSourceAsset;
  exact_xmr_amount: string;
  mullvad_xmr_address: string;
}

export interface PrivateTopUpQuote {
  quote_id: string;
  provider: SwapProviderKind;
  underlying_provider_name: string;
  kyc_rating: string;
  source_asset: TopUpSourceAsset;
  exact_xmr_amount: string;
  mullvad_xmr_address: string;
  required_deposit_display: string;
  required_deposit_units: number;
  recommended_clean_round_funding_units: number;
  expires_at_unix: number;
}

export interface PrivateTopUpTrade {
  trade_id: string;
  provider: SwapProviderKind;
  underlying_provider_name: string;
  kyc_rating: string;
  source_asset: TopUpSourceAsset;
  deposit_address: string;
  exact_deposit_display: string;
  exact_deposit_units: number;
  exact_xmr_amount: string;
  mullvad_xmr_address: string;
  refund_address: string;
  status: string;
  created_at_unix: number;
  expires_at_unix: number;
}

export interface PrivateTopUpExecutionReceiptDto {
  trade: PrivateTopUpTrade;
  burner_ghost_id: string;
  burner_ghost_address: string;
  shield_withdrawal_signature: string;
  deposit_tx_signature: string;
  clean_round_funded_units: number;
}

export interface PrivateTopUpStatus {
  trade_id: string;
  provider: SwapProviderKind;
  status: string;
  is_terminal_success: boolean;
  is_terminal_failed_or_refunded: boolean;
  payout_tx_hash: string | null;
}

export interface PrivateTopUpStatusDto {
  status: PrivateTopUpStatus;
  burner_ghost_id: string | null;
}

// --- Milestone 2.6b: 0%-Fee Private Solana Swaps (Jupiter Swap API V2 Over Tor) ---

export type PrivateSwapSource =
  | { kind: 'shielded_vault' }
  | { kind: 'active_ghost'; ghost_id: string };

export type PrivateSwapDestination =
  | { kind: 'shielded_vault' }
  | { kind: 'new_fresh_ghost'; label: string | null }
  | { kind: 'existing_ghost'; ghost_id: string }
  | { kind: 'ledger_cold_account'; account_id: string }
  | { kind: 'external_address'; address: string };

export interface PrivateSwapQuoteRequest {
  source: PrivateSwapSource;
  destination: PrivateSwapDestination;
  input_asset: string;
  output_asset: string;
  amount_units: number;
  slippage_bps: number | null;
  relayer_url: string | null;
}

export interface PrivateSwapQuoteDto {
  input_asset: string;
  output_asset: string;
  input_mint: string;
  output_mint: string;
  in_amount_units: number;
  out_amount_units: number;
  min_out_amount_units: number;
  slippage_bps: number;
  price_impact_pct: number | null;
  high_price_impact_warning: boolean;
  route_labels: string[];
  router: string | null;
  swap_type: string | null;
  gasless: boolean;
  latet_fee_bps: number;
  router_fee_bps: number;
  signature_fee_lamports: number;
  prioritization_fee_lamports: number;
  rent_fee_lamports: number;
  in_usd_value: number | null;
  out_usd_value: number | null;
  unshield_funding_units: number | null;
  unshield_fee_units: number | null;
  extra_sol_gas_units: number | null;
  estimated_reshield_fee_units: number | null;
  total_shielded_debit_units: number | null;
}

export interface PrivateSwapExecuteRequest {
  source: PrivateSwapSource;
  destination: PrivateSwapDestination;
  input_asset: string;
  output_asset: string;
  amount_units: number;
  expected_out_amount_units: number;
  min_out_amount_units: number;
  slippage_bps: number | null;
  relayer_url: string | null;
}

export interface PrivateSwapReceiptDto {
  input_asset: string;
  output_asset: string;
  in_amount_units: number;
  out_amount_units: number;
  swap_signature: string;
  unshield_signature: string | null;
  transfer_signature: string | null;
  sweep_signatures: string[];
  burner_ghost_id: string | null;
  burner_ghost_address: string | null;
  burner_retired: boolean;
  destination_ghost_id: string | null;
  destination_ghost_address: string | null;
  auto_sweep_pending_recovery: boolean;
  recovery_note: string | null;
}
