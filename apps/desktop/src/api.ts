import { invoke } from '@tauri-apps/api/core';
import type {
  AddCustomRelayerRequest,
  BackgroundSyncStatusDto,
  BridgeApprovalRequest,
  BridgeStatusDto,
  ChromeNativeMessagingManifest,
  ChromiumBrowserTarget,
  CircuitStatusDto,
  CleanSweepCommandOptions,
  CleanSweepExecutionReportDto,
  ClipboardCopyReceipt,
  ClipboardStatus,
  CompartmentBalanceDto,
  CompartmentKind,
  CreateMullvadAccountResponseDto,
  CreateVaultResponseDto,
  GhostCompartmentDto,
  GrossUpQuote,
  GuardrailDecisionDto,
  InflowSource,
  LedgerAddressVerificationDto,
  LedgerAppConfig,
  LedgerColdAccountDto,
  LedgerDeviceInfo,
  LedgerReshieldReceiptDto,
  MaxWithdrawalQuote,
  MullvadConnectResponseDto,
  MullvadFullStatusDto,
  MullvadRelayDirectory,
  MullvadSettingsUpdate,
  MullvadVoucherRedeemResponseDto,
  NativeHostInstallStatus,
  NetworkKind,
  NetworkPrivacyConfig,
  OutflowDestination,
  PreWarmPolicyConfig,
  PrivateSendReceiptDto,
  PrivateSendRequest,
  PrivateSwapExecuteRequest,
  PrivateSwapQuoteDto,
  PrivateSwapQuoteRequest,
  PrivateSwapReceiptDto,
  PrivateTopUpExecutionReceiptDto,
  PrivateTopUpQuote,
  PrivateTopUpQuoteRequest,
  PrivateTopUpStatusDto,
  RelayerListDto,
  ShieldedReceiveAddressDto,
  SplitPlaneHealthDto,
  StealthAutoShieldReportDto,
  StealthReceiveSummary,
  SwapProviderKind,
  SweepPreviewDto,
  SyncShieldedVaultResponseDto,
  TorToggleResponseDto,
  TransportMode,
  VaultStatusDto,
  WalletOverviewDto,
} from './types';

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export const zkApi = {
  getVaultStatus: () => invoke<VaultStatusDto>('get_vault_status'),
  createVault: (password: string, network: NetworkKind) =>
    invoke<CreateVaultResponseDto>('create_vault', { password, network }),
  importVault: (password: string, mnemonic: string, network: NetworkKind) =>
    invoke<WalletOverviewDto>('import_vault', { password, mnemonic, network }),
  unlockVault: (password: string) => invoke<WalletOverviewDto>('unlock_vault', { password }),
  lockVault: () => invoke<VaultStatusDto>('lock_vault'),
  getWalletOverview: () => invoke<WalletOverviewDto>('get_wallet_overview'),

  // Circuit artifact lifecycle & lazy verified Groth16 prover
  getCircuitStatus: () => invoke<CircuitStatusDto>('get_circuit_status'),
  installCircuitArtifactsFromFiles: (wasmSrc: string, zkeySrc: string) =>
    invoke<CircuitStatusDto>('install_circuit_artifacts_from_files', { wasmSrc, zkeySrc }),
  downloadCircuitArtifacts: (wasmUrl: string, zkeyUrl: string) =>
    invoke<CircuitStatusDto>('download_circuit_artifacts', { wasmUrl, zkeyUrl }),
  downloadOfficialCircuitArtifacts: () =>
    invoke<CircuitStatusDto>('download_official_circuit_artifacts'),

  // Live local shielded sync, compartment balances & relayer registry
  syncShieldedVault: (assets: string[] | null = null) =>
    invoke<SyncShieldedVaultResponseDto>('sync_shielded_vault', { assets }),
  getSyncStatus: () => invoke<BackgroundSyncStatusDto>('get_sync_status'),
  setFrontierSyncMode: (enabled: boolean, resetCache = false) =>
    invoke<WalletOverviewDto>('set_frontier_sync_mode', { enabled, resetCache }),
  refreshCompartmentBalance: (kind: CompartmentKind, id: string) =>
    invoke<CompartmentBalanceDto>('refresh_compartment_balance', { kind, id }),
  getShieldedReceiveAddress: () =>
    invoke<ShieldedReceiveAddressDto>('get_shielded_receive_address'),
  listRelayers: () => invoke<RelayerListDto>('list_relayers'),
  addCustomRelayer: (request: AddCustomRelayerRequest) =>
    invoke<RelayerListDto>('add_custom_relayer', { request }),
  setActiveRelayer: (index: number) => invoke<RelayerListDto>('set_active_relayer', { index }),

  // Gross-up quoting & live Private Send
  previewGrossUp: (targetLamports: number) =>
    invoke<GrossUpQuote>('preview_gross_up', { targetLamports }),
  quoteWithdrawal: (
    assetSymbol: string,
    targetNetUnits: number,
    relayerUrl: string | null = null,
  ) =>
    invoke<GrossUpQuote>('quote_withdrawal', {
      assetSymbol,
      targetNetUnits,
      relayerUrl,
    }),
  quoteMaxWithdrawal: (assetSymbol: string, relayerUrl: string | null = null) =>
    invoke<MaxWithdrawalQuote>('quote_max_withdrawal', {
      assetSymbol,
      relayerUrl,
    }),
  executePrivateSend: (request: PrivateSendRequest) =>
    invoke<PrivateSendReceiptDto>('execute_private_send', { request }),

  // Ghost Compartments & Clean Sweep
  createGhostCompartment: (
    label: string,
    fundingCapLamports: number,
    boundOrigin: string | null,
  ) =>
    invoke<GhostCompartmentDto>('create_ghost_compartment', {
      label,
      fundingCapLamports,
      boundOrigin,
    }),
  recordGhostFunding: (ghostId: string, additionalLamports: number) =>
    invoke<GhostCompartmentDto>('record_ghost_funding', {
      ghostId,
      additionalLamports,
    }),
  copyGhostPrivateKey: (ghostId: string, acknowledgedSameAccountWarning: boolean) =>
    invoke<ClipboardCopyReceipt>('copy_ghost_private_key', {
      ghostId,
      acknowledgedSameAccountWarning,
    }),
  retireGhostCompartment: (ghostId: string, reason: string) =>
    invoke<GhostCompartmentDto>('retire_ghost_compartment', { ghostId, reason }),
  previewGhostCleanSweep: (ghostId: string) =>
    invoke<SweepPreviewDto>('preview_ghost_clean_sweep', { ghostId }),
  executeGhostCleanSweepAndRetire: (
    ghostId: string,
    options: CleanSweepCommandOptions | null = null,
  ) =>
    invoke<CleanSweepExecutionReportDto>('execute_ghost_clean_sweep_and_retire', {
      ghostId,
      options,
    }),
  wipeClipboardNow: () => invoke<boolean>('wipe_clipboard_now'),
  getClipboardStatus: () => invoke<ClipboardStatus>('get_clipboard_status'),

  // One-time Stealth Receive & Auto-Shield
  generateStealthReceiveAddress: (label: string) =>
    invoke<StealthReceiveSummary>('generate_stealth_receive_address', { label }),
  retireStealthReceiveAddress: (index: number, reason: string) =>
    invoke<StealthReceiveSummary>('retire_stealth_receive_address', { index, reason }),
  previewStealthAutoShield: (stealthIndex: number) =>
    invoke<SweepPreviewDto>('preview_stealth_auto_shield', { stealthIndex }),
  executeStealthAutoShield: (
    stealthIndex: number,
    options: CleanSweepCommandOptions | null = null,
  ) =>
    invoke<StealthAutoShieldReportDto>('execute_stealth_auto_shield', {
      stealthIndex,
      options,
    }),
  updatePreWarmConfig: (config: PreWarmPolicyConfig) =>
    invoke<PreWarmPolicyConfig>('update_prewarm_config', { config }),

  // Ledger Hardware Cold Vault (USB HID + Versioned v0 Re-Shield)
  scanLedgerDevices: () => invoke<LedgerDeviceInfo[]>('scan_ledger_devices'),
  getLedgerAppConfig: () => invoke<LedgerAppConfig>('get_ledger_app_config'),
  deriveLedgerPubkeyFromDevice: (accountIndex: number, confirmOnDevice: boolean) =>
    invoke<string>('derive_ledger_pubkey_from_device', {
      accountIndex,
      confirmOnDevice,
    }),
  verifyLedgerColdAddressOnDevice: (accountId: string) =>
    invoke<LedgerAddressVerificationDto>('verify_ledger_cold_address_on_device', {
      accountId,
    }),
  executeLedgerColdReshield: (
    accountId: string,
    assetSymbol: string,
    amountUnits: number,
    submitViaRelayer: boolean,
  ) =>
    invoke<LedgerReshieldReceiptDto>('execute_ledger_cold_reshield', {
      accountId,
      assetSymbol,
      amountUnits,
      submitViaRelayer,
    }),
  registerLedgerColdAccount: (label: string, accountIndex: number, pubkeyBase58: string) =>
    invoke<LedgerColdAccountDto>('register_ledger_cold_account', {
      label,
      accountIndex,
      pubkeyBase58,
    }),
  renameLedgerColdAccount: (accountId: string, newLabel: string) =>
    invoke<LedgerColdAccountDto>('rename_ledger_cold_account', {
      accountId,
      newLabel,
    }),
  removeLedgerColdAccount: (accountId: string) =>
    invoke<LedgerColdAccountDto>('remove_ledger_cold_account', { accountId }),
  recordLedgerColdInflow: (accountId: string, source: InflowSource, amountLamports: number) =>
    invoke<LedgerColdAccountDto>('record_ledger_cold_inflow', {
      accountId,
      source,
      amountLamports,
    }),
  evaluateLedgerColdOutflow: (
    accountId: string,
    destination: OutflowDestination,
    amountLamports: number,
  ) =>
    invoke<GuardrailDecisionDto>('evaluate_ledger_cold_outflow', {
      accountId,
      destination,
      amountLamports,
    }),

  // Desktop OPSEC, Hybrid Privacy Network & Chrome Native Messaging Host
  setContentProtection: (enabled: boolean) =>
    invoke<boolean>('set_content_protection', { enabled }),
  setTransportMode: (mode: TransportMode) =>
    invoke<NetworkPrivacyConfig>('set_transport_mode', { mode }),
  updateNetworkPrivacyConfig: (config: NetworkPrivacyConfig) =>
    invoke<NetworkPrivacyConfig>('update_network_privacy_config', { config }),
  getSplitPlaneHealth: () => invoke<SplitPlaneHealthDto>('get_split_plane_health'),
  triggerTorPrewarm: () => invoke<SplitPlaneHealthDto>('trigger_tor_prewarm'),
  enableTorOneClick: (enabled = true) =>
    invoke<TorToggleResponseDto>('enable_tor_one_click', { enabled }),
  rotateTorCircuits: () => invoke<SplitPlaneHealthDto>('rotate_tor_circuits'),
  getBridgeStatus: () => invoke<BridgeStatusDto>('get_bridge_status'),
  listPendingBridgeApprovals: () =>
    invoke<BridgeApprovalRequest[]>('list_pending_bridge_approvals'),
  resolveBridgeApproval: (approvalId: string, approved: boolean) =>
    invoke<boolean>('resolve_bridge_approval', { approvalId, approved }),
  generateChromeNativeManifest: (hostExecutablePath: string, extensionId: string) =>
    invoke<ChromeNativeMessagingManifest>('generate_chrome_native_manifest', {
      hostExecutablePath,
      extensionId,
    }),
  installChromeNativeHost: (
    extensionId: string,
    hostExecutablePath: string | null = null,
    browsers: ChromiumBrowserTarget[] | null = null,
  ) =>
    invoke<NativeHostInstallStatus>('install_chrome_native_host', {
      extensionId,
      hostExecutablePath,
      browsers,
    }),
  getChromeNativeHostInstallStatus: () =>
    invoke<NativeHostInstallStatus>('get_chrome_native_host_install_status'),
  uninstallChromeNativeHost: (
    browsers: ChromiumBrowserTarget[] | null = null,
    removeManifestFile: boolean | null = null,
  ) =>
    invoke<NativeHostInstallStatus>('uninstall_chrome_native_host', {
      browsers,
      removeManifestFile,
    }),

  // Seamless In-App Mullvad VPN & Private Top-Up (Milestone 2.4)
  getMullvadStatus: () => invoke<MullvadFullStatusDto>('get_mullvad_status'),
  setMullvadAccount: (accountNumber: string, verifyOverTor = true) =>
    invoke<MullvadFullStatusDto>('set_mullvad_account', {
      accountNumber,
      verifyOverTor,
    }),
  createMullvadAccountOverTor: () =>
    invoke<CreateMullvadAccountResponseDto>('create_mullvad_account_over_tor'),
  copyMullvadAccountNumber: () =>
    invoke<ClipboardCopyReceipt>('copy_mullvad_account_number'),
  clearMullvadAccount: (revokeDeviceOverTor = true) =>
    invoke<MullvadFullStatusDto>('clear_mullvad_account', {
      revokeDeviceOverTor,
    }),
  redeemMullvadVoucher: (voucherCode: string) =>
    invoke<MullvadVoucherRedeemResponseDto>('redeem_mullvad_voucher', {
      voucherCode,
    }),
  rotateMullvadWgKey: () => invoke<MullvadFullStatusDto>('rotate_mullvad_wg_key'),
  fetchMullvadRelays: () => invoke<MullvadRelayDirectory>('fetch_mullvad_relays'),
  updateMullvadSettings: (update: MullvadSettingsUpdate) =>
    invoke<MullvadFullStatusDto>('update_mullvad_settings', { update }),
  connectMullvadVpn: () => invoke<MullvadConnectResponseDto>('connect_mullvad_vpn'),
  disconnectMullvadVpn: () => invoke<MullvadFullStatusDto>('disconnect_mullvad_vpn'),
  quoteMullvadPrivateTopup: (
    request: PrivateTopUpQuoteRequest,
    exolixApiKey: string | null = null,
    trocadorApiKey: string | null = null,
  ) =>
    invoke<PrivateTopUpQuote>('quote_mullvad_private_topup', {
      request,
      exolixApiKey,
      trocadorApiKey,
    }),
  executeMullvadPrivateTopup: (
    quote: PrivateTopUpQuote,
    relayerUrl: string | null = null,
    exolixApiKey: string | null = null,
    trocadorApiKey: string | null = null,
  ) =>
    invoke<PrivateTopUpExecutionReceiptDto>('execute_mullvad_private_topup', {
      quote,
      relayerUrl,
      exolixApiKey,
      trocadorApiKey,
    }),
  checkMullvadTopupStatus: (
    provider: SwapProviderKind,
    tradeId: string,
    exolixApiKey: string | null = null,
    trocadorApiKey: string | null = null,
  ) =>
    invoke<PrivateTopUpStatusDto>('check_mullvad_topup_status', {
      provider,
      tradeId,
      exolixApiKey,
      trocadorApiKey,
    }),

  // 0%-Fee Private Solana Swaps via Jupiter Swap API V2 Over Tor (Milestone 2.6b)
  quotePrivateJupiterSwap: (request: PrivateSwapQuoteRequest) =>
    invoke<PrivateSwapQuoteDto>('quote_private_jupiter_swap', { request }),
  executePrivateJupiterSwap: (request: PrivateSwapExecuteRequest) =>
    invoke<PrivateSwapReceiptDto>('execute_private_jupiter_swap', { request }),
};
