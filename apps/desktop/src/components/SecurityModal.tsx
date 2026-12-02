import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { zkApi } from '../api';
import { FEATURES } from '../features';
import {
  copyPublicText,
  formatSol,
  formatUnitsExact,
  parseAmountToUnits,
  parseAmountToUnitsWithZero,
  shortAddr,
} from '../format';
import type {
  BackgroundSyncStatusDto,
  BridgeStatusDto,
  ChromiumBrowserTarget,
  CircuitStatusDto,
  ClipboardCopyReceipt,
  MullvadFullStatusDto,
  MullvadRelayDirectory,
  MullvadSettingsUpdate,
  NativeHostInstallStatus,
  NetworkPrivacyConfig,
  PreWarmPolicyConfig,
  PrivateTopUpExecutionReceiptDto,
  PrivateTopUpQuote,
  PrivateTopUpStatusDto,
  SplitPlaneHealthDto,
  SwapProviderKind,
  TopUpSourceAsset,
  TransportMode,
  WalletOverviewDto,
} from '../types';
import {
  IconCheck,
  IconChevronDown,
  IconClose,
  IconCopy,
  IconGlobe,
  IconLayers,
  IconLock,
  IconRefresh,
  IconShield,
  IconSliders,
} from './Icons';

export type SecurityTab = 'protection' | 'vpn' | 'sync' | 'advanced';

export interface SecurityModalProps {
  overview: WalletOverviewDto;
  splitPlaneHealth: SplitPlaneHealthDto | null;
  mullvadStatus: MullvadFullStatusDto | null;
  circuitStatus: CircuitStatusDto | null;
  syncStatus: BackgroundSyncStatusDto | null;
  bridgeStatus: BridgeStatusDto | null;
  nativeHostStatus: NativeHostInstallStatus | null;
  clipSecondsLeft: number;
  syncing: boolean;
  busyAction: string | null;
  onClose: () => void;
  onEnableTorOneClick: (enabled: boolean) => Promise<void>;
  onRotateTorCircuits: () => Promise<void>;
  onTriggerTorPrewarm: () => Promise<void>;
  onUpdateNetworkConfig: (config: NetworkPrivacyConfig) => Promise<void>;
  onSyncShielded: () => Promise<void>;
  onSetFrontierSyncMode: (enabled: boolean, resetCache: boolean) => Promise<void>;
  onInstallCircuitsFromFiles: (wasmSrc: string, zkeySrc: string) => Promise<void>;
  onDownloadCircuits: (wasmUrl: string, zkeyUrl: string) => Promise<void>;
  onDownloadOfficialCircuits: () => Promise<void>;
  onInstallNativeHost: (
    extensionId: string,
    hostExecutablePath: string | null,
    browsers: ChromiumBrowserTarget[],
  ) => Promise<void>;
  onUninstallNativeHost: (
    browsers: ChromiumBrowserTarget[],
    removeManifest: boolean,
  ) => Promise<void>;
  onToggleContentProtection: (enabled: boolean) => Promise<void>;
  onWipeClipboard: () => Promise<void>;
  onClipboardReceipt: (receipt: ClipboardCopyReceipt) => void;
  onUpdatePreWarmConfig: (config: PreWarmPolicyConfig) => Promise<void>;
  onRefreshMullvad: () => Promise<void>;
  onRefreshAll: () => Promise<void>;
  onToast: (message: string, kind?: 'info' | 'success' | 'error') => void;
  onLock: () => void;
}

function formatAccountSpaced(raw: string): string {
  const digits = raw.replace(/\D/g, '');
  if (digits.length !== 16) return raw;
  return `${digits.slice(0, 4)} ${digits.slice(4, 8)} ${digits.slice(8, 12)} ${digits.slice(12, 16)}`;
}

function formatDaysRemaining(unix: number | null): { label: string; active: boolean; expired: boolean } {
  if (unix === null) {
    return { label: 'Saved offline', active: false, expired: false };
  }
  const diffMs = unix * 1000 - Date.now();
  if (diffMs <= 0) {
    return { label: 'No time left', active: false, expired: true };
  }
  const days = Math.ceil(diffMs / (86_400 * 1000));
  return {
    label: days === 1 ? '1 day left' : `${days} days left`,
    active: true,
    expired: false,
  };
}

function sanitizeShortError(raw: string | null | undefined): string {
  if (!raw) return '';
  const cleaned = raw.replace(/[\r\n\t]+/g, ' ').trim();
  return cleaned.length > 180 ? `${cleaned.slice(0, 177)}…` : cleaned;
}

export function SecurityModal({
  overview,
  splitPlaneHealth,
  mullvadStatus,
  circuitStatus,
  syncStatus,
  bridgeStatus,
  nativeHostStatus,
  clipSecondsLeft,
  syncing,
  busyAction,
  onClose,
  onEnableTorOneClick,
  onRotateTorCircuits,
  onTriggerTorPrewarm,
  onUpdateNetworkConfig,
  onSyncShielded,
  onSetFrontierSyncMode,
  onInstallCircuitsFromFiles,
  onDownloadCircuits,
  onDownloadOfficialCircuits,
  onInstallNativeHost,
  onUninstallNativeHost,
  onToggleContentProtection,
  onWipeClipboard,
  onClipboardReceipt,
  onUpdatePreWarmConfig,
  onRefreshMullvad,
  onRefreshAll,
  onToast,
  onLock,
}: SecurityModalProps) {
  const [tab, setTab] = useState<SecurityTab>('protection');
  const [ohttpExpanded, setOhttpExpanded] = useState(false);
  const [advancedCircuitsOpen, setAdvancedCircuitsOpen] = useState(false);
  const [confirmSyncSwitch, setConfirmSyncSwitch] = useState(false);

  // Committed network config
  const net = overview.opsec.network_privacy;
  const [ohttpRelayUrl, setOhttpRelayUrl] = useState(net.ohttp_relay_url ?? '');
  const [ohttpGatewayUrl, setOhttpGatewayUrl] = useState(net.ohttp_gateway_url ?? '');
  const [ohttpKeyConfigUrl, setOhttpKeyConfigUrl] = useState(net.ohttp_key_config_url ?? '');
  const [onionGatewayUrl, setOnionGatewayUrl] = useState(net.onion_gateway_url ?? '');
  const [onionGatewayKeyUrl, setOnionGatewayKeyUrl] = useState(
    net.onion_gateway_key_config_url ?? '',
  );
  const [rpcUrl, setRpcUrl] = useState(net.rpc_url ?? '');
  const [customOnionRpcUrl, setCustomOnionRpcUrl] = useState(net.custom_onion_rpc_url ?? '');

  // Circuit artifact inputs (Advanced collapsible)
  const [wasmSrc, setWasmSrc] = useState('');
  const [zkeySrc, setZkeySrc] = useState('');
  const [wasmUrl, setWasmUrl] = useState('');
  const [zkeyUrl, setZkeyUrl] = useState('');

  // Chrome Companion Bridge inputs
  const [extId, setExtId] = useState('');
  const [hostExePath, setHostExePath] = useState('');
  const [browsers, setBrowsers] = useState<ChromiumBrowserTarget[]>(['chrome']);

  // Pre-warming budget form
  const pw = overview.prewarm_config;
  const [pwEnabled, setPwEnabled] = useState(pw.enabled);
  const [pwMaxReady, setPwMaxReady] = useState(String(pw.max_ready_ghosts));
  const [pwFeeBudgetSol, setPwFeeBudgetSol] = useState(
    formatUnitsExact(pw.max_fee_budget_lamports, 9),
  );
  const [pwChunkSol, setPwChunkSol] = useState(formatUnitsExact(pw.chunk_lamports, 9));
  const [pwCapSol, setPwCapSol] = useState(formatUnitsExact(pw.per_ghost_funding_cap_lamports, 9));

  // Mullvad VPN state
  const [localBusy, setLocalBusy] = useState<string | null>(null);
  const [relays, setRelays] = useState<MullvadRelayDirectory | null>(null);
  const relaysAutoFetchedRef = useRef(false);
  const [editingAccount, setEditingAccount] = useState(false);
  const [showAddTimeInline, setShowAddTimeInline] = useState(false);
  const [showAccountMenu, setShowAccountMenu] = useState(false);
  const [confirmWipeAccount, setConfirmWipeAccount] = useState(false);
  const [addTimeMode, setAddTimeMode] = useState<'wallet' | 'voucher'>('wallet');
  const [showProviderToggle, setShowProviderToggle] = useState(false);

  // Secret inputs + one-time reveal — ALWAYS wiped on submit, tab switch, modal close, and unmount!
  const [acctInput, setAcctInput] = useState('');
  const acctInputRef = useRef<HTMLInputElement | null>(null);
  const [voucherInput, setVoucherInput] = useState('');
  const voucherInputRef = useRef<HTMLInputElement | null>(null);
  const [trocadorKey, setTrocadorKey] = useState('');
  const trocadorKeyRef = useRef<HTMLInputElement | null>(null);
  const [oneTimeAcct, setOneTimeAcct] = useState<string | null>(null);

  // Private Top-Up state
  const [topupProvider, setTopupProvider] = useState<SwapProviderKind>('exolix');
  const [topupAsset, setTopupAsset] = useState<TopUpSourceAsset>('sol');
  const [xmrAddress, setXmrAddress] = useState('');
  const [xmrAmount, setXmrAmount] = useState('');
  const [quote, setQuote] = useState<PrivateTopUpQuote | null>(null);
  const [receipt, setReceipt] = useState<PrivateTopUpExecutionReceiptDto | null>(null);
  const [topupStatus, setTopupStatus] = useState<PrivateTopUpStatusDto | null>(null);

  const isMountedRef = useRef(true);

  const clearAcctInput = useCallback(() => {
    setAcctInput('');
    if (acctInputRef.current) acctInputRef.current.value = '';
  }, []);

  const clearAddTimeSecrets = useCallback(() => {
    setVoucherInput('');
    if (voucherInputRef.current) voucherInputRef.current.value = '';
    setTrocadorKey('');
    if (trocadorKeyRef.current) trocadorKeyRef.current.value = '';
  }, []);

  const clearAllSecretInputs = useCallback(() => {
    clearAcctInput();
    clearAddTimeSecrets();
    setOneTimeAcct(null);
  }, [clearAcctInput, clearAddTimeSecrets]);

  // Wipe sensitive DOM refs & state on unmount.
  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      if (acctInputRef.current) acctInputRef.current.value = '';
      if (voucherInputRef.current) voucherInputRef.current.value = '';
      if (trocadorKeyRef.current) trocadorKeyRef.current.value = '';
    };
  }, []);

  useEffect(() => {
    setOhttpRelayUrl(net.ohttp_relay_url ?? '');
    setOhttpGatewayUrl(net.ohttp_gateway_url ?? '');
    setOhttpKeyConfigUrl(net.ohttp_key_config_url ?? '');
    setOnionGatewayUrl(net.onion_gateway_url ?? '');
    setOnionGatewayKeyUrl(net.onion_gateway_key_config_url ?? '');
    setRpcUrl(net.rpc_url ?? '');
    setCustomOnionRpcUrl(net.custom_onion_rpc_url ?? '');
  }, [net]);

  useEffect(() => {
    setPwEnabled(pw.enabled);
    setPwMaxReady(String(pw.max_ready_ghosts));
    setPwFeeBudgetSol(formatUnitsExact(pw.max_fee_budget_lamports, 9));
    setPwChunkSol(formatUnitsExact(pw.chunk_lamports, 9));
    setPwCapSol(formatUnitsExact(pw.per_ghost_funding_cap_lamports, 9));
  }, [pw]);

  // Derived statuses (Red-Team HIGH-1: strictly gate Tor readiness on active Tor mode & disarmed kill-switch!)
  const acct = mullvadStatus?.account ?? null;
  const tunnel = mullvadStatus?.tunnel ?? null;
  const mullvadConnected = tunnel?.connection.state === 'connected';
  const mullvadKillSwitchArmed = Boolean(tunnel?.kill_switch_armed) && !mullvadConnected;

  const torStatus = splitPlaneHealth?.plane2_tor_status ?? { state: 'idle' as const };
  const torModeOn =
    net.mode === 'embedded_arti_tor' ||
    net.mode === 'zero_vps_mullvad_tor' ||
    net.mode === 'zero_vps_split_plane';
  const torActiveInMode =
    torModeOn ||
    (net.mode === 'plan_a_split_plane' &&
      (Boolean(splitPlaneHealth?.onion_gateway_configured) ||
        Boolean(splitPlaneHealth?.custom_onion_rpc_active)));
  const torReady = torActiveInMode && !mullvadKillSwitchArmed && torStatus.state === 'ready';
  const torBootstrapping =
    torActiveInMode && !mullvadKillSwitchArmed && torStatus.state === 'bootstrapping';
  const ohttpReady =
    splitPlaneHealth?.plane1_ohttp_ready === true &&
    net.mode !== 'zero_vps_mullvad_tor' &&
    net.mode !== 'zero_vps_split_plane';
  const ohttpConfigured = Boolean(net.ohttp_relay_url && net.ohttp_key_config_url);

  const expiryInfo = formatDaysRemaining(acct?.expires_at_unix ?? null);
  const hasActiveVpnTime = Boolean(acct?.configured && expiryInfo.active);
  const isVpnSetupFlow = !acct?.configured || (!mullvadConnected && expiryInfo.expired);
  const canConnectStep3 = Boolean(
    acct?.configured && (expiryInfo.active || acct.expires_at_unix === null),
  );

  const captureOk = overview.opsec.content_protected;
  const circuitsOk = circuitStatus?.status === 'ready';
  const bridgeFeatureActive =
    FEATURES.browserBridgeUi && (bridgeStatus ? bridgeStatus.feature_enabled : true);
  const bridgeError = bridgeFeatureActive ? (bridgeStatus?.ipc_error ?? null) : null;
  const bridgeOk = bridgeFeatureActive
    ? Boolean(bridgeStatus?.active && !bridgeStatus?.ipc_error && bridgeStatus?.zero_tcp_ports)
    : true;
  const overallOk = splitPlaneHealth?.overall_shield_ok === true;

  const jitterEnabled = net.broadcast_jitter?.enabled === true;
  const paddingBytes = net.padding_bucket_bytes ?? 4096;
  const decoyEnabled = net.decoy_polling.enabled;

  // Prevent accidental dismiss or tab switch during paid Private Top-Up, Tor Account Creation, or Circuit Download/Import (Red-Team MEDIUM-2)!
  const modalLocked =
    localBusy === 'topup-exec' ||
    localBusy === 'mv-create' ||
    busyAction === 'circuits-official' ||
    busyAction === 'circuits-download' ||
    busyAction === 'circuits-import';

  const anyBusy = localBusy !== null || busyAction !== null;

  const handleRequestClose = useCallback(() => {
    if (modalLocked) return;
    clearAllSecretInputs();
    onClose();
  }, [modalLocked, clearAllSecretInputs, onClose]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !modalLocked) {
        e.preventDefault();
        handleRequestClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [modalLocked, handleRequestClose]);

  // Auto-fetch Mullvad WireGuard relays over Tor once when opening the VPN tab if uncached (Red-Team HIGH-1: strictly when Tor is active in current mode and kill-switch is not blocking).
  useEffect(() => {
    if (tab !== 'vpn') return;
    if (relays !== null || relaysAutoFetchedRef.current) return;
    const torUsableForRelays = (torActiveInMode && torReady) || mullvadConnected;
    if (!torUsableForRelays || mullvadKillSwitchArmed) return;
    relaysAutoFetchedRef.current = true;
    let active = true;
    setLocalBusy('relays-auto');
    void zkApi
      .fetchMullvadRelays()
      .then((dir) => {
        if (active) {
          setRelays(dir);
          void onRefreshMullvad();
        }
      })
      .catch(() => {
        // Allow retry if user reconnects Tor later.
        relaysAutoFetchedRef.current = false;
      })
      .finally(() => {
        if (active) {
          setLocalBusy((cur) => (cur === 'relays-auto' ? null : cur));
        }
      });
    return () => {
      active = false;
    };
  }, [tab, relays, torActiveInMode, torReady, mullvadConnected, mullvadKillSwitchArmed, onRefreshMullvad]);

  function switchTab(next: SecurityTab) {
    if (next === tab || modalLocked) return;
    clearAllSecretInputs();
    setConfirmSyncSwitch(false);
    setConfirmWipeAccount(false);
    setShowAccountMenu(false);
    setTab(next);
  }

  function buildCommittedNetToggle(overrides: Partial<NetworkPrivacyConfig>): NetworkPrivacyConfig {
    return {
      ...net,
      padding_bucket_bytes: paddingBytes,
      broadcast_jitter: net.broadcast_jitter ?? {
        enabled: false,
        min_delay_ms: 2000,
        max_delay_ms: 15000,
      },
      decoy_polling: net.decoy_polling,
      ...overrides,
    };
  }

  // Protection tab header title + concise 1-line subtitle (Red-Team HIGH-1 & LOW-1: check kill-switch & local guards BEFORE green Tor status!)
  const protectionHeader = useMemo(() => {
    if (mullvadKillSwitchArmed) {
      return {
        dot: 'sv-dot-red',
        title: 'VPN Kill-Switch Active',
        subtitle: 'Traffic is blocked until Mullvad VPN reconnects or you disarm the kill-switch. Zero clearnet fallback.',
      };
    }
    if (!captureOk) {
      return {
        dot: 'sv-dot-red',
        title: 'Device Guard Attention Needed',
        subtitle:
          'Screen Capture Lock is paused — re-enable it below to block screenshots and screen recorders.',
      };
    }
    if (FEATURES.browserBridgeUi && Boolean(bridgeError)) {
      return {
        dot: 'sv-dot-red',
        title: 'Device Guard Attention Needed',
        subtitle: 'Chrome Companion Bridge IPC reported an error — check the Advanced tab.',
      };
    }
    if (mullvadConnected && torReady) {
      return {
        dot: 'sv-dot-sage sv-pulse',
        title: 'Protected via VPN + Tor',
        subtitle: 'Your ISP sees only encrypted Mullvad WireGuard traffic; Solana sees isolated Tor exits.',
      };
    }
    if (torReady && torActiveInMode) {
      return {
        dot: 'sv-dot-sage sv-pulse',
        title: 'Protected via Tor',
        subtitle: 'Every wallet compartment routes over its own isolated Arti Tor circuit.',
      };
    }
    if (torBootstrapping) {
      return {
        dot: 'sv-dot-amber sv-pulse',
        title: 'Connecting to Tor…',
        subtitle: `Establishing encrypted Tor guard circuits (${torStatus.state === 'bootstrapping' ? torStatus.progress_pct : 0}%). Traffic stays blocked until ready.`,
      };
    }
    if (overallOk) {
      return {
        dot: 'sv-dot-sage sv-pulse',
        title: 'Protected via Relay',
        subtitle: 'Requests route privately through your configured OHTTP split relay.',
      };
    }
    if (!torActiveInMode && !ohttpReady) {
      return {
        dot: 'sv-dot-red',
        title: 'Protection Off — Traffic Blocked',
        subtitle: 'LATET fails closed and never uses clearnet. Turn on Arti Tor below in 1 click.',
      };
    }
    return {
      dot: 'sv-dot-amber',
      title: 'Protection Needs Attention',
      subtitle: 'Enable Arti Tor or finish configuring your optional split relay below.',
    };
  }, [
    mullvadKillSwitchArmed,
    captureOk,
    bridgeError,
    mullvadConnected,
    torReady,
    torActiveInMode,
    torBootstrapping,
    torStatus,
    overallOk,
    ohttpReady,
  ]);

  // Connected relay human-readable label (e.g. "Stockholm, Sweden · se-sto-wg-001")
  const connectedRelayRecord = useMemo(() => {
    const host = tunnel?.entry_relay_hostname ?? acct?.entry_relay_hostname;
    if (!host || !relays) return null;
    return relays.relays.find((r) => r.hostname === host) ?? null;
  }, [tunnel?.entry_relay_hostname, acct?.entry_relay_hostname, relays]);

  const eligibleEntryRelays = useMemo(
    () => (relays?.relays ?? []).filter((r) => (acct?.daita_enabled ? r.daita_capable : true)),
    [relays, acct?.daita_enabled],
  );
  const exitRelays = useMemo(
    () => (relays?.relays ?? []).filter((r) => r.hostname !== (acct?.entry_relay_hostname ?? '')),
    [relays, acct?.entry_relay_hostname],
  );

  // --- Handlers ---

  async function handleSaveOhttpRelay() {
    const hasRelay = ohttpRelayUrl.trim().length > 0;
    const hasKeys = ohttpKeyConfigUrl.trim().length > 0;
    if (hasRelay !== hasKeys) {
      onToast('Enter both Relay URL and Key Config URL to enable OHTTP', 'error');
      return;
    }
    const nextMode: TransportMode =
      !torModeOn && hasRelay && hasKeys ? 'plan_a_split_plane' : net.mode;
    await onUpdateNetworkConfig(
      buildCommittedNetToggle({
        mode: nextMode,
        ohttp_relay_url: ohttpRelayUrl.trim() || null,
        ohttp_gateway_url: ohttpGatewayUrl.trim() || null,
        ohttp_key_config_url: ohttpKeyConfigUrl.trim() || null,
        onion_gateway_url: onionGatewayUrl.trim() || null,
        onion_gateway_key_config_url: onionGatewayKeyUrl.trim() || null,
      }),
    );
  }

  async function handleSaveCustomNode() {
    await onUpdateNetworkConfig(
      buildCommittedNetToggle({
        rpc_url: rpcUrl.trim() || null,
        custom_onion_rpc_url: customOnionRpcUrl.trim() || null,
      }),
    );
  }

  async function handleCreateMullvadAccount() {
    setLocalBusy('mv-create');
    try {
      const res = await zkApi.createMullvadAccountOverTor();
      if (!isMountedRef.current) return;
      setOneTimeAcct(res.one_time_account_number);
      setEditingAccount(false);
      await onRefreshMullvad();
      onToast('Created anonymous Mullvad account over Tor and saved in encrypted vault', 'success');
    } catch (e) {
      if (isMountedRef.current) {
        onToast(String(e), 'error');
      }
    } finally {
      if (isMountedRef.current) {
        setLocalBusy(null);
      }
    }
  }

  // Red-Team MEDIUM-5: explicit user-initiated VPN kill-switch disarm that exits Zero-VPS modes
  // into fail-closed PlanASplitPlane (zero silent clearnet Tor Guard downgrade!) and disables Mullvad.
  async function handleDisarmVpnKillSwitch() {
    setLocalBusy('mv-disarm');
    try {
      if (net.mode === 'zero_vps_mullvad_tor' || net.mode === 'zero_vps_split_plane') {
        await zkApi.updateNetworkPrivacyConfig(
          buildCommittedNetToggle({ mode: 'plan_a_split_plane' }),
        );
      }
      await zkApi.disconnectMullvadVpn();
      await onRefreshAll();
      await onRefreshMullvad();
      onToast('VPN kill-switch disarmed (traffic remains fail-closed until you enable Tor or reconnect VPN)', 'info');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleCopyStoredMullvadAccount() {
    setLocalBusy('mv-copy');
    try {
      const rec = await zkApi.copyMullvadAccountNumber();
      onClipboardReceipt(rec);
      onToast('Account number copied (Win+V blocked · auto-wipes in 30s)', 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleSaveAccount(verifyOverTor: boolean) {
    const raw = acctInput.trim();
    setAcctInput('');
    if (acctInputRef.current) acctInputRef.current.value = '';
    if (!raw) {
      onToast('Paste your 16-digit Mullvad account number', 'error');
      return;
    }
    setLocalBusy('mv-account');
    try {
      await zkApi.setMullvadAccount(raw, verifyOverTor);
      setEditingAccount(false);
      setOneTimeAcct(null);
      await onRefreshMullvad();
      onToast(
        verifyOverTor
          ? 'Mullvad account verified over Tor and encrypted in vault'
          : 'Mullvad account saved offline in encrypted vault',
        'success',
      );
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleWipeMullvadAccount() {
    setLocalBusy('mv-wipe');
    try {
      await zkApi.clearMullvadAccount(true);
      clearAllSecretInputs();
      setConfirmWipeAccount(false);
      setShowAccountMenu(false);
      setEditingAccount(false);
      setShowAddTimeInline(false);
      await onRefreshAll();
      await onRefreshMullvad();
      onToast('Wiped Mullvad account and WireGuard private key from vault', 'info');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleRotateWgKey() {
    setLocalBusy('mv-rotate-wg');
    try {
      await zkApi.rotateMullvadWgKey();
      await onRefreshMullvad();
      onToast('Rotated WireGuard X25519 key over Tor', 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleRedeemVoucher() {
    const raw = voucherInput.trim();
    setVoucherInput('');
    if (voucherInputRef.current) voucherInputRef.current.value = '';
    if (!raw) {
      onToast('Enter a 16-character Mullvad voucher code', 'error');
      return;
    }
    setLocalBusy('mv-voucher');
    try {
      const res = await zkApi.redeemMullvadVoucher(raw);
      await onRefreshMullvad();
      const addedDays = Math.round(res.time_added_secs / 86_400);
      setShowAddTimeInline(false);
      onToast(`Added +${addedDays} days to your Mullvad account over Tor`, 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleFetchTopUpQuote() {
    setQuote(null);
    setLocalBusy('topup-quote');
    try {
      const q = await zkApi.quoteMullvadPrivateTopup(
        {
          provider: topupProvider,
          source_asset: topupAsset,
          exact_xmr_amount: xmrAmount.trim(),
          mullvad_xmr_address: xmrAddress.trim(),
        },
        null,
        trocadorKey.trim() || null,
      );
      setQuote(q);
      onToast(`Fixed quote ready via ${q.underlying_provider_name} (${q.kyc_rating}-rated)`, 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleExecuteTopUp() {
    if (!quote) return;
    setLocalBusy('topup-exec');
    try {
      const exec = await zkApi.executeMullvadPrivateTopup(
        quote,
        null,
        null,
        trocadorKey.trim() || null,
      );
      setReceipt(exec);
      setQuote(null);
      if (exec.trade.provider !== 'trocador') {
        setTrocadorKey('');
        if (trocadorKeyRef.current) trocadorKeyRef.current.value = '';
      }
      await onRefreshAll();
      onToast('Payment submitted privately via disposable burner Ghost', 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleCheckTopUpStatus() {
    if (!receipt) return;
    setLocalBusy('topup-status');
    try {
      const st = await zkApi.checkMullvadTopupStatus(
        receipt.trade.provider,
        receipt.trade.trade_id,
        null,
        trocadorKey.trim() || null,
      );
      setTopupStatus(st);
      if (st.status.is_terminal_success) {
        await onRefreshMullvad();
      }
      onToast(`Swap status: ${st.status.status}`, st.status.is_terminal_success ? 'success' : 'info');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleSweepChangeBack() {
    if (!receipt) return;
    setLocalBusy('topup-sweep');
    try {
      await zkApi.executeGhostCleanSweepAndRetire(receipt.burner_ghost_id, {
        submit_self_funded_via_relayer: false,
        retirement_reason: `Mullvad Private Top-Up (${receipt.trade.trade_id}) complete`,
      });
      setTrocadorKey('');
      if (trocadorKeyRef.current) trocadorKeyRef.current.value = '';
      await onRefreshAll();
      onToast('Swept leftover change back into Shielded Vault and retired burner', 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleCopyOnion() {
    const onion =
      mullvadStatus?.official_onion_url ??
      'http://o54hon2e2vj6c7m3aqqu6uyece65by3vgoxxhlqlsvkmacw6a7m7kiad.onion';
    const ok = await copyPublicText(onion);
    onToast(
      ok
        ? 'Copied Mullvad official .onion URL (open in Tor Browser)'
        : 'Could not copy Mullvad .onion URL',
      ok ? 'success' : 'error',
    );
  }

  async function applyMullvadSettings(partial: Partial<MullvadSettingsUpdate>) {
    setLocalBusy('mv-settings');
    try {
      await zkApi.updateMullvadSettings({
        enabled: partial.enabled ?? null,
        daita_enabled: partial.daita_enabled ?? null,
        multihop_enabled: partial.multihop_enabled ?? null,
        entry_relay_hostname: partial.entry_relay_hostname,
        exit_relay_hostname: partial.exit_relay_hostname,
        system_wide_wintun_enabled: partial.system_wide_wintun_enabled ?? null,
      });
      await onRefreshAll();
      await onRefreshMullvad();
      onToast('Updated Mullvad VPN settings', 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleConnectToggle() {
    setLocalBusy('mv-connect');
    try {
      if (mullvadConnected) {
        await zkApi.disconnectMullvadVpn();
        await onRefreshAll();
        await onRefreshMullvad();
        onToast('Disconnected Mullvad VPN', 'info');
      } else {
        const res = await zkApi.connectMullvadVpn();
        await onRefreshAll();
        await onRefreshMullvad();
        if (res.wintun_warning) {
          onToast(res.wintun_warning, 'info');
        } else {
          onToast('Connected encrypted Mullvad WireGuard tunnel', 'success');
        }
      }
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  async function handleRefreshRelaysManual() {
    setLocalBusy('mv-relays');
    try {
      const dir = await zkApi.fetchMullvadRelays();
      setRelays(dir);
      relaysAutoFetchedRef.current = true;
      await onRefreshMullvad();
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setLocalBusy(null);
    }
  }

  function toggleBrowser(target: ChromiumBrowserTarget) {
    setBrowsers((prev) =>
      prev.includes(target)
        ? prev.length > 1
          ? prev.filter((b) => b !== target)
          : prev
        : [...prev, target],
    );
  }

  async function savePreWarm() {
    if (!/^\d+$/.test(pwMaxReady.trim())) {
      onToast('Max ready ghosts must be a whole number (0–5)', 'error');
      return;
    }
    const maxReady = Number.parseInt(pwMaxReady.trim(), 10);
    if (maxReady < 0 || maxReady > 5) {
      onToast('Max ready ghosts must be between 0 and 5', 'error');
      return;
    }
    const feeBudgetLamports = parseAmountToUnitsWithZero(pwFeeBudgetSol, 9, true);
    if (feeBudgetLamports === null) {
      onToast('Invalid fee budget SOL amount', 'error');
      return;
    }
    const chunkLamports = parseAmountToUnits(pwChunkSol, 9);
    if (chunkLamports === null) {
      onToast('Chunk size must be a positive SOL amount', 'error');
      return;
    }
    const capLamports = parseAmountToUnits(pwCapSol, 9);
    if (capLamports === null || capLamports < chunkLamports) {
      onToast('Per-Ghost cap must be a valid SOL amount >= chunk size', 'error');
      return;
    }
    await onUpdatePreWarmConfig({
      enabled: pwEnabled,
      max_ready_ghosts: maxReady,
      max_fee_budget_lamports: feeBudgetLamports,
      chunk_lamports: chunkLamports,
      per_ghost_funding_cap_lamports: capLamports,
    });
  }

  // Reusable Step 2 "Add Time" panel (used in guided setup AND inline from Active VPN bar)
  function renderAddTimePanel(stepDisabled = false) {
    const controlsDisabled = anyBusy || stepDisabled;
    const assetLabel = quote?.source_asset === 'usdc_solana' ? 'USDC' : 'SOL';
    const assetDecimals = quote?.source_asset === 'usdc_solana' ? 6 : 9;
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="sv-seg-pills">
          <button
            type="button"
            className={`sv-seg-pill ${addTimeMode === 'wallet' ? 'active' : ''}`}
            disabled={modalLocked || stepDisabled}
            onClick={() => {
              setVoucherInput('');
              if (voucherInputRef.current) voucherInputRef.current.value = '';
              setAddTimeMode('wallet');
            }}
          >
            Pay with Wallet
          </button>
          <button
            type="button"
            className={`sv-seg-pill ${addTimeMode === 'voucher' ? 'active' : ''}`}
            disabled={modalLocked || stepDisabled}
            onClick={() => {
              setTrocadorKey('');
              if (trocadorKeyRef.current) trocadorKeyRef.current.value = '';
              setAddTimeMode('voucher');
            }}
          >
            Redeem Voucher
          </button>
        </div>

        {addTimeMode === 'wallet' ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              <div className="sv-seg-pills sv-seg-pills-sm">
                <button
                  type="button"
                  className={`sv-seg-pill ${topupAsset === 'sol' ? 'active' : ''}`}
                  disabled={controlsDisabled}
                  onClick={() => {
                    setTopupAsset('sol');
                    setQuote(null);
                  }}
                >
                  SOL
                </button>
                <button
                  type="button"
                  className={`sv-seg-pill ${topupAsset === 'usdc_solana' ? 'active' : ''}`}
                  disabled={controlsDisabled}
                  onClick={() => {
                    setTopupAsset('usdc_solana');
                    setQuote(null);
                  }}
                >
                  USDC
                </button>
              </div>
              <button
                type="button"
                className="sv-btn sv-btn-ghost sv-btn-xs"
                disabled={stepDisabled}
                onClick={() => void handleCopyOnion()}
              >
                Copy Mullvad .onion Invoice Link ↗
              </button>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) 138px', gap: 8 }}>
              <div>
                <label className="sv-field-label" htmlFor="sec-xmr-addr">
                  Mullvad XMR Address
                </label>
                <input
                  id="sec-xmr-addr"
                  className="sv-input sv-input-sm sv-mono"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={controlsDisabled}
                  value={xmrAddress}
                  onChange={(e) => {
                    setXmrAddress(e.target.value);
                    setQuote(null);
                  }}
                  placeholder="4... or 8..."
                />
              </div>
              <div>
                <label className="sv-field-label" htmlFor="sec-xmr-amt">
                  Exact XMR Amount
                </label>
                <input
                  id="sec-xmr-amt"
                  className="sv-input sv-input-sm sv-mono"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={controlsDisabled}
                  value={xmrAmount}
                  onChange={(e) => {
                    setXmrAmount(e.target.value);
                    setQuote(null);
                  }}
                  placeholder="0.0325"
                />
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <button
                type="button"
                className="sv-link-muted"
                disabled={controlsDisabled}
                onClick={() => {
                  if (showProviderToggle) {
                    setTrocadorKey('');
                    if (trocadorKeyRef.current) trocadorKeyRef.current.value = '';
                  }
                  setShowProviderToggle((v) => !v);
                }}
              >
                {showProviderToggle
                  ? 'Hide provider'
                  : `Provider: ${topupProvider === 'exolix' ? 'Exolix' : 'Trocador'} · Switch provider`}
              </button>
              <button
                type="button"
                className="sv-btn sv-btn-gold-soft sv-btn-sm"
                disabled={controlsDisabled || !xmrAddress.trim() || !xmrAmount.trim()}
                onClick={() => void handleFetchTopUpQuote()}
              >
                {localBusy === 'topup-quote' ? 'Quoting…' : 'Get Quote'}
              </button>
            </div>

            {showProviderToggle && (
              <div className="sv-card-2" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button
                    type="button"
                    className={`sv-btn sv-btn-xs ${topupProvider === 'exolix' ? 'sv-btn-gold-soft' : 'sv-btn-ghost'}`}
                    disabled={controlsDisabled}
                    onClick={() => {
                      setTrocadorKey('');
                      if (trocadorKeyRef.current) trocadorKeyRef.current.value = '';
                      setTopupProvider('exolix');
                      setQuote(null);
                    }}
                  >
                    Exolix (Default · Keyless)
                  </button>
                  <button
                    type="button"
                    className={`sv-btn sv-btn-xs ${topupProvider === 'trocador' ? 'sv-btn-gold-soft' : 'sv-btn-ghost'}`}
                    disabled={controlsDisabled}
                    onClick={() => {
                      setTopupProvider('trocador');
                      setQuote(null);
                    }}
                  >
                    Trocador (A-Rated)
                  </button>
                </div>
                {topupProvider === 'trocador' && (
                  <input
                    ref={trocadorKeyRef}
                    type="password"
                    className="sv-input sv-input-sm sv-mono"
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellCheck={false}
                    disabled={controlsDisabled}
                    value={trocadorKey}
                    onChange={(e) => setTrocadorKey(e.target.value)}
                    placeholder="Trocador API-Key"
                  />
                )}
              </div>
            )}

            {quote && (
              <div className="sv-sec-quote-strip">
                <div className="sv-min-w-0">
                  <div className="sv-mono sv-text" style={{ fontSize: 12 }}>
                    {formatUnitsExact(quote.recommended_clean_round_funding_units, assetDecimals)}{' '}
                    {assetLabel} → {quote.exact_xmr_amount} XMR
                  </div>
                  <div className="sv-muted" style={{ fontSize: 11 }}>
                    {quote.underlying_provider_name} ({quote.kyc_rating}-rated) · Leftover sweeps back to vault
                  </div>
                </div>
                <button
                  type="button"
                  className="sv-btn sv-btn-gold sv-btn-sm sv-shrink-0"
                  disabled={controlsDisabled}
                  onClick={() => void handleExecuteTopUp()}
                >
                  {localBusy === 'topup-exec' ? 'Paying…' : 'Pay Privately'}
                </button>
              </div>
            )}

            {receipt && (
              <div className="sv-notice sv-notice-sage" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <span style={{ fontSize: 11.5 }}>
                    Swap <span className="sv-mono">{receipt.trade.trade_id}</span> · Burner{' '}
                    <span className="sv-mono">{shortAddr(receipt.burner_ghost_address, 5, 5)}</span>
                  </span>
                  {topupStatus && (
                    <span className="sv-tag sv-tag-sage sv-mono">{topupStatus.status.status}</span>
                  )}
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    type="button"
                    className="sv-btn sv-btn-ghost sv-btn-xs"
                    disabled={controlsDisabled}
                    onClick={() => void handleCheckTopUpStatus()}
                  >
                    {localBusy === 'topup-status' ? 'Checking…' : 'Check Status'}
                  </button>
                  <button
                    type="button"
                    className="sv-btn sv-btn-gold-soft sv-btn-xs"
                    disabled={controlsDisabled}
                    onClick={() => void handleSweepChangeBack()}
                  >
                    {localBusy === 'topup-sweep' ? 'Sweeping…' : 'Sweep Change Back'}
                  </button>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div style={{ display: 'flex', gap: 8 }}>
            <input
              ref={voucherInputRef}
              type="password"
              className="sv-input sv-input-sm sv-mono"
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              disabled={controlsDisabled || !acct?.configured}
              value={voucherInput}
              onChange={(e) => setVoucherInput(e.target.value)}
              placeholder="XXXX-XXXX-XXXX-XXXX"
            />
            <button
              type="button"
              className="sv-btn sv-btn-gold sv-btn-sm sv-shrink-0"
              disabled={controlsDisabled || !acct?.configured || !voucherInput.trim()}
              onClick={() => void handleRedeemVoucher()}
            >
              {localBusy === 'mv-voucher' ? 'Redeeming…' : 'Redeem'}
            </button>
          </div>
        )}
      </div>
    );
  }

  // Sidebar status indicators (Red-Team LOW-1: factor Capture Lock & active Bridge IPC errors into Protection dot!)
  const protectionDotClass =
    !captureOk || Boolean(bridgeError) || mullvadKillSwitchArmed
      ? 'sv-dot-red'
      : overallOk
        ? 'sv-dot-sage'
        : torBootstrapping
          ? 'sv-dot-amber'
          : 'sv-dot-red';
  const vpnBadge = mullvadConnected
    ? { text: 'On', cls: 'sv-tag-sage' }
    : acct?.configured || mullvadKillSwitchArmed
      ? { text: 'Setup', cls: 'sv-tag-amber' }
      : { text: 'Off', cls: '' };
  const syncCircuitsDotClass =
    syncStatus?.state === 'error' || circuitStatus?.status === 'corrupted'
      ? 'sv-dot-red'
      : syncing || syncStatus?.state === 'syncing' || !circuitsOk
        ? 'sv-dot-amber'
        : 'sv-dot-sage';

  // Tab-specific header info
  const activeHeader =
    tab === 'protection'
      ? protectionHeader
      : tab === 'vpn'
        ? {
            dot: mullvadConnected
              ? 'sv-dot-sage sv-pulse'
              : mullvadKillSwitchArmed
                ? 'sv-dot-red'
                : 'sv-dot-muted',
            title: mullvadConnected ? 'Mullvad VPN Connected' : 'Built-in Mullvad VPN',
            subtitle: mullvadConnected
              ? 'Pure-Rust userspace WireGuard tunnel protecting 100% of wallet traffic — zero drivers.'
              : 'Optional WireGuard + DAITA layer hiding Tor usage from your ISP with zero OS drivers.',
          }
        : tab === 'sync'
          ? {
              dot: syncCircuitsDotClass,
              title: 'Sync & Circuits',
              subtitle: 'Local zero-leak Poseidon Merkle sync and SHA-256-verified Rust Groth16 circuits.',
            }
          : {
              dot: bridgeFeatureActive ? (bridgeOk ? 'sv-dot-sage' : 'sv-dot-amber') : null,
              title: 'Advanced',
              subtitle: bridgeFeatureActive
                ? 'Chrome Companion Bridge, custom RPC / .onion node, and Ghost pre-warming budget.'
                : 'Custom RPC / .onion node and Ghost pre-warming budget.',
            };

  const isActivelySyncing = syncing || syncStatus?.state === 'syncing';
  const circuitBusy =
    busyAction === 'circuits-official' ||
    busyAction === 'circuits-download' ||
    busyAction === 'circuits-import';
  const activeAssetLeaves = syncStatus?.synced_leaf_count ?? 0;
  const syncedLeavesDisplay =
    syncStatus !== null ? activeAssetLeaves : overview.public_cache.commitment_count;
  const targetLeavesDisplay = syncStatus?.onchain_next_index ?? null;
  const syncPct =
    targetLeavesDisplay && targetLeavesDisplay > 0
      ? Math.min(100, Math.round((activeAssetLeaves / targetLeavesDisplay) * 100))
      : 0;

  return (
    <div
      className="sv-sec-backdrop"
      onClick={handleRequestClose}
      role="presentation"
    >
      <div
        className="sv-sec-modal"
        role="dialog"
        aria-modal="true"
        aria-label="Security & Privacy Settings"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Left Sidebar (204px) */}
        <aside className="sv-sec-sidebar">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="sv-sec-sidebar-head">
              <span className="sv-sec-shield-badge">
                <IconShield size={14} />
              </span>
              <span className="sv-sec-sidebar-title">Security</span>
            </div>

            <nav className="sv-sec-nav" aria-label="Security sections">
              <button
                type="button"
                className={`sv-sec-nav-item ${tab === 'protection' ? 'active' : ''}`}
                onClick={() => switchTab('protection')}
              >
                <span className="sv-sec-nav-left">
                  <IconShield size={14} />
                  <span>Protection</span>
                </span>
                <span className={`sv-dot ${protectionDotClass}`} />
              </button>

              <button
                type="button"
                className={`sv-sec-nav-item ${tab === 'vpn' ? 'active' : ''}`}
                onClick={() => switchTab('vpn')}
              >
                <span className="sv-sec-nav-left">
                  <IconGlobe size={14} />
                  <span>VPN</span>
                </span>
                <span className={`sv-tag ${vpnBadge.cls}`}>{vpnBadge.text}</span>
              </button>

              <button
                type="button"
                className={`sv-sec-nav-item ${tab === 'sync' ? 'active' : ''}`}
                onClick={() => switchTab('sync')}
              >
                <span className="sv-sec-nav-left">
                  <IconLayers size={14} />
                  <span>Sync &amp; Circuits</span>
                </span>
                <span className={`sv-dot ${syncCircuitsDotClass}`} />
              </button>

              <button
                type="button"
                className={`sv-sec-nav-item ${tab === 'advanced' ? 'active' : ''}`}
                onClick={() => switchTab('advanced')}
              >
                <span className="sv-sec-nav-left">
                  <IconSliders size={14} />
                  <span>Advanced</span>
                </span>
                {bridgeError && <span className="sv-dot sv-dot-red" />}
              </button>
            </nav>
          </div>

          <div className="sv-sec-sidebar-foot">
            <button
              type="button"
              className="sv-lock-btn"
              onClick={() => {
                clearAllSecretInputs();
                onLock();
              }}
            >
              <IconLock size={13} />
              <span>Lock Vault</span>
            </button>
            <div className="sv-sec-foot-caption sv-mono">DPAPI · XChaCha20 · Verified</div>
          </div>
        </aside>

        {/* Right Content Pane */}
        <section className="sv-sec-content">
          <header className="sv-sec-header">
            <div className="sv-min-w-0">
              <div className="sv-sec-header-title-row">
                {activeHeader.dot && <span className={`sv-dot ${activeHeader.dot}`} />}
                <h2 className="sv-sec-header-title">{activeHeader.title}</h2>
              </div>
              <p className="sv-sec-header-sub">{activeHeader.subtitle}</p>
            </div>
            <button
              type="button"
              className="sv-close-btn sv-shrink-0"
              aria-label="Close security settings"
              disabled={modalLocked}
              title={
                modalLocked
                  ? 'Please wait for the active operation to complete before closing'
                  : 'Close'
              }
              onClick={handleRequestClose}
            >
              <IconClose size={13} />
            </button>
          </header>

          {modalLocked && (
            <div className="sv-sec-lock-banner">
              <span className="sv-dot sv-dot-gold sv-pulse" />
              <span>
                {localBusy === 'topup-exec'
                  ? 'Private Top-Up in flight — keep this window open until submission finishes.'
                  : localBusy === 'mv-create'
                    ? 'Creating anonymous Mullvad account over Tor — keep this window open so you can copy your new account number.'
                    : 'Downloading and SHA-256 verifying Groth16 circuits — keep this window open.'}
              </span>
            </div>
          )}

          <div className="sv-sec-body">
            {/* ==================== TAB 1: PROTECTION ==================== */}
            {tab === 'protection' && (
              <>
                {(splitPlaneHealth?.error_detail || overview.opsec.network_wiring_error) && (
                  <div className="sv-notice sv-notice-red" style={{ fontSize: 12 }}>
                    {splitPlaneHealth?.error_detail ?? overview.opsec.network_wiring_error}
                  </div>
                )}
                {bridgeError && (
                  <div className="sv-notice sv-notice-red" style={{ fontSize: 12 }}>
                    Chrome Companion Bridge IPC: {bridgeError}
                  </div>
                )}
                {!captureOk && (
                  <div className="sv-notice sv-notice-amber" style={{ fontSize: 12 }}>
                    Screen Capture Lock is paused — screenshots and screen recorders can capture this window.
                  </div>
                )}

                {/* Arti Tor Network — Primary Hero Card */}
                <div className="sv-sec-card sv-sec-card-hero">
                  <div className="sv-sec-card-row">
                    <div className="sv-min-w-0">
                      <div className="sv-sec-card-title">Arti Tor Network</div>
                      <div className="sv-sec-card-desc">
                        Embedded Rust Tor routing every wallet compartment over its own isolated circuit.
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={torModeOn}
                      aria-label="Toggle Arti Tor Network"
                      className={`sv-switch ${torModeOn ? 'on' : ''}`}
                      disabled={anyBusy}
                      onClick={() => void onEnableTorOneClick(!torModeOn)}
                    >
                      <span className="sv-switch-knob" />
                    </button>
                  </div>

                  {/* Live Tor Progress / Connected Bar (Red-Team HIGH-1: check kill-switch FIRST!) */}
                  <div className="sv-sec-tor-status">
                    {mullvadKillSwitchArmed ? (
                      <>
                        <div className="sv-red-text" style={{ fontSize: 11.5 }}>
                          Blocked by Mullvad VPN kill-switch. Reconnect VPN or disarm to use standalone Tor.
                        </div>
                        <button
                          type="button"
                          className="sv-btn sv-btn-danger-soft sv-btn-xs sv-shrink-0"
                          disabled={anyBusy}
                          onClick={() => void handleDisarmVpnKillSwitch()}
                        >
                          {localBusy === 'mv-disarm' ? 'Disarming…' : 'Disarm Kill-Switch'}
                        </button>
                      </>
                    ) : torBootstrapping ? (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, width: '100%' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5 }}>
                          <span className="sv-amber-text sv-mono">
                            Connecting to Tor… {torStatus.state === 'bootstrapping' ? torStatus.progress_pct : 0}%
                          </span>
                          <span className="sv-muted">Building isolated circuits</span>
                        </div>
                        <div className="sv-progress-track">
                          <div
                            className="sv-progress-fill"
                            style={{
                              width: `${Math.max(8, torStatus.state === 'bootstrapping' ? torStatus.progress_pct : 8)}%`,
                            }}
                          />
                        </div>
                      </div>
                    ) : torReady && torActiveInMode ? (
                      <>
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontSize: 12 }}>
                          <span className="sv-dot sv-dot-sage" />
                          <span className="sv-text">
                            Connected · Isolated circuit per wallet
                          </span>
                        </div>
                        <button
                          type="button"
                          className="sv-btn sv-btn-ghost sv-btn-xs"
                          disabled={anyBusy}
                          onClick={() => void onRotateTorCircuits()}
                        >
                          <IconRefresh size={11} className={busyAction === 'tor-rotate' ? 'sv-spin' : ''} />
                          <span>{busyAction === 'tor-rotate' ? 'Rotating…' : 'New Circuit'}</span>
                        </button>
                      </>
                    ) : torActiveInMode && torStatus.state === 'failed' ? (
                      <>
                        <div className="sv-red-text sv-truncate" style={{ fontSize: 11.5 }}>
                          Tor bootstrap failed: {sanitizeShortError(torStatus.reason)}
                        </div>
                        <button
                          type="button"
                          className="sv-btn sv-btn-gold-soft sv-btn-xs sv-shrink-0"
                          disabled={anyBusy}
                          onClick={() => void onTriggerTorPrewarm()}
                        >
                          Retry
                        </button>
                      </>
                    ) : torActiveInMode ? (
                      <>
                        <div className="sv-muted" style={{ fontSize: 11.5 }}>
                          Starting embedded Tor…
                        </div>
                        <button
                          type="button"
                          className="sv-btn sv-btn-gold-soft sv-btn-xs"
                          disabled={anyBusy}
                          onClick={() => void onTriggerTorPrewarm()}
                        >
                          Connect Tor
                        </button>
                      </>
                    ) : (
                      <>
                        <div className="sv-muted" style={{ fontSize: 11.5 }}>
                          Off · Click the switch or button to connect in 1 click.
                        </div>
                        <button
                          type="button"
                          className="sv-btn sv-btn-gold sv-btn-xs"
                          disabled={anyBusy}
                          onClick={() => void onEnableTorOneClick(true)}
                        >
                          {busyAction === 'tor-toggle' ? 'Starting…' : 'Enable Tor'}
                        </button>
                      </>
                    )}
                  </div>

                  {/* Clean Inline Pill Toggles */}
                  <div className="sv-sec-pill-row">
                    <button
                      type="button"
                      className={`sv-pill-toggle ${jitterEnabled ? 'active' : ''}`}
                      disabled={anyBusy}
                      onClick={() =>
                        void onUpdateNetworkConfig(
                          buildCommittedNetToggle({
                            broadcast_jitter: {
                              enabled: !jitterEnabled,
                              min_delay_ms: net.broadcast_jitter?.min_delay_ms ?? 2000,
                              max_delay_ms: net.broadcast_jitter?.max_delay_ms ?? 15000,
                            },
                          }),
                        )
                      }
                    >
                      <span className={`sv-dot ${jitterEnabled ? 'sv-dot-gold' : 'sv-dot-muted'}`} />
                      <span>Send Delay (2–15s)</span>
                    </button>

                    <button
                      type="button"
                      className={`sv-pill-toggle ${decoyEnabled ? 'active' : ''}`}
                      disabled={anyBusy}
                      onClick={() =>
                        void onUpdateNetworkConfig(
                          buildCommittedNetToggle({
                            decoy_polling: {
                              ...net.decoy_polling,
                              enabled: !decoyEnabled,
                            },
                          }),
                        )
                      }
                    >
                      <span className={`sv-dot ${decoyEnabled ? 'sv-dot-gold' : 'sv-dot-muted'}`} />
                      <span>Background Decoys</span>
                    </button>

                    <span className="sv-pill-static sv-mono">
                      {paddingBytes === 8192 ? '8 KiB pad' : '4 KiB pad'}
                    </span>
                  </div>
                </div>

                {/* Fast Sync Relay (OHTTP) — Clearly Badged Optional */}
                <div className="sv-sec-card">
                  <div className="sv-sec-card-row">
                    <div className="sv-min-w-0">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span className="sv-sec-card-title">Fast Sync Relay (OHTTP)</span>
                        <span className="sv-tag">Optional</span>
                        {ohttpConfigured && (
                          <span className="sv-tag sv-tag-sage">Configured</span>
                        )}
                      </div>
                      <div className="sv-sec-card-desc">
                        Speeds up public pool sync using a split relay. Not needed when Tor is active.
                      </div>
                    </div>
                    <button
                      type="button"
                      className="sv-btn sv-btn-ghost sv-btn-xs sv-shrink-0"
                      onClick={() => setOhttpExpanded((v) => !v)}
                    >
                      <span>{ohttpExpanded ? 'Hide' : 'Configure'}</span>
                    </button>
                  </div>

                  {ohttpExpanded && (
                    <div className="sv-sec-expand-box">
                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                        <div>
                          <label className="sv-field-label" htmlFor="sec-ohttp-relay">
                            OHTTP Relay URL
                          </label>
                          <input
                            id="sec-ohttp-relay"
                            className="sv-input sv-input-sm sv-mono"
                            value={ohttpRelayUrl}
                            onChange={(e) => setOhttpRelayUrl(e.target.value)}
                            placeholder="https://relay.operator-a.example/ohttp-relay"
                          />
                        </div>
                        <div>
                          <label className="sv-field-label" htmlFor="sec-ohttp-keys">
                            Key Config URL (Relay-Hosted)
                          </label>
                          <input
                            id="sec-ohttp-keys"
                            className="sv-input sv-input-sm sv-mono"
                            value={ohttpKeyConfigUrl}
                            onChange={(e) => setOhttpKeyConfigUrl(e.target.value)}
                            placeholder="https://relay.operator-a.example/ohttp-keys"
                          />
                        </div>
                      </div>
                      <div>
                        <label className="sv-field-label" htmlFor="sec-ohttp-gw">
                          Gateway URL (Non-Collusion Check)
                        </label>
                        <input
                          id="sec-ohttp-gw"
                          className="sv-input sv-input-sm sv-mono"
                          value={ohttpGatewayUrl}
                          onChange={(e) => setOhttpGatewayUrl(e.target.value)}
                          placeholder="https://gateway.operator-b.example/ohttp-relay"
                        />
                      </div>
                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                        <div>
                          <label className="sv-field-label" htmlFor="sec-onion-gw">
                            .onion Gateway URL (optional)
                          </label>
                          <input
                            id="sec-onion-gw"
                            className="sv-input sv-input-sm sv-mono"
                            value={onionGatewayUrl}
                            onChange={(e) => setOnionGatewayUrl(e.target.value)}
                            placeholder="http://…onion/ohttp-relay"
                          />
                        </div>
                        <div>
                          <label className="sv-field-label" htmlFor="sec-onion-keys">
                            .onion Key Config URL (optional)
                          </label>
                          <input
                            id="sec-onion-keys"
                            className="sv-input sv-input-sm sv-mono"
                            value={onionGatewayKeyUrl}
                            onChange={(e) => setOnionGatewayKeyUrl(e.target.value)}
                            placeholder="http://…onion/ohttp-keys"
                          />
                        </div>
                      </div>
                      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                        <button
                          type="button"
                          className="sv-btn sv-btn-gold-soft sv-btn-sm"
                          disabled={anyBusy}
                          onClick={() => void handleSaveOhttpRelay()}
                        >
                          {busyAction === 'net-config' ? 'Saving…' : 'Save Relay Settings'}
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                {/* Device Guards Card */}
                <div className="sv-sec-card">
                  <div className="sv-sec-list">
                    <div className="sv-sec-list-row">
                      <div>
                        <div className="sv-sec-row-title">Screen Capture Lock</div>
                        <div className="sv-sec-row-sub">
                          Blocks screen recording and screenshots of this window.
                        </div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={captureOk}
                        aria-label="Toggle Screen Capture Lock"
                        className={`sv-switch ${captureOk ? 'on' : ''}`}
                        onClick={() => void onToggleContentProtection(!captureOk)}
                      >
                        <span className="sv-switch-knob" />
                      </button>
                    </div>

                    <div className="sv-sec-list-row">
                      <div>
                        <div className="sv-sec-row-title">Clipboard Guard</div>
                        <div className="sv-sec-row-sub">
                          Excludes copied secrets from Windows Win+V &amp; Cloud Clipboard with 30s auto-wipe.
                        </div>
                      </div>
                      <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                        {clipSecondsLeft > 0 ? (
                          <>
                            <span className="sv-tag sv-tag-amber sv-mono">{clipSecondsLeft}s</span>
                            <button
                              type="button"
                              className="sv-btn sv-btn-danger-soft sv-btn-xs"
                              onClick={() => void onWipeClipboard()}
                            >
                              Wipe Now
                            </button>
                          </>
                        ) : (
                          <span className="sv-tag sv-tag-sage">
                            {overview.opsec.clipboard.privacy_flags_supported
                              ? 'Protected'
                              : 'Clean'}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Quiet Bottom Strip promoting built-in Mullvad VPN when off */}
                {!mullvadConnected && (
                  <div className="sv-sec-upsell-strip">
                    <span className="sv-muted" style={{ fontSize: 12 }}>
                      Hide Tor usage from your ISP? Add built-in Mullvad VPN with DAITA.
                    </span>
                    <button
                      type="button"
                      className="sv-btn sv-btn-gold-soft sv-btn-xs sv-shrink-0"
                      onClick={() => switchTab('vpn')}
                    >
                      Set up VPN →
                    </button>
                  </div>
                )}
              </>
            )}

            {/* ==================== TAB 2: VPN (MULLVAD) ==================== */}
            {tab === 'vpn' && (
              <>
                {tunnel?.connection.state === 'failed' && (
                  <div className="sv-notice sv-notice-red" style={{ fontSize: 12 }}>
                    {tunnel.connection.reason}
                  </div>
                )}

                {oneTimeAcct && (
                  <div className="sv-notice sv-notice-sage" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <strong style={{ fontSize: 12 }}>Save Your New Mullvad Account Number</strong>
                      <button
                        type="button"
                        className="sv-btn sv-btn-ghost sv-btn-xs"
                        onClick={() => setOneTimeAcct(null)}
                      >
                        Hide
                      </button>
                    </div>
                    <div className="sv-mono" style={{ fontSize: 15, letterSpacing: '0.06em', color: 'var(--sv-text)' }}>
                      {formatAccountSpaced(oneTimeAcct)}
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      <span style={{ fontSize: 11.5 }}>
                        Shown once. Encrypted inside your local vault.
                      </span>
                      <button
                        type="button"
                        className="sv-btn sv-btn-gold sv-btn-xs"
                        disabled={anyBusy}
                        onClick={() => void handleCopyStoredMullvadAccount()}
                      >
                        <IconCopy size={11} />
                        <span>Copy Account (30s auto-wipe)</span>
                      </button>
                    </div>
                  </div>
                )}

                {isVpnSetupFlow ? (
                  <>
                    {/* Horizontal 3-Step Stepper */}
                    <div className="sv-stepper" aria-label="VPN setup steps">
                      <div className={`sv-step ${acct?.configured ? 'done' : 'current'}`}>
                        <span className="sv-step-num">
                          {acct?.configured ? <IconCheck size={11} /> : '1'}
                        </span>
                        <span>Account</span>
                      </div>
                      <span className="sv-step-line" />
                      <div
                        className={`sv-step ${
                          hasActiveVpnTime ? 'done' : acct?.configured ? 'current' : ''
                        }`}
                      >
                        <span className="sv-step-num">
                          {hasActiveVpnTime ? <IconCheck size={11} /> : '2'}
                        </span>
                        <span>Add Time</span>
                      </div>
                      <span className="sv-step-line" />
                      <div className={`sv-step ${canConnectStep3 ? 'current' : ''}`}>
                        <span className="sv-step-num">3</span>
                        <span>Connect</span>
                      </div>
                    </div>

                    {mullvadKillSwitchArmed ? (
                      <div className="sv-notice sv-notice-red" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, fontSize: 11.5 }}>
                        <span>
                          VPN kill-switch is active and blocking Tor while disconnected. Disarm it to top up over standalone Tor (note: your ISP will see Tor Guard connections while VPN is off).
                        </span>
                        <button
                          type="button"
                          className="sv-btn sv-btn-danger-soft sv-btn-xs sv-shrink-0"
                          disabled={anyBusy}
                          onClick={() => void handleDisarmVpnKillSwitch()}
                        >
                          {localBusy === 'mv-disarm' ? 'Disarming…' : 'Disarm Kill-Switch'}
                        </button>
                      </div>
                    ) : (
                      !torReady &&
                      !mullvadConnected && (
                        <div className="sv-notice sv-notice-amber" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, fontSize: 11.5 }}>
                          <span>
                            {torBootstrapping
                              ? `Connecting to Tor (${torStatus.state === 'bootstrapping' ? torStatus.progress_pct : 0}%) — Mullvad account creation and verification run strictly over Tor.`
                              : 'Turn on Arti Tor first — Mullvad account creation and verification run strictly over Tor.'}
                          </span>
                          {!torBootstrapping && (
                            <button
                              type="button"
                              className="sv-btn sv-btn-gold sv-btn-xs sv-shrink-0"
                              disabled={anyBusy}
                              onClick={() => void onEnableTorOneClick(true)}
                            >
                              Enable Tor
                            </button>
                          )}
                        </div>
                      )
                    )}

                    {/* Step 1: Mullvad Account */}
                    <div className="sv-sec-card">
                      {acct?.configured && !editingAccount ? (
                        <div className="sv-sec-card-row">
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                            <span className="sv-step-check">
                              <IconCheck size={11} />
                            </span>
                            <span style={{ fontSize: 12.5, fontWeight: 500 }}>
                              Account <span className="sv-mono">{acct.masked_account_number}</span>
                            </span>
                          </div>
                          <div style={{ display: 'inline-flex', gap: 6 }}>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-xs"
                              disabled={anyBusy}
                              onClick={() => void handleCopyStoredMullvadAccount()}
                            >
                              Copy
                            </button>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-xs"
                              disabled={anyBusy}
                              onClick={() => {
                                clearAcctInput();
                                setEditingAccount(true);
                              }}
                            >
                              Change
                            </button>
                          </div>
                        </div>
                      ) : (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
                          <div className="sv-sec-card-row">
                            <div>
                              <div className="sv-sec-card-title">Step 1 · Mullvad Account</div>
                              <div className="sv-sec-card-desc">
                                Anonymous 16-digit number — no email or password.
                              </div>
                            </div>
                            <button
                              type="button"
                              className="sv-btn sv-btn-gold sv-btn-sm sv-shrink-0"
                              disabled={anyBusy || (!torActiveInMode && !mullvadConnected) || mullvadKillSwitchArmed}
                              onClick={() => void handleCreateMullvadAccount()}
                            >
                              {localBusy === 'mv-create' ? 'Creating…' : '+ Create Account'}
                            </button>
                          </div>

                          <div className="sv-sec-inline-acct">
                            <input
                              ref={acctInputRef}
                              type="password"
                              className="sv-input sv-input-sm sv-mono"
                              autoComplete="off"
                              autoCorrect="off"
                              autoCapitalize="off"
                              spellCheck={false}
                              disabled={anyBusy}
                              value={acctInput}
                              onChange={(e) => setAcctInput(e.target.value)}
                              placeholder="Already have one? Paste 16-digit number…"
                            />
                            <button
                              type="button"
                              className="sv-btn sv-btn-gold-soft sv-btn-sm sv-shrink-0"
                              disabled={anyBusy || !acctInput.trim()}
                              onClick={() =>
                                void handleSaveAccount(
                                  (torActiveInMode || mullvadConnected) && !mullvadKillSwitchArmed,
                                )
                              }
                            >
                              {localBusy === 'mv-account'
                                ? 'Saving…'
                                : (torActiveInMode || mullvadConnected) && !mullvadKillSwitchArmed
                                  ? 'Save'
                                  : 'Save Offline'}
                            </button>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-sm sv-shrink-0 sv-mono"
                              title="Copy Mullvad official .onion URL for Tor Browser"
                              onClick={() => void handleCopyOnion()}
                            >
                              .onion ↗
                            </button>
                          </div>

                          {acct?.configured && editingAccount && (
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                              <button
                                type="button"
                                className="sv-link-muted"
                                onClick={() => {
                                  clearAcctInput();
                                  setEditingAccount(false);
                                }}
                              >
                                Cancel
                              </button>
                              <button
                                type="button"
                                className="sv-btn sv-btn-danger-soft sv-btn-xs"
                                disabled={anyBusy}
                                onClick={() => void handleWipeMullvadAccount()}
                              >
                                Wipe Stored Account
                              </button>
                            </div>
                          )}
                        </div>
                      )}
                    </div>

                    {/* Step 2: Add Time */}
                    <div className={`sv-sec-card ${!acct?.configured ? 'sv-sec-dimmed' : ''}`}>
                      <div style={{ marginBottom: 10 }}>
                        <div className="sv-sec-card-title">Step 2 · Add Time</div>
                        <div className="sv-sec-card-desc">
                          Pay privately from your shielded wallet or redeem a Mullvad voucher over Tor.
                        </div>
                      </div>
                      {renderAddTimePanel(!acct?.configured)}
                    </div>

                    {/* Step 3: Connect VPN */}
                    <div className={`sv-sec-card ${!canConnectStep3 ? 'sv-sec-dimmed' : ''}`}>
                      <div className="sv-sec-card-row">
                        <div>
                          <div className="sv-sec-card-title">Step 3 · Connect VPN</div>
                          <div className="sv-sec-card-desc">
                            {canConnectStep3
                              ? 'Your account is ready. Connect encrypted WireGuard + DAITA in 1 click.'
                              : 'Unlocks automatically once your Mullvad account has active time.'}
                          </div>
                        </div>
                        <button
                          type="button"
                          className="sv-btn sv-btn-gold sv-btn-sm sv-shrink-0"
                          disabled={anyBusy || !canConnectStep3}
                          onClick={() => void handleConnectToggle()}
                        >
                          {localBusy === 'mv-connect' ? 'Connecting…' : 'Connect VPN'}
                        </button>
                      </div>
                    </div>
                  </>
                ) : (
                  <>
                    {/* Compact Active Account Bar */}
                    <div className="sv-sec-card" style={{ padding: '12px 14px' }}>
                      <div className="sv-sec-card-row">
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                          <span className="sv-step-check">
                            <IconCheck size={11} />
                          </span>
                          <span className="sv-truncate" style={{ fontSize: 12.5 }}>
                            Active · <span className="sv-mono">{acct?.masked_account_number}</span> ·{' '}
                            <span className="sv-muted">{expiryInfo.label}</span>
                          </span>
                        </div>
                        <div style={{ display: 'inline-flex', gap: 6, flexShrink: 0 }}>
                          <button
                            type="button"
                            className={`sv-btn sv-btn-xs ${showAddTimeInline ? 'sv-btn-gold-soft' : 'sv-btn-ghost'}`}
                            disabled={modalLocked}
                            onClick={() => {
                              clearAcctInput();
                              setEditingAccount(false);
                              setShowAccountMenu(false);
                              if (showAddTimeInline) {
                                clearAddTimeSecrets();
                              }
                              setShowAddTimeInline((v) => !v);
                            }}
                          >
                            + Add Time
                          </button>
                          <button
                            type="button"
                            className={`sv-btn sv-btn-xs ${showAccountMenu ? 'sv-btn-gold-soft' : 'sv-btn-ghost'}`}
                            disabled={modalLocked}
                            onClick={() => {
                              clearAddTimeSecrets();
                              setShowAddTimeInline(false);
                              setConfirmWipeAccount(false);
                              if (showAccountMenu) {
                                clearAcctInput();
                                setEditingAccount(false);
                              }
                              setShowAccountMenu((v) => !v);
                            }}
                          >
                            Account
                          </button>
                        </div>
                      </div>

                      {showAddTimeInline && (
                        <div className="sv-sec-expand-box">{renderAddTimePanel()}</div>
                      )}

                      {showAccountMenu && (
                        <div className="sv-sec-expand-box">
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-xs"
                              disabled={anyBusy}
                              onClick={() => void handleCopyStoredMullvadAccount()}
                            >
                              <IconCopy size={11} />
                              <span>Copy Account (30s)</span>
                            </button>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-xs"
                              disabled={anyBusy}
                              onClick={() => void handleRotateWgKey()}
                            >
                              {localBusy === 'mv-rotate-wg' ? 'Rotating…' : 'Rotate WG Key'}
                            </button>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-xs"
                              disabled={anyBusy}
                              onClick={() => {
                                clearAcctInput();
                                setEditingAccount((v) => !v);
                              }}
                            >
                              Change Account
                            </button>
                            {!confirmWipeAccount ? (
                              <button
                                type="button"
                                className="sv-btn sv-btn-danger-soft sv-btn-xs"
                                disabled={anyBusy}
                                onClick={() => setConfirmWipeAccount(true)}
                              >
                                Wipe Account
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="sv-btn sv-btn-danger-soft sv-btn-xs"
                                disabled={anyBusy}
                                onClick={() => void handleWipeMullvadAccount()}
                              >
                                {localBusy === 'mv-wipe' ? 'Wiping…' : 'Confirm Wipe'}
                              </button>
                            )}
                          </div>

                          {editingAccount && (
                            <div className="sv-sec-inline-acct">
                              <input
                                ref={acctInputRef}
                                type="password"
                                className="sv-input sv-input-sm sv-mono"
                                autoComplete="off"
                                autoCorrect="off"
                                autoCapitalize="off"
                                spellCheck={false}
                                disabled={anyBusy}
                                value={acctInput}
                                onChange={(e) => setAcctInput(e.target.value)}
                                placeholder="Paste replacement 16-digit account…"
                              />
                              <button
                                type="button"
                                className="sv-btn sv-btn-gold-soft sv-btn-sm sv-shrink-0"
                                disabled={anyBusy || !acctInput.trim()}
                                onClick={() =>
                                  void handleSaveAccount(
                                    (torActiveInMode || mullvadConnected) && !mullvadKillSwitchArmed,
                                  )
                                }
                              >
                                {(torActiveInMode || mullvadConnected) && !mullvadKillSwitchArmed
                                  ? 'Save'
                                  : 'Save Offline'}
                              </button>
                            </div>
                          )}
                        </div>
                      )}
                    </div>

                    {mullvadKillSwitchArmed && (
                      <div className="sv-notice sv-notice-red" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, fontSize: 11.5 }}>
                        <span>
                          VPN kill-switch is blocking traffic while disconnected. Reconnect below or disarm to switch back to standalone Tor.
                        </span>
                        <button
                          type="button"
                          className="sv-btn sv-btn-danger-soft sv-btn-xs sv-shrink-0"
                          disabled={anyBusy}
                          onClick={() => void handleDisarmVpnKillSwitch()}
                        >
                          {localBusy === 'mv-disarm' ? 'Disarming…' : 'Disarm Kill-Switch'}
                        </button>
                      </div>
                    )}

                    {/* Encrypted WireGuard Tunnel Card */}
                    <div className="sv-sec-card sv-sec-card-hero">
                      <div className="sv-sec-card-row">
                        <div className="sv-min-w-0">
                          <div className="sv-sec-card-title">Encrypted WireGuard Tunnel</div>
                          <div className="sv-sec-card-desc sv-truncate">
                            {mullvadConnected
                              ? `${
                                  connectedRelayRecord
                                    ? `${connectedRelayRecord.city}, ${connectedRelayRecord.country} · `
                                    : ''
                                }${tunnel?.entry_relay_hostname ?? 'Connected'}${
                                  tunnel?.multihop_active && tunnel?.exit_relay_hostname
                                    ? ` → ${tunnel.exit_relay_hostname}`
                                    : ''
                                }${tunnel?.daita_active ? ' · DAITA decoys active' : ''}`
                              : 'Disconnected · Pure-Rust userspace tunnel ready.'}
                          </div>
                        </div>
                        <button
                          type="button"
                          className={`sv-btn sv-btn-sm sv-shrink-0 ${
                            mullvadConnected ? 'sv-btn-danger-soft' : 'sv-btn-gold'
                          }`}
                          disabled={anyBusy}
                          onClick={() => void handleConnectToggle()}
                        >
                          {localBusy === 'mv-connect'
                            ? mullvadConnected
                              ? 'Disconnecting…'
                              : 'Connecting…'
                            : mullvadConnected
                              ? 'Disconnect'
                              : 'Connect VPN'}
                        </button>
                      </div>

                      <div style={{ marginTop: 12 }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 5 }}>
                          <label className="sv-field-label" htmlFor="sec-mv-location" style={{ marginBottom: 0 }}>
                            Server Location
                          </label>
                          <button
                            type="button"
                            className="sv-link-muted"
                            disabled={anyBusy}
                            onClick={() => void handleRefreshRelaysManual()}
                          >
                            {localBusy === 'mv-relays' || localBusy === 'relays-auto'
                              ? 'Refreshing servers…'
                              : 'Refresh list'}
                          </button>
                        </div>
                        <select
                          id="sec-mv-location"
                          className="sv-select sv-input-sm"
                          disabled={anyBusy}
                          value={acct?.entry_relay_hostname ?? ''}
                          onChange={(e) =>
                            void applyMullvadSettings({
                              entry_relay_hostname: e.target.value || null,
                            })
                          }
                        >
                          <option value="">
                            Auto (Best Mullvad-Owned{acct?.daita_enabled ? ' · DAITA' : ''})
                          </option>
                          {eligibleEntryRelays.slice(0, 100).map((r) => (
                            <option key={r.hostname} value={r.hostname}>
                              {r.country}, {r.city} · {r.hostname}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    {/* Protection Switches Card */}
                    <div className="sv-sec-card">
                      <div className="sv-sec-list">
                        <div className="sv-sec-list-row">
                          <div>
                            <div className="sv-sec-row-title">DAITA Anti-Tracking</div>
                            <div className="sv-sec-row-sub">
                              Constant packet sizes and decoy traffic defending against AI traffic analysis.
                            </div>
                          </div>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={acct?.daita_enabled ?? true}
                            aria-label="Toggle DAITA Anti-Tracking"
                            className={`sv-switch ${acct?.daita_enabled ?? true ? 'on' : ''}`}
                            disabled={anyBusy}
                            onClick={() =>
                              void applyMullvadSettings({ daita_enabled: !(acct?.daita_enabled ?? true) })
                            }
                          >
                            <span className="sv-switch-knob" />
                          </button>
                        </div>

                        <div className="sv-sec-list-row">
                          <div>
                            <div className="sv-sec-row-title">Multihop</div>
                            <div className="sv-sec-row-sub">
                              Routes WireGuard through two independent Mullvad servers in nested tunnels.
                            </div>
                          </div>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={acct?.multihop_enabled ?? false}
                            aria-label="Toggle Multihop"
                            className={`sv-switch ${acct?.multihop_enabled ? 'on' : ''}`}
                            disabled={anyBusy}
                            onClick={() =>
                              void applyMullvadSettings({
                                multihop_enabled: !(acct?.multihop_enabled ?? false),
                              })
                            }
                          >
                            <span className="sv-switch-knob" />
                          </button>
                        </div>

                        {acct?.multihop_enabled && (
                          <div style={{ paddingTop: 10 }}>
                            <label className="sv-field-label" htmlFor="sec-mv-exit">
                              Exit Server
                            </label>
                            <select
                              id="sec-mv-exit"
                              className="sv-select sv-input-sm"
                              disabled={anyBusy}
                              value={acct.exit_relay_hostname ?? ''}
                              onChange={(e) =>
                                void applyMullvadSettings({
                                  exit_relay_hostname: e.target.value || null,
                                })
                              }
                            >
                              <option value="">Auto (Distinct Mullvad Exit)</option>
                              {exitRelays.slice(0, 100).map((r) => (
                                <option key={r.hostname} value={r.hostname}>
                                  {r.country}, {r.city} · {r.hostname}
                                </option>
                              ))}
                            </select>
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Wallet Routing Picker (2 Crisp Side-by-Side Cards) */}
                    <div>
                      <div className="sv-field-label" style={{ marginBottom: 7 }}>
                        Wallet Routing
                      </div>
                      <div className="sv-sec-routing-grid">
                        <button
                          type="button"
                          className={`sv-sec-route-card ${net.mode === 'zero_vps_mullvad_tor' ? 'selected' : ''}`}
                          disabled={anyBusy}
                          onClick={() =>
                            void onUpdateNetworkConfig(
                              buildCommittedNetToggle({ mode: 'zero_vps_mullvad_tor' }),
                            )
                          }
                        >
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                            <span style={{ fontWeight: 600, fontSize: 12.5 }}>VPN → Tor</span>
                            <span className="sv-tag sv-tag-gold">Max Privacy</span>
                          </div>
                          <div className="sv-muted" style={{ fontSize: 11.5, marginTop: 4 }}>
                            All sync and wallet transactions enter Tor strictly inside Mullvad.
                          </div>
                        </button>

                        <button
                          type="button"
                          className={`sv-sec-route-card ${net.mode === 'zero_vps_split_plane' ? 'selected' : ''}`}
                          disabled={anyBusy}
                          onClick={() =>
                            void onUpdateNetworkConfig(
                              buildCommittedNetToggle({ mode: 'zero_vps_split_plane' }),
                            )
                          }
                        >
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                            <span style={{ fontWeight: 600, fontSize: 12.5 }}>VPN Fast Sync</span>
                            <span className="sv-tag">Faster</span>
                          </div>
                          <div className="sv-muted" style={{ fontSize: 11.5, marginTop: 4 }}>
                            Public pool sync uses Mullvad directly; wallet sends &amp; balances still use VPN → Tor.
                          </div>
                        </button>
                      </div>
                    </div>
                  </>
                )}
              </>
            )}

            {/* ==================== TAB 3: SYNC & CIRCUITS ==================== */}
            {tab === 'sync' && (
              <>
                {/* Local Shielded Sync Card */}
                <div className="sv-sec-card">
                  <div className="sv-sec-card-row">
                    <div>
                      <div className="sv-sec-card-title">Local Shielded Sync</div>
                      <div className="sv-sec-card-desc sv-mono sv-tabular">
                        {isActivelySyncing && targetLeavesDisplay
                          ? `Syncing · ${activeAssetLeaves.toLocaleString()} / ${targetLeavesDisplay.toLocaleString()} leaves`
                          : syncStatus?.frontier_base_index != null
                            ? `Frontier tip · ${syncedLeavesDisplay.toLocaleString()} leaves verified`
                            : `Tree ${overview.privacy_rail.merkle_height} · ${syncedLeavesDisplay.toLocaleString()} leaves verified`}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="sv-btn sv-btn-gold-soft sv-btn-sm sv-shrink-0"
                      disabled={isActivelySyncing || anyBusy}
                      onClick={() => void onSyncShielded()}
                    >
                      <IconRefresh size={12} className={isActivelySyncing ? 'sv-spin' : ''} />
                      <span>{isActivelySyncing ? 'Syncing…' : 'Sync Now'}</span>
                    </button>
                  </div>

                  {isActivelySyncing && targetLeavesDisplay && targetLeavesDisplay > 0 && (
                    <div className="sv-progress-track" style={{ marginTop: 10 }}>
                      <div className="sv-progress-fill" style={{ width: `${Math.max(4, syncPct)}%` }} />
                    </div>
                  )}

                  {syncStatus?.state === 'error' && (
                    <div className="sv-notice sv-notice-amber" style={{ marginTop: 10, fontSize: 11.5 }}>
                      Sync paused: {sanitizeShortError(syncStatus.last_error)}
                    </div>
                  )}

                  {/* Clean 2-Option Sync Mode Picker with Confirmation Guard */}
                  <div className="sv-sec-routing-grid" style={{ marginTop: 12 }}>
                    <button
                      type="button"
                      className={`sv-sec-route-card ${overview.metadata.frontier_fast_sync_enabled ? 'selected' : ''}`}
                      disabled={busyAction === 'sync-mode' || anyBusy}
                      onClick={() => {
                        if (!overview.metadata.frontier_fast_sync_enabled) {
                          setConfirmSyncSwitch(true);
                        }
                      }}
                    >
                      <div style={{ fontWeight: 600, fontSize: 12.5 }}>Fast Sync (New Funds)</div>
                      <div className="sv-muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                        Verifies on-chain Merkle frontier root in seconds. Ideal for new wallets.
                      </div>
                    </button>

                    <button
                      type="button"
                      className={`sv-sec-route-card ${!overview.metadata.frontier_fast_sync_enabled ? 'selected' : ''}`}
                      disabled={busyAction === 'sync-mode' || anyBusy}
                      onClick={() => {
                        if (overview.metadata.frontier_fast_sync_enabled) {
                          setConfirmSyncSwitch(true);
                        }
                      }}
                    >
                      <div style={{ fontWeight: 600, fontSize: 12.5 }}>Full History (Imported Phrase)</div>
                      <div className="sv-muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                        Scans sequentially from leaf 0 so older historical notes are discovered.
                      </div>
                    </button>
                  </div>

                  {confirmSyncSwitch && (
                    <div className="sv-notice sv-notice-amber" style={{ marginTop: 10, fontSize: 11.5 }}>
                      <div style={{ marginBottom: 8 }}>
                        {overview.metadata.frontier_fast_sync_enabled
                          ? 'Switching to Full History resets the local frontier cache and rescans from leaf 0 on next sync.'
                          : 'Switching to Fast Sync resets any partially scanned history and bootstraps from the current chain tip (only new deposits will be visible).'}
                      </div>
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button
                          type="button"
                          className="sv-btn sv-btn-gold sv-btn-xs"
                          disabled={busyAction === 'sync-mode'}
                          onClick={() => {
                            const nextEnabled = !overview.metadata.frontier_fast_sync_enabled;
                            setConfirmSyncSwitch(false);
                            void onSetFrontierSyncMode(nextEnabled, true);
                          }}
                        >
                          {busyAction === 'sync-mode' ? 'Switching…' : 'Confirm Switch'}
                        </button>
                        <button
                          type="button"
                          className="sv-btn sv-btn-ghost sv-btn-xs"
                          disabled={busyAction === 'sync-mode'}
                          onClick={() => setConfirmSyncSwitch(false)}
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                {/* ZK Prover Circuits Card */}
                <div className="sv-sec-card">
                  <div className="sv-sec-card-row">
                    <div className="sv-min-w-0">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span className="sv-sec-card-title">ZK Prover Circuits</span>
                        <span
                          className={`sv-tag ${
                            circuitsOk
                              ? 'sv-tag-sage'
                              : circuitStatus?.status === 'corrupted'
                                ? 'sv-tag-red'
                                : 'sv-tag-amber'
                          }`}
                        >
                          {circuitsOk
                            ? `Ready · Local Rust${circuitStatus?.prover_loaded ? ' · Hot' : ''}`
                            : circuitStatus?.status === 'corrupted'
                              ? 'Corrupted'
                              : 'Missing'}
                        </span>
                      </div>
                      <div className="sv-sec-card-desc">
                        SHA-256-verified <span className="sv-mono">transaction2.wasm</span> (3.21 MB) +{' '}
                        <span className="sv-mono">.zkey</span> (16.46 MB). Proofs run 100% locally.
                      </div>
                    </div>
                    <button
                      type="button"
                      className={`sv-btn sv-btn-sm sv-shrink-0 ${circuitsOk ? 'sv-btn-ghost' : 'sv-btn-gold'}`}
                      disabled={circuitBusy || anyBusy}
                      onClick={() => void onDownloadOfficialCircuits()}
                    >
                      {busyAction === 'circuits-official'
                        ? 'Downloading…'
                        : circuitsOk
                          ? 'Re-verify / Redownload'
                          : 'Download Official Circuits'}
                    </button>
                  </div>

                  {circuitStatus?.error_detail && (
                    <div className="sv-notice sv-notice-amber" style={{ marginTop: 10, fontSize: 11.5 }}>
                      {circuitStatus.error_detail}
                    </div>
                  )}

                  <div style={{ marginTop: 10 }}>
                    <button
                      type="button"
                      className="sv-link-muted"
                      style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
                      onClick={() => setAdvancedCircuitsOpen((v) => !v)}
                    >
                      <span>Advanced import</span>
                      <IconChevronDown
                        size={11}
                        style={{
                          transform: advancedCircuitsOpen ? 'rotate(180deg)' : 'none',
                          transition: 'transform 140ms ease',
                        }}
                      />
                    </button>

                    {advancedCircuitsOpen && (
                      <div className="sv-sec-expand-box">
                        <div className="sv-field-label" style={{ marginBottom: 0 }}>
                          Offline Local File Import
                        </div>
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                          <input
                            className="sv-input sv-input-sm sv-mono"
                            disabled={circuitBusy}
                            value={wasmSrc}
                            onChange={(e) => setWasmSrc(e.target.value)}
                            placeholder="C:\path\to\transaction2.wasm"
                          />
                          <input
                            className="sv-input sv-input-sm sv-mono"
                            disabled={circuitBusy}
                            value={zkeySrc}
                            onChange={(e) => setZkeySrc(e.target.value)}
                            placeholder="C:\path\to\transaction2.zkey"
                          />
                        </div>
                        <button
                          type="button"
                          className="sv-btn sv-btn-gold-soft sv-btn-xs"
                          style={{ alignSelf: 'flex-start' }}
                          disabled={circuitBusy || !wasmSrc.trim() || !zkeySrc.trim()}
                          onClick={() => void onInstallCircuitsFromFiles(wasmSrc, zkeySrc)}
                        >
                          {busyAction === 'circuits-import' ? 'Verifying SHA-256…' : 'Install Local Files'}
                        </button>

                        <div
                          className="sv-field-label"
                          style={{
                            marginBottom: 0,
                            paddingTop: 8,
                            borderTop: '1px solid var(--sv-border-subtle)',
                          }}
                        >
                          Custom Private-Transport URL Download (4 MiB Range Chunks)
                        </div>
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                          <input
                            className="sv-input sv-input-sm sv-mono"
                            disabled={circuitBusy}
                            value={wasmUrl}
                            onChange={(e) => setWasmUrl(e.target.value)}
                            placeholder="https://…/transaction2.wasm"
                          />
                          <input
                            className="sv-input sv-input-sm sv-mono"
                            disabled={circuitBusy}
                            value={zkeyUrl}
                            onChange={(e) => setZkeyUrl(e.target.value)}
                            placeholder="https://…/transaction2.zkey"
                          />
                        </div>
                        <button
                          type="button"
                          className="sv-btn sv-btn-ghost sv-btn-xs"
                          style={{ alignSelf: 'flex-start' }}
                          disabled={circuitBusy || !wasmUrl.trim() || !zkeyUrl.trim()}
                          onClick={() => void onDownloadCircuits(wasmUrl, zkeyUrl)}
                        >
                          {busyAction === 'circuits-download'
                            ? 'Downloading Privately…'
                            : 'Download Over Privacy Plane'}
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              </>
            )}

            {/* ==================== TAB 4: ADVANCED ==================== */}
            {tab === 'advanced' && (
              <>
                {/* Chrome Companion Bridge Card */}
                {bridgeFeatureActive && (
                  <div className="sv-sec-card">
                    <div className="sv-sec-card-row" style={{ marginBottom: 10 }}>
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span className="sv-sec-card-title">Chrome Companion Bridge</span>
                          <span className={`sv-tag ${bridgeOk ? 'sv-tag-sage' : 'sv-tag-red'}`}>
                            {bridgeOk
                              ? nativeHostStatus?.installed
                                ? 'Pipe · Registered'
                                : 'Pipe · 0 TCP'
                              : 'IPC Error'}
                          </span>
                        </div>
                        <div className="sv-sec-card-desc">
                          Zero-key browser extension over Owner-only OS Named Pipe (HKCU, zero admin).
                        </div>
                      </div>
                    </div>

                    {nativeHostStatus && (
                      <div className="sv-mono sv-muted" style={{ fontSize: 11, marginBottom: 8 }}>
                        Registered browsers:{' '}
                        {nativeHostStatus.browsers
                          .filter((b) => b.registered)
                          .map((b) => b.browser)
                          .join(', ') || 'none'}
                      </div>
                    )}

                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginBottom: 8 }}>
                      <div>
                        <label className="sv-field-label" htmlFor="sec-ext-id">
                          Chrome Extension ID (32 chars a–p)
                        </label>
                        <input
                          id="sec-ext-id"
                          className="sv-input sv-input-sm sv-mono"
                          value={extId}
                          onChange={(e) => setExtId(e.target.value)}
                          placeholder="abcdefghijklmnopabcdefghijklmnop"
                        />
                      </div>
                      <div>
                        <label className="sv-field-label" htmlFor="sec-host-exe">
                          Host Executable Path (optional)
                        </label>
                        <input
                          id="sec-host-exe"
                          className="sv-input sv-input-sm sv-mono"
                          value={hostExePath}
                          onChange={(e) => setHostExePath(e.target.value)}
                          placeholder="Auto-detect zk-native-host.exe"
                        />
                      </div>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                      <div style={{ display: 'flex', gap: 12, fontSize: 12 }}>
                        {(['chrome', 'edge', 'brave'] as const).map((b) => (
                          <label
                            key={b}
                            style={{ display: 'inline-flex', alignItems: 'center', gap: 5, cursor: 'pointer' }}
                          >
                            <input
                              type="checkbox"
                              checked={browsers.includes(b)}
                              onChange={() => toggleBrowser(b)}
                              style={{ accentColor: 'var(--sv-gold)' }}
                            />
                            <span style={{ textTransform: 'capitalize' }}>{b}</span>
                          </label>
                        ))}
                      </div>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          type="button"
                          className="sv-btn sv-btn-gold-soft sv-btn-xs"
                          disabled={busyAction === 'bridge-install' || extId.trim().length !== 32}
                          onClick={() =>
                            void onInstallNativeHost(
                              extId.trim(),
                              hostExePath.trim() || null,
                              browsers,
                            )
                          }
                        >
                          {busyAction === 'bridge-install' ? 'Installing…' : 'Install HKCU'}
                        </button>
                        <button
                          type="button"
                          className="sv-btn sv-btn-ghost sv-btn-xs"
                          disabled={busyAction === 'bridge-uninstall'}
                          onClick={() => void onUninstallNativeHost(browsers, false)}
                        >
                          Uninstall
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {/* Custom RPC & .onion Node Card */}
                <div className="sv-sec-card">
                  <div className="sv-sec-card-title" style={{ marginBottom: 4 }}>
                    Custom RPC &amp; .onion Node
                  </div>
                  <div className="sv-sec-card-desc" style={{ marginBottom: 10 }}>
                    Override default Solana RPC endpoints or set fixed-size BHTTP request padding.
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginBottom: 10 }}>
                    <div>
                      <label className="sv-field-label" htmlFor="sec-adv-rpc">
                        Solana RPC URL
                      </label>
                      <input
                        id="sec-adv-rpc"
                        className="sv-input sv-input-sm sv-mono"
                        value={rpcUrl}
                        onChange={(e) => setRpcUrl(e.target.value)}
                        placeholder={
                          overview.metadata.network === 'mainnet'
                            ? 'https://api.mainnet-beta.solana.com'
                            : 'https://api.devnet.solana.com'
                        }
                      />
                    </div>
                    <div>
                      <label className="sv-field-label" htmlFor="sec-adv-onion-rpc">
                        Custom Self-Hosted .onion RPC
                      </label>
                      <input
                        id="sec-adv-onion-rpc"
                        className="sv-input sv-input-sm sv-mono"
                        value={customOnionRpcUrl}
                        onChange={(e) => setCustomOnionRpcUrl(e.target.value)}
                        placeholder="http://myvalidator…onion:8899/"
                      />
                    </div>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                      <span className="sv-muted" style={{ fontSize: 11.5 }}>
                        Request Padding:
                      </span>
                      <div className="sv-seg-pills sv-seg-pills-sm">
                        <button
                          type="button"
                          className={`sv-seg-pill sv-mono ${paddingBytes === 4096 ? 'active' : ''}`}
                          disabled={anyBusy}
                          onClick={() =>
                            void onUpdateNetworkConfig(
                              buildCommittedNetToggle({ padding_bucket_bytes: 4096 }),
                            )
                          }
                        >
                          4 KiB
                        </button>
                        <button
                          type="button"
                          className={`sv-seg-pill sv-mono ${paddingBytes === 8192 ? 'active' : ''}`}
                          disabled={anyBusy}
                          onClick={() =>
                            void onUpdateNetworkConfig(
                              buildCommittedNetToggle({ padding_bucket_bytes: 8192 }),
                            )
                          }
                        >
                          8 KiB
                        </button>
                      </div>
                    </div>

                    <button
                      type="button"
                      className="sv-btn sv-btn-gold-soft sv-btn-xs"
                      disabled={anyBusy}
                      onClick={() => void handleSaveCustomNode()}
                    >
                      {busyAction === 'net-config' ? 'Saving…' : 'Save Node Settings'}
                    </button>
                  </div>
                </div>

                {/* Ghost Pre-Warming Budget Card */}
                <div className="sv-sec-card">
                  <div className="sv-sec-card-row" style={{ marginBottom: 10 }}>
                    <div>
                      <div className="sv-sec-card-title">Ghost Pre-Warming Budget</div>
                      <div className="sv-sec-card-desc">
                        Opt-in only (default OFF to avoid 0.35% + 0.006 SOL idle fees). Spent:{' '}
                        <span className="sv-mono sv-text">
                          {formatSol(overview.prewarm_budget.fee_spent_lamports, 5)} SOL
                        </span>{' '}
                        · Ready: <span className="sv-mono sv-text">{overview.ready_prewarmed_ghosts}</span>
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={pwEnabled}
                      aria-label="Enable Ghost Pre-Warming"
                      className={`sv-switch ${pwEnabled ? 'on' : ''}`}
                      onClick={() => setPwEnabled((v) => !v)}
                    >
                      <span className="sv-switch-knob" />
                    </button>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: 8, marginBottom: 10 }}>
                    <div>
                      <label className="sv-field-label" htmlFor="sec-pw-max">
                        Max Ready
                      </label>
                      <input
                        id="sec-pw-max"
                        className="sv-input sv-input-sm sv-mono"
                        type="number"
                        min="0"
                        max="5"
                        value={pwMaxReady}
                        onChange={(e) => setPwMaxReady(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="sv-field-label" htmlFor="sec-pw-fee">
                        Fee Budget (SOL)
                      </label>
                      <input
                        id="sec-pw-fee"
                        className="sv-input sv-input-sm sv-mono"
                        value={pwFeeBudgetSol}
                        onChange={(e) => setPwFeeBudgetSol(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="sv-field-label" htmlFor="sec-pw-chunk">
                        Chunk (SOL)
                      </label>
                      <input
                        id="sec-pw-chunk"
                        className="sv-input sv-input-sm sv-mono"
                        value={pwChunkSol}
                        onChange={(e) => setPwChunkSol(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="sv-field-label" htmlFor="sec-pw-cap">
                        Per-Ghost Cap
                      </label>
                      <input
                        id="sec-pw-cap"
                        className="sv-input sv-input-sm sv-mono"
                        value={pwCapSol}
                        onChange={(e) => setPwCapSol(e.target.value)}
                      />
                    </div>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                    <button
                      type="button"
                      className="sv-btn sv-btn-gold-soft sv-btn-xs"
                      disabled={busyAction === 'prewarm'}
                      onClick={() => void savePreWarm()}
                    >
                      {busyAction === 'prewarm' ? 'Saving…' : 'Save Budget'}
                    </button>
                  </div>
                </div>

                {/* Tiny muted Wintun footnote strictly inside Advanced */}
                <div className="sv-muted-2" style={{ fontSize: 11, padding: '0 4px' }}>
                  System-wide Wintun driver:{' '}
                  {mullvadStatus?.wintun.detail ??
                    'Gated off (userspace WireGuard protects 100% of wallet traffic with zero OS drivers).'}
                </div>
              </>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
