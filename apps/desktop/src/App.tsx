import { useCallback, useEffect, useRef, useState } from 'react';
import { listen } from '@tauri-apps/api/event';
import { isTauriRuntime, zkApi } from './api';
import { FEATURES } from './features';
import { getAssetMeta, unitsToDisplayNumber } from './format';
import type {
  BackgroundSyncStatusDto,
  BridgeApprovalRequest,
  BridgeStatusDto,
  ChromiumBrowserTarget,
  CircuitStatusDto,
  ClipboardCopyReceipt,
  CompartmentBalanceDto,
  CompartmentKind,
  MullvadFullStatusDto,
  NativeHostInstallStatus,
  NetworkKind,
  NetworkPrivacyConfig,
  PreWarmPolicyConfig,
  SplitPlaneHealthDto,
  VaultStatusDto,
  WalletOverviewDto,
} from './types';
import { AppShell, type NavTab } from './components/AppShell';
import { AuthView } from './components/AuthView';
import { BridgeApprovalModal } from './components/BridgeApprovalModal';
import { ColdVaultView } from './components/ColdVaultView';
import { GhostsView } from './components/GhostsView';
import { PrivateSendModal, type PrivateSendPreset } from './components/PrivateSendModal';
import { RecoveryMnemonicModal } from './components/RecoveryMnemonicModal';
import { SecurityModal } from './components/SecurityModal';
import { StealthReceiveModal } from './components/StealthReceiveModal';
import { SwapView } from './components/SwapView';
import { WalletView, type BalanceSnapshot } from './components/WalletView';

interface ToastState {
  message: string;
  kind: 'info' | 'success' | 'error';
}

function pruneLiveBalances(
  ov: WalletOverviewDto,
  current: Record<string, CompartmentBalanceDto>,
): Record<string, CompartmentBalanceDto> {
  const validKeys = new Set<string>();
  for (const g of ov.ghost_compartments) {
    if (g.status.state === 'active') validKeys.add(`ghost:${g.id}`);
  }
  for (const a of ov.ledger_cold_accounts) {
    validKeys.add(`ledger_cold:${a.id}`);
  }
  for (const s of ov.stealth_receive_addresses) {
    if (s.status.state === 'active') validKeys.add(`stealth:${s.index}`);
  }
  let changed = false;
  const next: Record<string, CompartmentBalanceDto> = {};
  for (const [k, v] of Object.entries(current)) {
    if (validKeys.has(k)) {
      next[k] = v;
    } else {
      changed = true;
    }
  }
  return changed ? next : current;
}

function buildSnapshot(
  ov: WalletOverviewDto,
  liveBalances: Record<string, CompartmentBalanceDto>,
): BalanceSnapshot {
  const coldLamports =
    ov.ledger_cold_accounts.length > 0
      ? ov.ledger_cold_accounts.reduce((sum, a) => {
          const live = liveBalances[`ledger_cold:${a.id}`];
          return sum + (live ? live.sol_lamports : a.net_tracked_lamports);
        }, 0)
      : ov.ledger_cold_lamports;

  const activeGhosts = ov.ghost_compartments.filter((g) => g.status.state === 'active');
  const ghostsLamports =
    activeGhosts.length > 0
      ? activeGhosts.reduce((sum, g) => {
          const live = liveBalances[`ghost:${g.id}`];
          return sum + (live ? live.sol_lamports : g.total_funded_lamports);
        }, 0)
      : ov.active_ghost_lamports;

  let stableUsdShielded = 0;
  for (const [sym, units] of Object.entries(ov.shielded_balances)) {
    const meta = getAssetMeta(sym, ov.privacy_rail.supported_assets);
    if (meta.stableUsdPar != null) {
      stableUsdShielded += unitsToDisplayNumber(units, meta.decimals) * meta.stableUsdPar;
    }
  }

  // Strictly count only active Ghosts & registered Ledger accounts (never retired/swept keys — L2).
  let stableUsdExternal = 0;
  for (const a of ov.ledger_cold_accounts) {
    const live = liveBalances[`ledger_cold:${a.id}`];
    if (!live) continue;
    for (const t of live.token_accounts) {
      if (!t.symbol) continue;
      const meta = getAssetMeta(t.symbol, ov.privacy_rail.supported_assets);
      if (meta.stableUsdPar != null) {
        stableUsdExternal += unitsToDisplayNumber(t.amount_units, meta.decimals) * meta.stableUsdPar;
      }
    }
  }
  for (const g of activeGhosts) {
    const live = liveBalances[`ghost:${g.id}`];
    if (!live) continue;
    for (const t of live.token_accounts) {
      if (!t.symbol) continue;
      const meta = getAssetMeta(t.symbol, ov.privacy_rail.supported_assets);
      if (meta.stableUsdPar != null) {
        stableUsdExternal += unitsToDisplayNumber(t.amount_units, meta.decimals) * meta.stableUsdPar;
      }
    }
  }

  const shieldedLamports = ov.shielded_vault_lamports;
  return {
    timestampMs: Date.now(),
    totalLamports: shieldedLamports + coldLamports + ghostsLamports,
    shieldedLamports,
    coldLamports,
    ghostsLamports,
    stableUsdTotal: stableUsdShielded + stableUsdExternal,
    stableUsdShielded,
  };
}

export function App() {
  const [tauriReady] = useState(() => isTauriRuntime());
  const [vaultStatus, setVaultStatus] = useState<VaultStatusDto | null>(null);
  const [overview, setOverview] = useState<WalletOverviewDto | null>(null);
  const [splitPlaneHealth, setSplitPlaneHealth] = useState<SplitPlaneHealthDto | null>(null);
  const [mullvadStatus, setMullvadStatus] = useState<MullvadFullStatusDto | null>(null);
  const [circuitStatus, setCircuitStatus] = useState<CircuitStatusDto | null>(null);
  const [syncStatus, setSyncStatus] = useState<BackgroundSyncStatusDto | null>(null);
  const [bridgeStatus, setBridgeStatus] = useState<BridgeStatusDto | null>(null);
  const [nativeHostStatus, setNativeHostStatus] = useState<NativeHostInstallStatus | null>(null);
  const [pendingApprovals, setPendingApprovals] = useState<BridgeApprovalRequest[]>([]);
  const [liveBalances, setLiveBalances] = useState<Record<string, CompartmentBalanceDto>>({});
  const [snapshots, setSnapshots] = useState<BalanceSnapshot[]>([]);

  // Navigation & overlays
  const [activeTab, setActiveTab] = useState<NavTab>('home');
  const [protectionOpen, setProtectionOpen] = useState(false);
  const [receiveOpen, setReceiveOpen] = useState(false);
  const [sendPreset, setSendPreset] = useState<PrivateSendPreset | null>(null);

  // One-time recovery mnemonic (displayed ONCE on create_vault, wiped immediately on confirm/lock)
  const [backupMnemonic, setBackupMnemonic] = useState<string | null>(null);

  // Auth / action busy states & toast
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [popoverBusy, setPopoverBusy] = useState<string | null>(null);
  const [toast, setToast] = useState<ToastState | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  // Monotonic sequence counter preventing out-of-order bridge approval list overwrites (M2).
  const approvalsSeqRef = useRef(0);

  // Single source of truth for clipboard secret expiration (prevents stale overview fallback — M4).
  const [clipExpiresAt, setClipExpiresAt] = useState<number | null>(null);
  const [clipSecondsLeft, setClipSecondsLeft] = useState<number>(0);

  const showToast = useCallback(
    (message: string, kind: 'info' | 'success' | 'error' = 'info') => {
      setToast({ message, kind });
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
      toastTimerRef.current = window.setTimeout(() => {
        setToast(null);
      }, 3600);
    },
    [],
  );

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const syncPendingApprovals = useCallback(async () => {
    if (!tauriReady || !FEATURES.browserBridgeUi) return;
    const seq = ++approvalsSeqRef.current;
    try {
      const list = await zkApi.listPendingBridgeApprovals();
      if (approvalsSeqRef.current === seq) {
        setPendingApprovals(list);
      }
    } catch {
      // Ignore transient read errors while vault is locking.
    }
  }, [tauriReady]);

  // Pure effect recording real local session balance snapshots whenever overview or live balances update (L2).
  useEffect(() => {
    if (!overview) return;
    const next = buildSnapshot(overview, liveBalances);
    setSnapshots((prev) => {
      const last = prev[prev.length - 1];
      if (
        last &&
        last.totalLamports === next.totalLamports &&
        last.shieldedLamports === next.shieldedLamports &&
        last.coldLamports === next.coldLamports &&
        last.ghostsLamports === next.ghostsLamports &&
        Math.abs(last.stableUsdTotal - next.stableUsdTotal) < 1e-6
      ) {
        return prev;
      }
      return [...prev.slice(-119), next];
    });
  }, [overview, liveBalances]);

  const lastSeenSyncUnixRef = useRef<number | null>(null);

  const refreshSystemTelemetry = useCallback(async () => {
    if (!tauriReady) return;
    const [stRes, healthRes, circRes, brRes, nhRes, syncRes] = await Promise.allSettled([
      zkApi.getVaultStatus(),
      zkApi.getSplitPlaneHealth(),
      zkApi.getCircuitStatus(),
      FEATURES.browserBridgeUi ? zkApi.getBridgeStatus() : Promise.resolve(null),
      FEATURES.browserBridgeUi
        ? zkApi.getChromeNativeHostInstallStatus()
        : Promise.resolve(null),
      zkApi.getSyncStatus(),
    ]);
    if (stRes.status === 'fulfilled') setVaultStatus(stRes.value);
    if (healthRes.status === 'fulfilled') setSplitPlaneHealth(healthRes.value);
    if (circRes.status === 'fulfilled') setCircuitStatus(circRes.value);
    if (brRes.status === 'fulfilled') setBridgeStatus(brRes.value);
    if (nhRes.status === 'fulfilled') setNativeHostStatus(nhRes.value);
    if (syncRes.status === 'fulfilled') {
      setSyncStatus(syncRes.value);
    }
  }, [tauriReady]);

  const refreshMullvadStatus = useCallback(async () => {
    if (!tauriReady) return;
    try {
      const mv = await zkApi.getMullvadStatus();
      setMullvadStatus(mv);
    } catch {
      // Vault is locked or unavailable.
    }
  }, [tauriReady]);

  const refreshAll = useCallback(async () => {
    if (!tauriReady) return;
    try {
      await refreshSystemTelemetry();
      const st = await zkApi.getVaultStatus();
      setVaultStatus(st);
      if (st.unlocked) {
        const [ov, clipSt, latestSync] = await Promise.all([
          zkApi.getWalletOverview(),
          zkApi.getClipboardStatus(),
          zkApi.getSyncStatus().catch(() => null),
        ]);
        setOverview(ov);
        setLiveBalances((cur) => pruneLiveBalances(ov, cur));
        if (latestSync) {
          setSyncStatus(latestSync);
          lastSeenSyncUnixRef.current = latestSync.last_synced_at_unix;
        }
        await Promise.all([syncPendingApprovals(), refreshMullvadStatus()]);
        if (clipSt.active_secret_pending_wipe && clipSt.expires_at_unix != null) {
          setClipExpiresAt(clipSt.expires_at_unix);
        } else {
          setClipExpiresAt(null);
        }
      } else {
        setOverview(null);
        setMullvadStatus(null);
        lastSeenSyncUnixRef.current = null;
        approvalsSeqRef.current += 1;
        setPendingApprovals([]);
        setClipExpiresAt(null);
      }
    } catch (e) {
      setAuthError(String(e));
    }
  }, [tauriReady, refreshSystemTelemetry, syncPendingApprovals, refreshMullvadStatus]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Listen for live Chrome Companion Bridge explicit approval requests (zero silent auto-signing).
  // Re-syncs pending approvals immediately once listener attaches to close the startup event gap (M2).
  useEffect(() => {
    if (!tauriReady || !FEATURES.browserBridgeUi) return;
    let unlisten: (() => void) | undefined;
    let active = true;
    void listen<BridgeApprovalRequest>('bridge://approval-requested', () => {
      if (active) {
        void syncPendingApprovals();
      }
    }).then((fn) => {
      if (active) {
        unlisten = fn;
        void syncPendingApprovals();
      } else {
        fn();
      }
    });
    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, [tauriReady, syncPendingApprovals]);

  // Poll pending approvals every 5s while non-empty so Rust 120s-timed-out prompts clear cleanly (M2).
  useEffect(() => {
    if (!tauriReady || !FEATURES.browserBridgeUi || !overview || pendingApprovals.length === 0) return;
    const id = window.setInterval(() => {
      void syncPendingApprovals();
    }, 5000);
    return () => window.clearInterval(id);
  }, [tauriReady, overview, pendingApprovals.length, syncPendingApprovals]);

  const hasOverview = overview !== null;

  // Refresh Tor bootstrap % / split-plane & Mullvad telemetry cleanly while Tor is bootstrapping or Security modal is open.
  useEffect(() => {
    if (!tauriReady || !hasOverview) return;
    const isBootstrapping = splitPlaneHealth?.plane2_tor_status.state === 'bootstrapping';
    if (!protectionOpen && !isBootstrapping) return;
    const interval = window.setInterval(() => {
      void refreshSystemTelemetry();
      if (protectionOpen) {
        void refreshMullvadStatus();
      }
    }, isBootstrapping ? 1500 : 5000);
    return () => window.clearInterval(interval);
  }, [
    tauriReady,
    hasOverview,
    protectionOpen,
    splitPlaneHealth?.plane2_tor_status.state,
    refreshSystemTelemetry,
    refreshMullvadStatus,
  ]);

  // Poll lightweight local sync telemetry (zero network calls) so quiet background sync progress
  // and completions refresh `WalletView` automatically (Red-Team MEDIUM-1: never clobbered by
  // `refreshSystemTelemetry`, and keyed on boolean `hasOverview` so overview updates don't reset
  // the 12s poll timer).
  useEffect(() => {
    if (!tauriReady || !hasOverview) return;
    let active = true;
    const isActivelySyncing = syncing || syncStatus?.state === 'syncing';
    const intervalMs = isActivelySyncing ? 1500 : 12000;
    const id = window.setInterval(() => {
      void zkApi
        .getSyncStatus()
        .then((next) => {
          if (!active) return;
          setSyncStatus(next);
          if (
            next.last_synced_at_unix !== null &&
            next.last_synced_at_unix !== lastSeenSyncUnixRef.current
          ) {
            void zkApi
              .getWalletOverview()
              .then((ov) => {
                if (!active) return;
                lastSeenSyncUnixRef.current = next.last_synced_at_unix;
                setOverview(ov);
                setLiveBalances((cur) => pruneLiveBalances(ov, cur));
              })
              .catch(() => {});
          }
        })
        .catch(() => {});
    }, intervalMs);
    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, [tauriReady, hasOverview, syncing, syncStatus?.state]);

  // Live 1-second clipboard auto-wipe countdown pill driven by single `clipExpiresAt` source (M4).
  useEffect(() => {
    if (clipExpiresAt === null) {
      setClipSecondsLeft(0);
      return;
    }
    const tick = () => {
      const rem = Math.max(0, clipExpiresAt - Math.floor(Date.now() / 1000));
      setClipSecondsLeft(rem);
      if (rem === 0) {
        setClipExpiresAt(null);
      }
    };
    tick();
    const id = window.setInterval(tick, 1000);
    return () => window.clearInterval(id);
  }, [clipExpiresAt]);

  // Auth actions
  async function handleUnlock(password: string): Promise<boolean> {
    setAuthError(null);
    setAuthBusy(true);
    try {
      const ov = await zkApi.unlockVault(password);
      setOverview(ov);
      setLiveBalances({});
      await refreshSystemTelemetry();
      await Promise.all([syncPendingApprovals(), refreshMullvadStatus()]);
      return true;
    } catch (e) {
      setAuthError(String(e));
      return false;
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleCreateVault(password: string, network: NetworkKind): Promise<boolean> {
    setAuthError(null);
    setAuthBusy(true);
    try {
      const res = await zkApi.createVault(password, network);
      setBackupMnemonic(res.recovery_mnemonic);
      setOverview(res.overview);
      setLiveBalances({});
      await Promise.all([refreshSystemTelemetry(), refreshMullvadStatus()]);
      return true;
    } catch (e) {
      setAuthError(String(e));
      return false;
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleImportVault(
    password: string,
    mnemonic: string,
    network: NetworkKind,
  ): Promise<boolean> {
    setAuthError(null);
    setAuthBusy(true);
    try {
      const ov = await zkApi.importVault(password, mnemonic, network);
      setOverview(ov);
      setLiveBalances({});
      await Promise.all([refreshSystemTelemetry(), refreshMullvadStatus()]);
      return true;
    } catch (e) {
      setAuthError(String(e));
      return false;
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleLock() {
    try {
      const st = await zkApi.lockVault();
      approvalsSeqRef.current += 1;
      setVaultStatus(st);
      setOverview(null);
      setMullvadStatus(null);
      setSyncStatus(null);
      lastSeenSyncUnixRef.current = null;
      setBackupMnemonic(null);
      setPendingApprovals([]);
      setLiveBalances({});
      setSnapshots([]);
      setClipExpiresAt(null);
      setClipSecondsLeft(0);
      setProtectionOpen(false);
      setReceiveOpen(false);
      setSendPreset(null);
      await refreshSystemTelemetry();
      showToast('Vault locked — all keys wiped from memory', 'info');
    } catch (e) {
      showToast(String(e), 'error');
    }
  }

  // Live shielded sync & compartment refresh
  async function handleSyncShielded() {
    setSyncing(true);
    try {
      const res = await zkApi.syncShieldedVault(null);
      setOverview(res.overview);
      setLiveBalances((cur) => pruneLiveBalances(res.overview, cur));
      const latestSync = await zkApi.getSyncStatus().catch(() => null);
      if (latestSync) {
        setSyncStatus(latestSync);
        lastSeenSyncUnixRef.current = latestSync.last_synced_at_unix;
      }
      const totalNew = res.reports.reduce((acc, r) => acc + r.new_commitments, 0);
      showToast(
        `Synced ${res.reports.length} asset(s) locally · ${totalNew} new note(s)`,
        'success',
      );
    } catch (e) {
      const latestSync = await zkApi.getSyncStatus().catch(() => null);
      if (latestSync) {
        setSyncStatus(latestSync);
      }
      showToast(String(e), 'error');
    } finally {
      setSyncing(false);
    }
  }

  async function handleRefreshCompartment(kind: CompartmentKind, id: string) {
    try {
      const bal = await zkApi.refreshCompartmentBalance(kind, id);
      const key = `${kind}:${id}`;
      setLiveBalances((prev) => ({ ...prev, [key]: bal }));
      showToast('Refreshed isolated compartment balance over Plane 2 Tor', 'success');
    } catch (e) {
      showToast(String(e), 'error');
    }
  }

  // Security modal live actions
  async function handleEnableTorOneClick(enabled: boolean) {
    setPopoverBusy('tor-toggle');
    try {
      const res = await zkApi.enableTorOneClick(enabled);
      setSplitPlaneHealth(res.health);
      setOverview(res.overview);
      setLiveBalances((cur) => pruneLiveBalances(res.overview, cur));
      await Promise.all([refreshSystemTelemetry(), refreshMullvadStatus()]);
      showToast(
        enabled
          ? 'Arti Tor enabled — building isolated circuits'
          : res.health.overall_shield_ok
            ? 'Tor turned off — using configured OHTTP relay'
            : 'Tor turned off — traffic blocked (fail-closed)',
        enabled ? 'success' : 'info',
      );
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleRotateTorCircuits() {
    setPopoverBusy('tor-rotate');
    try {
      const h = await zkApi.rotateTorCircuits();
      setSplitPlaneHealth(h);
      showToast('Rotated Tor circuits across all wallet compartments', 'success');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleTriggerTorPrewarm() {
    setPopoverBusy('tor-prewarm');
    try {
      const h = await zkApi.triggerTorPrewarm();
      setSplitPlaneHealth(h);
      showToast('Arti Tor background pre-warming started', 'info');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleUpdateNetworkConfig(cfg: NetworkPrivacyConfig) {
    setPopoverBusy('net-config');
    try {
      await zkApi.updateNetworkPrivacyConfig(cfg);
      await refreshAll();
      showToast('Updated Plan A privacy network configuration', 'success');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleInstallCircuitsFromFiles(wasmSrc: string, zkeySrc: string) {
    setPopoverBusy('circuits-import');
    try {
      const st = await zkApi.installCircuitArtifactsFromFiles(wasmSrc, zkeySrc);
      setCircuitStatus(st);
      showToast('Verified SHA-256 and installed local Groth16 circuits', 'success');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleDownloadCircuits(wasmUrl: string, zkeyUrl: string) {
    setPopoverBusy('circuits-download');
    try {
      const st = await zkApi.downloadCircuitArtifacts(wasmUrl, zkeyUrl);
      setCircuitStatus(st);
      showToast('Downloaded & SHA-256 verified Groth16 circuits privately', 'success');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleDownloadOfficialCircuits() {
    setPopoverBusy('circuits-official');
    try {
      const st = await zkApi.downloadOfficialCircuitArtifacts();
      setCircuitStatus(st);
      showToast('Downloaded & SHA-256 verified official Privacy Cash circuits', 'success');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleInstallNativeHost(
    extensionId: string,
    hostExecutablePath: string | null,
    browsers: ChromiumBrowserTarget[],
  ) {
    setPopoverBusy('bridge-install');
    try {
      const st = await zkApi.installChromeNativeHost(extensionId, hostExecutablePath, browsers);
      setNativeHostStatus(st);
      showToast('Registered Chrome Native Messaging host in HKCU (zero admin)', 'success');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleUninstallNativeHost(
    browsers: ChromiumBrowserTarget[],
    removeManifest: boolean,
  ) {
    setPopoverBusy('bridge-uninstall');
    try {
      const st = await zkApi.uninstallChromeNativeHost(browsers, removeManifest);
      setNativeHostStatus(st);
      showToast('Uninstalled Chrome Native Messaging host registration', 'info');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleToggleContentProtection(enabled: boolean) {
    try {
      await zkApi.setContentProtection(enabled);
      await refreshAll();
      showToast(
        enabled ? 'Capture Lock enabled' : 'Warning: Capture Lock paused',
        enabled ? 'success' : 'error',
      );
    } catch (e) {
      showToast(String(e), 'error');
    }
  }

  async function handleWipeClipboard() {
    try {
      await zkApi.wipeClipboardNow();
      setClipExpiresAt(null);
      setClipSecondsLeft(0);
      await refreshAll();
      showToast('Clipboard wiped cleanly', 'success');
    } catch (e) {
      showToast(String(e), 'error');
    }
  }

  async function handleUpdatePreWarmConfig(cfg: PreWarmPolicyConfig) {
    setPopoverBusy('prewarm');
    try {
      await zkApi.updatePreWarmConfig(cfg);
      await refreshAll();
      showToast('Updated opt-in pre-warming budget', 'success');
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleSetFrontierSyncMode(enabled: boolean, resetCache: boolean) {
    setPopoverBusy('sync-mode');
    try {
      const ov = await zkApi.setFrontierSyncMode(enabled, resetCache);
      setOverview(ov);
      const latestSync = await zkApi.getSyncStatus().catch(() => null);
      if (latestSync) {
        setSyncStatus(latestSync);
      }
      showToast(
        enabled
          ? 'Enabled Fast Frontier Sync (New Funds Only) — next sync bootstraps from verified chain tip'
          : 'Switched to Full Historical Sync (Genesis) — next sync scans all historical notes',
        'success',
      );
    } catch (e) {
      showToast(String(e), 'error');
    } finally {
      setPopoverBusy(null);
    }
  }

  async function handleResolveBridgeApproval(approvalId: string, approved: boolean) {
    try {
      const resolved = await zkApi.resolveBridgeApproval(approvalId, approved);
      await syncPendingApprovals();
      await refreshSystemTelemetry();
      if (!resolved) {
        showToast('Approval request already expired or was revoked', 'info');
      } else {
        showToast(
          approved
            ? 'Approved Chrome Bridge signing request for bound Ghost'
            : 'Rejected Chrome Bridge signing request',
          approved ? 'success' : 'info',
        );
      }
    } catch (e) {
      showToast(String(e), 'error');
    }
  }

  if (!tauriReady || !overview) {
    return (
      <>
        <AuthView
          tauriReady={tauriReady}
          vaultStatus={vaultStatus}
          busy={authBusy}
          errorMsg={authError}
          onClearError={() => setAuthError(null)}
          onUnlock={handleUnlock}
          onCreateVault={handleCreateVault}
          onImportVault={handleImportVault}
        />
        {toast && (
          <div className={`sv-toast ${toast.kind}`} role="status">
            {toast.message}
          </div>
        )}
      </>
    );
  }

  return (
    <>
      <AppShell
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        overview={overview}
        splitPlaneHealth={splitPlaneHealth}
        bridgeStatus={bridgeStatus}
        pendingApprovalCount={pendingApprovals.length}
        clipSecondsLeft={clipSecondsLeft}
        onWipeClipboard={() => void handleWipeClipboard()}
        protectionOpen={protectionOpen}
        onToggleProtection={() => setProtectionOpen((v) => !v)}
        onLock={() => void handleLock()}
      >
        {activeTab === 'home' && (
          <WalletView
            overview={overview}
            snapshots={snapshots}
            liveBalances={liveBalances}
            syncing={syncing}
            syncStatus={syncStatus}
            onSyncShielded={handleSyncShielded}
            onOpenReceive={() => setReceiveOpen(true)}
            onOpenSend={() => setSendPreset({ mode: 'inhouse' })}
            onNavigateTab={setActiveTab}
          />
        )}

        {activeTab === 'swap' && (
          <SwapView
            overview={overview}
            liveBalances={liveBalances}
            onRefreshOverview={refreshAll}
            onNavigateTab={setActiveTab}
            onToast={showToast}
          />
        )}

        {activeTab === 'ghosts' && (
          <GhostsView
            overview={overview}
            liveBalances={liveBalances}
            onRefreshOverview={refreshAll}
            onRefreshGhostBalance={(id) => handleRefreshCompartment('ghost', id)}
            onOpenFundGhost={(ghostId) =>
              setSendPreset({ mode: 'inhouse', targetId: `ghost:${ghostId}`, assetSymbol: 'SOL' })
            }
            onClipboardReceipt={(receipt: ClipboardCopyReceipt) =>
              setClipExpiresAt(receipt.expires_at_unix)
            }
            onToast={showToast}
          />
        )}

        {activeTab === 'vault' && (
          <ColdVaultView
            overview={overview}
            liveBalances={liveBalances}
            onRefreshOverview={refreshAll}
            onRefreshLedgerBalance={(id) => handleRefreshCompartment('ledger_cold', id)}
            onToast={showToast}
          />
        )}
      </AppShell>

      {protectionOpen && (
        <SecurityModal
          overview={overview}
          splitPlaneHealth={splitPlaneHealth}
          mullvadStatus={mullvadStatus}
          circuitStatus={circuitStatus}
          syncStatus={syncStatus}
          bridgeStatus={bridgeStatus}
          nativeHostStatus={nativeHostStatus}
          clipSecondsLeft={clipSecondsLeft}
          syncing={syncing}
          busyAction={popoverBusy}
          onClose={() => setProtectionOpen(false)}
          onEnableTorOneClick={handleEnableTorOneClick}
          onRotateTorCircuits={handleRotateTorCircuits}
          onTriggerTorPrewarm={handleTriggerTorPrewarm}
          onUpdateNetworkConfig={handleUpdateNetworkConfig}
          onSyncShielded={handleSyncShielded}
          onSetFrontierSyncMode={handleSetFrontierSyncMode}
          onInstallCircuitsFromFiles={handleInstallCircuitsFromFiles}
          onDownloadCircuits={handleDownloadCircuits}
          onDownloadOfficialCircuits={handleDownloadOfficialCircuits}
          onInstallNativeHost={handleInstallNativeHost}
          onUninstallNativeHost={handleUninstallNativeHost}
          onToggleContentProtection={handleToggleContentProtection}
          onWipeClipboard={handleWipeClipboard}
          onClipboardReceipt={(receipt: ClipboardCopyReceipt) =>
            setClipExpiresAt(receipt.expires_at_unix)
          }
          onUpdatePreWarmConfig={handleUpdatePreWarmConfig}
          onRefreshMullvad={refreshMullvadStatus}
          onRefreshAll={refreshAll}
          onToast={showToast}
          onLock={() => void handleLock()}
        />
      )}

      {backupMnemonic && (
        <RecoveryMnemonicModal
          mnemonic={backupMnemonic}
          onConfirmed={() => {
            setBackupMnemonic(null);
            showToast('Recovery phrase cleared from screen', 'info');
          }}
        />
      )}

      {receiveOpen && (
        <StealthReceiveModal
          overview={overview}
          liveBalances={liveBalances}
          onClose={() => setReceiveOpen(false)}
          onRefreshOverview={refreshAll}
          onRefreshCompartment={(idx) => handleRefreshCompartment('stealth', String(idx))}
          onToast={showToast}
        />
      )}

      {sendPreset && (
        <PrivateSendModal
          overview={overview}
          preset={sendPreset}
          onClose={() => setSendPreset(null)}
          onRefreshOverview={refreshAll}
          onToast={showToast}
        />
      )}

      {FEATURES.browserBridgeUi && (
        <BridgeApprovalModal
          pendingApprovals={pendingApprovals}
          onResolve={handleResolveBridgeApproval}
        />
      )}

      {toast && (
        <div className={`sv-toast ${toast.kind}`} role="status">
          {toast.message}
        </div>
      )}
    </>
  );
}
