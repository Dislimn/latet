import type { ReactNode } from 'react';
import { FEATURES } from '../features';
import type { BridgeStatusDto, SplitPlaneHealthDto, WalletOverviewDto } from '../types';
import { BrandMark } from './BrandMark';
import {
  IconGhost,
  IconHome,
  IconLock,
  IconShield,
  IconSwap,
  IconVault,
} from './Icons';

export type NavTab = 'home' | 'swap' | 'ghosts' | 'vault';

export interface AppShellProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  overview: WalletOverviewDto;
  splitPlaneHealth: SplitPlaneHealthDto | null;
  bridgeStatus: BridgeStatusDto | null;
  pendingApprovalCount: number;
  clipSecondsLeft: number;
  onWipeClipboard: () => void;
  protectionOpen: boolean;
  onToggleProtection: () => void;
  onLock: () => void;
  children: ReactNode;
}

export function AppShell({
  activeTab,
  onSelectTab,
  overview,
  splitPlaneHealth,
  bridgeStatus,
  pendingApprovalCount,
  clipSecondsLeft,
  onWipeClipboard,
  protectionOpen,
  onToggleProtection,
  onLock,
  children,
}: AppShellProps) {
  const networkHealthy = splitPlaneHealth?.overall_shield_ok === true;
  const torActiveInMode =
    splitPlaneHealth?.mode === 'embedded_arti_tor' ||
    splitPlaneHealth?.mode === 'zero_vps_mullvad_tor' ||
    splitPlaneHealth?.mode === 'zero_vps_split_plane' ||
    (splitPlaneHealth?.mode === 'plan_a_split_plane' &&
      (Boolean(splitPlaneHealth?.onion_gateway_configured) ||
        Boolean(splitPlaneHealth?.custom_onion_rpc_active)));
  const torBootstrapping =
    torActiveInMode && splitPlaneHealth?.plane2_tor_status.state === 'bootstrapping';
  const captureHealthy = overview.opsec.content_protected;
  const bridgeHealthy = FEATURES.browserBridgeUi ? !bridgeStatus?.ipc_error : true;
  const localGuardsHealthy = captureHealthy && bridgeHealthy;
  const allShieldsHealthy = networkHealthy && localGuardsHealthy;

  const pillLabel = !localGuardsHealthy
    ? 'Check Shields'
    : torBootstrapping
      ? 'Connecting…'
      : !networkHealthy
        ? 'Check Shields'
        : splitPlaneHealth?.mode === 'zero_vps_mullvad_tor' ||
            splitPlaneHealth?.mode === 'zero_vps_split_plane'
          ? 'VPN + Tor'
          : splitPlaneHealth?.mode === 'embedded_arti_tor'
            ? 'Tor Protected'
            : 'Protected';

  const pillDotClass = !localGuardsHealthy
    ? 'sv-dot-red'
    : torBootstrapping
      ? 'sv-dot-amber sv-pulse'
      : allShieldsHealthy
        ? 'sv-dot-sage sv-pulse'
        : 'sv-dot-red';

  const clusterLabel = overview.metadata.network === 'mainnet' ? 'Mainnet' : 'Devnet';
  const activeGhostsCount = overview.metadata.active_ghost_count;

  return (
    <div className="sv-shell">
      <header className="sv-titlebar">
        <div className="sv-titlebar-left">
          <BrandMark size={24} showWordmark wordmarkSize={13} />
          <span className="sv-cluster-chip sv-mono">{clusterLabel}</span>
        </div>

        <div className="sv-titlebar-right">
          {FEATURES.browserBridgeUi && pendingApprovalCount > 0 && (
            <span className="sv-bridge-alert-pill sv-mono">
              <span className="sv-dot sv-dot-gold sv-pulse" />
              {pendingApprovalCount} dApp Approval{pendingApprovalCount > 1 ? 's' : ''}
            </span>
          )}

          {clipSecondsLeft > 0 && (
            <button
              type="button"
              className="sv-clip-pill sv-mono"
              onClick={onWipeClipboard}
              title="Wipe secret from clipboard immediately"
            >
              <span>
                Wipes in <strong>{clipSecondsLeft}s</strong>
              </span>
              <span style={{ textDecoration: 'underline' }}>Now</span>
            </button>
          )}

          <button
            type="button"
            className={`sv-shield-pill ${allShieldsHealthy || (localGuardsHealthy && torBootstrapping) ? '' : 'degraded'}`}
            aria-haspopup="dialog"
            aria-expanded={protectionOpen}
            onClick={onToggleProtection}
          >
            <span className={`sv-dot ${pillDotClass}`} />
            <span>{pillLabel}</span>
            <IconShield size={12} style={{ opacity: 0.65 }} />
          </button>
        </div>
      </header>

      <div className="sv-body">
        <aside className="sv-sidebar">
          <nav className="sv-nav" aria-label="Primary navigation">
            <button
              type="button"
              className={`sv-nav-btn ${activeTab === 'home' ? 'active' : ''}`}
              onClick={() => onSelectTab('home')}
            >
              <span className="sv-nav-btn-left">
                <IconHome size={15} />
                <span>Wallet</span>
              </span>
            </button>

            <button
              type="button"
              className={`sv-nav-btn ${activeTab === 'swap' ? 'active' : ''}`}
              onClick={() => onSelectTab('swap')}
            >
              <span className="sv-nav-btn-left">
                <IconSwap size={15} />
                <span>Swap</span>
              </span>
            </button>

            <button
              type="button"
              className={`sv-nav-btn ${activeTab === 'ghosts' ? 'active' : ''}`}
              onClick={() => onSelectTab('ghosts')}
            >
              <span className="sv-nav-btn-left">
                <IconGhost size={15} />
                <span>Ghosts</span>
              </span>
              <span className="sv-nav-count">{activeGhostsCount}</span>
            </button>

            <button
              type="button"
              className={`sv-nav-btn ${activeTab === 'vault' ? 'active' : ''}`}
              onClick={() => onSelectTab('vault')}
            >
              <span className="sv-nav-btn-left">
                <IconVault size={15} />
                <span>Cold Vault</span>
              </span>
            </button>
          </nav>

          <div className="sv-sidebar-foot">
            <div className="sv-sidebar-meta" title={`${clusterLabel} · ${overview.public_cache.commitment_count.toLocaleString()} synced notes`}>
              <span className="sv-mono sv-truncate sv-nowrap" style={{ fontSize: 11 }}>
                {clusterLabel} · {overview.public_cache.commitment_count.toLocaleString()}
              </span>
              <span
                className={`sv-dot ${allShieldsHealthy ? 'sv-dot-sage' : 'sv-dot-amber'}`}
                title={allShieldsHealthy ? 'Privacy shields active' : 'Open Security settings'}
              />
            </div>

            <button type="button" className="sv-lock-btn" onClick={onLock}>
              <IconLock size={13} />
              <span>Lock Vault</span>
            </button>
          </div>
        </aside>

        <main className="sv-main">{children}</main>
      </div>
    </div>
  );
}
