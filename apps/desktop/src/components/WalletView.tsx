import { useMemo, useRef, useState } from 'react';
import {
  buildCatmullRomPath,
  CORE_ASSET_SYMBOLS,
  formatRelativeTime,
  formatSol,
  formatTokenUnits,
  formatUsd,
  getAssetMeta,
  shortAddr,
  unitsToDisplayNumber,
  type ChartCoord,
} from '../format';
import type {
  BackgroundSyncStatusDto,
  CompartmentBalanceDto,
  WalletOverviewDto,
} from '../types';
import type { NavTab } from './AppShell';
import { IconChevronDown, IconEye, IconEyeOff, IconRefresh } from './Icons';

export type WalletBucket = 'total' | 'shielded' | 'cold' | 'ghosts';
export type TimeframeKey = '1H' | '1D' | '1W' | '1M' | '1Y' | 'ALL';

export interface BalanceSnapshot {
  timestampMs: number;
  totalLamports: number;
  shieldedLamports: number;
  coldLamports: number;
  ghostsLamports: number;
  stableUsdTotal: number;
  stableUsdShielded: number;
}

export interface WalletViewProps {
  overview: WalletOverviewDto;
  snapshots: BalanceSnapshot[];
  liveBalances: Record<string, CompartmentBalanceDto>;
  syncing: boolean;
  syncStatus: BackgroundSyncStatusDto | null;
  onSyncShielded: () => Promise<void>;
  onOpenReceive: () => void;
  onOpenSend: () => void;
  onNavigateTab: (tab: NavTab) => void;
}

const TIMEFRAMES: { key: TimeframeKey; label: string; short: string; windowMs: number | null }[] = [
  { key: '1H', label: 'Past hour', short: '1h', windowMs: 60 * 60 * 1000 },
  { key: '1D', label: 'Past 24h', short: '24h', windowMs: 24 * 60 * 60 * 1000 },
  { key: '1W', label: 'Past week', short: '7d', windowMs: 7 * 24 * 60 * 60 * 1000 },
  { key: '1M', label: 'Past 30d', short: '30d', windowMs: 30 * 24 * 60 * 60 * 1000 },
  { key: '1Y', label: 'Past year', short: '1y', windowMs: 365 * 24 * 60 * 60 * 1000 },
  { key: 'ALL', label: 'Session', short: 'max', windowMs: null },
];

export function WalletView({
  overview,
  snapshots,
  liveBalances,
  syncing,
  syncStatus,
  onSyncShielded,
  onOpenReceive,
  onOpenSend,
  onNavigateTab,
}: WalletViewProps) {
  const [bucket, setBucket] = useState<WalletBucket>('total');
  const [timeframe, setTimeframe] = useState<TimeframeKey>('1D');
  const [tfMenuOpen, setTfMenuOpen] = useState(false);
  const [displayMode, setDisplayMode] = useState<'tokens' | 'usd'>('tokens');
  const [hiddenBal, setHiddenBal] = useState(false);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const activeGhosts = useMemo(
    () => overview.ghost_compartments.filter((g) => g.status.state === 'active'),
    [overview.ghost_compartments],
  );

  // Compute live SOL sums combining vault state + any live RPC compartment refreshes.
  const coldSolLamports = useMemo(() => {
    if (overview.ledger_cold_accounts.length === 0) return overview.ledger_cold_lamports;
    return overview.ledger_cold_accounts.reduce((sum, acct) => {
      const refreshed = liveBalances[`ledger_cold:${acct.id}`];
      return sum + (refreshed ? refreshed.sol_lamports : acct.net_tracked_lamports);
    }, 0);
  }, [overview.ledger_cold_accounts, overview.ledger_cold_lamports, liveBalances]);

  const ghostsSolLamports = useMemo(() => {
    if (activeGhosts.length === 0) return overview.active_ghost_lamports;
    return activeGhosts.reduce((sum, g) => {
      const refreshed = liveBalances[`ghost:${g.id}`];
      return sum + (refreshed ? refreshed.sol_lamports : g.total_funded_lamports);
    }, 0);
  }, [activeGhosts, overview.active_ghost_lamports, liveBalances]);

  const shieldedSolLamports = overview.shielded_vault_lamports;
  const totalSolLamports = shieldedSolLamports + coldSolLamports + ghostsSolLamports;

  // Honest USD calculation: exact $1.00 par on locally decrypted USD stablecoins (USDC/USDT/jlUSDC).
  // Zero clearnet price fetches from WebView!
  const shieldedStableUsd = useMemo(() => {
    let sum = 0;
    for (const [sym, units] of Object.entries(overview.shielded_balances)) {
      const meta = getAssetMeta(sym, overview.privacy_rail.supported_assets);
      if (meta.stableUsdPar != null) {
        sum += unitsToDisplayNumber(units, meta.decimals) * meta.stableUsdPar;
      }
    }
    return sum;
  }, [overview.shielded_balances, overview.privacy_rail.supported_assets]);

  const coldStableUsd = useMemo(() => {
    let sum = 0;
    for (const acct of overview.ledger_cold_accounts) {
      const refreshed = liveBalances[`ledger_cold:${acct.id}`];
      if (!refreshed) continue;
      for (const tok of refreshed.token_accounts) {
        if (!tok.symbol) continue;
        const meta = getAssetMeta(tok.symbol, overview.privacy_rail.supported_assets);
        if (meta.stableUsdPar != null) {
          sum += unitsToDisplayNumber(tok.amount_units, meta.decimals) * meta.stableUsdPar;
        }
      }
    }
    return sum;
  }, [overview.ledger_cold_accounts, liveBalances, overview.privacy_rail.supported_assets]);

  const ghostsStableUsd = useMemo(() => {
    let sum = 0;
    for (const g of activeGhosts) {
      const refreshed = liveBalances[`ghost:${g.id}`];
      if (!refreshed) continue;
      for (const tok of refreshed.token_accounts) {
        if (!tok.symbol) continue;
        const meta = getAssetMeta(tok.symbol, overview.privacy_rail.supported_assets);
        if (meta.stableUsdPar != null) {
          sum += unitsToDisplayNumber(tok.amount_units, meta.decimals) * meta.stableUsdPar;
        }
      }
    }
    return sum;
  }, [activeGhosts, liveBalances, overview.privacy_rail.supported_assets]);

  const totalStableUsd = shieldedStableUsd + coldStableUsd + ghostsStableUsd;

  const bucketMeta = useMemo(() => {
    switch (bucket) {
      case 'total':
        return {
          eyebrow: 'All Private Holdings',
          solLamports: totalSolLamports,
          stableUsd: totalStableUsd,
          note: '',
          cta: '',
          onCta: () => {},
        };
      case 'shielded':
        return {
          eyebrow: 'Shielded Spending Balance',
          solLamports: shieldedSolLamports,
          stableUsd: shieldedStableUsd,
          note: 'Liquid funds ready for instant private sends, swaps, and fresh Ghosts.',
          cta: 'Send Privately →',
          onCta: onOpenSend,
        };
      case 'cold':
        return {
          eyebrow: 'Ledger Cold Savings',
          solLamports: coldSolLamports,
          stableUsd: coldStableUsd,
          note: 'Stored on your Ledger hardware device with zero smart-contract risk.',
          cta: 'Open Cold Vault →',
          onCta: () => onNavigateTab('vault'),
        };
      case 'ghosts':
        return {
          eyebrow: 'Active Burner Ghosts',
          solLamports: ghostsSolLamports,
          stableUsd: ghostsStableUsd,
          note: 'Isolated sessions unlinked from your Main Vault. Sweep to 0 SOL when done.',
          cta: 'Manage / Sweep Ghosts →',
          onCta: () => onNavigateTab('ghosts'),
        };
    }
  }, [
    bucket,
    totalSolLamports,
    totalStableUsd,
    shieldedSolLamports,
    shieldedStableUsd,
    coldSolLamports,
    coldStableUsd,
    ghostsSolLamports,
    ghostsStableUsd,
    onOpenSend,
    onNavigateTab,
  ]);

  // Build real local session chart series for the chosen bucket, display mode, and timeframe.
  const tfInfo = TIMEFRAMES.find((t) => t.key === timeframe) ?? TIMEFRAMES[1];
  const chartSeries = useMemo(() => {
    const now = Date.now();
    const filtered =
      tfInfo.windowMs == null
        ? snapshots
        : snapshots.filter((s) => now - s.timestampMs <= tfInfo.windowMs!);

    const base = filtered.length > 0 ? filtered : snapshots;
    const extractVal = (s: BalanceSnapshot): number => {
      if (displayMode === 'usd') {
        if (bucket === 'shielded') return s.stableUsdShielded;
        if (bucket === 'cold') return coldStableUsd;
        if (bucket === 'ghosts') return ghostsStableUsd;
        return s.stableUsdTotal;
      }
      if (bucket === 'shielded') return s.shieldedLamports / 1e9;
      if (bucket === 'cold') return s.coldLamports / 1e9;
      if (bucket === 'ghosts') return s.ghostsLamports / 1e9;
      return s.totalLamports / 1e9;
    };

    const rawPoints = base.map((s) => ({
      value: extractVal(s),
      timestampMs: s.timestampMs,
    }));

    // Always append current live point if snapshots haven't caught up yet.
    const currentValue =
      displayMode === 'usd' ? bucketMeta.stableUsd : bucketMeta.solLamports / 1e9;
    if (rawPoints.length === 0) {
      rawPoints.push({ value: currentValue, timestampMs: now });
    } else if (Math.abs(rawPoints[rawPoints.length - 1].value - currentValue) > 1e-9) {
      rawPoints.push({ value: currentValue, timestampMs: now });
    }

    // If only 1 local snapshot exists so far, render a calm horizontal baseline across 12 scrubbable points.
    if (rawPoints.length === 1) {
      const tEnd = rawPoints[0].timestampMs;
      const spanMs = tfInfo.windowMs ?? 60 * 60 * 1000;
      return Array.from({ length: 12 }, (_, idx) => ({
        value: rawPoints[0].value,
        timestampMs: Math.round(tEnd - ((11 - idx) / 11) * spanMs),
      }));
    }

    return rawPoints;
  }, [snapshots, tfInfo, displayMode, bucket, bucketMeta, coldStableUsd, ghostsStableUsd]);

  const chartCoords: ChartCoord[] = useMemo(() => {
    const W = 400;
    const H = 132;
    const padTop = 14;
    const padBot = 16;
    const vals = chartSeries.map((p) => p.value);
    const min = Math.min(...vals);
    const max = Math.max(...vals);
    const flat = Math.abs(max - min) < 1e-9;
    const span = flat ? 1 : max - min;

    return chartSeries.map((pt, i) => {
      const x = chartSeries.length > 1 ? (i / (chartSeries.length - 1)) * W : W;
      const y = flat
        ? H * 0.54
        : padTop + (1 - (pt.value - min) / span) * (H - padTop - padBot);
      return { x, y, value: pt.value, timestampMs: pt.timestampMs };
    });
  }, [chartSeries]);

  const activePointIdx =
    hoverIdx !== null && hoverIdx >= 0 && hoverIdx < chartCoords.length
      ? hoverIdx
      : chartCoords.length - 1;
  const startVal = chartCoords[0]?.value ?? 0;
  const activeVal = chartCoords[activePointIdx]?.value ?? 0;
  const diff = activeVal - startVal;
  const pct = startVal > 0 ? (diff / startVal) * 100 : 0;
  const isUp = diff >= 0;

  const activePath = useMemo(() => {
    if (hoverIdx !== null && hoverIdx < chartCoords.length - 1) {
      return buildCatmullRomPath(chartCoords.slice(0, hoverIdx + 1));
    }
    return buildCatmullRomPath(chartCoords);
  }, [chartCoords, hoverIdx]);

  const dimmedPath = useMemo(() => {
    if (hoverIdx !== null && hoverIdx < chartCoords.length - 1) {
      return buildCatmullRomPath(chartCoords.slice(hoverIdx));
    }
    return '';
  }, [chartCoords, hoverIdx]);

  const baselineY = chartCoords[0]?.y ?? 72;
  const hoverCoord = hoverIdx !== null ? chartCoords[hoverIdx] ?? null : null;

  // Passive right-column rows matching the active scope tab.
  const holdingRows = useMemo(() => {
    if (bucket === 'ghosts') {
      return activeGhosts.map((g) => {
        const live = liveBalances[`ghost:${g.id}`];
        const lamports = live ? live.sol_lamports : g.total_funded_lamports;
        return {
          key: g.id,
          primary: g.label,
          secondary: shortAddr(g.address),
          qty: `${formatSol(lamports, 4)} SOL`,
          sub: live ? 'On-chain live' : 'Tracked cap',
        };
      });
    }

    if (bucket === 'cold') {
      return overview.ledger_cold_accounts.map((a) => {
        const live = liveBalances[`ledger_cold:${a.id}`];
        const lamports = live ? live.sol_lamports : a.net_tracked_lamports;
        return {
          key: a.id,
          primary: a.label,
          secondary: shortAddr(a.address),
          qty: `${formatSol(lamports, 4)} SOL`,
          sub: live ? 'On-chain live' : 'Net tracked',
        };
      });
    }

    // Total or Shielded: display all Privacy Cash assets that are either core or non-zero.
    const balances = new Map<string, number>();
    for (const sym of CORE_ASSET_SYMBOLS) {
      balances.set(sym, overview.shielded_balances[sym] ?? 0);
    }
    for (const [sym, units] of Object.entries(overview.shielded_balances)) {
      if (units > 0 || balances.has(sym)) {
        balances.set(sym, units);
      }
    }
    if (bucket === 'total') {
      balances.set('SOL', totalSolLamports);
    } else {
      balances.set('SOL', shieldedSolLamports);
    }

    return Array.from(balances.entries()).map(([sym, units]) => {
      const meta = getAssetMeta(sym, overview.privacy_rail.supported_assets);
      const usdStr =
        meta.stableUsdPar != null
          ? formatUsd(unitsToDisplayNumber(units, meta.decimals) * meta.stableUsdPar)
          : 'Local shielded';
      return {
        key: sym,
        primary: meta.symbol,
        secondary: meta.name,
        qty: `${formatTokenUnits(units, meta.decimals, sym === 'USDC' || sym === 'USDT' ? 2 : 4)} ${meta.symbol}`,
        sub: usdStr,
      };
    });
  }, [
    bucket,
    activeGhosts,
    overview.ledger_cold_accounts,
    overview.shielded_balances,
    overview.privacy_rail.supported_assets,
    liveBalances,
    totalSolLamports,
    shieldedSolLamports,
  ]);

  function handleChartMouseMove(e: React.MouseEvent<HTMLDivElement>) {
    if (!svgRef.current || chartCoords.length === 0) return;
    const rect = svgRef.current.getBoundingClientRect();
    if (rect.width <= 0) return;
    const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    const idx = Math.round(ratio * (chartCoords.length - 1));
    setHoverIdx(idx);
  }

  function renderHeroText(): string {
    if (hiddenBal) return '••••••';
    if (displayMode === 'usd') {
      return formatUsd(activeVal);
    }
    return `${activeVal.toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 4,
    })} SOL`;
  }

  function renderDeltaText(): string {
    // Full-Privacy Eye MUST mask BOTH the dollar/token delta AND the % delta simultaneously!
    if (hiddenBal) return '••••••';
    const sign = isUp ? '+' : '-';
    if (displayMode === 'usd') {
      return `${sign}${formatUsd(Math.abs(diff))} (${sign}${Math.abs(pct).toFixed(2)}%)`;
    }
    return `${sign}${Math.abs(diff).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 4,
    })} SOL (${sign}${Math.abs(pct).toFixed(2)}%)`;
  }

  const timeLabel =
    hoverIdx !== null && chartCoords[hoverIdx]
      ? formatRelativeTime(chartCoords[hoverIdx].timestampMs, Date.now())
      : tfInfo.label;

  return (
    <div onClick={() => setTfMenuOpen(false)}>
      {/* Whisper-subtle gold-underline Scope Bar + USD/Tokens + Full-Privacy Eye */}
      <div className="sv-scope-bar">
        <div className="sv-scope-tabs" role="tablist" aria-label="Balance scope">
          <button
            type="button"
            role="tab"
            aria-selected={bucket === 'total'}
            className={`sv-scope-tab ${bucket === 'total' ? 'active' : ''}`}
            onClick={() => setBucket('total')}
          >
            Total
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={bucket === 'shielded'}
            className={`sv-scope-tab ${bucket === 'shielded' ? 'active' : ''}`}
            onClick={() => setBucket('shielded')}
          >
            Shielded
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={bucket === 'cold'}
            className={`sv-scope-tab ${bucket === 'cold' ? 'active' : ''}`}
            onClick={() => setBucket('cold')}
          >
            Ledger Cold
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={bucket === 'ghosts'}
            className={`sv-scope-tab ${bucket === 'ghosts' ? 'active' : ''}`}
            onClick={() => setBucket('ghosts')}
          >
            Ghosts <span className="sv-muted-2" style={{ marginLeft: 3 }}>{activeGhosts.length}</span>
          </button>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 14, paddingBottom: 8 }}>
          <button
            type="button"
            onClick={() => setDisplayMode((m) => (m === 'usd' ? 'tokens' : 'usd'))}
            style={{
              border: 'none',
              background: 'transparent',
              padding: 0,
              fontSize: 12,
              color: 'var(--sv-muted)',
            }}
            title="Toggle USD stablecoin par view vs native SOL/Token balances (zero clearnet price calls)"
          >
            <span className={displayMode === 'usd' ? 'sv-text' : 'sv-muted'} style={{ fontWeight: displayMode === 'usd' ? 600 : 400 }}>
              USD
            </span>
            <span className="sv-muted-2" style={{ margin: '0 4px' }}>
              /
            </span>
            <span className={displayMode === 'tokens' ? 'sv-text' : 'sv-muted'} style={{ fontWeight: displayMode === 'tokens' ? 600 : 400 }}>
              Tokens
            </span>
          </button>

          <button
            type="button"
            className={`sv-icon-btn ${hiddenBal ? 'sv-gold-text' : ''}`}
            aria-label={hiddenBal ? 'Show balances and deltas' : 'Hide all balances and deltas'}
            aria-pressed={hiddenBal}
            title={hiddenBal ? 'Show balances & deltas' : 'Hide all balances & % deltas'}
            onClick={() => setHiddenBal((h) => !h)}
          >
            {hiddenBal ? <IconEyeOff size={15} /> : <IconEye size={15} />}
          </button>
        </div>
      </div>

      {/* Split Desktop Canvas: Left 7 cols (Balance + Platinum Line Chart + Actions) | Right 5 cols (Passive Holdings) */}
      <div className="sv-wallet-grid">
        <div className="sv-min-w-0">
          <div className="sv-hero-eyebrow">{bucketMeta.eyebrow}</div>
          <div className={`sv-hero-amount sv-tabular ${displayMode === 'tokens' && !hiddenBal ? 'compact' : ''}`}>
            {renderHeroText()}
          </div>

          {displayMode === 'usd' && !hiddenBal && bucketMeta.solLamports > 0 && (
            <div className="sv-muted" style={{ fontSize: 11.5, marginTop: 2 }}>
              Stablecoins at $1.00 par · +{formatSol(bucketMeta.solLamports, 4)} SOL (local session,
              no clearnet price oracle)
            </div>
          )}

          {/* Delta line + Super Discreet Timeframe Dropdown */}
          <div className="sv-delta-row">
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12 }} className="sv-tabular">
              <span
                className={
                  hiddenBal ? 'sv-muted' : isUp ? 'sv-sage-text' : 'sv-red-text'
                }
              >
                {renderDeltaText()}
              </span>
              <span className="sv-muted">{timeLabel}</span>
            </div>

            <div className="sv-menu-anchor">
              <button
                type="button"
                className="sv-btn sv-btn-ghost sv-btn-xs sv-mono"
                onClick={(e) => {
                  e.stopPropagation();
                  setTfMenuOpen((v) => !v);
                }}
              >
                <span>{timeframe}</span>
                <IconChevronDown size={11} style={{ opacity: 0.7 }} />
              </button>

              {tfMenuOpen && (
                <div
                  className="sv-dropdown sv-dropdown-right sv-mono"
                  style={{ minWidth: 108 }}
                  onClick={(e) => e.stopPropagation()}
                >
                  {TIMEFRAMES.map((tf) => (
                    <button
                      key={tf.key}
                      type="button"
                      className={`sv-dropdown-item ${tf.key === timeframe ? 'selected' : ''}`}
                      onClick={() => {
                        setTimeframe(tf.key);
                        setTfMenuOpen(false);
                      }}
                    >
                      <span>{tf.key}</span>
                      <span className="sv-muted-2">{tf.short}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Smooth Catmull-Rom Platinum Line SVG Chart (100% local, zero external charting libs) */}
          <div
            className="sv-chart-wrap"
            onMouseMove={handleChartMouseMove}
            onMouseLeave={() => setHoverIdx(null)}
          >
            <svg
              ref={svgRef}
              className="sv-chart-svg"
              viewBox="0 0 400 132"
              preserveAspectRatio="none"
              role="img"
              aria-label="Local session balance trajectory"
            >
              <g stroke="rgba(255,255,255,0.035)" strokeWidth="1">
                <line x1="0" y1="22" x2="400" y2="22" />
                <line x1="0" y1="66" x2="400" y2="66" />
                <line x1="0" y1="110" x2="400" y2="110" />
              </g>

              <line
                x1="0"
                y1={baselineY.toFixed(2)}
                x2="400"
                y2={baselineY.toFixed(2)}
                stroke="rgba(255,255,255,0.075)"
                strokeWidth="1"
                strokeDasharray="2 4"
              />

              {dimmedPath && (
                <path
                  d={dimmedPath}
                  fill="none"
                  stroke="rgba(244,241,234,0.18)"
                  strokeWidth="1.4"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                />
              )}

              {activePath && (
                <path
                  d={activePath}
                  fill="none"
                  stroke="rgba(244,241,234,0.84)"
                  strokeWidth="1.5"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                />
              )}

              {hoverCoord && (
                <g>
                  <line
                    x1={hoverCoord.x}
                    y1="4"
                    x2={hoverCoord.x}
                    y2="128"
                    stroke="rgba(255,255,255,0.15)"
                    strokeWidth="1"
                  />
                  <circle cx={hoverCoord.x} cy={hoverCoord.y} r="2.8" fill="#F4F1EA" />
                </g>
              )}
            </svg>
          </div>

          {/* Primary Actions: Receive, Send, Sync + Subtle Local Sync Telemetry */}
          <div className="sv-action-row">
            <button type="button" className="sv-btn sv-btn-gold" onClick={onOpenReceive}>
              ↓ Receive
            </button>
            <button type="button" className="sv-btn" onClick={onOpenSend}>
              ↑ Send
            </button>
            <button
              type="button"
              className="sv-btn"
              disabled={syncing || syncStatus?.state === 'syncing'}
              onClick={() => void onSyncShielded()}
            >
              <IconRefresh
                size={13}
                className={syncing || syncStatus?.state === 'syncing' ? 'sv-spin' : ''}
              />
              <span>{syncing || syncStatus?.state === 'syncing' ? 'Syncing…' : 'Sync'}</span>
            </button>
            {(() => {
              const isSyncing = syncing || syncStatus?.state === 'syncing';
              // Compare strictly single-asset `synced_leaf_count` against single-asset
              // `onchain_next_index` while syncing (never mix multi-rail SQLite total — LOW-2).
              const activeAssetLeaves = syncStatus?.synced_leaf_count ?? 0;
              const syncedLeaves =
                syncStatus !== null ? activeAssetLeaves : overview.public_cache.commitment_count;
              const targetLeaves = syncStatus?.onchain_next_index ?? null;
              if (isSyncing) {
                return (
                  <div className="sv-sync-status-line">
                    <span className="sv-dot sv-dot-gold sv-pulse" />
                    <span className="sv-muted sv-mono sv-tabular sv-truncate" style={{ fontSize: 11.5 }}>
                      {targetLeaves !== null && targetLeaves > 0
                        ? `Syncing · ${activeAssetLeaves.toLocaleString()} / ${targetLeaves.toLocaleString()} leaves`
                        : 'Syncing…'}
                    </span>
                  </div>
                );
              }
              if (syncStatus?.state === 'error') {
                const rawErr = (syncStatus.last_error ?? 'Temporary RPC rate limit or network error')
                  .replace(/[\r\n\t]+/g, ' ')
                  .trim();
                const shortErr = rawErr.length > 180 ? `${rawErr.slice(0, 177)}…` : rawErr;
                return (
                  <div className="sv-sync-status-line" title={shortErr}>
                    <span className="sv-dot sv-dot-amber" />
                    <span className="sv-amber-text sv-mono" style={{ fontSize: 11.5 }}>
                      Sync paused
                    </span>
                    <span className="sv-muted-2">·</span>
                    <button
                      type="button"
                      className="sv-sync-retry-btn sv-amber-text"
                      onClick={() => void onSyncShielded()}
                    >
                      Retry
                    </button>
                  </div>
                );
              }
              if (syncStatus?.state === 'synced' || syncedLeaves > 0) {
                return (
                  <div className="sv-sync-status-line">
                    <span className="sv-muted-2 sv-mono sv-tabular sv-truncate" style={{ fontSize: 11.5 }}>
                      Synced · {syncedLeaves.toLocaleString()}{' '}
                      {syncedLeaves === 1 ? 'leaf' : 'leaves'}
                    </span>
                  </div>
                );
              }
              return null;
            })()}
          </div>
        </div>

        {/* Right 5 cols: Passive, Non-Clickable Holdings + Custody Split */}
        <div className="sv-holdings-col sv-min-w-0">
          <div>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                fontSize: 12,
                marginBottom: 8,
              }}
            >
              <span className="sv-muted">
                {bucket === 'ghosts'
                  ? 'Active Ghosts'
                  : bucket === 'cold'
                    ? 'Cold Accounts'
                    : 'Holdings'}
              </span>
              <span className="sv-muted-2 sv-tabular">
                {holdingRows.length}{' '}
                {bucket === 'ghosts'
                  ? 'active'
                  : bucket === 'cold'
                    ? holdingRows.length === 1
                      ? 'account'
                      : 'accounts'
                    : holdingRows.length === 1
                      ? 'asset'
                      : 'assets'}
              </span>
            </div>

            {holdingRows.length === 0 ? (
              <div className="sv-notice" style={{ fontSize: 12 }}>
                {bucket === 'ghosts'
                  ? 'No active Ghost Wallets yet.'
                  : 'No Ledger Cold accounts registered yet.'}
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                {holdingRows.map((row) => (
                  <div key={row.key} className="sv-holding-row">
                    <div className="sv-min-w-0">
                      <div style={{ fontSize: 12.5, fontWeight: 600 }} className="sv-truncate">
                        {row.primary}
                      </div>
                      <div style={{ fontSize: 11.5 }} className="sv-muted sv-truncate">
                        {row.secondary}
                      </div>
                    </div>
                    <div style={{ textAlign: 'right' }} className="sv-tabular sv-shrink-0">
                      <div style={{ fontSize: 12.5, fontWeight: 500 }}>
                        {hiddenBal ? '••••' : row.qty}
                      </div>
                      {displayMode === 'usd' && (
                        <div style={{ fontSize: 11.5 }} className="sv-muted">
                          {hiddenBal ? '••••' : row.sub}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {bucket === 'total' ? (
            <div
              style={{
                paddingTop: 14,
                borderTop: '1px solid var(--sv-border-subtle)',
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
              }}
            >
              <div style={{ fontSize: 12 }} className="sv-muted">
                Custody Split
              </div>
              <div className="sv-tabular" style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                <button
                  type="button"
                  className="sv-custody-btn"
                  onClick={() => setBucket('shielded')}
                >
                  <span className="sv-muted">Shielded Spend</span>
                  <span style={{ fontWeight: 500 }}>
                    {hiddenBal
                      ? '••••'
                      : displayMode === 'usd'
                        ? formatUsd(shieldedStableUsd)
                        : `${formatSol(shieldedSolLamports, 4)} SOL`}
                  </span>
                </button>
                <button
                  type="button"
                  className="sv-custody-btn"
                  onClick={() => setBucket('cold')}
                >
                  <span className="sv-muted">Ledger Cold</span>
                  <span style={{ fontWeight: 500 }}>
                    {hiddenBal
                      ? '••••'
                      : displayMode === 'usd'
                        ? formatUsd(coldStableUsd)
                        : `${formatSol(coldSolLamports, 4)} SOL`}
                  </span>
                </button>
                <button
                  type="button"
                  className="sv-custody-btn"
                  onClick={() => setBucket('ghosts')}
                >
                  <span className="sv-muted">Active Ghosts ({activeGhosts.length})</span>
                  <span style={{ fontWeight: 500 }}>
                    {hiddenBal
                      ? '••••'
                      : displayMode === 'usd'
                        ? formatUsd(ghostsStableUsd)
                        : `${formatSol(ghostsSolLamports, 4)} SOL`}
                  </span>
                </button>
              </div>
            </div>
          ) : (
            <div
              style={{
                paddingTop: 14,
                borderTop: '1px solid var(--sv-border-subtle)',
                display: 'flex',
                flexDirection: 'column',
                gap: 10,
              }}
            >
              <div style={{ fontSize: 12 }} className="sv-muted">
                {bucketMeta.note}
              </div>
              <button
                type="button"
                className="sv-btn sv-btn-gold-soft sv-btn-sm sv-btn-full"
                onClick={bucketMeta.onCta}
              >
                {bucketMeta.cta}
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
