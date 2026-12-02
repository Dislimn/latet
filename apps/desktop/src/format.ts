import type { CleanSweepPlan, SkipReason, SupportedAsset } from './types';

export const LAMPORTS_PER_SOL = 1_000_000_000;

export interface AssetDisplayMeta {
  symbol: string;
  name: string;
  decimals: number;
  glyph: string;
  /** USD par value for USD stablecoins; null when no live market oracle is queried (zero clearnet fetches). */
  stableUsdPar: number | null;
}

export const CORE_ASSET_SYMBOLS = ['SOL', 'USDC', 'USDT', 'jlWSOL'] as const;

export const DEFAULT_ASSET_META: Record<string, AssetDisplayMeta> = {
  SOL: { symbol: 'SOL', name: 'Solana', decimals: 9, glyph: '◎', stableUsdPar: null },
  USDC: { symbol: 'USDC', name: 'USD Coin', decimals: 6, glyph: '$', stableUsdPar: 1 },
  USDT: { symbol: 'USDT', name: 'Tether USD', decimals: 6, glyph: '₮', stableUsdPar: 1 },
  jlWSOL: { symbol: 'jlWSOL', name: 'Jupiter Lend SOL', decimals: 9, glyph: 'J', stableUsdPar: null },
  jlUSDC: { symbol: 'jlUSDC', name: 'Jupiter Lend USDC', decimals: 6, glyph: 'J', stableUsdPar: 1 },
  ORE: { symbol: 'ORE', name: 'ORE', decimals: 11, glyph: 'O', stableUsdPar: null },
  stORE: { symbol: 'stORE', name: 'Staked ORE', decimals: 11, glyph: 'S', stableUsdPar: null },
  'stORE-legacy': {
    symbol: 'stORE-legacy',
    name: 'Staked ORE (Legacy)',
    decimals: 11,
    glyph: 'S',
    stableUsdPar: null,
  },
  ZEC: { symbol: 'ZEC', name: 'Wrapped ZEC', decimals: 8, glyph: 'Z', stableUsdPar: null },
};

export function getAssetMeta(symbol: string, supportedAssets?: SupportedAsset[]): AssetDisplayMeta {
  const known = DEFAULT_ASSET_META[symbol];
  const fromRail = supportedAssets?.find((a) => a.symbol === symbol);
  if (known) {
    return {
      ...known,
      name: fromRail?.name ?? known.name,
      decimals: fromRail?.decimals ?? known.decimals,
    };
  }
  return {
    symbol,
    name: fromRail?.name ?? symbol,
    decimals: fromRail?.decimals ?? 6,
    glyph: symbol.slice(0, 1).toUpperCase() || '•',
    stableUsdPar: null,
  };
}

export function unitsToDisplayNumber(units: number, decimals: number): number {
  if (!Number.isFinite(units) || units === 0) return 0;
  return units / 10 ** decimals;
}

/**
 * Exact non-scientific decimal formatter using BigInt division (never rounds UP past `units`,
 * never emits scientific notation such as `"5e-7"`).
 */
export function formatUnitsFloored(
  units: number,
  decimals: number,
  maxFractionDigits = decimals,
): string {
  if (!Number.isFinite(units) || units <= 0) return '0';
  const safeUnits = BigInt(Math.floor(units));
  const safeDecimals = Math.max(0, Math.floor(decimals));
  if (safeDecimals === 0) return safeUnits.toString();

  const scale = 10n ** BigInt(safeDecimals);
  const whole = safeUnits / scale;
  const rem = safeUnits % scale;
  const keepDigits = Math.max(0, Math.min(safeDecimals, Math.floor(maxFractionDigits)));
  if (keepDigits === 0 || rem === 0n) {
    return whole.toString();
  }
  const fracFull = rem.toString().padStart(safeDecimals, '0');
  const fracTruncated = fracFull.slice(0, keepDigits).replace(/0+$/, '');
  return fracTruncated.length > 0 ? `${whole.toString()}.${fracTruncated}` : whole.toString();
}

/**
 * Exact non-scientific base-unit decimal string preserving every significant fractional digit.
 */
export function formatUnitsExact(units: number, decimals: number): string {
  return formatUnitsFloored(units, decimals, decimals);
}

/**
 * Parses a non-negative decimal text string into exact integer base units without float drift.
 * Accepts zero when `allowZero` is true; otherwise requires strictly positive units.
 */
export function parseAmountToUnitsWithZero(
  raw: string,
  decimals: number,
  allowZero: boolean,
): number | null {
  const trimmed = raw.trim();
  if (!/^\d+(\.\d+)?$/.test(trimmed)) return null;
  const [wholePart, fracPart = ''] = trimmed.split('.');
  if (fracPart.length > decimals) return null;
  const paddedFrac = fracPart.padEnd(decimals, '0');
  const combined = `${wholePart}${paddedFrac}`.replace(/^0+/, '') || '0';
  try {
    const big = BigInt(combined);
    if ((!allowZero && big <= 0n) || big > BigInt(Number.MAX_SAFE_INTEGER)) {
      return null;
    }
    return Number(big);
  } catch {
    return null;
  }
}

/**
 * Parses a positive decimal text string into exact integer base units without binary float drift.
 * Returns null if invalid, negative, zero, overflowing JS safe integer range, or exceeding `decimals`.
 */
export function parseAmountToUnits(raw: string, decimals: number): number | null {
  return parseAmountToUnitsWithZero(raw, decimals, false);
}

export function isWholeTokenInput(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  if (!/^\d+(\.\d+)?$/.test(trimmed)) return false;
  const [, frac = ''] = trimmed.split('.');
  return Number(trimmed) > 0 && /^0*$/.test(frac);
}

export function formatTokenUnits(
  units: number,
  decimals: number,
  maxFractionDigits = Math.min(decimals, 4),
  minFractionDigits = 2,
): string {
  const value = unitsToDisplayNumber(units, decimals);
  const safeMin = Math.min(minFractionDigits, maxFractionDigits);
  return value.toLocaleString('en-US', {
    minimumFractionDigits: safeMin,
    maximumFractionDigits: maxFractionDigits,
  });
}

export function formatSol(lamports: number, maxFractionDigits = 4, minFractionDigits = 2): string {
  return formatTokenUnits(lamports, 9, maxFractionDigits, minFractionDigits);
}

export function formatUsd(amount: number): string {
  const safe = Number.isFinite(amount) ? amount : 0;
  return `$${safe.toLocaleString('en-US', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;
}

export function shortAddr(addr: string, head = 6, tail = 4): string {
  if (!addr) return '';
  if (addr.length <= head + tail + 2) return addr;
  return `${addr.slice(0, head)}…${addr.slice(-tail)}`;
}

export function extractHostTag(origin: string | null): string {
  if (!origin) return 'Standalone';
  try {
    return new URL(origin).host;
  } catch {
    return origin.replace(/^https?:\/\//, '').split('/')[0] || 'Website';
  }
}

export function formatRelativeTime(timestampMs: number, nowMs: number): string {
  const diffSec = Math.max(0, Math.round((nowMs - timestampMs) / 1000));
  if (diffSec < 15) return 'Now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const mins = Math.round(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.round(hrs / 24);
  return `${days}d ago`;
}

export interface ChartCoord {
  x: number;
  y: number;
  value: number;
  timestampMs: number;
}

/**
 * Smooth Catmull-Rom cubic Bezier spline matching our locked Sovereign Vault Platinum Line chart.
 */
export function buildCatmullRomPath(coords: ChartCoord[]): string {
  if (coords.length < 2) return '';
  let d = `M${coords[0].x.toFixed(2)} ${coords[0].y.toFixed(2)}`;
  const tension = 0.2;
  for (let i = 0; i < coords.length - 1; i++) {
    const p0 = coords[Math.max(0, i - 1)];
    const p1 = coords[i];
    const p2 = coords[i + 1];
    const p3 = coords[Math.min(coords.length - 1, i + 2)];
    const cp1x = p1.x + (p2.x - p0.x) * tension;
    const cp1y = p1.y + (p2.y - p0.y) * tension;
    const cp2x = p2.x - (p3.x - p1.x) * tension;
    const cp2y = p2.y - (p3.y - p1.y) * tension;
    d += ` C${cp1x.toFixed(2)} ${cp1y.toFixed(2)}, ${cp2x.toFixed(2)} ${cp2y.toFixed(2)}, ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
  }
  return d;
}

export function describeSkipReason(reason: SkipReason): string {
  switch (reason) {
    case 'FrozenNonZeroAccount':
      return 'Frozen non-zero scam/locked token account skipped safely (rent remains trapped, sweep continues)';
    case 'ExternalCloseAuthority':
      return 'External close authority prevents closing this token account';
    case 'BurnBlockedByMintExtension':
      return 'Token-2022 mint extension blocks burning this token';
    case 'NonEmptyConfidentialBalanceWithoutProof':
      return 'Non-empty Token-2022 confidential balance requires an explicit proof to empty';
    case 'ConfidentialWithheldFeeHarvestDisabled':
      return 'Confidential transfer withheld fee harvesting is disabled';
    case 'SupportedSplNeedsSolForNullifierRent':
      return 'Supported SPL token requires SOL nullifier rent or an active flash-sponsor relayer';
    case 'InsufficientSolForCleanupTx':
      return 'Insufficient SOL to pay the cleanup transaction fee';
    case 'AbandonedWithSubDustWallet':
      return 'Sub-dust wallet abandoned in place (never cross-funded from another wallet)';
  }
}

export function describeSolDisposition(plan: CleanSweepPlan): string {
  const d = plan.sol_disposition;
  if (d === 'AlreadyExactZero') {
    return 'Wallet is already at exact 0 SOL.';
  }
  if ('SweepExactZeroToPrivacyCash' in d) {
    const s = d.SweepExactZeroToPrivacyCash;
    return `Shields ${formatSol(s.deposit_lamports, 6)} SOL into Private Wallet (exact 0 SOL left behind).`;
  }
  if ('FlashSponsoredZeroSolSplOnly' in d) {
    const f = d.FlashSponsoredZeroSolSplOnly;
    return `1-tx atomic flash-sponsor shields ${f.sponsored_spl_count} SPL account(s) with 0 SOL gas needed (exact 0 SOL & 0 ATAs left).`;
  }
  if ('AbandonSubDustInPlace' in d) {
    const a = d.AbandonSubDustInPlace;
    return `Sub-dust (${formatSol(a.abandoned_lamports, 6)} SOL <= ${formatSol(a.effective_dust_floor_lamports, 6)} SOL floor) will be abandoned in place without cross-funding.`;
  }
  return 'Clean sweep disposition computed.';
}

export async function copyPublicText(value: string): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
    return false;
  }
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    return false;
  }
}
