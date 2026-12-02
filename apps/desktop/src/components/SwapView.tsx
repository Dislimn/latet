import { useEffect, useMemo, useRef, useState } from 'react';
import { zkApi } from '../api';
import {
  copyPublicText,
  CORE_ASSET_SYMBOLS,
  formatTokenUnits,
  formatUnitsExact,
  formatUnitsFloored,
  formatUsd,
  getAssetMeta,
  LAMPORTS_PER_SOL,
  parseAmountToUnits,
  shortAddr,
} from '../format';
import type {
  CompartmentBalanceDto,
  GrossUpQuote,
  MaxWithdrawalQuote,
  PrivateSendDestination,
  PrivateSendReceiptDto,
  PrivateSwapDestination,
  PrivateSwapQuoteDto,
  PrivateSwapReceiptDto,
  PrivateSwapSource,
  WalletOverviewDto,
} from '../types';
import type { NavTab } from './AppShell';
import { IconChevronDown, IconCopy, IconSwap } from './Icons';

export interface SwapViewProps {
  overview: WalletOverviewDto;
  liveBalances: Record<string, CompartmentBalanceDto>;
  onRefreshOverview: () => Promise<void>;
  onNavigateTab: (tab: NavTab) => void;
  onToast: (message: string, kind?: 'info' | 'success' | 'error') => void;
}

interface SourceWalletOption {
  id: string;
  label: string;
  sub: string;
  isShielded: boolean;
  ghostId?: string;
  balances: Record<string, number>;
}

interface DestWalletOption {
  id: string;
  label: string;
  sub: string;
  kind: 'shielded' | 'new_ghost' | 'ghost' | 'ledger' | 'custom';
  entityId?: string;
}

type SwapMenu = 'slippage' | 'from-wallet' | 'to-wallet' | 'in-token' | 'out-token' | null;

export function SwapView({
  overview,
  liveBalances,
  onRefreshOverview,
  onNavigateTab,
  onToast,
}: SwapViewProps) {
  const activeGhosts = useMemo(
    () => overview.ghost_compartments.filter((g) => g.status.state === 'active'),
    [overview.ghost_compartments],
  );

  const fromWallets: SourceWalletOption[] = useMemo(() => {
    const list: SourceWalletOption[] = [
      {
        id: 'shielded',
        label: 'Private Wallet',
        sub: 'Liquid shielded pool',
        isShielded: true,
        balances: overview.shielded_balances,
      },
    ];
    for (const g of activeGhosts) {
      const live = liveBalances[`ghost:${g.id}`];
      const bal: Record<string, number> = {
        SOL: live ? live.sol_lamports : g.total_funded_lamports,
      };
      if (live) {
        for (const t of live.token_accounts) {
          if (t.symbol) {
            bal[t.symbol] = (bal[t.symbol] ?? 0) + t.amount_units;
          }
        }
      }
      list.push({
        id: `ghost:${g.id}`,
        label: g.label,
        sub: shortAddr(g.address),
        isShielded: false,
        ghostId: g.id,
        balances: bal,
      });
    }
    return list;
  }, [overview.shielded_balances, activeGhosts, liveBalances]);

  const toWallets: DestWalletOption[] = useMemo(() => {
    const list: DestWalletOption[] = [
      { id: 'shielded', label: 'Private Wallet', sub: 'Auto-private', kind: 'shielded' },
      { id: 'new-ghost', label: 'New Fresh Ghost', sub: 'Zero-link burner', kind: 'new_ghost' },
    ];
    for (const g of activeGhosts) {
      list.push({
        id: `ghost:${g.id}`,
        label: g.label,
        sub: shortAddr(g.address),
        kind: 'ghost',
        entityId: g.id,
      });
    }
    for (const a of overview.ledger_cold_accounts) {
      list.push({
        id: `ledger:${a.id}`,
        label: a.label,
        sub: 'Whole SOL only',
        kind: 'ledger',
        entityId: a.id,
      });
    }
    list.push({ id: 'custom', label: 'Custom Address…', sub: 'Any Solana wallet', kind: 'custom' });
    return list;
  }, [activeGhosts, overview.ledger_cold_accounts]);

  // Default cleanly to Private Wallet -> Private Wallet (Private SOL -> Private USDC)!
  const [fromWalletId, setFromWalletId] = useState('shielded');
  const [toWalletId, setToWalletId] = useState('shielded');
  const [customAddr, setCustomAddr] = useState('');
  const [inToken, setInToken] = useState<string>('SOL');
  const [outToken, setOutToken] = useState<string>('USDC');
  const [amountInput, setAmountInput] = useState<string>('1');
  const [slippagePct, setSlippagePct] = useState<number>(0.5);
  const [autoSlip, setAutoSlip] = useState<boolean>(true);
  const [customSlipInput, setCustomSlipInput] = useState<string>('');
  const [detailsOpen, setDetailsOpen] = useState<boolean>(true);
  const [openMenu, setOpenMenu] = useState<SwapMenu>(null);

  // Same-token shielded route quote state
  const [quote, setQuote] = useState<GrossUpQuote | null>(null);
  const [quoteSource, setQuoteSource] = useState<'live' | 'local' | null>(null);

  // Cross-token Jupiter Swap V2 quote state
  const [jupQuote, setJupQuote] = useState<PrivateSwapQuoteDto | null>(null);
  const [jupQuoteLoading, setJupQuoteLoading] = useState(false);
  const [jupQuoteError, setJupQuoteError] = useState<string | null>(null);
  const [quoteRefreshNonce, setQuoteRefreshNonce] = useState(0);
  const quoteReqIdRef = useRef(0);

  // Max withdrawal quote state
  const [maxQuote, setMaxQuote] = useState<MaxWithdrawalQuote | null>(null);
  const [maxLoading, setMaxLoading] = useState(false);
  const maxReqIdRef = useRef(0);

  // In-flight submission & receipt states
  const [submitting, setSubmitting] = useState(false);
  const submittingRef = useRef(false);
  const [receipt, setReceipt] = useState<PrivateSendReceiptDto | null>(null);
  const [swapReceipt, setSwapReceipt] = useState<PrivateSwapReceiptDto | null>(null);

  const fromWallet = fromWallets.find((w) => w.id === fromWalletId) ?? fromWallets[0];
  const toWallet = toWallets.find((w) => w.id === toWalletId) ?? toWallets[0];
  const inMeta = getAssetMeta(inToken, overview.privacy_rail.supported_assets);
  const outMeta = getAssetMeta(outToken, overview.privacy_rail.supported_assets);
  const availUnits = fromWallet.balances[inToken] ?? 0;
  const amountUnits = parseAmountToUnits(amountInput, inMeta.decimals);
  const isMainnet = overview.metadata.network === 'mainnet';

  const isCrossTokenSwap = inToken !== outToken;
  const isLiveShieldedRoute =
    !isCrossTokenSwap && fromWallet.isShielded && toWallet.kind !== 'shielded';

  const manualSlippageBps = useMemo(() => {
    if (autoSlip) return null;
    return Math.max(1, Math.min(500, Math.round(slippagePct * 100)));
  }, [autoSlip, slippagePct]);

  // Pre-flight inline guardrail reason for cross-token swaps (prevents pointless Tor round-trips)
  const crossTokenInlineBlockReason = useMemo(() => {
    if (!isCrossTokenSwap) return null;
    if (!isMainnet) return 'Private Jupiter swaps require Solana Mainnet';
    if (toWallet.kind === 'ledger') {
      return 'Swap into Private Wallet first, then deposit a clean whole-SOL chunk to Cold Vault';
    }
    if (!fromWallet.isShielded) {
      const sameGhost = toWallet.kind === 'ghost' && toWallet.entityId === fromWallet.ghostId;
      if (toWallet.kind !== 'shielded' && !sameGhost) {
        return 'Swap from an Active Ghost into Private Wallet (to break on-chain links) or keep output on the same Ghost';
      }
    }
    return null;
  }, [isCrossTokenSwap, isMainnet, fromWallet, toWallet]);

  const tokenChoices = useMemo(
    () => CORE_ASSET_SYMBOLS.map((sym) => getAssetMeta(sym, overview.privacy_rail.supported_assets)),
    [overview.privacy_rail.supported_assets],
  );

  // Build typed Rust IPC Source/Destination payloads for cross-token Jupiter swaps
  function buildSwapSourceAndDest(): {
    source: PrivateSwapSource;
    destination: PrivateSwapDestination;
  } | null {
    const source: PrivateSwapSource = fromWallet.isShielded
      ? { kind: 'shielded_vault' }
      : { kind: 'active_ghost', ghost_id: fromWallet.ghostId ?? '' };

    let destination: PrivateSwapDestination;
    if (toWallet.kind === 'shielded') {
      destination = { kind: 'shielded_vault' };
    } else if (toWallet.kind === 'new_ghost') {
      destination = { kind: 'new_fresh_ghost', label: null };
    } else if (toWallet.kind === 'ghost' && toWallet.entityId) {
      destination = { kind: 'existing_ghost', ghost_id: toWallet.entityId };
    } else if (toWallet.kind === 'ledger' && toWallet.entityId) {
      destination = { kind: 'ledger_cold_account', account_id: toWallet.entityId };
    } else {
      const trimmed = customAddr.trim();
      if (!trimmed) return null;
      destination = { kind: 'external_address', address: trimmed };
    }
    return { source, destination };
  }

  // Invalidate cached Max quote whenever route/token changes.
  useEffect(() => {
    maxReqIdRef.current += 1;
    setMaxQuote(null);
    setMaxLoading(false);
  }, [inToken, outToken, fromWalletId, toWalletId]);

  const fromIsShielded = fromWallet.isShielded;
  const fromGhostId = fromWallet.ghostId ?? '';
  const toKind = toWallet.kind;
  const toEntityId = toWallet.entityId ?? '';

  // Debounced live 0%-fee Jupiter Swap V2 quote over Tor whenever `inToken !== outToken` and `amountUnits > 0`.
  // Depends strictly on primitive IDs (never recreated wallet objects) so 12s background overview refreshes
  // do NOT wipe quotes or spam redundant Tor requests (Red-Team MED-4).
  useEffect(() => {
    const reqId = ++quoteReqIdRef.current;
    setJupQuote(null);
    setJupQuoteError(null);

    if (!isCrossTokenSwap || !amountUnits || amountUnits <= 0) {
      setJupQuoteLoading(false);
      return;
    }
    if (crossTokenInlineBlockReason) {
      setJupQuoteLoading(false);
      setJupQuoteError(crossTokenInlineBlockReason);
      return;
    }

    const source: PrivateSwapSource = fromIsShielded
      ? { kind: 'shielded_vault' }
      : { kind: 'active_ghost', ghost_id: fromGhostId };
    const destination: PrivateSwapDestination =
      toKind === 'shielded'
        ? { kind: 'shielded_vault' }
        : toKind === 'new_ghost'
          ? { kind: 'new_fresh_ghost', label: null }
          : toKind === 'ghost' && toEntityId
            ? { kind: 'existing_ghost', ghost_id: toEntityId }
            : toKind === 'custom' && customAddr.trim().length >= 32
              ? { kind: 'external_address', address: customAddr.trim() }
              : { kind: 'new_fresh_ghost', label: null };

    setJupQuoteLoading(true);
    const timer = window.setTimeout(() => {
      zkApi
        .quotePrivateJupiterSwap({
          source,
          destination,
          input_asset: inToken,
          output_asset: outToken,
          amount_units: amountUnits,
          slippage_bps: manualSlippageBps,
          relayer_url: null,
        })
        .then((q) => {
          if (quoteReqIdRef.current !== reqId) return;
          setJupQuote(q);
          setJupQuoteError(null);
          setJupQuoteLoading(false);
        })
        .catch((err) => {
          if (quoteReqIdRef.current !== reqId) return;
          setJupQuote(null);
          setJupQuoteError(String(err));
          setJupQuoteLoading(false);
        });
    }, 320);

    return () => {
      window.clearTimeout(timer);
    };
  }, [
    isCrossTokenSwap,
    inToken,
    outToken,
    amountUnits,
    fromIsShielded,
    fromGhostId,
    toKind,
    toEntityId,
    customAddr,
    manualSlippageBps,
    crossTokenInlineBlockReason,
    quoteRefreshNonce,
  ]);

  // Live Privacy Cash quote when routing same-token shielded transfer.
  useEffect(() => {
    if (!isLiveShieldedRoute || !amountUnits || amountUnits <= 0) {
      setQuote(null);
      setQuoteSource(null);
      return;
    }
    if (maxQuote && maxQuote.asset_symbol === inToken) {
      if (maxQuote.exact_max_net_units === amountUnits && maxQuote.exact_max_quote) {
        setQuote(maxQuote.exact_max_quote);
        setQuoteSource('live');
        return;
      }
      if (
        maxQuote.clean_round_max_net_units === amountUnits &&
        maxQuote.clean_round_max_quote
      ) {
        setQuote(maxQuote.clean_round_max_quote);
        setQuoteSource('live');
        return;
      }
    }

    setQuote(null);
    setQuoteSource(null);

    let cancelled = false;
    const timer = window.setTimeout(() => {
      zkApi
        .quoteWithdrawal(inToken, amountUnits, null)
        .then((q) => {
          if (cancelled) return;
          setQuote(q);
          setQuoteSource('live');
        })
        .catch(() => {
          if (cancelled) return;
          if (inToken === 'SOL') {
            zkApi
              .previewGrossUp(amountUnits)
              .then((q) => {
                if (cancelled) return;
                setQuote(q);
                setQuoteSource('local');
              })
              .catch(() => {
                if (!cancelled) {
                  setQuote(null);
                  setQuoteSource(null);
                }
              });
          } else {
            setQuote(null);
            setQuoteSource(null);
          }
        });
    }, 180);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [isLiveShieldedRoute, inToken, amountUnits, maxQuote]);

  useEffect(() => {
    return () => {
      maxReqIdRef.current += 1;
      quoteReqIdRef.current += 1;
    };
  }, []);

  function cancelPendingMax() {
    maxReqIdRef.current += 1;
    setMaxLoading(false);
  }

  function applyPercent(pct: number) {
    if (submitting) return;
    cancelPendingMax();
    const raw = Math.floor(availUnits * pct);
    if (raw <= 0) {
      setAmountInput('0');
      return;
    }
    const wholeUnit = 10 ** inMeta.decimals;
    if (raw >= wholeUnit) {
      setAmountInput(formatUnitsFloored(raw, inMeta.decimals, 0));
    } else {
      setAmountInput(formatUnitsFloored(raw, inMeta.decimals, Math.min(6, inMeta.decimals)));
    }
  }

  async function handleMaxClick() {
    if (submitting || maxLoading) return;
    if (!fromWallet.isShielded) {
      // Red-Team MED-1: Never leave an Active Ghost with < 0.01 SOL when swapping SOL!
      if (inToken === 'SOL') {
        if (availUnits <= 10_000_000) {
          onToast('Active Ghost needs > 0.01 SOL to keep gas & Clean Sweep rent reserve', 'error');
          return;
        }
        setAmountInput(formatUnitsFloored(availUnits - 10_000_000, inMeta.decimals, 6));
      } else {
        applyPercent(1);
      }
      return;
    }
    if (!isCrossTokenSwap && toWallet.kind === 'ledger' && inToken !== 'SOL') {
      onToast(
        'Cold Vault deposits currently require clean whole-SOL chunks from Shielded SOL',
        'error',
      );
      return;
    }
    const reqId = ++maxReqIdRef.current;
    setMaxLoading(true);
    try {
      const res = await zkApi.quoteMaxWithdrawal(inToken, null);
      if (maxReqIdRef.current !== reqId) return;
      setMaxQuote(res);
      if (!isCrossTokenSwap && toWallet.kind === 'ledger') {
        const clean = res.clean_round_max_net_units;
        if (
          inToken === 'SOL' &&
          clean !== null &&
          clean >= LAMPORTS_PER_SOL &&
          clean % LAMPORTS_PER_SOL === 0
        ) {
          setAmountInput(formatUnitsExact(clean, inMeta.decimals));
          if (res.clean_round_max_quote) {
            setQuote(res.clean_round_max_quote);
            setQuoteSource('live');
          }
        } else {
          onToast(
            'Cold Vault deposits require at least 1 whole SOL after Privacy Cash fee',
            'error',
          );
        }
        return;
      }

      // Red-Team MED-1: Floor `usable` down to the largest valid clean-round chunk tier
      // (0.05 SOL <= 1 SOL, 0.1 SOL <= 5 SOL, 0.5 SOL > 5 SOL), then subtract 0.02 SOL overhead
      // so `compute_clean_round_sol_swap_funding` NEVER rounds past `usable`!
      if (isCrossTokenSwap && inToken === 'SOL') {
        const usable = res.exact_max_net_units;
        if (usable !== null && usable >= 50_000_000) {
          const step =
            usable <= 1_000_000_000
              ? 50_000_000
              : usable <= 5_000_000_000
                ? 100_000_000
                : 500_000_000;
          const cleanChunk = Math.floor(usable / step) * step;
          const swapNet = cleanChunk - 20_000_000;
          if (swapNet > 0) {
            setAmountInput(formatUnitsFloored(swapNet, inMeta.decimals, 4));
            return;
          }
        }
        onToast(
          'Shielded SOL balance needs >= 0.05 SOL after Privacy Cash fee for private SOL swap cushion',
          'error',
        );
        return;
      }

      if (res.exact_max_net_units !== null && res.exact_max_quote !== null) {
        setAmountInput(formatUnitsExact(res.exact_max_net_units, inMeta.decimals));
        if (isLiveShieldedRoute) {
          setQuote(res.exact_max_quote);
          setQuoteSource('live');
        }
      } else {
        const minDisp = formatUnitsExact(res.min_withdrawal_units, res.decimals);
        onToast(
          `Shielded balance is below Privacy Cash minimum (${minDisp} ${res.asset_symbol}) plus relayer fee`,
          'error',
        );
      }
    } catch (e) {
      if (maxReqIdRef.current !== reqId) return;
      onToast(String(e), 'error');
    } finally {
      if (maxReqIdRef.current === reqId) {
        setMaxLoading(false);
      }
    }
  }

  function flipPair() {
    if (submitting) return;
    const prevIn = inToken;
    setInToken(outToken);
    setOutToken(prevIn);
  }

  function applyCustomSlippage() {
    const val = Number.parseFloat(customSlipInput.trim());
    if (!Number.isFinite(val) || val < 0.01 || val > 5.0) {
      onToast('Custom slippage must be between 0.01% and 5.00%', 'error');
      return;
    }
    const rounded = Math.round(val * 100) / 100;
    setSlippagePct(rounded);
    setAutoSlip(false);
    setCustomSlipInput('');
    setOpenMenu(null);
  }

  async function handleExecuteSwapOrRoute() {
    if (submittingRef.current || submitting || maxLoading) return;
    cancelPendingMax();
    if (!amountUnits || amountUnits <= 0) return;

    if (toWallet.kind === 'custom' && !customAddr.trim()) {
      onToast('Paste a destination Solana address first', 'error');
      return;
    }

    if (isCrossTokenSwap) {
      if (crossTokenInlineBlockReason) {
        onToast(crossTokenInlineBlockReason, 'error');
        return;
      }
      if (
        !jupQuote ||
        jupQuoteLoading ||
        jupQuote.input_asset !== inToken ||
        jupQuote.output_asset !== outToken ||
        jupQuote.in_amount_units !== amountUnits
      ) {
        onToast('Wait for a fresh matching Jupiter V2 Tor quote before swapping', 'error');
        return;
      }
      const pair = buildSwapSourceAndDest();
      if (!pair) {
        onToast('Paste a valid destination Solana address first', 'error');
        return;
      }

      submittingRef.current = true;
      setSubmitting(true);
      setOpenMenu(null);
      setReceipt(null);
      setSwapReceipt(null);
      try {
        const res = await zkApi.executePrivateJupiterSwap({
          source: pair.source,
          destination: pair.destination,
          input_asset: inToken,
          output_asset: outToken,
          amount_units: amountUnits,
          expected_out_amount_units: jupQuote.out_amount_units,
          min_out_amount_units: jupQuote.min_out_amount_units,
          slippage_bps: manualSlippageBps,
          relayer_url: null,
        });
        setSwapReceipt(res);
        await onRefreshOverview();
        const recvMeta = getAssetMeta(res.output_asset, overview.privacy_rail.supported_assets);
        if (res.auto_sweep_pending_recovery) {
          onToast(
            `Swap confirmed (${formatTokenUnits(res.out_amount_units, recvMeta.decimals, 4)} ${res.output_asset}), but auto-sweep needs 1-click completion in Ghosts`,
            'info',
          );
        } else {
          onToast(
            `Swapped privately into ${formatTokenUnits(res.out_amount_units, recvMeta.decimals, 4)} ${res.output_asset} (0% LATET fee)`,
            'success',
          );
        }
      } catch (e) {
        await onRefreshOverview();
        onToast(String(e), 'error');
      } finally {
        submittingRef.current = false;
        setSubmitting(false);
      }
      return;
    }

    if (!isLiveShieldedRoute) return;

    submittingRef.current = true;
    setSubmitting(true);
    setOpenMenu(null);
    setReceipt(null);
    setSwapReceipt(null);
    let createdGhostId: string | null = null;
    try {
      let destination: PrivateSendDestination;
      if (toWallet.kind === 'custom') {
        destination = { kind: 'external_address', address: customAddr.trim() };
      } else if (toWallet.kind === 'ledger' && toWallet.entityId) {
        destination = { kind: 'ledger_cold_account', account_id: toWallet.entityId };
      } else if (toWallet.kind === 'ghost' && toWallet.entityId) {
        destination = { kind: 'ghost_compartment', ghost_id: toWallet.entityId };
      } else {
        const capLamports = Math.max(
          10 * LAMPORTS_PER_SOL,
          inToken === 'SOL' ? amountUnits : 10 * LAMPORTS_PER_SOL,
        );
        const created = await zkApi.createGhostCompartment(
          `Ghost #${overview.ghost_compartments.length + 1}`,
          capLamports,
          null,
        );
        createdGhostId = created.id;
        destination = { kind: 'ghost_compartment', ghost_id: created.id };
      }

      const res = await zkApi.executePrivateSend({
        asset_symbol: inToken,
        amount_units: amountUnits,
        destination,
        relayer_url: null,
      });
      setReceipt(res);
      const sentMeta = getAssetMeta(res.asset_symbol, overview.privacy_rail.supported_assets);
      await onRefreshOverview();
      onToast(
        `Routed ${formatTokenUnits(res.net_amount_units, sentMeta.decimals, 4)} ${res.asset_symbol} privately`,
        'success',
      );
    } catch (e) {
      if (createdGhostId) {
        setToWalletId(`ghost:${createdGhostId}`);
        await onRefreshOverview();
      }
      onToast(String(e), 'error');
    } finally {
      submittingRef.current = false;
      setSubmitting(false);
    }
  }

  const quoteMatchesForm =
    jupQuote !== null &&
    jupQuote.input_asset === inToken &&
    jupQuote.output_asset === outToken &&
    jupQuote.in_amount_units === amountUnits;

  const canExecuteCrossToken =
    isCrossTokenSwap &&
    !crossTokenInlineBlockReason &&
    !jupQuoteLoading &&
    quoteMatchesForm &&
    amountUnits !== null &&
    amountUnits > 0 &&
    (toWallet.kind !== 'custom' || customAddr.trim().length >= 32);

  const primaryCanClick =
    !submitting &&
    !maxLoading &&
    (isCrossTokenSwap ? canExecuteCrossToken : isLiveShieldedRoute && !!amountUnits);

  const swapProgressSteps = useMemo(() => {
    if (!isCrossTokenSwap) return 'Proving & routing privately over Tor…';
    if (fromWallet.isShielded && toWallet.kind === 'shielded') {
      return 'Unshielding clean chunk → Swapping via Jupiter over Tor → Sweeping back into Private Wallet → Syncing balances…';
    }
    if (fromWallet.isShielded && toWallet.kind === 'new_ghost') {
      return 'Unshielding clean chunk → Swapping via Jupiter over Tor on fresh Ghost → Syncing balances…';
    }
    if (fromWallet.isShielded) {
      return 'Unshielding clean chunk → Swapping via Jupiter over Tor → Forwarding output & sweeping burner → Syncing…';
    }
    if (toWallet.kind === 'shielded') {
      return 'Swapping Active Ghost via Jupiter over Tor → Sweeping & retiring back into Private Wallet → Syncing…';
    }
    return 'Swapping Active Ghost via Jupiter over Tor → Confirming on-chain…';
  }, [isCrossTokenSwap, fromWallet.isShielded, toWallet.kind]);

  const routeBadgeLabel = useMemo(() => {
    if (!isCrossTokenSwap) {
      return isLiveShieldedRoute
        ? quoteSource === 'live'
          ? 'Privacy Cash · Live Quote'
          : 'Privacy Cash · Local Gross-Up'
        : 'Select Shielded → Wallet';
    }
    if (jupQuoteLoading) return 'Jupiter V2 · Fetching over Tor…';
    if (jupQuote) {
      const amm =
        jupQuote.route_labels.length > 0
          ? jupQuote.route_labels.slice(0, 2).join(' + ')
          : jupQuote.router || 'Jupiter V2';
      return `${amm} · 0% LATET Fee`;
    }
    return 'Jupiter V2 · 0% LATET Fee';
  }, [isCrossTokenSwap, isLiveShieldedRoute, quoteSource, jupQuoteLoading, jupQuote]);

  return (
    <div className="sv-swap-wrap" onClick={() => setOpenMenu(null)}>
      {/* Clean Header + Discreet Slippage Control */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingBottom: 2 }}>
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
          <IconSwap size={16} className="sv-gold-text" />
          <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600 }}>Swap</h2>
        </div>

        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          {isCrossTokenSwap && (
            <button
              type="button"
              className="sv-btn sv-btn-ghost sv-btn-xs sv-mono"
              disabled={submitting || jupQuoteLoading || !amountUnits}
              title="Refresh live Jupiter V2 Tor quote"
              onClick={() => setQuoteRefreshNonce((n) => n + 1)}
            >
              {jupQuoteLoading ? '…' : '↻'}
            </button>
          )}
          <div className="sv-menu-anchor">
            <button
              type="button"
              className="sv-btn sv-btn-ghost sv-btn-xs sv-mono"
              disabled={submitting}
              onClick={(e) => {
                e.stopPropagation();
                setOpenMenu(openMenu === 'slippage' ? null : 'slippage');
              }}
            >
              <span>{autoSlip ? 'Auto' : `${slippagePct}%`}</span>
              <IconChevronDown size={11} style={{ opacity: 0.65 }} />
            </button>

          {openMenu === 'slippage' && !submitting && (
            <div
              className="sv-dropdown sv-dropdown-right"
              style={{ width: 248, padding: 12, gap: 10 }}
              onClick={(e) => e.stopPropagation()}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12 }}>
                <span style={{ fontWeight: 500 }}>Max Slippage</span>
                <span className="sv-mono sv-muted">{autoSlip ? 'Auto (RTSE)' : `${slippagePct}%`}</span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 5 }} className="sv-mono">
                {[
                  { label: 'Auto', val: 0.5, isAuto: true },
                  { label: '0.1%', val: 0.1, isAuto: false },
                  { label: '0.5%', val: 0.5, isAuto: false },
                  { label: '1.0%', val: 1.0, isAuto: false },
                ].map((opt) => {
                  const selected =
                    (opt.isAuto && autoSlip) || (!opt.isAuto && !autoSlip && slippagePct === opt.val);
                  return (
                    <button
                      key={opt.label}
                      type="button"
                      className={`sv-btn sv-btn-xs ${selected ? 'sv-btn-gold-soft' : 'sv-btn-ghost'}`}
                      onClick={() => {
                        setSlippagePct(opt.val);
                        setAutoSlip(opt.isAuto);
                        setOpenMenu(null);
                      }}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
              <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                <input
                  type="text"
                  inputMode="decimal"
                  className="sv-input sv-input-sm sv-mono"
                  value={customSlipInput}
                  onChange={(e) => setCustomSlipInput(e.target.value)}
                  placeholder="Custom % (0.01–5.0)"
                />
                <button
                  type="button"
                  className="sv-btn sv-btn-xs sv-btn-ghost sv-shrink-0"
                  onClick={applyCustomSlippage}
                >
                  Set
                </button>
              </div>
              <div className="sv-muted" style={{ fontSize: 11.5 }}>
                Enforced locally before signing via isolated disposable Ghosts over Tor (0% LATET fee).
              </div>
            </div>
          )}
          </div>
        </div>
      </div>

      {/* TOP CARD: FROM */}
      <div className="sv-card sv-card-focus" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, fontSize: 12 }}>
          <div className="sv-menu-anchor">
            <button
              type="button"
              className="sv-wallet-chip-btn"
              disabled={submitting}
              onClick={(e) => {
                e.stopPropagation();
                setOpenMenu(openMenu === 'from-wallet' ? null : 'from-wallet');
              }}
            >
              <span>From</span>
              <span className="sv-wallet-chip-pill">
                {fromWallet.label} <span style={{ opacity: 0.6 }}>▾</span>
              </span>
            </button>

            {openMenu === 'from-wallet' && !submitting && (
              <div className="sv-dropdown" style={{ width: 248 }} onClick={(e) => e.stopPropagation()}>
                {fromWallets.map((w) => (
                  <button
                    key={w.id}
                    type="button"
                    className={`sv-dropdown-item ${w.id === fromWallet.id ? 'selected' : ''}`}
                    onClick={() => {
                      setFromWalletId(w.id);
                      setOpenMenu(null);
                    }}
                  >
                    <div className="sv-min-w-0">
                      <div style={{ fontWeight: 500 }} className="sv-truncate">
                        {w.label}
                      </div>
                      <div className="sv-muted-2 sv-mono" style={{ fontSize: 11 }}>
                        {w.sub}
                      </div>
                    </div>
                    <span className="sv-mono sv-muted sv-shrink-0">
                      {formatTokenUnits(w.balances[inToken] ?? 0, inMeta.decimals, 2)} {inMeta.symbol}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }} className="sv-muted sv-tabular">
            <span>
              {formatTokenUnits(availUnits, inMeta.decimals, 4)} {inMeta.symbol}
            </span>
            <button
              type="button"
              className="sv-muted"
              style={{ border: 'none', background: 'transparent', padding: 0, fontSize: 11.5 }}
              disabled={submitting || maxLoading}
              onClick={() => applyPercent(0.5)}
            >
              50%
            </button>
            <button
              type="button"
              className="sv-gold-text"
              style={{ border: 'none', background: 'transparent', padding: 0, fontSize: 11.5 }}
              disabled={submitting || maxLoading}
              onClick={() => void handleMaxClick()}
            >
              {maxLoading ? 'Max…' : 'Max'}
            </button>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
          <div className="sv-menu-anchor sv-shrink-0">
            <button
              type="button"
              className="sv-token-pill"
              disabled={submitting}
              onClick={(e) => {
                e.stopPropagation();
                setOpenMenu(openMenu === 'in-token' ? null : 'in-token');
              }}
            >
              <span className={`sv-token-glyph sv-mono ${inMeta.symbol === 'SOL' ? 'sv-gold-text' : 'sv-muted'}`}>
                {inMeta.glyph}
              </span>
              <span>{inMeta.symbol}</span>
              <span className="sv-muted">▾</span>
            </button>

            {openMenu === 'in-token' && !submitting && (
              <div className="sv-dropdown" onClick={(e) => e.stopPropagation()}>
                {tokenChoices.map((t) => (
                  <button
                    key={t.symbol}
                    type="button"
                    className={`sv-dropdown-item ${t.symbol === inToken ? 'selected' : ''}`}
                    onClick={() => {
                      setInToken(t.symbol);
                      setOpenMenu(null);
                    }}
                  >
                    <span style={{ fontWeight: 500 }}>{t.symbol}</span>
                    <span className="sv-mono sv-muted">
                      {formatTokenUnits(fromWallet.balances[t.symbol] ?? 0, t.decimals, 4)}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div style={{ textAlign: 'right', flex: 1 }} className="sv-min-w-0">
            <input
              type="text"
              inputMode="decimal"
              className="sv-amount-input"
              disabled={submitting}
              value={amountInput}
              onChange={(e) => {
                cancelPendingMax();
                setAmountInput(e.target.value);
              }}
              placeholder="0"
            />
            <div className="sv-muted sv-tabular" style={{ fontSize: 11.5, marginTop: 2 }}>
              {isCrossTokenSwap && jupQuote?.in_usd_value != null
                ? `${inMeta.name} · ≈ ${formatUsd(jupQuote.in_usd_value)}`
                : inMeta.name}
            </div>
          </div>
        </div>
      </div>

      {/* CLEAN VISIBLE MIDDLE GAP WITH CENTERED FLIP BUTTON */}
      <div className="sv-flip-gap">
        <button
          type="button"
          className="sv-flip-btn"
          disabled={submitting}
          onClick={flipPair}
          title="Flip token pair"
        >
          ⇅
        </button>
      </div>

      {/* BOTTOM CARD: RECEIVE */}
      <div className="sv-card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, fontSize: 12 }}>
          <div className="sv-menu-anchor">
            <button
              type="button"
              className="sv-wallet-chip-btn"
              disabled={submitting}
              onClick={(e) => {
                e.stopPropagation();
                setOpenMenu(openMenu === 'to-wallet' ? null : 'to-wallet');
              }}
            >
              <span>Receive</span>
              <span className="sv-wallet-chip-pill">
                {toWallet.label} <span style={{ opacity: 0.6 }}>▾</span>
              </span>
            </button>

            {openMenu === 'to-wallet' && !submitting && (
              <div className="sv-dropdown" style={{ width: 248 }} onClick={(e) => e.stopPropagation()}>
                {toWallets.map((w) => (
                  <button
                    key={w.id}
                    type="button"
                    className={`sv-dropdown-item ${w.id === toWallet.id ? 'selected' : ''}`}
                    onClick={() => {
                      setToWalletId(w.id);
                      setOpenMenu(null);
                    }}
                  >
                    <div className="sv-min-w-0">
                      <div style={{ fontWeight: 500 }} className="sv-truncate">
                        {w.label}
                      </div>
                      <div className="sv-muted-2" style={{ fontSize: 11 }}>
                        {w.sub}
                      </div>
                    </div>
                    {w.id === toWallet.id && <span className="sv-gold-text">✓</span>}
                  </button>
                ))}
              </div>
            )}
          </div>

          <span className="sv-muted-2 sv-mono" style={{ fontSize: 11.5 }}>
            {toWallet.sub}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
          <div className="sv-menu-anchor sv-shrink-0">
            <button
              type="button"
              className="sv-token-pill"
              disabled={submitting}
              onClick={(e) => {
                e.stopPropagation();
                setOpenMenu(openMenu === 'out-token' ? null : 'out-token');
              }}
            >
              <span className={`sv-token-glyph sv-mono ${outMeta.symbol === 'SOL' ? 'sv-gold-text' : 'sv-muted'}`}>
                {outMeta.glyph}
              </span>
              <span>{outMeta.symbol}</span>
              <span className="sv-muted">▾</span>
            </button>

            {openMenu === 'out-token' && !submitting && (
              <div className="sv-dropdown" onClick={(e) => e.stopPropagation()}>
                {tokenChoices.map((t) => (
                  <button
                    key={t.symbol}
                    type="button"
                    className={`sv-dropdown-item ${t.symbol === outToken ? 'selected' : ''}`}
                    onClick={() => {
                      setOutToken(t.symbol);
                      setOpenMenu(null);
                    }}
                  >
                    <span style={{ fontWeight: 500 }}>{t.symbol}</span>
                    <span className="sv-muted-2">{t.name}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div style={{ textAlign: 'right', flex: 1 }} className="sv-min-w-0">
            <div
              className="sv-tabular sv-truncate"
              style={{ fontSize: 28, fontWeight: 600, letterSpacing: '-0.02em', lineHeight: 1.15 }}
            >
              {isCrossTokenSwap
                ? jupQuoteLoading
                  ? '…'
                  : jupQuote
                    ? formatTokenUnits(jupQuote.out_amount_units, outMeta.decimals, 4)
                    : '—'
                : amountUnits
                  ? formatTokenUnits(amountUnits, outMeta.decimals, 4)
                  : '0.00'}
            </div>
            <div className="sv-muted sv-tabular" style={{ fontSize: 11.5, marginTop: 2 }}>
              {isCrossTokenSwap
                ? jupQuote?.out_usd_value != null
                  ? `${outMeta.name} · ≈ ${formatUsd(jupQuote.out_usd_value)}`
                  : outMeta.name
                : outMeta.name}
            </div>
          </div>
        </div>

        {toWallet.kind === 'custom' && (
          <input
            className="sv-input sv-input-sm sv-mono"
            disabled={submitting}
            value={customAddr}
            onChange={(e) => setCustomAddr(e.target.value)}
            placeholder="Paste destination Solana address…"
          />
        )}
      </div>

      {/* COLLAPSIBLE DASHED-DIVIDER COST CARD */}
      <div className="sv-cost-card sv-tabular">
        <button
          type="button"
          className="sv-cost-summary"
          onClick={() => setDetailsOpen((v) => !v)}
        >
          <span className="sv-muted sv-mono">{routeBadgeLabel}</span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }} className="sv-muted">
            <span>
              {isCrossTokenSwap ? (
                <>
                  LATET fee{' '}
                  <strong className="sv-text" style={{ fontWeight: 500 }}>
                    0%
                  </strong>
                </>
              ) : (
                <>
                  Total cost ≈{' '}
                  <strong className="sv-text" style={{ fontWeight: 500 }}>
                    {quote
                      ? `${formatTokenUnits(quote.total_fee_units, inMeta.decimals, 6)} ${inMeta.symbol}`
                      : '—'}
                  </strong>
                </>
              )}
            </span>
            <IconChevronDown
              size={12}
              style={{ transform: detailsOpen ? 'rotate(180deg)' : 'none', transition: 'transform 140ms ease' }}
            />
          </span>
        </button>

        {detailsOpen && (
          <div className="sv-cost-details">
            {isCrossTokenSwap ? (
              jupQuoteError ? (
                <div className="sv-amber-text" style={{ fontSize: 11.5, lineHeight: 1.5 }}>
                  {jupQuoteError}
                </div>
              ) : jupQuote ? (
                <>
                  <div className="sv-cost-line">
                    <span className="sv-muted">Route</span>
                    <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                      Jupiter V2{jupQuote.gasless ? ' · Gasless' : ''} · 0% LATET Fee
                    </span>
                  </div>
                  <div className="sv-cost-line">
                    <span className="sv-muted">Minimum received</span>
                    <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                      {formatTokenUnits(jupQuote.min_out_amount_units, outMeta.decimals, 6)}{' '}
                      {outMeta.symbol}
                    </span>
                  </div>
                  <div className="sv-cost-line">
                    <span className="sv-muted">Price impact</span>
                    <span
                      className={`sv-mono ${jupQuote.high_price_impact_warning ? 'sv-amber-text' : 'sv-text'}`}
                      style={{ fontWeight: 500 }}
                    >
                      {jupQuote.price_impact_pct != null
                        ? `${Math.abs(jupQuote.price_impact_pct).toFixed(2)}%${jupQuote.high_price_impact_warning ? ' · High' : ''}`
                        : '< 0.01%'}
                    </span>
                  </div>
                  <div className="sv-cost-line">
                    <span className="sv-muted">Slippage cap</span>
                    <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                      {autoSlip && jupQuote.slippage_bps === 0
                        ? 'Auto (RFQ)'
                        : `${(jupQuote.slippage_bps / 100).toFixed(2)}%`}
                    </span>
                  </div>
                  {fromWallet.isShielded && (
                    <>
                      <div className="sv-cost-line">
                        <span className="sv-muted">Privacy Cash exit fee</span>
                        <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                          {jupQuote.unshield_fee_units != null
                            ? `${formatTokenUnits(jupQuote.unshield_fee_units, inMeta.decimals, 6)} ${inMeta.symbol}`
                            : 'Calculated on execution'}
                        </span>
                      </div>
                      {jupQuote.unshield_funding_units != null &&
                        jupQuote.unshield_funding_units > jupQuote.in_amount_units && (
                          <div className="sv-cost-line">
                            <span className="sv-muted">Burner clean chunk (surplus swept back)</span>
                            <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                              {formatTokenUnits(jupQuote.unshield_funding_units, inMeta.decimals, 4)}{' '}
                              {inMeta.symbol}
                            </span>
                          </div>
                        )}
                      {jupQuote.extra_sol_gas_units != null && jupQuote.extra_sol_gas_units > 0 && (
                        <div className="sv-cost-line">
                          <span className="sv-muted">Burner SOL cushion (returned on sweep)</span>
                          <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                            {formatTokenUnits(jupQuote.extra_sol_gas_units, 9, 3)} SOL
                          </span>
                        </div>
                      )}
                    </>
                  )}
                  {toWallet.kind === 'shielded' && (
                    <div className="sv-cost-line">
                      <span className="sv-muted">Re-shield deposit fee</span>
                      <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                        0% (auto Clean-Sweep &amp; Retire)
                      </span>
                    </div>
                  )}
                </>
              ) : (
                <div className="sv-muted" style={{ fontSize: 11.5, lineHeight: 1.5 }}>
                  {jupQuoteLoading
                    ? 'Fetching 0%-fee Jupiter Swap API V2 quote over an isolated Tor circuit…'
                    : 'Enter an amount to preview live Jupiter Swap API V2 routing over Tor (0% LATET fee).'}
                </div>
              )
            ) : (
              <>
                <div className="sv-cost-line">
                  <span className="sv-muted">Route</span>
                  <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                    {fromWallet.label} → {toWallet.label}
                  </span>
                </div>
                <div className="sv-cost-line">
                  <span className="sv-muted">Recipient receives</span>
                  <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                    {amountUnits
                      ? `${formatTokenUnits(amountUnits, outMeta.decimals, 6)} ${outMeta.symbol}`
                      : `0 ${outMeta.symbol}`}
                  </span>
                </div>
                <div className="sv-cost-line">
                  <span className="sv-muted">Privacy Cash fee deducted</span>
                  <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                    {quote
                      ? `${formatTokenUnits(quote.total_fee_units, inMeta.decimals, 6)} ${inMeta.symbol}`
                      : '—'}
                  </span>
                </div>
                <div className="sv-cost-line">
                  <span className="sv-muted">Remaining shielded</span>
                  <span className="sv-text sv-mono" style={{ fontWeight: 600 }}>
                    {quote
                      ? `${formatTokenUnits(
                          Math.max(0, availUnits - quote.total_shielded_debit_units),
                          inMeta.decimals,
                          6,
                        )} ${inMeta.symbol}`
                      : '—'}
                  </span>
                </div>
                {isLiveShieldedRoute &&
                  maxQuote &&
                  maxQuote.clean_round_max_net_units !== null &&
                  maxQuote.clean_round_max_net_units !== amountUnits &&
                  (toWallet.kind !== 'ledger' ||
                    (inToken === 'SOL' &&
                      maxQuote.clean_round_max_net_units >= LAMPORTS_PER_SOL &&
                      maxQuote.clean_round_max_net_units % LAMPORTS_PER_SOL === 0)) && (
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        paddingTop: 6,
                        borderTop: '1px solid var(--sv-border-subtle)',
                        fontSize: 11.5,
                      }}
                    >
                      <span className="sv-muted">Avoid odd-amount fingerprinting</span>
                      <button
                        type="button"
                        className="sv-btn sv-btn-gold-soft sv-btn-xs sv-mono"
                        disabled={submitting}
                        onClick={() => {
                          if (maxQuote.clean_round_max_net_units !== null) {
                            setAmountInput(
                              formatUnitsExact(
                                maxQuote.clean_round_max_net_units,
                                inMeta.decimals,
                              ),
                            );
                          }
                        }}
                      >
                        Round for privacy (
                        {formatUnitsExact(maxQuote.clean_round_max_net_units, inMeta.decimals)}{' '}
                        {inMeta.symbol})
                      </button>
                    </div>
                  )}
              </>
            )}
          </div>
        )}
      </div>

      {/* IN-FLIGHT MULTI-STEP EXECUTION PROGRESS BANNER */}
      {submitting && (
        <div
          className="sv-receipt-strip"
          style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 6 }}
          role="status"
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="sv-dot sv-dot-gold" />
            <span style={{ fontWeight: 500, fontSize: 12 }}>Executing privately over Tor…</span>
          </div>
          <div className="sv-muted" style={{ fontSize: 11.5, lineHeight: 1.45 }}>
            {swapProgressSteps}
          </div>
        </div>
      )}

      {/* PRIVATE JUPITER SWAP COMPLETION RECEIPT + FAIL-SAFE RECOVERY BANNER */}
      {swapReceipt && (() => {
        const recvMeta = getAssetMeta(swapReceipt.output_asset, overview.privacy_rail.supported_assets);
        const lastSweepSig =
          swapReceipt.sweep_signatures.length > 0
            ? swapReceipt.sweep_signatures[swapReceipt.sweep_signatures.length - 1]
            : null;
        return (
          <div
            className="sv-receipt-strip"
            style={{ flexDirection: 'column', alignItems: 'stretch', gap: 8 }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }} className="sv-min-w-0">
                <span
                  className={`sv-dot ${swapReceipt.auto_sweep_pending_recovery ? 'sv-dot-amber' : 'sv-dot-sage'}`}
                />
                <span className="sv-truncate" style={{ fontWeight: 500 }}>
                  Swapped → {formatTokenUnits(swapReceipt.out_amount_units, recvMeta.decimals, 4)}{' '}
                  {swapReceipt.output_asset}
                </span>
              </div>
              <button
                type="button"
                className="sv-copy-addr-btn sv-mono"
                onClick={() => {
                  void copyPublicText(swapReceipt.swap_signature).then((ok) =>
                    onToast(
                      ok ? 'Copied Jupiter swap tx signature' : 'Clipboard copy failed',
                      ok ? 'success' : 'error',
                    ),
                  );
                }}
              >
                <span>Swap {shortAddr(swapReceipt.swap_signature, 5, 4)}</span>
                <IconCopy size={11} />
              </button>
            </div>

            {swapReceipt.transfer_signature && (
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, fontSize: 11.5 }}>
                <span className="sv-muted">Forwarded to destination</span>
                <button
                  type="button"
                  className="sv-copy-addr-btn sv-mono"
                  onClick={() => {
                    const sig = swapReceipt.transfer_signature ?? '';
                    void copyPublicText(sig).then((ok) =>
                      onToast(
                        ok ? 'Copied destination transfer tx signature' : 'Clipboard copy failed',
                        ok ? 'success' : 'error',
                      ),
                    );
                  }}
                >
                  <span>{shortAddr(swapReceipt.transfer_signature, 5, 4)}</span>
                  <IconCopy size={11} />
                </button>
              </div>
            )}

            {lastSweepSig && (
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, fontSize: 11.5 }}>
                <span className="sv-muted">
                  {swapReceipt.burner_retired
                    ? 'Swept into Private Wallet & burner retired'
                    : 'Sweep transaction'}
                </span>
                <button
                  type="button"
                  className="sv-copy-addr-btn sv-mono"
                  onClick={() => {
                    void copyPublicText(lastSweepSig).then((ok) =>
                      onToast(
                        ok ? 'Copied sweep tx signature' : 'Clipboard copy failed',
                        ok ? 'success' : 'error',
                      ),
                    );
                  }}
                >
                  <span>{shortAddr(lastSweepSig, 5, 4)}</span>
                  <IconCopy size={11} />
                </button>
              </div>
            )}

            {swapReceipt.auto_sweep_pending_recovery && (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                  paddingTop: 6,
                  borderTop: '1px solid var(--sv-border-subtle)',
                }}
              >
                <div className="sv-amber-text" style={{ fontSize: 11.5, lineHeight: 1.45 }}>
                  {swapReceipt.recovery_note ??
                    'Swap confirmed, but automatic Clean Sweep needs manual retry. Your burner Ghost was kept active.'}
                </div>
                <button
                  type="button"
                  className="sv-btn sv-btn-gold-soft sv-btn-xs"
                  onClick={() => onNavigateTab('ghosts')}
                >
                  Open Ghosts → Complete Clean Sweep
                </button>
              </div>
            )}
          </div>
        );
      })()}

      {/* SAME-TOKEN SHIELDED ROUTE RECEIPT */}
      {receipt && (() => {
        const recMeta = getAssetMeta(receipt.asset_symbol, overview.privacy_rail.supported_assets);
        return (
          <div className="sv-receipt-strip">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }} className="sv-min-w-0">
              <span className="sv-dot sv-dot-sage" />
              <span className="sv-truncate">
                Routed {formatTokenUnits(receipt.net_amount_units, recMeta.decimals, 4)}{' '}
                {receipt.asset_symbol}
              </span>
            </div>
            <button
              type="button"
              className="sv-copy-addr-btn sv-mono"
              onClick={() => {
                void copyPublicText(receipt.signature).then((ok) =>
                  onToast(
                    ok ? 'Copied Solana tx signature' : 'Clipboard copy failed',
                    ok ? 'success' : 'error',
                  ),
                );
              }}
            >
              <span>{shortAddr(receipt.signature, 6, 4)}</span>
              <IconCopy size={11} />
            </button>
          </div>
        );
      })()}

      {/* PRIMARY ACTION BUTTON */}
      <button
        type="button"
        className={`sv-btn sv-btn-full ${primaryCanClick ? 'sv-btn-gold' : ''}`}
        disabled={!primaryCanClick}
        onClick={() => void handleExecuteSwapOrRoute()}
      >
        {submitting
          ? isCrossTokenSwap
            ? 'Swapping Privately over Tor…'
            : 'Proving & Routing Privately…'
          : isCrossTokenSwap
            ? crossTokenInlineBlockReason
              ? !isMainnet
                ? 'Switch to Mainnet to Swap'
                : toWallet.kind === 'ledger'
                  ? 'Swap into Private Wallet First'
                  : 'Select Private Wallet or Same Ghost'
              : jupQuoteLoading
                ? 'Quoting Jupiter V2 over Tor…'
                : !jupQuote
                  ? `Enter ${inMeta.symbol} Amount to Swap`
                  : `Swap ${inMeta.symbol} → ${outMeta.symbol} Privately`
            : !fromWallet.isShielded
              ? 'Use Ghosts → Sweep & Retire to Return Funds'
              : toWallet.kind === 'shielded'
                ? 'Select a Destination Wallet'
                : `Route ${inMeta.symbol} Privately`}
      </button>
    </div>
  );
}
