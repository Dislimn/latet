import { useEffect, useMemo, useRef, useState } from 'react';
import { zkApi } from '../api';
import {
  copyPublicText,
  CORE_ASSET_SYMBOLS,
  formatTokenUnits,
  formatUnitsExact,
  formatUnitsFloored,
  getAssetMeta,
  isWholeTokenInput,
  LAMPORTS_PER_SOL,
  parseAmountToUnits,
  shortAddr,
} from '../format';
import type {
  FeeBasis,
  GrossUpQuote,
  MaxWithdrawalQuote,
  PrivateSendDestination,
  PrivateSendReceiptDto,
  RelayerListDto,
  WalletOverviewDto,
} from '../types';
import { IconChevronDown, IconClose, IconCopy } from './Icons';

export interface PrivateSendPreset {
  mode: 'inhouse' | 'custom';
  targetId?: string;
  assetSymbol?: string;
}

export interface PrivateSendModalProps {
  overview: WalletOverviewDto;
  preset?: PrivateSendPreset;
  onClose: () => void;
  onRefreshOverview: () => Promise<void>;
  onToast: (message: string, kind?: 'info' | 'success' | 'error') => void;
}

interface InHouseTarget {
  id: string;
  label: string;
  group: 'Cold Vault' | 'Ghost' | 'Burner';
  sub: string;
  kind: 'ledger_cold_account' | 'ghost_compartment' | 'new_ghost';
  entityId?: string;
}

export function PrivateSendModal({
  overview,
  preset,
  onClose,
  onRefreshOverview,
  onToast,
}: PrivateSendModalProps) {
  const activeGhosts = useMemo(
    () => overview.ghost_compartments.filter((g) => g.status.state === 'active'),
    [overview.ghost_compartments],
  );

  const inHouseTargets: InHouseTarget[] = useMemo(() => {
    const list: InHouseTarget[] = [];
    for (const a of overview.ledger_cold_accounts) {
      list.push({
        id: `ledger:${a.id}`,
        label: a.label,
        group: 'Cold Vault',
        sub: shortAddr(a.address),
        kind: 'ledger_cold_account',
        entityId: a.id,
      });
    }
    for (const g of activeGhosts) {
      list.push({
        id: `ghost:${g.id}`,
        label: g.label,
        group: 'Ghost',
        sub: shortAddr(g.address),
        kind: 'ghost_compartment',
        entityId: g.id,
      });
    }
    list.push({
      id: 'new-ghost',
      label: 'New Fresh Ghost',
      group: 'Burner',
      sub: 'Auto-created unlinked',
      kind: 'new_ghost',
    });
    return list;
  }, [overview.ledger_cold_accounts, activeGhosts]);

  const [toMode, setToMode] = useState<'inhouse' | 'custom'>(preset?.mode ?? 'inhouse');
  const [selectedToId, setSelectedToId] = useState<string>(
    preset?.targetId ?? inHouseTargets[0]?.id ?? 'new-ghost',
  );
  const [newGhostLabel, setNewGhostLabel] = useState('');
  const [customIsShieldedV3, setCustomIsShieldedV3] = useState(false);
  const [customAddr, setCustomAddr] = useState('');
  const [v3UtxoHex, setV3UtxoHex] = useState('');
  const [v3ViewingHex, setV3ViewingHex] = useState('');

  const [assetSymbol, setAssetSymbol] = useState<string>(preset?.assetSymbol ?? 'SOL');
  const [amountInput, setAmountInput] = useState<string>('1');
  const [openMenu, setOpenMenu] = useState<'to' | 'token' | 'relayer' | null>(null);
  const [costOpen, setCostOpen] = useState(true);

  const [relayerList, setRelayerList] = useState<RelayerListDto | null>(null);
  const [showAddRelayer, setShowAddRelayer] = useState(false);
  const [relName, setRelName] = useState('');
  const [relUrl, setRelUrl] = useState('');
  const [relRecipient, setRelRecipient] = useState('');
  const [relFeeBasis, setRelFeeBasis] = useState<FeeBasis>('GrossDebit');

  const [quote, setQuote] = useState<GrossUpQuote | null>(null);
  const [quoteSource, setQuoteSource] = useState<'live' | 'local' | null>(null);
  const [quoteErr, setQuoteErr] = useState<string | null>(null);
  const [maxQuote, setMaxQuote] = useState<MaxWithdrawalQuote | null>(null);
  const [maxLoading, setMaxLoading] = useState(false);
  const maxReqIdRef = useRef(0);
  const [sending, setSending] = useState(false);
  const sendingRef = useRef(false);
  const [sendStep, setSendStep] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<PrivateSendReceiptDto | null>(null);

  const assetMeta = getAssetMeta(assetSymbol, overview.privacy_rail.supported_assets);
  const availableUnits = overview.shielded_balances[assetSymbol] ?? 0;
  const amountUnits = parseAmountToUnits(amountInput, assetMeta.decimals);
  const selectedTarget =
    inHouseTargets.find((t) => t.id === selectedToId) ?? inHouseTargets[0];
  const activeRelayer =
    relayerList?.relayers[relayerList.active_index] ?? null;

  const selectableAssets = useMemo(() => {
    const syms = new Set<string>(CORE_ASSET_SYMBOLS);
    for (const a of overview.privacy_rail.supported_assets) {
      syms.add(a.symbol);
    }
    return Array.from(syms).map((s) => getAssetMeta(s, overview.privacy_rail.supported_assets));
  }, [overview.privacy_rail.supported_assets]);

  useEffect(() => {
    zkApi
      .listRelayers()
      .then(setRelayerList)
      .catch(() => {});
  }, []);

  // Invalidate cached Max quote whenever asset, relayer, or destination mode changes.
  useEffect(() => {
    maxReqIdRef.current += 1;
    setMaxQuote(null);
    setMaxLoading(false);
  }, [assetSymbol, activeRelayer?.base_url, toMode, selectedToId, customIsShieldedV3]);

  // Live phase progress text while private send is in flight.
  useEffect(() => {
    if (!sending) {
      setSendStep(null);
      return;
    }
    setSendStep('Checking live relayer quote & guardrails over Tor…');
    const t1 = window.setTimeout(() => {
      setSendStep('Proving locally & broadcasting over Tor…');
    }, 2500);
    const t2 = window.setTimeout(() => {
      setSendStep('Confirming on-chain & syncing shielded balance…');
    }, 10000);
    return () => {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
    };
  }, [sending]);

  // Debounced live quote via `quoteWithdrawal` (with local SOL `previewGrossUp` fallback when offline).
  // Clears any previous quote immediately on input/asset change to prevent decimal-mismatch display (M6),
  // while reusing an already-live `maxQuote` match cleanly with zero flicker.
  useEffect(() => {
    if (customIsShieldedV3 && toMode === 'custom') {
      setQuote(null);
      setQuoteSource(null);
      setQuoteErr(null);
      return;
    }
    if (!amountUnits || amountUnits <= 0) {
      setQuote(null);
      setQuoteSource(null);
      setQuoteErr(null);
      return;
    }
    if (maxQuote && maxQuote.asset_symbol === assetSymbol) {
      if (maxQuote.exact_max_net_units === amountUnits && maxQuote.exact_max_quote) {
        setQuote(maxQuote.exact_max_quote);
        setQuoteSource('live');
        setQuoteErr(null);
        return;
      }
      if (
        maxQuote.clean_round_max_net_units === amountUnits &&
        maxQuote.clean_round_max_quote
      ) {
        setQuote(maxQuote.clean_round_max_quote);
        setQuoteSource('live');
        setQuoteErr(null);
        return;
      }
    }

    setQuote(null);
    setQuoteSource(null);
    setQuoteErr(null);

    let cancelled = false;
    const timer = window.setTimeout(() => {
      zkApi
        .quoteWithdrawal(assetSymbol, amountUnits, activeRelayer?.base_url ?? null)
        .then((q) => {
          if (cancelled) return;
          setQuote(q);
          setQuoteSource('live');
          setQuoteErr(null);
        })
        .catch((err) => {
          if (cancelled) return;
          if (assetSymbol === 'SOL') {
            zkApi
              .previewGrossUp(amountUnits)
              .then((q) => {
                if (cancelled) return;
                setQuote(q);
                setQuoteSource('local');
                setQuoteErr(null);
              })
              .catch(() => {
                if (cancelled) return;
                setQuote(null);
                setQuoteSource(null);
                setQuoteErr(String(err));
              });
          } else {
            setQuote(null);
            setQuoteSource(null);
            setQuoteErr(String(err));
          }
        });
    }, 180);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [assetSymbol, amountUnits, activeRelayer?.base_url, customIsShieldedV3, toMode, maxQuote]);

  const showWholeHint =
    !(toMode === 'custom' && customIsShieldedV3) &&
    amountInput.trim().length > 0 &&
    !isWholeTokenInput(amountInput);

  useEffect(() => {
    return () => {
      maxReqIdRef.current += 1;
    };
  }, []);

  function cancelPendingMax() {
    maxReqIdRef.current += 1;
    setMaxLoading(false);
  }

  function applyPercent(pct: number) {
    cancelPendingMax();
    const raw = Math.floor(availableUnits * pct);
    if (raw <= 0) {
      setAmountInput('0');
      return;
    }
    // Shielded V3 transfers allow exact fractional amounts; public withdrawals prefer whole units
    // when >= 1 while NEVER rounding up past available balance (M5).
    const isShieldedV3 = toMode === 'custom' && customIsShieldedV3;
    const wholeUnit = 10 ** assetMeta.decimals;
    if (!isShieldedV3 && raw >= wholeUnit) {
      setAmountInput(formatUnitsFloored(raw, assetMeta.decimals, 0));
    } else {
      setAmountInput(formatUnitsFloored(raw, assetMeta.decimals, Math.min(6, assetMeta.decimals)));
    }
  }

  async function handleMaxClick() {
    if (sending || maxLoading) return;
    if (toMode === 'custom' && customIsShieldedV3) {
      applyPercent(1);
      return;
    }
    const isLedgerColdTarget =
      toMode === 'inhouse' && selectedTarget.kind === 'ledger_cold_account';
    if (isLedgerColdTarget && assetSymbol !== 'SOL') {
      onToast(
        'Cold Vault deposits currently require clean whole-SOL chunks from Shielded SOL',
        'error',
      );
      return;
    }
    const reqId = ++maxReqIdRef.current;
    setMaxLoading(true);
    setQuoteErr(null);
    try {
      const res = await zkApi.quoteMaxWithdrawal(assetSymbol, activeRelayer?.base_url ?? null);
      if (maxReqIdRef.current !== reqId) return;
      setMaxQuote(res);
      if (isLedgerColdTarget) {
        const clean = res.clean_round_max_net_units;
        if (
          assetSymbol === 'SOL' &&
          clean !== null &&
          clean >= LAMPORTS_PER_SOL &&
          clean % LAMPORTS_PER_SOL === 0
        ) {
          setAmountInput(formatUnitsExact(clean, assetMeta.decimals));
          if (res.clean_round_max_quote) {
            setQuote(res.clean_round_max_quote);
            setQuoteSource('live');
          }
        } else {
          onToast(
            `Cold Vault deposits require at least 1 whole SOL after Privacy Cash fee (max after fee: ${
              res.exact_max_net_units !== null
                ? formatTokenUnits(res.exact_max_net_units, assetMeta.decimals, 6)
                : '0'
            } ${assetMeta.symbol})`,
            'error',
          );
        }
        return;
      }

      if (res.exact_max_net_units !== null && res.exact_max_quote !== null) {
        setAmountInput(formatUnitsExact(res.exact_max_net_units, assetMeta.decimals));
        setQuote(res.exact_max_quote);
        setQuoteSource('live');
      } else {
        const minDisp = formatUnitsExact(res.min_withdrawal_units, res.decimals);
        const consolNote = res.requires_consolidation
          ? ' (top-2 UTXO limit applies; consolidate notes on next deposit)'
          : '';
        onToast(
          `Shielded balance is below Privacy Cash minimum (${minDisp} ${res.asset_symbol}) plus relayer fee${consolNote}`,
          'error',
        );
      }
    } catch (e) {
      if (maxReqIdRef.current !== reqId) return;
      setQuoteErr(String(e));
      onToast(String(e), 'error');
    } finally {
      if (maxReqIdRef.current === reqId) {
        setMaxLoading(false);
      }
    }
  }

  async function handleSelectRelayer(index: number) {
    setOpenMenu(null);
    try {
      const updated = await zkApi.setActiveRelayer(index);
      setRelayerList(updated);
      onToast(`Active relayer set to ${updated.relayers[updated.active_index]?.name ?? 'selected'}`, 'info');
    } catch (e) {
      onToast(String(e), 'error');
    }
  }

  async function handleAddRelayer() {
    try {
      const updated = await zkApi.addCustomRelayer({
        name: relName.trim(),
        base_url: relUrl.trim(),
        fee_recipient: relRecipient.trim(),
        fee_basis: relFeeBasis,
        lookup_table_address: null,
        max_allowed_fee_bps: null,
        supports_micro_merge: false,
        flash_sponsor_pubkey: null,
        make_active: true,
      });
      setRelayerList(updated);
      setRelName('');
      setRelUrl('');
      setRelRecipient('');
      setShowAddRelayer(false);
      onToast('Added custom relayer and set active', 'success');
    } catch (e) {
      onToast(String(e), 'error');
    }
  }

  async function handleSubmit() {
    if (sendingRef.current || sending) return;
    if (!amountUnits || amountUnits <= 0) {
      onToast('Enter a valid amount to send', 'error');
      return;
    }

    if (sendingRef.current || sending || maxLoading) return;
    cancelPendingMax();
    sendingRef.current = true;
    setSending(true);
    let createdGhostId: string | null = null;
    try {
      let destination: PrivateSendDestination;
      if (toMode === 'custom') {
        if (customIsShieldedV3) {
          if (!v3UtxoHex.trim() || !v3ViewingHex.trim()) {
            onToast('Enter both Shielded UTXO and Viewing public keys', 'error');
            return;
          }
          destination = {
            kind: 'shielded_recipient',
            recipient_utxo_pubkey_hex: v3UtxoHex.trim(),
            recipient_viewing_pubkey_hex: v3ViewingHex.trim(),
          };
        } else {
          if (!customAddr.trim()) {
            onToast('Paste a destination Solana address first', 'error');
            return;
          }
          destination = { kind: 'external_address', address: customAddr.trim() };
        }
      } else if (selectedTarget.kind === 'ledger_cold_account' && selectedTarget.entityId) {
        destination = { kind: 'ledger_cold_account', account_id: selectedTarget.entityId };
      } else if (selectedTarget.kind === 'ghost_compartment' && selectedTarget.entityId) {
        destination = { kind: 'ghost_compartment', ghost_id: selectedTarget.entityId };
      } else {
        const capLamports = Math.max(
          10 * LAMPORTS_PER_SOL,
          assetSymbol === 'SOL' ? amountUnits : 10 * LAMPORTS_PER_SOL,
        );
        const created = await zkApi.createGhostCompartment(
          newGhostLabel.trim() || `Ghost #${overview.ghost_compartments.length + 1}`,
          capLamports,
          null,
        );
        createdGhostId = created.id;
        destination = { kind: 'ghost_compartment', ghost_id: created.id };
      }

      const res = await zkApi.executePrivateSend({
        asset_symbol: assetSymbol,
        amount_units: amountUnits,
        destination,
        relayer_url: activeRelayer?.base_url ?? null,
      });
      setReceipt(res);
      const sentMeta = getAssetMeta(res.asset_symbol, overview.privacy_rail.supported_assets);
      await onRefreshOverview();
      onToast(
        `Sent ${formatTokenUnits(res.net_amount_units, sentMeta.decimals)} ${res.asset_symbol} privately`,
        'success',
      );
    } catch (e) {
      // If a fresh Ghost was already persisted before send failed, refresh overview and target it
      // so retries reuse that Ghost instead of spawning orphaned duplicates (L1).
      if (createdGhostId) {
        setSelectedToId(`ghost:${createdGhostId}`);
        await onRefreshOverview();
      }
      onToast(String(e), 'error');
    } finally {
      sendingRef.current = false;
      setSending(false);
    }
  }

  return (
    <div
      className="sv-modal-backdrop"
      onClick={() => !sending && onClose()}
      role="dialog"
      aria-modal="true"
      aria-labelledby="private-send-title"
    >
      <div
        className="sv-modal"
        onClick={(e) => {
          e.stopPropagation();
          setOpenMenu(null);
        }}
      >
        <div className="sv-modal-head">
          <h3 id="private-send-title" className="sv-modal-title">
            Private Send
          </h3>
          <button
            type="button"
            className="sv-close-btn"
            disabled={sending}
            onClick={onClose}
            aria-label="Close"
          >
            <IconClose size={13} />
          </button>
        </div>

        {/* Recipient tabs: My Wallets | Custom Address */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div className="sv-scope-bar" style={{ marginBottom: 0 }}>
            <div className="sv-scope-tabs">
              <button
                type="button"
                className={`sv-scope-tab ${toMode === 'inhouse' ? 'active' : ''}`}
                disabled={sending}
                onClick={() => setToMode('inhouse')}
              >
                My Wallets
              </button>
              <button
                type="button"
                className={`sv-scope-tab ${toMode === 'custom' ? 'active' : ''}`}
                disabled={sending}
                onClick={() => setToMode('custom')}
              >
                Custom Address
              </button>
            </div>
            <span className="sv-muted" style={{ fontSize: 11.5, paddingBottom: 8 }}>
              Recipient
            </span>
          </div>

          {toMode === 'inhouse' ? (
            <div className="sv-menu-anchor">
              <button
                type="button"
                className="sv-card-2 sv-btn-full"
                disabled={sending}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  textAlign: 'left',
                }}
                onClick={(e) => {
                  e.stopPropagation();
                  if (!sending) setOpenMenu(openMenu === 'to' ? null : 'to');
                }}
              >
                <div className="sv-min-w-0">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                    <span style={{ fontWeight: 600 }} className="sv-truncate">
                      {selectedTarget.label}
                    </span>
                    <span className="sv-tag sv-mono">{selectedTarget.group}</span>
                  </div>
                  <div className="sv-mono sv-muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                    {selectedTarget.sub}
                  </div>
                </div>
                <IconChevronDown size={14} className="sv-muted sv-shrink-0" />
              </button>

              {openMenu === 'to' && (
                <div
                  className="sv-dropdown"
                  style={{ width: '100%' }}
                  onClick={(e) => e.stopPropagation()}
                >
                  {inHouseTargets.map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      className={`sv-dropdown-item ${t.id === selectedTarget.id ? 'selected' : ''}`}
                      onClick={() => {
                        setSelectedToId(t.id);
                        setOpenMenu(null);
                      }}
                    >
                      <div className="sv-min-w-0">
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span style={{ fontWeight: 500 }} className="sv-truncate">
                            {t.label}
                          </span>
                          <span className="sv-muted-2 sv-mono" style={{ fontSize: 11 }}>
                            {t.group}
                          </span>
                        </div>
                        <div className="sv-muted-2 sv-mono" style={{ fontSize: 11 }}>
                          {t.sub}
                        </div>
                      </div>
                      {t.id === selectedTarget.id && <span className="sv-gold-text">✓</span>}
                    </button>
                  ))}
                  <div style={{ paddingTop: 4, marginTop: 4, borderTop: '1px solid var(--sv-border-subtle)' }}>
                    <button
                      type="button"
                      className="sv-dropdown-item sv-muted"
                      onClick={() => {
                        setToMode('custom');
                        setOpenMenu(null);
                      }}
                    >
                      Enter custom Solana address…
                    </button>
                  </div>
                </div>
              )}

              {selectedTarget.kind === 'new_ghost' && (
                <input
                  className="sv-input sv-input-sm"
                  style={{ marginTop: 8 }}
                  value={newGhostLabel}
                  onChange={(e) => setNewGhostLabel(e.target.value)}
                  placeholder="Optional label for new fresh Ghost…"
                />
              )}
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <label style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 11.5, cursor: 'pointer' }}>
                <span className="sv-muted">Shielded V3 ECIES recipient (wallet-to-wallet)</span>
                <input
                  type="checkbox"
                  checked={customIsShieldedV3}
                  onChange={(e) => setCustomIsShieldedV3(e.target.checked)}
                  style={{ accentColor: 'var(--sv-gold)' }}
                />
              </label>

              {customIsShieldedV3 ? (
                <>
                  <input
                    className="sv-input sv-input-sm sv-mono"
                    value={v3UtxoHex}
                    onChange={(e) => setV3UtxoHex(e.target.value)}
                    placeholder="Recipient UTXO public key (64 hex chars)…"
                  />
                  <input
                    className="sv-input sv-input-sm sv-mono"
                    value={v3ViewingHex}
                    onChange={(e) => setV3ViewingHex(e.target.value)}
                    placeholder="Recipient X25519 viewing key (64 hex chars)…"
                  />
                </>
              ) : (
                <input
                  className="sv-input sv-mono"
                  value={customAddr}
                  onChange={(e) => setCustomAddr(e.target.value)}
                  placeholder="Paste any Solana Base58 address…"
                />
              )}
            </div>
          )}
        </div>

        {/* Source + Token + Amount Card */}
        <div className="sv-card-2 sv-card-focus" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12, gap: 8 }}>
            <span className="sv-muted">
              From{' '}
              <span className="sv-wallet-chip-pill" style={{ marginLeft: 4 }}>
                Private Wallet
              </span>
            </span>

            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }} className="sv-muted sv-tabular">
              <span>
                {formatTokenUnits(availableUnits, assetMeta.decimals, 4)} {assetMeta.symbol}
              </span>
              <button
                type="button"
                className="sv-muted"
                style={{ border: 'none', background: 'transparent', padding: 0, fontSize: 11.5 }}
                disabled={sending || maxLoading}
                onClick={() => applyPercent(0.5)}
              >
                50%
              </button>
              <button
                type="button"
                className="sv-gold-text"
                style={{ border: 'none', background: 'transparent', padding: 0, fontSize: 11.5 }}
                disabled={sending || maxLoading}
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
                onClick={(e) => {
                  e.stopPropagation();
                  setOpenMenu(openMenu === 'token' ? null : 'token');
                }}
              >
                <span className={`sv-token-glyph sv-mono ${assetMeta.symbol === 'SOL' ? 'sv-gold-text' : 'sv-muted'}`}>
                  {assetMeta.glyph}
                </span>
                <span>{assetMeta.symbol}</span>
                <span className="sv-muted">▾</span>
              </button>

              {openMenu === 'token' && (
                <div className="sv-dropdown" onClick={(e) => e.stopPropagation()}>
                  {selectableAssets.map((t) => (
                    <button
                      key={t.symbol}
                      type="button"
                      className={`sv-dropdown-item ${t.symbol === assetSymbol ? 'selected' : ''}`}
                      onClick={() => {
                        setAssetSymbol(t.symbol);
                        setOpenMenu(null);
                      }}
                    >
                      <span style={{ fontWeight: 500 }}>{t.symbol}</span>
                      <span className="sv-mono sv-muted">
                        {formatTokenUnits(overview.shielded_balances[t.symbol] ?? 0, t.decimals, 4)}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <input
              type="text"
              inputMode="decimal"
              className="sv-amount-input"
              disabled={sending}
              value={amountInput}
              onChange={(e) => {
                cancelPendingMax();
                setAmountInput(e.target.value);
              }}
              placeholder="0"
            />
          </div>

          {showWholeHint && (
            <div
              style={{
                paddingTop: 8,
                borderTop: '1px solid var(--sv-border-subtle)',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                fontSize: 11.5,
              }}
            >
              <span className="sv-muted">Whole {assetMeta.symbol} amounts resist amount fingerprinting</span>
              <button
                type="button"
                className="sv-gold-text"
                style={{ border: 'none', background: 'transparent', padding: 0, fontWeight: 500 }}
                onClick={() => setAmountInput(String(Math.max(1, Math.floor(Number(amountInput) || 1))))}
              >
                Round to {Math.max(1, Math.floor(Number(amountInput) || 1))} {assetMeta.symbol}
              </button>
            </div>
          )}
        </div>

        {/* Relayer Selector + Custom Relayer Drawer */}
        <div className="sv-card-2" style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <span className="sv-muted">Relayer</span>
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <div className="sv-menu-anchor">
                <button
                  type="button"
                  className="sv-btn sv-btn-ghost sv-btn-xs sv-mono"
                  onClick={(e) => {
                    e.stopPropagation();
                    setOpenMenu(openMenu === 'relayer' ? null : 'relayer');
                  }}
                >
                  <span>{activeRelayer?.name ?? 'Hosted Default'}</span>
                  <IconChevronDown size={11} />
                </button>
                {openMenu === 'relayer' && relayerList && (
                  <div className="sv-dropdown sv-dropdown-right" onClick={(e) => e.stopPropagation()}>
                    {relayerList.relayers.map((r, idx) => (
                      <button
                        key={r.base_url}
                        type="button"
                        className={`sv-dropdown-item ${idx === relayerList.active_index ? 'selected' : ''}`}
                        onClick={() => void handleSelectRelayer(idx)}
                      >
                        <div className="sv-min-w-0">
                          <div style={{ fontWeight: 500 }} className="sv-truncate">
                            {r.name}
                          </div>
                          <div className="sv-mono sv-muted-2 sv-truncate" style={{ fontSize: 10.5 }}>
                            {r.base_url}
                          </div>
                        </div>
                        {idx === relayerList.active_index && <span className="sv-gold-text">✓</span>}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <button
                type="button"
                className="sv-btn sv-btn-ghost sv-btn-xs"
                onClick={() => setShowAddRelayer((v) => !v)}
              >
                {showAddRelayer ? 'Hide' : '+ Custom'}
              </button>
            </div>
          </div>

          {showAddRelayer && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, paddingTop: 6, borderTop: '1px solid var(--sv-border-subtle)' }}>
              <input
                className="sv-input sv-input-sm"
                value={relName}
                onChange={(e) => setRelName(e.target.value)}
                placeholder="Relayer name"
              />
              <input
                className="sv-input sv-input-sm sv-mono"
                value={relUrl}
                onChange={(e) => setRelUrl(e.target.value)}
                placeholder="https://relayer.example"
              />
              <input
                className="sv-input sv-input-sm sv-mono"
                value={relRecipient}
                onChange={(e) => setRelRecipient(e.target.value)}
                placeholder="Fee recipient Solana pubkey (Base58)"
              />
              <div style={{ display: 'flex', gap: 6 }}>
                <select
                  className="sv-select sv-input-sm"
                  value={relFeeBasis}
                  onChange={(e) => setRelFeeBasis(e.target.value as FeeBasis)}
                >
                  <option value="GrossDebit">GrossDebit</option>
                  <option value="NetOutput">NetOutput</option>
                </select>
                <button
                  type="button"
                  className="sv-btn sv-btn-gold-soft sv-btn-sm"
                  disabled={!relName.trim() || !relUrl.trim() || !relRecipient.trim()}
                  onClick={() => void handleAddRelayer()}
                >
                  Add
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Collapsible Bright-Ivory Gross-Up Cost Card */}
        <div className="sv-cost-card sv-tabular">
          <button
            type="button"
            className="sv-cost-summary"
            onClick={() => setCostOpen((v) => !v)}
          >
            <span className="sv-muted sv-mono">
              {toMode === 'custom' && customIsShieldedV3
                ? 'Shielded V3 ECIES'
                : quoteSource === 'live'
                  ? 'Live relayer quote'
                  : quoteSource === 'local'
                    ? 'Local gross-up estimate'
                    : 'Private · unlinked'}
            </span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }} className="sv-muted">
              <span>
                Total fee ≈{' '}
                <strong className="sv-text" style={{ fontWeight: 500 }}>
                  {quote
                    ? `${formatTokenUnits(quote.total_fee_units, assetMeta.decimals, 6)} ${assetMeta.symbol}`
                    : '—'}
                </strong>
              </span>
              <IconChevronDown
                size={12}
                style={{ transform: costOpen ? 'rotate(180deg)' : 'none', transition: 'transform 140ms ease' }}
              />
            </span>
          </button>

          {costOpen && (
            <div className="sv-cost-details">
              <div className="sv-cost-line">
                <span className="sv-muted">Recipient receives</span>
                <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                  {amountUnits
                    ? `${formatTokenUnits(amountUnits, assetMeta.decimals, 6)} ${assetMeta.symbol}`
                    : `0 ${assetMeta.symbol}`}
                </span>
              </div>
              {quote && (
                <>
                  <div className="sv-cost-line">
                    <span className="sv-muted">Privacy Cash fee deducted</span>
                    <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                      {formatTokenUnits(quote.total_fee_units, assetMeta.decimals, 6)}{' '}
                      {assetMeta.symbol}{' '}
                      <span className="sv-muted">
                        ({formatTokenUnits(quote.variable_fee_units, assetMeta.decimals, 6)} +{' '}
                        {formatTokenUnits(quote.flat_fee_units, assetMeta.decimals, 6)})
                      </span>
                    </span>
                  </div>
                  <div className="sv-cost-line">
                    <span className="sv-muted">Remaining shielded</span>
                    <span className="sv-text sv-mono" style={{ fontWeight: 600 }}>
                      {formatTokenUnits(
                        Math.max(0, availableUnits - quote.total_shielded_debit_units),
                        assetMeta.decimals,
                        6,
                      )}{' '}
                      {assetMeta.symbol}
                    </span>
                  </div>
                </>
              )}
              {!(toMode === 'custom' && customIsShieldedV3) &&
                maxQuote &&
                maxQuote.clean_round_max_net_units !== null &&
                maxQuote.clean_round_max_net_units !== amountUnits &&
                (!(toMode === 'inhouse' && selectedTarget.kind === 'ledger_cold_account') ||
                  (assetSymbol === 'SOL' &&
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
                      disabled={sending}
                      onClick={() => {
                        if (maxQuote.clean_round_max_net_units !== null) {
                          setAmountInput(
                            formatUnitsExact(
                              maxQuote.clean_round_max_net_units,
                              assetMeta.decimals,
                            ),
                          );
                        }
                      }}
                    >
                      Round for privacy (
                      {formatUnitsExact(maxQuote.clean_round_max_net_units, assetMeta.decimals)}{' '}
                      {assetMeta.symbol})
                    </button>
                  </div>
                )}
              {maxQuote?.requires_consolidation && (
                <div className="sv-muted" style={{ fontSize: 11 }}>
                  2-UTXO per-tx limit: top 2 notes cover{' '}
                  <span className="sv-mono">
                    {formatTokenUnits(maxQuote.max_two_input_units, assetMeta.decimals, 6)}{' '}
                    {assetMeta.symbol}
                  </span>{' '}
                  now; remaining notes stay safely shielded.
                </div>
              )}
              {quoteErr && (
                <div className="sv-amber-text" style={{ fontSize: 11 }}>
                  Live quote unavailable: {quoteErr}
                </div>
              )}
            </div>
          )}
        </div>

        {sending && sendStep && (
          <div className="sv-notice" style={{ fontSize: 11.5 }}>
            {sendStep}
          </div>
        )}

        {receipt && (() => {
          const recMeta = getAssetMeta(receipt.asset_symbol, overview.privacy_rail.supported_assets);
          return (
            <div className="sv-receipt-strip">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }} className="sv-min-w-0">
                <span className="sv-dot sv-dot-sage" />
                <span className="sv-truncate">
                  Sent {formatTokenUnits(receipt.net_amount_units, recMeta.decimals, 4)}{' '}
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

        <div style={{ display: 'flex', gap: 10 }}>
          <button
            type="button"
            className="sv-btn"
            style={{ flex: 1 }}
            disabled={sending}
            onClick={onClose}
          >
            Cancel
          </button>
          <button
            type="button"
            className="sv-btn sv-btn-gold"
            style={{ flex: 1 }}
            disabled={sending || maxLoading || !amountUnits}
            onClick={() => void handleSubmit()}
          >
            {sending ? 'Proving & Sending…' : maxLoading ? 'Calculating Max…' : 'Send Privately'}
          </button>
        </div>
      </div>
    </div>
  );
}
