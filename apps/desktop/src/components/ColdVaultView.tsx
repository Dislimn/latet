import { useEffect, useMemo, useRef, useState } from 'react';
import { zkApi } from '../api';
import {
  copyPublicText,
  CORE_ASSET_SYMBOLS,
  formatSol,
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
  CompartmentBalanceDto,
  GrossUpQuote,
  LedgerAddressVerificationDto,
  LedgerAppConfig,
  LedgerColdAccountDto,
  LedgerDeviceInfo,
  MaxWithdrawalQuote,
  WalletOverviewDto,
} from '../types';
import {
  IconChevronDown,
  IconCopy,
  IconPencil,
  IconPlug,
  IconRefresh,
  IconUnplug,
} from './Icons';

export interface ColdVaultViewProps {
  overview: WalletOverviewDto;
  liveBalances: Record<string, CompartmentBalanceDto>;
  onRefreshOverview: () => Promise<void>;
  onRefreshLedgerBalance: (accountId: string) => Promise<void>;
  onToast: (message: string, kind?: 'info' | 'success' | 'error') => void;
}

interface ColdReceipt {
  direction: 'deposit' | 'withdraw';
  amountFormatted: string;
  symbol: string;
  targetLabel: string;
  signature: string;
  wireInfo: string | null;
}

export function ColdVaultView({
  overview,
  liveBalances,
  onRefreshOverview,
  onRefreshLedgerBalance,
  onToast,
}: ColdVaultViewProps) {
  const accounts = overview.ledger_cold_accounts;
  const activeGhosts = useMemo(
    () => overview.ghost_compartments.filter((g) => g.status.state === 'active'),
    [overview.ghost_compartments],
  );

  const [selectedId, setSelectedId] = useState<string>(accounts[0]?.id ?? '');
  const [direction, setDirection] = useState<'deposit' | 'withdraw'>('deposit');
  const [tokenSym, setTokenSym] = useState<string>('SOL');
  const [peerWalletId, setPeerWalletId] = useState<string>('private');
  const [amountInput, setAmountInput] = useState<string>('10');
  const [submitViaRelayer, setSubmitViaRelayer] = useState<boolean>(false);
  const [accountsVisible, setAccountsVisible] = useState<boolean>(true);
  const [costOpen, setCostOpen] = useState<boolean>(true);
  const [openMenu, setOpenMenu] = useState<'wallet' | 'token' | null>(null);

  // Hardware USB state wired to scanLedgerDevices & getLedgerAppConfig
  const [devices, setDevices] = useState<LedgerDeviceInfo[]>([]);
  const [appConfig, setAppConfig] = useState<LedgerAppConfig | null>(null);
  const [scanningUsb, setScanningUsb] = useState(false);

  // Accounts panel inline flows
  const [showAddForm, setShowAddForm] = useState(false);
  const [addLabel, setAddLabel] = useState('');
  const [addIndex, setAddIndex] = useState('0');
  const [addPubkey, setAddPubkey] = useState('');
  const [derivingPubkey, setDerivingPubkey] = useState(false);
  const [openAcctMenuId, setOpenAcctMenuId] = useState<string | null>(null);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameText, setRenameText] = useState('');
  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null);
  const [verifiedMap, setVerifiedMap] = useState<Record<string, LedgerAddressVerificationDto>>({});

  // Live quote & execution state
  const [quote, setQuote] = useState<GrossUpQuote | null>(null);
  const [quoteSource, setQuoteSource] = useState<'live' | 'local' | null>(null);
  const [maxQuote, setMaxQuote] = useState<MaxWithdrawalQuote | null>(null);
  const [maxLoading, setMaxLoading] = useState(false);
  const maxReqIdRef = useRef(0);
  const [txBusy, setTxBusy] = useState<'proving' | 'signing' | null>(null);
  const txBusyRef = useRef(false);
  const [receipt, setReceipt] = useState<ColdReceipt | null>(null);

  useEffect(() => {
    if (!accounts.some((a) => a.id === selectedId)) {
      setSelectedId(accounts[0]?.id ?? '');
    }
  }, [accounts, selectedId]);

  const selectedAccount: LedgerColdAccountDto | null =
    accounts.find((a) => a.id === selectedId) ?? accounts[0] ?? null;
  const tokenMeta = getAssetMeta(tokenSym, overview.privacy_rail.supported_assets);
  const amountUnits = parseAmountToUnits(amountInput, tokenMeta.decimals);
  const isDeposit = direction === 'deposit';
  const ledgerConnected = devices.length > 0;

  const tokenChoices = useMemo(
    () => CORE_ASSET_SYMBOLS.map((s) => getAssetMeta(s, overview.privacy_rail.supported_assets)),
    [overview.privacy_rail.supported_assets],
  );

  const peerOptions = useMemo(() => {
    const list: { id: string; label: string; sub: string; direct: boolean }[] = [
      {
        id: 'private',
        label: 'Private Wallet',
        sub: isDeposit ? 'Direct · unlinked' : 'Direct · recommended',
        direct: true,
      },
    ];
    for (const g of activeGhosts) {
      list.push({
        id: `ghost:${g.id}`,
        label: g.label,
        sub: 'Routes via Private Wallet',
        direct: false,
      });
    }
    return list;
  }, [activeGhosts, isDeposit]);

  const selectedPeer = peerOptions.find((p) => p.id === peerWalletId) ?? peerOptions[0];
  const isPeerPrivate = selectedPeer.id === 'private';

  function getAccountSolLamports(a: LedgerColdAccountDto): number {
    const live = liveBalances[`ledger_cold:${a.id}`];
    return live ? live.sol_lamports : a.net_tracked_lamports;
  }

  function getAccountAssetUnits(a: LedgerColdAccountDto | null, sym: string): number {
    if (!a) return 0;
    const live = liveBalances[`ledger_cold:${a.id}`];
    if (sym === 'SOL') return live ? live.sol_lamports : a.net_tracked_lamports;
    if (!live) return 0;
    return live.token_accounts
      .filter((t) => t.symbol === sym)
      .reduce((sum, t) => sum + t.amount_units, 0);
  }

  const totalColdSolLamports = useMemo(
    () => accounts.reduce((sum, a) => sum + getAccountSolLamports(a), 0),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [accounts, liveBalances],
  );

  const availableUnits = isDeposit
    ? overview.shielded_balances[tokenSym] ?? 0
    : getAccountAssetUnits(selectedAccount, tokenSym);

  useEffect(() => {
    maxReqIdRef.current += 1;
    setMaxQuote(null);
    setMaxLoading(false);
  }, [direction, tokenSym]);

  // Live quote on deposit (clears previous quote immediately on input/asset change — M6,
  // reusing already-live `maxQuote` clean-round match without flicker).
  useEffect(() => {
    if (!isDeposit || !amountUnits || amountUnits <= 0 || tokenSym !== 'SOL') {
      setQuote(null);
      setQuoteSource(null);
      return;
    }
    if (
      maxQuote &&
      maxQuote.asset_symbol === 'SOL' &&
      maxQuote.clean_round_max_net_units === amountUnits &&
      maxQuote.clean_round_max_quote
    ) {
      setQuote(maxQuote.clean_round_max_quote);
      setQuoteSource('live');
      return;
    }

    setQuote(null);
    setQuoteSource(null);
    let cancelled = false;
    const timer = window.setTimeout(() => {
      zkApi
        .quoteWithdrawal('SOL', amountUnits, null)
        .then((q) => {
          if (cancelled) return;
          setQuote(q);
          setQuoteSource('live');
        })
        .catch(() => {
          if (cancelled) return;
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
        });
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [isDeposit, amountUnits, tokenSym, maxQuote]);

  async function handleScanUsb() {
    setScanningUsb(true);
    try {
      const found = await zkApi.scanLedgerDevices();
      setDevices(found);
      if (found.length > 0) {
        try {
          const cfg = await zkApi.getLedgerAppConfig();
          setAppConfig(cfg);
          onToast(
            `${found[0].product_name} connected · Solana app v${cfg.version_major}.${cfg.version_minor}.${cfg.version_patch}`,
            'success',
          );
        } catch {
          setAppConfig(null);
          onToast(
            `${found[0].product_name} detected — open the Solana app on your Ledger to sign`,
            'info',
          );
        }
      } else {
        setAppConfig(null);
        onToast('No Ledger USB device found — Watch-Only mode active', 'info');
      }
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setScanningUsb(false);
    }
  }

  async function handleDeriveFromUsb() {
    setDerivingPubkey(true);
    try {
      const idx = Math.max(0, Number.parseInt(addIndex, 10) || 0);
      const pk = await zkApi.deriveLedgerPubkeyFromDevice(idx, true);
      setAddPubkey(pk);
      onToast('Derived fresh Ledger Solana address — confirm on device screen', 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      setDerivingPubkey(false);
    }
  }

  async function handleRegisterAccount() {
    if (!addPubkey.trim()) {
      onToast('Read a public key from Ledger or paste a watch-only Base58 address', 'error');
      return;
    }
    try {
      const idx = Math.max(0, Number.parseInt(addIndex, 10) || 0);
      const acct = await zkApi.registerLedgerColdAccount(
        addLabel.trim() || `Ledger #${accounts.length + 1}`,
        idx,
        addPubkey.trim(),
      );
      setSelectedId(acct.id);
      setAddLabel('');
      setAddPubkey('');
      setAddIndex(String(idx + 1));
      setShowAddForm(false);
      await onRefreshOverview();
      onToast(`Added ${acct.label} to Cold Vault`, 'success');
    } catch (e) {
      onToast(String(e), 'error');
    }
  }

  async function handleRename(id: string) {
    const clean = renameText.trim();
    if (!clean) {
      setRenamingId(null);
      return;
    }
    try {
      await zkApi.renameLedgerColdAccount(id, clean);
      setRenamingId(null);
      await onRefreshOverview();
      onToast('Cold account renamed', 'success');
    } catch (e) {
      onToast(String(e), 'error');
    }
  }

  async function handleVerifyOnDevice(id: string) {
    setOpenAcctMenuId(null);
    try {
      const res = await zkApi.verifyLedgerColdAddressOnDevice(id);
      setVerifiedMap((m) => ({ ...m, [id]: res }));
      if (res.matched_stored_pubkey && res.confirmed_on_device) {
        onToast(`Verified ${shortAddr(res.address)} on Ledger OLED screen`, 'success');
      } else {
        onToast('Device verification did not match stored public key!', 'error');
      }
    } catch (e) {
      onToast(String(e), 'error');
    }
  }

  async function handleRemoveAccount(acct: LedgerColdAccountDto, confirmed: boolean) {
    setOpenAcctMenuId(null);
    const bal = getAccountSolLamports(acct);
    const liveTokens = liveBalances[`ledger_cold:${acct.id}`]?.token_accounts.some(
      (t) => t.amount_units > 0,
    );
    if (!confirmed && (bal > 0 || liveTokens)) {
      setConfirmRemoveId(acct.id);
      return;
    }
    try {
      await zkApi.removeLedgerColdAccount(acct.id);
      setConfirmRemoveId(null);
      await onRefreshOverview();
      onToast(`Removed ${acct.label} from app (keys remain safe on your Ledger)`, 'info');
    } catch (e) {
      onToast(String(e), 'error');
    }
  }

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
    // Deposits enforce whole-SOL clean chunks; Withdraw (re-shield) allows exact fractional amounts
    // and NEVER rounds up past `availableUnits` (M5).
    if (isDeposit) {
      setAmountInput(formatUnitsFloored(raw, tokenMeta.decimals, 0));
    } else {
      setAmountInput(formatUnitsFloored(raw, tokenMeta.decimals, Math.min(6, tokenMeta.decimals)));
    }
  }

  async function handleMaxClick() {
    if (txBusy || maxLoading) return;
    if (!isDeposit || tokenSym !== 'SOL') {
      applyPercent(1);
      return;
    }
    const reqId = ++maxReqIdRef.current;
    setMaxLoading(true);
    try {
      const res = await zkApi.quoteMaxWithdrawal('SOL', null);
      if (maxReqIdRef.current !== reqId) return;
      setMaxQuote(res);
      const clean = res.clean_round_max_net_units;
      if (
        clean !== null &&
        clean >= LAMPORTS_PER_SOL &&
        clean % LAMPORTS_PER_SOL === 0
      ) {
        setAmountInput(formatUnitsExact(clean, tokenMeta.decimals));
        if (res.clean_round_max_quote) {
          setQuote(res.clean_round_max_quote);
          setQuoteSource('live');
        }
      } else {
        onToast(
          `Cold Vault deposits require at least 1 whole SOL after Privacy Cash fee (available max after fee: ${
            res.exact_max_net_units !== null
              ? formatTokenUnits(res.exact_max_net_units, tokenMeta.decimals, 6)
              : '0'
          } SOL)`,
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

  const nonWholeDeposit =
    isDeposit && amountInput.trim().length > 0 && !isWholeTokenInput(amountInput);
  const depositNonSolBlocked = isDeposit && tokenSym !== 'SOL';
  const ghostDirectBlocked = !isPeerPrivate;

  async function handleSubmitTransfer() {
    if (txBusyRef.current || txBusy || maxLoading) return;
    cancelPendingMax();
    if (!selectedAccount) {
      onToast('Add a Ledger account first', 'error');
      return;
    }
    if (ghostDirectBlocked) {
      onToast(
        'Cold Vault transfers must route via Private Wallet to preserve zero-link privacy',
        'error',
      );
      return;
    }
    if (depositNonSolBlocked) {
      onToast('Cold Vault deposits currently require clean whole-SOL chunks from Private Wallet', 'error');
      return;
    }
    if (!amountUnits || amountUnits <= 0) {
      onToast('Enter an amount to transfer', 'error');
      return;
    }
    if (nonWholeDeposit) {
      onToast('Use a whole SOL amount on deposits so Cold Vault inflows stay untraceable', 'error');
      return;
    }

    txBusyRef.current = true;
    setReceipt(null);
    setTxBusy(isDeposit ? 'proving' : 'signing');
    try {
      if (isDeposit) {
        const res = await zkApi.executePrivateSend({
          asset_symbol: 'SOL',
          amount_units: amountUnits,
          destination: { kind: 'ledger_cold_account', account_id: selectedAccount.id },
          relayer_url: null,
        });
        const sentMeta = getAssetMeta(res.asset_symbol, overview.privacy_rail.supported_assets);
        setReceipt({
          direction: 'deposit',
          amountFormatted: formatTokenUnits(res.net_amount_units, sentMeta.decimals, 4),
          symbol: res.asset_symbol,
          targetLabel: selectedAccount.label,
          signature: res.signature,
          wireInfo: null,
        });
        await onRefreshOverview();
        onToast(
          `Deposited +${formatTokenUnits(res.net_amount_units, sentMeta.decimals, 4)} ${res.asset_symbol} to ${selectedAccount.label}`,
          'success',
        );
      } else {
        const res = await zkApi.executeLedgerColdReshield(
          selectedAccount.id,
          tokenSym,
          amountUnits,
          submitViaRelayer,
        );
        const reshieldMeta = getAssetMeta(res.asset_symbol, overview.privacy_rail.supported_assets);
        setReceipt({
          direction: 'withdraw',
          amountFormatted: formatTokenUnits(res.amount_units, reshieldMeta.decimals, 4),
          symbol: res.asset_symbol,
          targetLabel: 'Private Wallet',
          signature: res.signature,
          wireInfo: `${res.wire_version} · ${res.wire_bytes_len} B`,
        });
        await onRefreshOverview();
        onToast(
          `Moved ${formatTokenUnits(res.amount_units, reshieldMeta.decimals, 4)} ${res.asset_symbol} safely back to Private Wallet`,
          'success',
        );
      }
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      txBusyRef.current = false;
      setTxBusy(null);
    }
  }

  const usbPillLabel = scanningUsb
    ? 'Scanning USB…'
    : ledgerConnected
      ? devices[0].product_name || 'Ledger Connected'
      : 'Watch-Only';

  const transferColumn = (
    <div
      className={accountsVisible ? 'sv-min-w-0' : 'sv-cold-centered'}
      style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
    >
      {/* Calm Header + Single-Line whitespace-nowrap Hardware USB Status Pill */}
      <div style={{ display: 'flex', alignItems: 'flex-end', justifyContent: 'space-between', gap: 12 }}>
        <div className="sv-min-w-0">
          <div style={{ fontSize: 12 }} className="sv-muted">
            Cold Vault
          </div>
          <div
            className="sv-tabular"
            style={{ fontSize: 24, fontWeight: 600, letterSpacing: '-0.02em', marginTop: 2 }}
          >
            {formatSol(totalColdSolLamports, 4)} SOL
          </div>
        </div>

        <button
          type="button"
          className={`sv-usb-pill ${ledgerConnected ? 'connected' : 'disconnected'}`}
          disabled={scanningUsb}
          onClick={() => void handleScanUsb()}
          title={
            appConfig
              ? `Solana app v${appConfig.version_major}.${appConfig.version_minor}.${appConfig.version_patch} — click to rescan USB`
              : 'Click to scan for Ledger USB HID hardware wallet'
          }
        >
          <span className={`sv-dot ${ledgerConnected ? 'sv-dot-sage' : 'sv-dot-muted'}`} />
          <span className="sv-nowrap">{usbPillLabel}</span>
          <span className={`sv-usb-icon-idle ${ledgerConnected ? 'sv-sage-text' : 'sv-muted'}`}>
            {ledgerConnected ? <IconPlug size={13} /> : <IconUnplug size={13} />}
          </span>
          <span className={`sv-usb-icon-hover ${ledgerConnected ? 'sv-red-text' : 'sv-sage-text'}`}>
            {ledgerConnected ? <IconUnplug size={13} /> : <IconPlug size={13} />}
          </span>
        </button>
      </div>

      {/* Plain-English Deposit / Withdraw Tabs */}
      <div className="sv-scope-bar" style={{ marginBottom: 0 }}>
        <div className="sv-scope-tabs">
          <button
            type="button"
            className={`sv-scope-tab ${isDeposit ? 'active' : ''}`}
            onClick={() => setDirection('deposit')}
          >
            Deposit
          </button>
          <button
            type="button"
            className={`sv-scope-tab ${!isDeposit ? 'active' : ''}`}
            onClick={() => setDirection('withdraw')}
          >
            Withdraw
          </button>
        </div>

        {!accountsVisible ? (
          <button
            type="button"
            onClick={() => setAccountsVisible(true)}
            className="sv-muted sv-nowrap"
            style={{
              border: 'none',
              background: 'transparent',
              padding: '0 0 8px',
              fontSize: 12,
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
            }}
          >
            <span>{selectedAccount ? selectedAccount.label : 'No account'}</span>
            <span className="sv-muted-2">·</span>
            <span>Accounts ◂</span>
          </button>
        ) : (
          <span className="sv-muted sv-mono sv-nowrap" style={{ fontSize: 11.5, paddingBottom: 8 }}>
            {selectedAccount ? selectedAccount.label : 'No account'}
          </span>
        )}
      </div>

      {/* Transfer Input Card */}
      <div className="sv-card sv-card-focus" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, fontSize: 12 }}>
          <div className="sv-menu-anchor">
            <button
              type="button"
              className="sv-wallet-chip-btn"
              onClick={(e) => {
                e.stopPropagation();
                setOpenMenu(openMenu === 'wallet' ? null : 'wallet');
              }}
            >
              <span>{isDeposit ? 'From' : 'To'}</span>
              <span className="sv-wallet-chip-pill">
                {selectedPeer.label} <span style={{ opacity: 0.6 }}>▾</span>
              </span>
            </button>

            {openMenu === 'wallet' && (
              <div className="sv-dropdown" style={{ width: 244 }} onClick={(e) => e.stopPropagation()}>
                {peerOptions.map((w) => (
                  <button
                    key={w.id}
                    type="button"
                    className={`sv-dropdown-item ${w.id === peerWalletId ? 'selected' : ''}`}
                    onClick={() => {
                      setPeerWalletId(w.id);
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
                    {w.id === peerWalletId && <span className="sv-gold-text">✓</span>}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }} className="sv-muted sv-tabular">
            <span>
              {formatTokenUnits(availableUnits, tokenMeta.decimals, 4)} {tokenMeta.symbol}
            </span>
            <button
              type="button"
              className="sv-muted"
              style={{ border: 'none', background: 'transparent', padding: 0, fontSize: 11.5 }}
              disabled={Boolean(txBusy) || maxLoading}
              onClick={() => applyPercent(0.5)}
            >
              50%
            </button>
            <button
              type="button"
              className="sv-gold-text"
              style={{ border: 'none', background: 'transparent', padding: 0, fontSize: 11.5 }}
              disabled={Boolean(txBusy) || maxLoading}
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
              <span className={`sv-token-glyph sv-mono ${tokenMeta.symbol === 'SOL' ? 'sv-gold-text' : 'sv-muted'}`}>
                {tokenMeta.glyph}
              </span>
              <span>{tokenMeta.symbol}</span>
              <span className="sv-muted">▾</span>
            </button>

            {openMenu === 'token' && (
              <div className="sv-dropdown" onClick={(e) => e.stopPropagation()}>
                {tokenChoices.map((t) => (
                  <button
                    key={t.symbol}
                    type="button"
                    className={`sv-dropdown-item ${t.symbol === tokenSym ? 'selected' : ''}`}
                    onClick={() => {
                      setTokenSym(t.symbol);
                      setOpenMenu(null);
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: 500 }}>{t.symbol}</div>
                      <div className="sv-muted-2" style={{ fontSize: 11 }}>
                        {t.name}
                      </div>
                    </div>
                    <span className="sv-mono sv-muted">
                      {formatTokenUnits(
                        isDeposit
                          ? overview.shielded_balances[t.symbol] ?? 0
                          : getAccountAssetUnits(selectedAccount, t.symbol),
                        t.decimals,
                        4,
                      )}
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
            disabled={Boolean(txBusy)}
            value={amountInput}
            onChange={(e) => {
              cancelPendingMax();
              setAmountInput(e.target.value);
            }}
            placeholder="0"
          />
        </div>

        {nonWholeDeposit && (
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
            <span className="sv-muted">Whole {tokenMeta.symbol} chunks keep deposits untraceable</span>
            <button
              type="button"
              className="sv-gold-text"
              style={{ border: 'none', background: 'transparent', padding: 0, fontWeight: 500 }}
              onClick={() => setAmountInput(String(Math.max(1, Math.floor(Number(amountInput) || 1))))}
            >
              Round to {Math.max(1, Math.floor(Number(amountInput) || 1))} {tokenMeta.symbol}
            </button>
          </div>
        )}

        {depositNonSolBlocked && (
          <div className="sv-notice sv-notice-amber" style={{ fontSize: 11.5 }}>
            Cold Vault deposits currently require clean whole-SOL chunks from Private Wallet. Switch
            to <strong>SOL</strong> for deposits, or use <strong>Withdraw</strong> to move{' '}
            {tokenSym} safely back to Private Wallet.
          </div>
        )}

        {ghostDirectBlocked && (
          <div className="sv-notice sv-notice-amber" style={{ fontSize: 11.5 }}>
            Direct Ghost ↔ Cold Vault transfers are blocked to protect your privacy graph. Move
            funds through <strong>Private Wallet</strong> first.
          </div>
        )}
      </div>

      {/* Unified Collapsible Bright-Ivory Cost & Route Summary */}
      <div className="sv-cost-card sv-tabular">
        <button
          type="button"
          className="sv-cost-summary"
          onClick={() => setCostOpen((v) => !v)}
        >
          <span className="sv-muted sv-mono">
            {isDeposit
              ? quoteSource === 'live'
                ? 'Private deposit · live quote'
                : 'Private deposit · unlinked'
              : 'Hardware-signed return to Private Wallet'}
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }} className="sv-muted">
            <span>
              Total cost ≈{' '}
              <strong className="sv-text" style={{ fontWeight: 500 }}>
                {isDeposit
                  ? quote
                    ? `${formatSol(quote.total_fee_units, 6)} SOL`
                    : '—'
                  : '~0.0014 SOL (live rent)'}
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
              <span className="sv-muted">Route</span>
              <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                {isDeposit
                  ? `Private Wallet → ${selectedAccount ? selectedAccount.label : 'Cold Account'}`
                  : `${selectedAccount ? selectedAccount.label : 'Cold Account'} → Private Wallet`}
              </span>
            </div>
            <div className="sv-cost-line">
              <span className="sv-muted">{isDeposit ? 'Recipient receives' : 'Transfer amount'}</span>
              <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                {amountUnits
                  ? `${formatTokenUnits(amountUnits, tokenMeta.decimals, 4)} ${tokenMeta.symbol}`
                  : `0 ${tokenMeta.symbol}`}
              </span>
            </div>
            <div className="sv-cost-line">
              <span className="sv-muted">
                {isDeposit ? 'Privacy Cash fee deducted' : 'Hardware wire format'}
              </span>
              <span className="sv-text sv-mono" style={{ fontWeight: 500 }}>
                {isDeposit
                  ? quote
                    ? `${formatSol(quote.total_fee_units, 6)} SOL`
                    : '0.35% + 0.006 SOL'
                  : 'Versioned v0 (Ledger Safe)'}
              </span>
            </div>
            {isDeposit && quote && (
              <div className="sv-cost-line">
                <span className="sv-muted">Remaining shielded</span>
                <span className="sv-text sv-mono" style={{ fontWeight: 600 }}>
                  {formatTokenUnits(
                    Math.max(0, availableUnits - quote.total_shielded_debit_units),
                    tokenMeta.decimals,
                    6,
                  )}{' '}
                  {tokenMeta.symbol}
                </span>
              </div>
            )}
            {!isDeposit && (
              <label
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  paddingTop: 6,
                  borderTop: '1px solid var(--sv-border-subtle)',
                  fontSize: 11.5,
                  cursor: 'pointer',
                }}
              >
                <span className="sv-muted">Submit signed deposit via relayer</span>
                <input
                  type="checkbox"
                  checked={submitViaRelayer}
                  onChange={(e) => setSubmitViaRelayer(e.target.checked)}
                  style={{ accentColor: 'var(--sv-gold)' }}
                />
              </label>
            )}
          </div>
        )}
      </div>

      {/* Primary CTA */}
      <button
        type="button"
        className="sv-btn sv-btn-gold sv-btn-full"
        disabled={
          !selectedAccount ||
          Boolean(txBusy) ||
          maxLoading ||
          !amountUnits ||
          depositNonSolBlocked ||
          ghostDirectBlocked
        }
        onClick={() => void handleSubmitTransfer()}
      >
        {!selectedAccount
          ? 'Add a Ledger Account First'
          : txBusy === 'proving'
            ? 'Generating ZK Proof Locally…'
            : txBusy === 'signing'
              ? 'Approve on Ledger Device Screen…'
              : isDeposit
                ? `Deposit ${amountInput || '0'} ${tokenMeta.symbol} to ${selectedAccount.label}`
                : `Withdraw ${amountInput || '0'} ${tokenMeta.symbol} to Private Wallet`}
      </button>

      {/* Live Confirmation Receipt Strip */}
      {receipt && (
        <div className="sv-receipt-strip">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }} className="sv-min-w-0">
            <span className="sv-dot sv-dot-sage" />
            <span className="sv-truncate">
              {receipt.direction === 'deposit' ? '+' : ''}
              {receipt.amountFormatted} {receipt.symbol} → {receipt.targetLabel}
              {receipt.wireInfo && (
                <span className="sv-mono sv-muted" style={{ marginLeft: 6 }}>
                  ({receipt.wireInfo})
                </span>
              )}
            </span>
          </div>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }} className="sv-shrink-0">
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
              <span>{shortAddr(receipt.signature, 4, 4)}</span>
              <IconCopy size={11} />
            </button>
            <button
              type="button"
              className="sv-icon-btn"
              style={{ padding: 2 }}
              onClick={() => setReceipt(null)}
              aria-label="Dismiss receipt"
            >
              ✕
            </button>
          </div>
        </div>
      )}
    </div>
  );

  const accountsPanel = accountsVisible ? (
    <div className="sv-accounts-col sv-min-w-0">
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12 }}>
        <span className="sv-muted">
          Accounts <span className="sv-muted-2" style={{ marginLeft: 4 }}>{accounts.length}</span>
        </span>
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
          <button
            type="button"
            className="sv-muted"
            style={{ border: 'none', background: 'transparent', padding: 0, fontSize: 12 }}
            onClick={() => setShowAddForm((v) => !v)}
          >
            {showAddForm ? 'Cancel' : '+ Add'}
          </button>
          <button
            type="button"
            className="sv-muted-2"
            style={{ border: 'none', background: 'transparent', padding: 0, fontSize: 12 }}
            onClick={() => setAccountsVisible(false)}
          >
            Hide ▸
          </button>
        </div>
      </div>

      {showAddForm && (
        <div className="sv-card-2" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <input
            className="sv-input sv-input-sm"
            value={addLabel}
            onChange={(e) => setAddLabel(e.target.value)}
            placeholder={`Ledger #${accounts.length + 1}`}
          />
          <div style={{ display: 'flex', gap: 6 }}>
            <input
              className="sv-input sv-input-sm sv-mono"
              style={{ width: 72 }}
              type="number"
              min="0"
              value={addIndex}
              onChange={(e) => setAddIndex(e.target.value)}
              title="Account index"
            />
            <button
              type="button"
              className="sv-btn sv-btn-ghost sv-btn-xs"
              style={{ flex: 1 }}
              disabled={derivingPubkey}
              onClick={() => void handleDeriveFromUsb()}
            >
              {derivingPubkey ? 'Confirm on Ledger…' : 'Read from Ledger USB'}
            </button>
          </div>
          <input
            className="sv-input sv-input-sm sv-mono"
            value={addPubkey}
            onChange={(e) => setAddPubkey(e.target.value)}
            placeholder="Derived or watch-only Solana address…"
          />
          <button
            type="button"
            className="sv-btn sv-btn-gold-soft sv-btn-sm sv-btn-full"
            disabled={!addPubkey.trim()}
            onClick={() => void handleRegisterAccount()}
          >
            Register Account
          </button>
        </div>
      )}

      {accounts.length === 0 ? (
        <div className="sv-card" style={{ textAlign: 'center', padding: 20 }}>
          <div className="sv-muted" style={{ fontSize: 12, marginBottom: 10 }}>
            No Ledger accounts added
          </div>
          <button
            type="button"
            className="sv-btn sv-btn-gold-soft sv-btn-xs"
            onClick={() => setShowAddForm(true)}
          >
            + Add Account
          </button>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {accounts.map((a) => {
            const isSel = selectedAccount?.id === a.id;
            const isMenuOpen = openAcctMenuId === a.id;
            const isRenaming = renamingId === a.id;
            const isConfirming = confirmRemoveId === a.id;
            const live = liveBalances[`ledger_cold:${a.id}`];
            const solLamports = getAccountSolLamports(a);
            const verified = verifiedMap[a.id];
            const tokenCount = live
              ? live.token_accounts.filter((t) => t.amount_units > 0).length +
                (live.sol_lamports > 0 ? 1 : 0)
              : solLamports > 0
                ? 1
                : 0;

            return (
              <div
                key={a.id}
                className={`sv-acct-card ${isSel ? 'selected' : ''} ${isMenuOpen ? 'menu-open' : ''}`}
                onClick={() => {
                  if (!isRenaming) {
                    setSelectedId(a.id);
                    setOpenAcctMenuId(null);
                  }
                }}
              >
                {isRenaming ? (
                  <div
                    style={{ display: 'flex', alignItems: 'center', gap: 6 }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <input
                      className="sv-input sv-input-sm"
                      value={renameText}
                      autoFocus
                      onChange={(e) => setRenameText(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') void handleRename(a.id);
                        if (e.key === 'Escape') setRenamingId(null);
                      }}
                    />
                    <button
                      type="button"
                      className="sv-btn sv-btn-gold sv-btn-xs"
                      onClick={() => void handleRename(a.id)}
                    >
                      Save
                    </button>
                    <button
                      type="button"
                      className="sv-btn sv-btn-ghost sv-btn-xs"
                      onClick={() => setRenamingId(null)}
                    >
                      ✕
                    </button>
                  </div>
                ) : (
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                    <div className="sv-min-w-0">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                        <span style={{ fontSize: 12.5, fontWeight: 600 }} className="sv-truncate">
                          {a.label}
                        </span>
                        {verified?.matched_stored_pubkey && (
                          <span className="sv-tag sv-tag-sage" title="Verified on Ledger OLED">
                            OLED ✓
                          </span>
                        )}
                        <button
                          type="button"
                          className="sv-icon-btn sv-acct-pencil"
                          style={{ padding: 3 }}
                          title="Account options"
                          onClick={(e) => {
                            e.stopPropagation();
                            setOpenAcctMenuId(isMenuOpen ? null : a.id);
                          }}
                        >
                          <IconPencil size={12} />
                        </button>
                      </div>

                      <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, marginTop: 2 }}>
                        <button
                          type="button"
                          className="sv-copy-addr-btn sv-mono"
                          style={{ fontSize: 11 }}
                          onClick={(e) => {
                            e.stopPropagation();
                            void copyPublicText(a.address).then((ok) =>
                              onToast(
                                ok
                                  ? `Copied ${a.label} — private deposits only`
                                  : 'Clipboard copy failed',
                                ok ? 'success' : 'error',
                              ),
                            );
                          }}
                        >
                          <span>{shortAddr(a.address)}</span>
                          <IconCopy size={10} />
                        </button>
                        <button
                          type="button"
                          className="sv-icon-btn"
                          style={{ padding: 2 }}
                          title="Refresh isolated on-chain balance"
                          onClick={(e) => {
                            e.stopPropagation();
                            void onRefreshLedgerBalance(a.id);
                          }}
                        >
                          <IconRefresh size={10} />
                        </button>
                      </div>
                    </div>

                    <div style={{ textAlign: 'right' }} className="sv-tabular sv-shrink-0">
                      <div style={{ fontSize: 12.5, fontWeight: 500 }}>
                        {formatSol(solLamports, 4)} SOL
                      </div>
                      <div className="sv-muted" style={{ fontSize: 11 }}>
                        {tokenCount === 0
                          ? 'Empty'
                          : tokenCount === 1
                            ? live
                              ? '1 asset · live'
                              : 'Net tracked'
                            : `${tokenCount} assets`}
                      </div>
                    </div>
                  </div>
                )}

                {isMenuOpen && (
                  <div
                    className="sv-dropdown sv-dropdown-right"
                    style={{ minWidth: 168, top: 36, right: 8 }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <button
                      type="button"
                      className="sv-dropdown-item"
                      onClick={() => {
                        setOpenAcctMenuId(null);
                        setConfirmRemoveId(null);
                        setRenamingId(a.id);
                        setRenameText(a.label);
                      }}
                    >
                      Rename
                    </button>
                    <button
                      type="button"
                      className="sv-dropdown-item"
                      onClick={() => void handleVerifyOnDevice(a.id)}
                    >
                      Verify on Ledger
                    </button>
                    <button
                      type="button"
                      className="sv-dropdown-item sv-muted"
                      onClick={() => {
                        setOpenAcctMenuId(null);
                        void copyPublicText(a.address).then((ok) =>
                          onToast(
                            ok
                              ? `Copied ${a.label} — private deposits only`
                              : 'Clipboard copy failed',
                            ok ? 'success' : 'error',
                          ),
                        );
                      }}
                    >
                      Copy address
                    </button>
                    <div style={{ margin: '2px 0', borderTop: '1px solid var(--sv-border-subtle)' }} />
                    <button
                      type="button"
                      className="sv-dropdown-item sv-red-text"
                      onClick={() => void handleRemoveAccount(a, false)}
                    >
                      {solLamports === 0 ? 'Remove account' : 'Hide account'}
                    </button>
                  </div>
                )}

                {isConfirming && (
                  <div
                    style={{
                      marginTop: 10,
                      paddingTop: 10,
                      borderTop: '1px solid var(--sv-border-subtle)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 8,
                      fontSize: 11.5,
                    }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <div className="sv-muted">
                      Still holds{' '}
                      <strong className="sv-text sv-mono">{formatSol(solLamports, 4)} SOL</strong>.
                      Keys stay safe on your Ledger — hide from app?
                    </div>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        className="sv-btn sv-btn-danger-soft sv-btn-xs"
                        style={{ flex: 1 }}
                        onClick={() => void handleRemoveAccount(a, true)}
                      >
                        Hide
                      </button>
                      <button
                        type="button"
                        className="sv-btn sv-btn-ghost sv-btn-xs"
                        style={{ flex: 1 }}
                        onClick={() => setConfirmRemoveId(null)}
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  ) : null;

  return (
    <div
      onClick={() => {
        setOpenMenu(null);
        setOpenAcctMenuId(null);
      }}
    >
      {accountsVisible ? (
        <div className="sv-cold-grid">
          {transferColumn}
          {accountsPanel}
        </div>
      ) : (
        transferColumn
      )}
    </div>
  );
}
