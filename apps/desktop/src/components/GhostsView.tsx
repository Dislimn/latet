import { useMemo, useRef, useState } from 'react';
import { zkApi } from '../api';
import { FEATURES } from '../features';
import {
  copyPublicText,
  describeSkipReason,
  describeSolDisposition,
  extractHostTag,
  formatSol,
  LAMPORTS_PER_SOL,
  parseAmountToUnits,
  shortAddr,
} from '../format';
import type {
  CleanSweepExecutionReportDto,
  ClipboardCopyReceipt,
  CompartmentBalanceDto,
  GhostCompartmentDto,
  SweepPreviewDto,
  WalletOverviewDto,
} from '../types';
import { IconClose, IconCopy, IconRefresh } from './Icons';

export interface GhostsViewProps {
  overview: WalletOverviewDto;
  liveBalances: Record<string, CompartmentBalanceDto>;
  onRefreshOverview: () => Promise<void>;
  onRefreshGhostBalance: (ghostId: string) => Promise<void>;
  onOpenFundGhost: (ghostId: string) => void;
  onClipboardReceipt: (receipt: ClipboardCopyReceipt) => void;
  onToast: (message: string, kind?: 'info' | 'success' | 'error') => void;
}

export function GhostsView({
  overview,
  liveBalances,
  onRefreshOverview,
  onRefreshGhostBalance,
  onOpenFundGhost,
  onClipboardReceipt,
  onToast,
}: GhostsViewProps) {
  const [showRetired, setShowRetired] = useState(false);

  // New Ghost modal (strictly 2 presets: Website / dApp, General)
  const [newOpen, setNewOpen] = useState(false);
  const [ngLabel, setNgLabel] = useState('');
  const [ngLockOrigin, setNgLockOrigin] = useState(false);
  const [ngOrigin, setNgOrigin] = useState('');
  const [ngCapSol, setNgCapSol] = useState('10');
  const [creating, setCreating] = useState(false);

  // Export Key modal (strict warning acknowledgment; raw key NEVER enters JS!)
  const [exportTarget, setExportTarget] = useState<GhostCompartmentDto | null>(null);
  const [exportAck, setExportAck] = useState(false);
  const [exporting, setExporting] = useState(false);

  // Clean Sweep & Retire modal (with monotonic request ID & 2-step manual retire gate — H2)
  const [sweepTarget, setSweepTarget] = useState<GhostCompartmentDto | null>(null);
  const [sweepPreview, setSweepPreview] = useState<SweepPreviewDto | null>(null);
  const [sweepPreviewErr, setSweepPreviewErr] = useState<string | null>(null);
  const [sweepLoading, setSweepLoading] = useState(false);
  const [sweepExecuting, setSweepExecuting] = useState(false);
  const [sweepStep, setSweepStep] = useState<string | null>(null);
  const [sweepReport, setSweepReport] = useState<CleanSweepExecutionReportDto | null>(null);
  const [confirmManualRetire, setConfirmManualRetire] = useState(false);
  const sweepReqIdRef = useRef(0);
  const sweepInFlightRef = useRef(false);
  const createInFlightRef = useRef(false);
  const exportInFlightRef = useRef(false);

  const activeGhosts = useMemo(
    () => overview.ghost_compartments.filter((g) => g.status.state === 'active'),
    [overview.ghost_compartments],
  );
  const retiredGhosts = useMemo(
    () => overview.ghost_compartments.filter((g) => g.status.state === 'retired'),
    [overview.ghost_compartments],
  );

  const visibleGhosts = showRetired ? [...activeGhosts, ...retiredGhosts] : activeGhosts;

  function applyPreset(preset: 'dapp' | 'general') {
    if (preset === 'dapp') {
      setNgLockOrigin(true);
      if (!ngOrigin) setNgOrigin('https://');
    } else {
      setNgLockOrigin(false);
      setNgOrigin('');
      if (!ngLabel.trim()) setNgLabel('General');
    }
  }

  async function handleCreateGhost() {
    if (createInFlightRef.current) return;
    const capLamports = parseAmountToUnits(ngCapSol, 9);
    if (!capLamports || capLamports <= 0) {
      onToast('Funding cap must be a positive SOL amount', 'error');
      return;
    }
    const lockOrigin = FEATURES.browserBridgeUi && ngLockOrigin;
    if (lockOrigin && !ngOrigin.trim()) {
      onToast('Enter a website origin (e.g. https://jup.ag) or disable origin lock', 'error');
      return;
    }
    createInFlightRef.current = true;
    setCreating(true);
    try {
      const created = await zkApi.createGhostCompartment(
        ngLabel.trim() || `Ghost #${overview.ghost_compartments.length + 1}`,
        capLamports,
        lockOrigin ? ngOrigin.trim() : null,
      );
      setNewOpen(false);
      setNgLabel('');
      setNgOrigin('');
      setNgLockOrigin(false);
      setNgCapSol('10');
      await onRefreshOverview();
      onToast(`Created "${created.label}" (${formatSol(created.funding_cap_lamports, 2)} SOL cap)`, 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      createInFlightRef.current = false;
      setCreating(false);
    }
  }

  async function handleExportConfirmed() {
    if (!exportTarget || !exportAck || exportInFlightRef.current) return;
    exportInFlightRef.current = true;
    setExporting(true);
    try {
      const receipt = await zkApi.copyGhostPrivateKey(exportTarget.id, true);
      onClipboardReceipt(receipt);
      setExportTarget(null);
      setExportAck(false);
      await onRefreshOverview();
      onToast(
        `Ghost key copied directly in Rust (Win+V & Cloud blocked · wipes in ${receipt.wipe_after_secs}s)`,
        'success',
      );
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      exportInFlightRef.current = false;
      setExporting(false);
    }
  }

  function closeCleanSweepModal() {
    sweepReqIdRef.current += 1;
    setSweepTarget(null);
    setSweepPreview(null);
    setSweepPreviewErr(null);
    setSweepLoading(false);
    setSweepReport(null);
    setConfirmManualRetire(false);
  }

  async function openCleanSweep(ghost: GhostCompartmentDto) {
    const reqId = ++sweepReqIdRef.current;
    setSweepTarget(ghost);
    setSweepPreview(null);
    setSweepPreviewErr(null);
    setSweepReport(null);
    setConfirmManualRetire(false);
    setSweepLoading(true);
    try {
      const prev = await zkApi.previewGhostCleanSweep(ghost.id);
      if (sweepReqIdRef.current !== reqId) return;
      setSweepPreview(prev);
    } catch (e) {
      if (sweepReqIdRef.current !== reqId) return;
      setSweepPreviewErr(String(e));
    } finally {
      if (sweepReqIdRef.current === reqId) {
        setSweepLoading(false);
      }
    }
  }

  async function handleExecuteSweep() {
    if (!sweepTarget || sweepInFlightRef.current) return;
    sweepInFlightRef.current = true;
    setSweepExecuting(true);
    setSweepStep(
      'Proving locally, broadcasting Clean Sweep over Tor, confirming 0 SOL & syncing balance…',
    );
    try {
      const rep = await zkApi.executeGhostCleanSweepAndRetire(sweepTarget.id, {
        submit_self_funded_via_relayer: false,
        retirement_reason: null,
      });
      setSweepReport(rep);
      setConfirmManualRetire(false);
      setSweepStep('Refreshing wallet overview…');
      await onRefreshOverview();
      onToast(
        `Clean Sweep complete — ${rep.post_sweep_sol_lamports} lamports left & "${sweepTarget.label}" retired`,
        'success',
      );
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      sweepInFlightRef.current = false;
      setSweepExecuting(false);
      setSweepStep(null);
    }
  }

  async function handleManualRetire() {
    if (!sweepTarget || sweepLoading || sweepInFlightRef.current) return;
    sweepInFlightRef.current = true;
    setSweepExecuting(true);
    setSweepStep(`Permanently retiring "${sweepTarget.label}" and zeroizing key…`);
    try {
      const label = sweepTarget.label;
      await zkApi.retireGhostCompartment(sweepTarget.id, 'Retired manually by user');
      closeCleanSweepModal();
      await onRefreshOverview();
      onToast(`Permanently retired "${label}" and zeroized key`, 'info');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      sweepInFlightRef.current = false;
      setSweepExecuting(false);
      setSweepStep(null);
    }
  }

  return (
    <div className="sv-ghosts-wrap">
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          paddingBottom: 14,
          borderBottom: '1px solid var(--sv-border-subtle)',
          gap: 12,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 10 }}>
          <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600 }}>Ghosts</h2>
          <span className="sv-muted" style={{ fontSize: 12 }}>
            {activeGhosts.length} active
          </span>
          {retiredGhosts.length > 0 && (
            <button
              type="button"
              className="sv-btn sv-btn-ghost sv-btn-xs"
              onClick={() => setShowRetired((v) => !v)}
            >
              {showRetired ? 'Hide' : 'Show'} {retiredGhosts.length} retired
            </button>
          )}
        </div>

        <button
          type="button"
          className="sv-btn sv-btn-gold sv-btn-sm"
          onClick={() => setNewOpen(true)}
        >
          + New Ghost
        </button>
      </div>

      {visibleGhosts.length === 0 ? (
        <div className="sv-card" style={{ textAlign: 'center', padding: 32 }}>
          <div style={{ fontSize: 13.5, fontWeight: 500 }}>No active Ghost Wallets</div>
          <div className="sv-muted" style={{ fontSize: 12, marginTop: 6, marginBottom: 16 }}>
            Create an isolated compartment with zero derivation link to your Private Wallet or Cold
            Vault.
          </div>
          <button
            type="button"
            className="sv-btn sv-btn-gold-soft sv-btn-sm"
            onClick={() => setNewOpen(true)}
          >
            + New Ghost
          </button>
        </div>
      ) : (
        <div className="sv-ghost-grid">
          {visibleGhosts.map((g) => {
            const isRetired = g.status.state === 'retired';
            const live = liveBalances[`ghost:${g.id}`];
            const solLamports = live ? live.sol_lamports : g.total_funded_lamports;
            const capSol = g.funding_cap_lamports / LAMPORTS_PER_SOL;
            const badge =
              g.risk_badge === 'retired_locked'
                ? { text: 'Retired', cls: 'sv-tag-red' }
                : g.risk_badge === 'exported_high_risk'
                  ? { text: 'Exported · High Risk', cls: 'sv-tag-gold' }
                  : g.bound_origin
                    ? { text: extractHostTag(g.bound_origin), cls: '' }
                    : { text: 'Isolated', cls: 'sv-tag-sage' };

            return (
              <div key={g.id} className="sv-ghost-card" style={{ opacity: isRetired ? 0.65 : 1 }}>
                {/* Subtle description-free card header — strictly NO progress bar */}
                <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 10 }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }} className="sv-min-w-0">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
                      <span style={{ fontSize: 13.5, fontWeight: 500 }} className="sv-truncate">
                        {g.label}
                      </span>
                      <span className={`sv-tag sv-mono ${badge.cls}`}>{badge.text}</span>
                    </div>

                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                      <button
                        type="button"
                        className="sv-copy-addr-btn sv-mono"
                        title="Click to copy full Solana address"
                        onClick={() => {
                          void copyPublicText(g.address).then((ok) =>
                            onToast(
                              ok
                                ? `Copied ${g.label} (${shortAddr(g.address)})`
                                : 'Clipboard copy failed',
                              ok ? 'success' : 'error',
                            ),
                          );
                        }}
                      >
                        <span>{shortAddr(g.address)}</span>
                        <IconCopy size={11} />
                      </button>

                      {!isRetired && (
                        <button
                          type="button"
                          className="sv-icon-btn"
                          style={{ padding: 3 }}
                          title="Refresh isolated on-chain balance over Tor"
                          onClick={() => void onRefreshGhostBalance(g.id)}
                        >
                          <IconRefresh size={11} />
                        </button>
                      )}
                    </div>
                  </div>

                  <div style={{ textAlign: 'right' }} className="sv-tabular sv-shrink-0">
                    <div style={{ fontSize: 14, fontWeight: 600 }}>
                      {formatSol(solLamports, 4)} SOL
                    </div>
                    <div className="sv-muted-2" style={{ fontSize: 11.5 }}>
                      /{capSol.toLocaleString('en-US', { maximumFractionDigits: 2 })} cap
                    </div>
                    {live && live.token_accounts.length > 0 && (
                      <div className="sv-muted" style={{ fontSize: 11 }}>
                        +{live.token_accounts.length} token(s)
                      </div>
                    )}
                  </div>
                </div>

                {!isRetired ? (
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1.25fr', gap: 7 }}>
                    <button
                      type="button"
                      className="sv-btn sv-btn-ghost sv-btn-sm"
                      onClick={() => onOpenFundGhost(g.id)}
                    >
                      Fund
                    </button>
                    <button
                      type="button"
                      className="sv-btn sv-btn-ghost sv-btn-sm"
                      onClick={() => {
                        setExportTarget(g);
                        setExportAck(false);
                      }}
                    >
                      Export Key
                    </button>
                    <button
                      type="button"
                      className="sv-btn sv-btn-gold-soft sv-btn-sm"
                      onClick={() => void openCleanSweep(g)}
                    >
                      Sweep &amp; Retire
                    </button>
                  </div>
                ) : (
                  <div className="sv-muted-2 sv-mono" style={{ fontSize: 11 }}>
                    {g.status.state === 'retired' ? g.status.reason : 'Retired permanently'}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* NEW GHOST MODAL (STRICTLY 2 PRESETS: Website / dApp, General) */}
      {newOpen && (
        <div
          className="sv-modal-backdrop"
          onClick={() => !creating && setNewOpen(false)}
          role="dialog"
          aria-modal="true"
        >
          <div className="sv-modal" onClick={(e) => e.stopPropagation()}>
            <div className="sv-modal-head">
              <h3 className="sv-modal-title">New Ghost Wallet</h3>
              <button
                type="button"
                className="sv-close-btn"
                aria-label="Close"
                disabled={creating}
                onClick={() => !creating && setNewOpen(false)}
              >
                <IconClose size={13} />
              </button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <label className="sv-field-label" style={{ marginBottom: 0 }}>
                Label
              </label>
              <input
                className="sv-input"
                value={ngLabel}
                onChange={(e) => setNgLabel(e.target.value)}
                placeholder="e.g. Jupiter, Raydium, NFT Mint, Payout…"
              />
              {FEATURES.browserBridgeUi && (
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    type="button"
                    className={`sv-btn sv-btn-xs ${ngLockOrigin ? 'sv-btn-gold-soft' : 'sv-btn-ghost'}`}
                    onClick={() => applyPreset('dapp')}
                  >
                    Website / dApp
                  </button>
                  <button
                    type="button"
                    className={`sv-btn sv-btn-xs ${!ngLockOrigin ? 'sv-btn-gold-soft' : 'sv-btn-ghost'}`}
                    onClick={() => applyPreset('general')}
                  >
                    General
                  </button>
                </div>
              )}
            </div>

            {FEATURES.browserBridgeUi && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <label style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12, cursor: 'pointer' }}>
                  <span className="sv-muted">Lock to a specific website (Chrome Bridge)</span>
                  <input
                    type="checkbox"
                    checked={ngLockOrigin}
                    onChange={(e) => setNgLockOrigin(e.target.checked)}
                    style={{ accentColor: 'var(--sv-gold)' }}
                  />
                </label>
                {ngLockOrigin && (
                  <input
                    className="sv-input sv-mono"
                    value={ngOrigin}
                    onChange={(e) => setNgOrigin(e.target.value)}
                    placeholder="https://jup.ag"
                  />
                )}
              </div>
            )}

            <div>
              <label className="sv-field-label">Funding Cap (SOL)</label>
              <input
                className="sv-input sv-mono"
                type="text"
                inputMode="decimal"
                value={ngCapSol}
                onChange={(e) => setNgCapSol(e.target.value)}
                placeholder="10"
              />
            </div>

            <button
              type="button"
              className="sv-btn sv-btn-gold sv-btn-full"
              disabled={creating}
              onClick={() => void handleCreateGhost()}
            >
              {creating ? 'Generating Independent Keypair…' : 'Create Ghost'}
            </button>
          </div>
        </div>
      )}

      {/* EXPORT KEY WARNING MODAL (ZERO KEY EXPOSURE TO JS!) */}
      {exportTarget && (
        <div
          className="sv-modal-backdrop"
          onClick={() => !exporting && setExportTarget(null)}
          role="dialog"
          aria-modal="true"
        >
          <div className="sv-modal" onClick={(e) => e.stopPropagation()}>
            <div className="sv-modal-head">
              <h3 className="sv-modal-title">Export Disposable Key — {exportTarget.label}</h3>
              <button
                type="button"
                className="sv-close-btn"
                aria-label="Close"
                disabled={exporting}
                onClick={() => !exporting && setExportTarget(null)}
              >
                <IconClose size={13} />
              </button>
            </div>

            <div className="sv-notice sv-notice-red">
              {overview.opsec.terminal_same_account_warning}
            </div>

            <div className="sv-muted" style={{ fontSize: 12 }}>
              The raw disposable keypair is written straight from Rust into the Windows clipboard
              with <span className="sv-mono sv-text">Win+V</span> History and Microsoft Cloud
              Clipboard blocked, and auto-wipes after <strong className="sv-text">30 seconds</strong>.
              Your Master Vault key is never touched.
            </div>

            <label
              style={{
                display: 'flex',
                alignItems: 'flex-start',
                gap: 8,
                fontSize: 12,
                cursor: 'pointer',
                color: 'var(--sv-muted)',
              }}
            >
              <input
                type="checkbox"
                checked={exportAck}
                onChange={(e) => setExportAck(e.target.checked)}
                style={{ accentColor: 'var(--sv-gold)', marginTop: 2 }}
              />
              <span>
                I acknowledge I must not import multiple Ghost Wallets into the same logged-in
                trading terminal account (cap:{' '}
                <strong className="sv-mono sv-text">
                  {formatSol(exportTarget.funding_cap_lamports, 2)} SOL
                </strong>
                ).
              </span>
            </label>

            <div style={{ display: 'flex', gap: 10 }}>
              <button
                type="button"
                className="sv-btn"
                style={{ flex: 1 }}
                disabled={exporting}
                onClick={() => !exporting && setExportTarget(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="sv-btn sv-btn-gold"
                style={{ flex: 1 }}
                disabled={!exportAck || exporting}
                onClick={() => void handleExportConfirmed()}
              >
                {exporting ? 'Copying in Rust…' : 'Copy Key (30s Wipe)'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* CLEAN SWEEP & RETIRE MODAL */}
      {sweepTarget && (
        <div
          className="sv-modal-backdrop"
          onClick={() => !sweepExecuting && closeCleanSweepModal()}
          role="dialog"
          aria-modal="true"
        >
          <div className="sv-modal sv-modal-wide" onClick={(e) => e.stopPropagation()}>
            <div className="sv-modal-head">
              <h3 className="sv-modal-title">Sweep &amp; Retire — {sweepTarget.label}</h3>
              <button
                type="button"
                className="sv-close-btn"
                aria-label="Close"
                disabled={sweepExecuting}
                onClick={closeCleanSweepModal}
              >
                <IconClose size={13} />
              </button>
            </div>

            {sweepLoading ? (
              <div className="sv-notice">
                Inspecting on-chain SOL, SPL &amp; Token-2022 accounts via isolated Tor circuit…
              </div>
            ) : sweepPreviewErr ? (
              <div className="sv-notice sv-notice-amber">
                Could not fetch live on-chain sweep preview: {sweepPreviewErr}
              </div>
            ) : sweepPreview ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="sv-card-2 sv-tabular" style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
                  <div className="sv-cost-line">
                    <span className="sv-muted">On-Chain SOL Balance</span>
                    <span className="sv-mono sv-text" style={{ fontWeight: 600 }}>
                      {formatSol(sweepPreview.sol_lamports, 6)} SOL
                    </span>
                  </div>
                  <div className="sv-cost-line">
                    <span className="sv-muted">Token Accounts (SPL / Token-2022)</span>
                    <span className="sv-mono sv-text">{sweepPreview.token_account_count}</span>
                  </div>
                  <div className="sv-cost-line">
                    <span className="sv-muted">Reclaimed Rent</span>
                    <span className="sv-mono sv-text">
                      {formatSol(
                        sweepPreview.plan.reclaimed_rent_to_self_lamports +
                          sweepPreview.plan.reclaimed_rent_to_sponsor_lamports,
                        6,
                      )}{' '}
                      SOL
                    </span>
                  </div>
                  <div className="sv-cost-line">
                    <span className="sv-muted">Post-Sweep SOL</span>
                    <span className="sv-mono sv-sage-text" style={{ fontWeight: 600 }}>
                      {formatSol(sweepPreview.plan.expected_post_sweep_sol_lamports, 6)} SOL
                    </span>
                  </div>
                </div>

                <div className="sv-notice sv-notice-sage" style={{ fontSize: 12 }}>
                  {describeSolDisposition(sweepPreview.plan)}
                </div>

                {sweepPreview.warnings.length > 0 && (
                  <div className="sv-notice sv-notice-amber" style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 11.5 }}>
                    <strong>
                      {sweepPreview.warnings.length} Trapped-Rent / Skipped Account Warning(s)
                    </strong>
                    {sweepPreview.warnings.map((w, idx) => (
                      <div key={idx}>
                        • Account #{w.account_index}: {describeSkipReason(w.reason)} (
                        <span className="sv-mono">
                          {formatSol(w.trapped_rent_lamports, 6)} SOL
                        </span>{' '}
                        trapped)
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : null}

            {sweepStep && (
              <div className="sv-notice" style={{ fontSize: 12 }}>
                {sweepStep}
              </div>
            )}

            {sweepReport && (
              <div className="sv-notice sv-notice-sage" style={{ fontSize: 12 }}>
                {FEATURES.browserBridgeUi
                  ? `Completed ${sweepReport.executed_tx_signatures.length} transaction(s), revoked Chrome Bridge sessions, and permanently retired this Ghost.`
                  : `Completed ${sweepReport.executed_tx_signatures.length} transaction(s) and permanently retired this Ghost.`}
              </div>
            )}

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', gap: 10 }}>
                <button
                  type="button"
                  className="sv-btn"
                  style={{ flex: 1 }}
                  disabled={sweepExecuting}
                  onClick={closeCleanSweepModal}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="sv-btn sv-btn-gold"
                  style={{ flex: 1 }}
                  disabled={sweepExecuting || sweepLoading || Boolean(sweepReport)}
                  onClick={() => void handleExecuteSweep()}
                >
                  {sweepExecuting ? 'Sweeping & Retiring…' : 'Sweep & Retire'}
                </button>
              </div>

              {!sweepReport && !confirmManualRetire && (
                <button
                  type="button"
                  className="sv-btn sv-btn-danger-soft sv-btn-sm sv-btn-full"
                  disabled={sweepExecuting || sweepLoading}
                  onClick={() => setConfirmManualRetire(true)}
                >
                  Retire Without On-Chain Sweep…
                </button>
              )}

              {!sweepReport && confirmManualRetire && (
                <div className="sv-notice sv-notice-red" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div>
                    <strong>Permanent key destruction:</strong> Retiring without sweeping permanently
                    zeroizes this Ghost&apos;s private key. Any remaining SOL or tokens on{' '}
                    <span className="sv-mono">{shortAddr(sweepTarget.address)}</span> will be
                    unrecoverable.
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button
                      type="button"
                      className="sv-btn sv-btn-ghost sv-btn-xs"
                      style={{ flex: 1 }}
                      disabled={sweepExecuting}
                      onClick={() => setConfirmManualRetire(false)}
                    >
                      Keep Active
                    </button>
                    <button
                      type="button"
                      className="sv-btn sv-btn-danger-soft sv-btn-xs"
                      style={{ flex: 1 }}
                      disabled={sweepExecuting || sweepLoading}
                      onClick={() => void handleManualRetire()}
                    >
                      Confirm Permanent Key Destruction
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
