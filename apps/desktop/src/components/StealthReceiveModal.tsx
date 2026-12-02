import { useEffect, useRef, useState } from 'react';
import { zkApi } from '../api';
import {
  copyPublicText,
  describeSkipReason,
  describeSolDisposition,
  formatSol,
  shortAddr,
} from '../format';
import type {
  CompartmentBalanceDto,
  ShieldedReceiveAddressDto,
  StealthAutoShieldReportDto,
  SweepPreviewDto,
  WalletOverviewDto,
} from '../types';
import { IconClose, IconCopy, IconRefresh } from './Icons';

export interface StealthReceiveModalProps {
  overview: WalletOverviewDto;
  liveBalances: Record<string, CompartmentBalanceDto>;
  onClose: () => void;
  onRefreshOverview: () => Promise<void>;
  onRefreshCompartment: (index: number) => Promise<void>;
  onToast: (message: string, kind?: 'info' | 'success' | 'error') => void;
}

export function StealthReceiveModal({
  overview,
  liveBalances,
  onClose,
  onRefreshOverview,
  onRefreshCompartment,
  onToast,
}: StealthReceiveModalProps) {
  const [tab, setTab] = useState<'stealth' | 'shielded'>('stealth');
  const [label, setLabel] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [stepStatus, setStepStatus] = useState<string | null>(null);
  const inFlightRef = useRef(false);
  const [shieldedAddr, setShieldedAddr] = useState<ShieldedReceiveAddressDto | null>(null);
  const [previewMap, setPreviewMap] = useState<Record<number, SweepPreviewDto>>({});
  const [report, setReport] = useState<StealthAutoShieldReportDto | null>(null);
  const [confirmRetireIdx, setConfirmRetireIdx] = useState<number | null>(null);

  const isBusy = busy !== null;

  function handleCopy(value: string, successLabel: string) {
    void copyPublicText(value).then((ok) =>
      onToast(ok ? successLabel : 'Clipboard copy failed', ok ? 'success' : 'error'),
    );
  }

  const activeAddresses = overview.stealth_receive_addresses.filter(
    (a) => a.status.state === 'active',
  );
  const latestActive = activeAddresses[activeAddresses.length - 1] ?? null;

  useEffect(() => {
    if (tab !== 'shielded' || shieldedAddr) return;
    zkApi
      .getShieldedReceiveAddress()
      .then(setShieldedAddr)
      .catch((e) => onToast(String(e), 'error'));
  }, [tab, shieldedAddr, onToast]);

  async function handleGenerate() {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setBusy('generate');
    setStepStatus('Generating independent single-use Ed25519 stealth address…');
    try {
      const rec = await zkApi.generateStealthReceiveAddress(label.trim() || 'One-Time Receive');
      setLabel('');
      await onRefreshOverview();
      onToast(`Generated single-use address #${rec.index}`, 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      inFlightRef.current = false;
      setBusy(null);
      setStepStatus(null);
    }
  }

  async function handlePreview(index: number) {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setBusy(`preview-${index}`);
    setStepStatus(`Inspecting Stealth #${index} balance & token accounts over Tor…`);
    try {
      const prev = await zkApi.previewStealthAutoShield(index);
      setPreviewMap((m) => ({ ...m, [index]: prev }));
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      inFlightRef.current = false;
      setBusy(null);
      setStepStatus(null);
    }
  }

  async function handleAutoShield(index: number) {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setBusy(`shield-${index}`);
    setStepStatus(
      `Proving locally, broadcasting Stealth #${index} over Tor, confirming & syncing balance…`,
    );
    try {
      const rep = await zkApi.executeStealthAutoShield(index, {
        submit_self_funded_via_relayer: false,
        retirement_reason: null,
      });
      setReport(rep);
      setStepStatus('Refreshing wallet overview…');
      await onRefreshOverview();
      onToast('Auto-shield complete — stealth address retired permanently', 'success');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      inFlightRef.current = false;
      setBusy(null);
      setStepStatus(null);
    }
  }

  async function handleRetire(index: number) {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setBusy(`retire-${index}`);
    setStepStatus(`Retiring Stealth #${index} and zeroizing private key…`);
    try {
      await zkApi.retireStealthReceiveAddress(index, 'Retired manually by user');
      setConfirmRetireIdx(null);
      await onRefreshOverview();
      onToast(`Retired Stealth address #${index}`, 'info');
    } catch (e) {
      onToast(String(e), 'error');
    } finally {
      inFlightRef.current = false;
      setBusy(null);
      setStepStatus(null);
    }
  }

  return (
    <div
      className="sv-modal-backdrop"
      onClick={() => !isBusy && onClose()}
      role="dialog"
      aria-modal="true"
    >
      <div className="sv-modal sv-modal-wide" onClick={(e) => e.stopPropagation()}>
        <div className="sv-modal-head">
          <h3 className="sv-modal-title">Receive Privately</h3>
          <button
            type="button"
            className="sv-close-btn"
            disabled={isBusy}
            onClick={() => !isBusy && onClose()}
            aria-label="Close"
          >
            <IconClose size={13} />
          </button>
        </div>

        <div className="sv-scope-bar" style={{ marginBottom: 0 }}>
          <div className="sv-scope-tabs">
            <button
              type="button"
              className={`sv-scope-tab ${tab === 'stealth' ? 'active' : ''}`}
              disabled={isBusy}
              onClick={() => setTab('stealth')}
            >
              One-Time Address
            </button>
            <button
              type="button"
              className={`sv-scope-tab ${tab === 'shielded' ? 'active' : ''}`}
              disabled={isBusy}
              onClick={() => setTab('shielded')}
            >
              Shielded Address (V3)
            </button>
          </div>
        </div>

        {stepStatus && (
          <div className="sv-notice" style={{ fontSize: 12 }}>
            {stepStatus}
          </div>
        )}

        {tab === 'stealth' ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {latestActive && (
              <div className="sv-card-2" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: 12, fontWeight: 600 }}>
                    #{latestActive.index} · {latestActive.label}
                  </span>
                  <span className="sv-tag sv-tag-sage">Fresh Single-Use</span>
                </div>
                <div
                  className="sv-mono"
                  style={{
                    padding: '10px 12px',
                    borderRadius: 9,
                    background: 'var(--sv-bg)',
                    border: '1px solid var(--sv-border-subtle)',
                    fontSize: 12,
                    wordBreak: 'break-all',
                    textAlign: 'center',
                  }}
                >
                  {latestActive.address}
                </div>
                <button
                  type="button"
                  className="sv-btn sv-btn-gold sv-btn-sm sv-btn-full"
                  onClick={() =>
                    handleCopy(
                      latestActive.address,
                      `Copied single-use address (${shortAddr(latestActive.address)})`,
                    )
                  }
                >
                  <IconCopy size={12} /> Copy Single-Use Address
                </button>
              </div>
            )}

            <div className="sv-notice" style={{ fontSize: 11.5 }}>
              <div>
                <span className="sv-sage-text">✓</span>{' '}
                <strong className="sv-text">Standard Solana address</strong> — safe for CEXs,
                Phantom, Solflare, or friends.
              </div>
              <div style={{ marginTop: 3 }}>
                <span className="sv-sage-text">✓</span>{' '}
                <strong className="sv-text">Auto-shields cleanly</strong> — SOL above{' '}
                <span className="sv-mono">~0.002 SOL (pays ~0.0014 SOL live rent)</span> or 0-SOL
                USDC/SPL via 1-tx atomic flash-sponsor.
              </div>
            </div>

            <div style={{ display: 'flex', gap: 8 }}>
              <input
                className="sv-input sv-input-sm"
                disabled={isBusy}
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Label (local encrypted vault only, e.g. CEX Payout)…"
              />
              <button
                type="button"
                className="sv-btn sv-btn-gold-soft sv-btn-sm"
                disabled={isBusy}
                onClick={() => void handleGenerate()}
              >
                {busy === 'generate' ? 'Creating…' : '+ New Address'}
              </button>
            </div>

            {report && (
              <div className="sv-notice sv-notice-sage" style={{ fontSize: 11.5 }}>
                Auto-shielded Stealth #{report.stealth_index}:{' '}
                <span className="sv-mono">
                  {formatSol(report.shielded_sol_deposit_lamports, 6)} SOL
                </span>{' '}
                + {report.shielded_spl_deposits.length} SPL deposit(s). Post-sweep SOL:{' '}
                <span className="sv-mono">{report.post_sweep_sol_lamports} lamports</span>.
              </div>
            )}

            {overview.stealth_receive_addresses.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 220, overflowY: 'auto' }}>
                {[...overview.stealth_receive_addresses].reverse().map((rec) => {
                  const isActive = rec.status.state === 'active';
                  const live = liveBalances[`stealth:${rec.index}`];
                  const prev = previewMap[rec.index];
                  return (
                    <div
                      key={rec.index}
                      className="sv-card-2"
                      style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 12 }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                        <div className="sv-min-w-0">
                          <div style={{ fontWeight: 600 }} className="sv-truncate">
                            #{rec.index} · {rec.label}
                          </div>
                          <div className="sv-mono sv-muted" style={{ fontSize: 11 }}>
                            {shortAddr(rec.address, 8, 6)}
                            {live && ` · ${formatSol(live.sol_lamports, 5)} SOL · ${live.token_accounts.length} token(s)`}
                          </div>
                        </div>
                        <span className={`sv-tag ${isActive ? 'sv-tag-sage' : ''}`}>
                          {isActive ? 'Active' : 'Retired'}
                        </span>
                      </div>

                      {prev && (
                        <div className="sv-notice" style={{ fontSize: 11.5 }}>
                          <div>{describeSolDisposition(prev.plan)}</div>
                          {prev.warnings.map((w, idx) => (
                            <div key={idx} className="sv-amber-text" style={{ marginTop: 4 }}>
                              Warning (account #{w.account_index}): {describeSkipReason(w.reason)}
                            </div>
                          ))}
                        </div>
                      )}

                      {isActive && (
                        <>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-xs"
                              onClick={() => handleCopy(rec.address, `Copied Stealth #${rec.index}`)}
                            >
                              <IconCopy size={11} /> Copy
                            </button>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-xs"
                              disabled={isBusy}
                              onClick={() => void onRefreshCompartment(rec.index)}
                            >
                              <IconRefresh size={11} /> Balance
                            </button>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-xs"
                              disabled={isBusy}
                              onClick={() => void handlePreview(rec.index)}
                            >
                              {busy === `preview-${rec.index}` ? 'Checking…' : 'Preview Shield'}
                            </button>
                            <button
                              type="button"
                              className="sv-btn sv-btn-gold-soft sv-btn-xs"
                              disabled={isBusy}
                              onClick={() => void handleAutoShield(rec.index)}
                            >
                              {busy === `shield-${rec.index}` ? 'Shielding…' : 'Auto-Shield'}
                            </button>
                            <button
                              type="button"
                              className="sv-btn sv-btn-ghost sv-btn-xs sv-red-text"
                              disabled={isBusy}
                              onClick={() =>
                                setConfirmRetireIdx((cur) => (cur === rec.index ? null : rec.index))
                              }
                            >
                              Retire…
                            </button>
                          </div>

                          {confirmRetireIdx === rec.index && (
                            <div
                              className="sv-notice sv-notice-red"
                              style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 11.5 }}
                            >
                              <div>
                                Permanently retire Stealth #{rec.index} and destroy its private key?
                                Any unswept funds on this address will become unrecoverable.
                              </div>
                              <div style={{ display: 'flex', gap: 6 }}>
                                <button
                                  type="button"
                                  className="sv-btn sv-btn-ghost sv-btn-xs"
                                  style={{ flex: 1 }}
                                  disabled={isBusy}
                                  onClick={() => setConfirmRetireIdx(null)}
                                >
                                  Cancel
                                </button>
                                <button
                                  type="button"
                                  className="sv-btn sv-btn-danger-soft sv-btn-xs"
                                  style={{ flex: 1 }}
                                  disabled={isBusy}
                                  onClick={() => void handleRetire(rec.index)}
                                >
                                  Confirm Permanent Retire
                                </button>
                              </div>
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div className="sv-notice" style={{ fontSize: 12 }}>
              Share both public keys below with another compatible LATET / Privacy Cash V3 ECIES
              sender for direct encrypted shielded-to-shielded transfers.
            </div>
            {shieldedAddr ? (
              <>
                <div className="sv-card-2" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className="sv-muted" style={{ fontSize: 11.5 }}>
                      Shielded UTXO Public Key (Hex)
                    </span>
                    <button
                      type="button"
                      className="sv-btn sv-btn-ghost sv-btn-xs"
                      onClick={() =>
                        handleCopy(shieldedAddr.utxo_pubkey_hex, 'Copied UTXO public key')
                      }
                    >
                      <IconCopy size={11} /> Copy
                    </button>
                  </div>
                  <div className="sv-mono" style={{ fontSize: 11.5, wordBreak: 'break-all' }}>
                    {shieldedAddr.utxo_pubkey_hex}
                  </div>
                </div>

                <div className="sv-card-2" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className="sv-muted" style={{ fontSize: 11.5 }}>
                      X25519 Viewing Public Key (Hex)
                    </span>
                    <button
                      type="button"
                      className="sv-btn sv-btn-ghost sv-btn-xs"
                      onClick={() =>
                        handleCopy(shieldedAddr.viewing_pubkey_hex, 'Copied Viewing public key')
                      }
                    >
                      <IconCopy size={11} /> Copy
                    </button>
                  </div>
                  <div className="sv-mono" style={{ fontSize: 11.5, wordBreak: 'break-all' }}>
                    {shieldedAddr.viewing_pubkey_hex}
                  </div>
                </div>
              </>
            ) : (
              <div className="sv-muted" style={{ fontSize: 12 }}>
                Deriving shielded public keys…
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
