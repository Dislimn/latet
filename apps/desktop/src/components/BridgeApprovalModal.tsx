import { useEffect, useState } from 'react';
import { formatSol, shortAddr } from '../format';
import type { BridgeApprovalRequest, TxInspectionSummary } from '../types';

export interface BridgeApprovalModalProps {
  pendingApprovals: BridgeApprovalRequest[];
  onResolve: (approvalId: string, approved: boolean) => Promise<void>;
}

function TxSummaryCard({
  summary,
  ghostPubkey,
  index,
}: {
  summary: TxInspectionSummary;
  ghostPubkey: string;
  index?: number;
}) {
  const externalFeePayer = summary.fee_payer !== ghostPubkey;

  return (
    <div
      className="sv-card-2 sv-mono"
      style={{
        fontSize: 11.5,
        display: 'flex',
        flexDirection: 'column',
        gap: 5,
        wordBreak: 'break-all',
      }}
    >
      {index !== undefined && (
        <div className="sv-gold-text" style={{ fontWeight: 600 }}>
          Transaction #{index + 1}
        </div>
      )}
      <div className="sv-cost-line">
        <span className="sv-muted">Wire Format</span>
        <span className="sv-text">
          {summary.version} · {summary.wire_len} B
        </span>
      </div>
      <div className="sv-cost-line">
        <span className="sv-muted">Instructions / ALTs</span>
        <span className="sv-text">
          {summary.instruction_count} ix · {summary.address_lookup_table_count} ALT
        </span>
      </div>
      <div className="sv-cost-line">
        <span className="sv-muted">Fee Payer</span>
        <span
          className={externalFeePayer ? 'sv-amber-text' : 'sv-text'}
          title={summary.fee_payer}
        >
          {shortAddr(summary.fee_payer, 8, 6)}
          {externalFeePayer ? ' (External)' : ' (Bound Ghost)'}
        </span>
      </div>
      <div className="sv-cost-line">
        <span className="sv-muted">Ghost Signer Slot</span>
        <span className="sv-text">
          #{summary.ghost_signer_index} ({summary.ghost_signer_index === 0 ? 'Primary' : 'Co-signer'})
        </span>
      </div>
      <div className="sv-cost-line">
        <span className="sv-muted">Recent Blockhash</span>
        <span className="sv-text" title={summary.recent_blockhash}>
          {shortAddr(summary.recent_blockhash, 8, 6)}
        </span>
      </div>
      <div className="sv-cost-line">
        <span className="sv-muted">Max Priority Fee</span>
        <span className="sv-text">
          {summary.estimated_max_priority_fee_lamports != null
            ? `${formatSol(summary.estimated_max_priority_fee_lamports, 6)} SOL (${summary.estimated_max_priority_fee_lamports.toLocaleString()} lamports)`
            : 'Base fee only'}
        </span>
      </div>
      {summary.compute_unit_limit != null && (
        <div className="sv-cost-line">
          <span className="sv-muted">Compute Limit</span>
          <span className="sv-text">{summary.compute_unit_limit.toLocaleString()} CU</span>
        </div>
      )}
      <div style={{ paddingTop: 4, borderTop: '1px solid var(--sv-border-subtle)' }}>
        <div className="sv-muted">Signers ({summary.required_signers.length})</div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '2px 8px' }}>
          {summary.required_signers.map((s, idx) => (
            <span key={`${s}-${idx}`} className="sv-text" title={s}>
              {shortAddr(s, 8, 6)}
            </span>
          ))}
        </div>
      </div>
      <div>
        <div className="sv-muted">Programs ({summary.static_program_ids.length})</div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '2px 8px' }}>
          {summary.static_program_ids.map((p, idx) => (
            <span key={`${p}-${idx}`} className="sv-text" title={p}>
              {shortAddr(p, 8, 6)}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}

/**
 * Mandatory explicit approval modal for Chrome Companion Bridge signing requests.
 * Enforces strict FIFO ordering and an ID-bound 500ms anti-clickjacking cooldown:
 * `approvalReady` is derived synchronously from `readyApprovalId === activeId` so there is
 * ZERO single-frame bypass window when the front prompt transitions between approval IDs (H1).
 */
export function BridgeApprovalModal({ pendingApprovals, onResolve }: BridgeApprovalModalProps) {
  const active = pendingApprovals[0] ?? null;
  const activeId = active?.approval_id ?? null;

  const [readyApprovalId, setReadyApprovalId] = useState<string | null>(null);
  const [resolvingId, setResolvingId] = useState<string | null>(null);

  const approvalReady = activeId !== null && readyApprovalId === activeId;
  const resolving = activeId !== null && resolvingId === activeId;

  useEffect(() => {
    if (!activeId) return;
    const targetId = activeId;
    const timer = window.setTimeout(() => {
      setReadyApprovalId(targetId);
    }, 500);
    return () => window.clearTimeout(timer);
  }, [activeId]);

  if (!active) return null;

  const op = active.operation;
  const opTitle =
    op.kind === 'connect'
      ? 'Connect Ghost Wallet'
      : op.kind === 'sign_message'
        ? 'Approve Message Signature'
        : op.kind === 'sign_all_transactions'
          ? `Approve Batch (${op.summaries.length} Transactions)`
          : op.kind === 'sign_and_send_transaction'
            ? 'Approve & Broadcast Transaction'
            : 'Approve Transaction Signature';

  async function decide(approved: boolean) {
    if (!active || resolving) return;
    if (approved && !approvalReady) return;
    const targetId = active.approval_id;
    setResolvingId(targetId);
    try {
      await onResolve(targetId, approved);
    } finally {
      setResolvingId((cur) => (cur === targetId ? null : cur));
    }
  }

  return (
    <div
      className="sv-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="bridge-approval-title"
    >
      <div className="sv-modal sv-modal-wide">
        <div className="sv-modal-head">
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 9 }}>
            <span className="sv-dot sv-dot-sage" />
            <h3 id="bridge-approval-title" className="sv-modal-title">
              {opTitle}
            </h3>
          </div>
          {pendingApprovals.length > 1 ? (
            <span className="sv-tag sv-tag-gold sv-mono">
              Queue 1 of {pendingApprovals.length}
            </span>
          ) : (
            <span className="sv-tag sv-tag-sage sv-mono">Zero-Key Bridge</span>
          )}
        </div>

        <div className="sv-card-2" style={{ display: 'flex', flexDirection: 'column', gap: 7, fontSize: 12 }}>
          <div className="sv-cost-line">
            <span className="sv-muted">Website (Chrome-Verified)</span>
            <span className="sv-mono sv-sage-text" style={{ fontWeight: 600 }}>
              {active.canonical_origin}
            </span>
          </div>
          <div className="sv-cost-line">
            <span className="sv-muted">Bound Ghost</span>
            <span className="sv-text" title={active.ghost_pubkey}>
              {active.ghost_label}{' '}
              <span className="sv-mono sv-muted">({shortAddr(active.ghost_pubkey)})</span>
            </span>
          </div>
          <div className="sv-cost-line">
            <span className="sv-muted">Main Vault Access</span>
            <span className="sv-sage-text" style={{ fontWeight: 500 }}>
              Blocked (Isolated)
            </span>
          </div>
        </div>

        {op.kind === 'sign_message' && (
          <div
            className="sv-card-2 sv-mono"
            style={{
              fontSize: 11.5,
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
              wordBreak: 'break-word',
            }}
          >
            <div className="sv-cost-line">
              <span className="sv-muted">Message Size</span>
              <span className="sv-text">{op.message_len} bytes</span>
            </div>
            <div>
              <div className="sv-muted">SHA-256</div>
              <div className="sv-text" style={{ wordBreak: 'break-all' }}>
                {op.message_sha256_hex}
              </div>
            </div>
            {op.utf8_preview != null ? (
              <div
                style={{
                  padding: '8px 10px',
                  borderRadius: 8,
                  background: 'var(--sv-bg)',
                  border: '1px solid var(--sv-border-subtle)',
                  maxHeight: 140,
                  overflowY: 'auto',
                  whiteSpace: 'pre-wrap',
                }}
              >
                {op.utf8_preview}
              </div>
            ) : (
              <div className="sv-notice sv-notice-amber" style={{ fontSize: 11.5 }}>
                Non-UTF-8 raw binary payload — verify the SHA-256 hash before signing.
              </div>
            )}
          </div>
        )}

        {(op.kind === 'sign_transaction' || op.kind === 'sign_and_send_transaction') && (
          <TxSummaryCard summary={op.summary} ghostPubkey={active.ghost_pubkey} />
        )}

        {op.kind === 'sign_all_transactions' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 240, overflowY: 'auto' }}>
            {op.summaries.map((summary, idx) => (
              <TxSummaryCard
                key={idx}
                summary={summary}
                ghostPubkey={active.ghost_pubkey}
                index={idx}
              />
            ))}
          </div>
        )}

        <div style={{ display: 'flex', gap: 10 }}>
          <button
            type="button"
            className="sv-btn sv-btn-danger-soft"
            style={{ flex: 1 }}
            disabled={resolving}
            onClick={() => void decide(false)}
          >
            Reject
          </button>
          <button
            type="button"
            className="sv-btn sv-btn-gold"
            style={{ flex: 1 }}
            disabled={!approvalReady || resolving}
            onClick={() => void decide(true)}
          >
            {resolving
              ? 'Processing…'
              : approvalReady
                ? 'Approve & Sign'
                : 'Reviewing (0.5s)…'}
          </button>
        </div>
      </div>
    </div>
  );
}
