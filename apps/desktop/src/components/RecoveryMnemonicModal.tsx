import { useState } from 'react';
import { BRAND } from '../brand';

export interface RecoveryMnemonicModalProps {
  mnemonic: string;
  onConfirmed: () => void;
}

/**
 * Mandatory one-time offline paper backup modal displayed immediately after `create_vault`.
 * Intentionally provides NO clipboard copy button so the Master Mnemonic never enters OS clipboard.
 */
export function RecoveryMnemonicModal({ mnemonic, onConfirmed }: RecoveryMnemonicModalProps) {
  const [acked, setAcked] = useState(false);
  const words = mnemonic.trim().split(/\s+/);

  return (
    <div className="sv-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="recovery-title">
      <div className="sv-modal sv-modal-wide">
        <div className="sv-modal-head">
          <h3 id="recovery-title" className="sv-modal-title">
            One-Time Recovery Phrase Backup
          </h3>
          <span className="sv-tag sv-tag-amber">Paper Backup Only</span>
        </div>

        <div className="sv-notice sv-notice-amber">
          Write these 24 words down offline in exact order. {BRAND.name} will never display or
          export your Master Recovery Phrase again. Ghost Wallets remain cryptographically
          independent.
        </div>

        <div className="sv-mnemonic-grid">
          {words.map((word, idx) => (
            <div key={`${idx}-${word}`} className="sv-mnemonic-word sv-mono">
              <span className="sv-muted-2" style={{ marginRight: 6 }}>
                {idx + 1}.
              </span>
              <span className="sv-text">{word}</span>
            </div>
          ))}
        </div>

        <label
          style={{
            display: 'flex',
            alignItems: 'flex-start',
            gap: 9,
            fontSize: 12,
            cursor: 'pointer',
            color: 'var(--sv-muted)',
          }}
        >
          <input
            type="checkbox"
            checked={acked}
            onChange={(e) => setAcked(e.target.checked)}
            style={{ accentColor: 'var(--sv-gold)', marginTop: 2 }}
          />
          <span>
            I have written down all {words.length} recovery words offline and understand they will
            be wiped from screen immediately.
          </span>
        </label>

        <button
          type="button"
          className="sv-btn sv-btn-gold sv-btn-full"
          disabled={!acked}
          onClick={onConfirmed}
        >
          I Backed This Up Offline — Continue to Vault
        </button>
      </div>
    </div>
  );
}
