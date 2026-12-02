import { useEffect, useRef, useState } from 'react';
import type { NetworkKind, VaultStatusDto } from '../types';
import { BrandMark } from './BrandMark';

export interface AuthViewProps {
  tauriReady: boolean;
  vaultStatus: VaultStatusDto | null;
  busy: boolean;
  errorMsg: string | null;
  onClearError: () => void;
  onUnlock: (password: string) => Promise<boolean>;
  onCreateVault: (password: string, network: NetworkKind) => Promise<boolean>;
  onImportVault: (password: string, mnemonic: string, network: NetworkKind) => Promise<boolean>;
}

export function AuthView({
  tauriReady,
  vaultStatus,
  busy,
  errorMsg,
  onClearError,
  onUnlock,
  onCreateVault,
  onImportVault,
}: AuthViewProps) {
  const [authMode, setAuthMode] = useState<'create' | 'import'>('create');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [network, setNetwork] = useState<NetworkKind>('devnet');
  const [importMnemonic, setImportMnemonic] = useState('');
  const [localErr, setLocalErr] = useState<string | null>(null);

  const unlockPwRef = useRef<HTMLInputElement | null>(null);
  const newPwRef = useRef<HTMLInputElement | null>(null);
  const confirmPwRef = useRef<HTMLInputElement | null>(null);
  const mnemonicRef = useRef<HTMLTextAreaElement | null>(null);

  // Clear DOM input values directly on unmount so no secret lingers in detached DOM nodes (M3).
  useEffect(() => {
    return () => {
      if (unlockPwRef.current) unlockPwRef.current.value = '';
      if (newPwRef.current) newPwRef.current.value = '';
      if (confirmPwRef.current) confirmPwRef.current.value = '';
      if (mnemonicRef.current) mnemonicRef.current.value = '';
    };
  }, []);

  if (!tauriReady) {
    return (
      <div className="sv-auth-shell">
        <div className="sv-auth-card">
          <div style={{ display: 'flex', justifyContent: 'center' }}>
            <BrandMark size={38} showWordmark showTagline wordmarkSize={16} />
          </div>
          <div className="sv-notice">
            Desktop IPC runtime not detected. Launch via the Tauri v2 desktop binary so Windows
            DPAPI, XChaCha20-Poly1305 vault storage, native anti-screen-capture, and Win32
            clipboard exclusions are active.
          </div>
        </div>
      </div>
    );
  }

  // Wait for initial `getVaultStatus()` before deciding Unlock vs Setup (prevents Setup flash — L4).
  if (vaultStatus === null) {
    return (
      <div className="sv-auth-shell">
        <div className="sv-auth-card" style={{ alignItems: 'center', textAlign: 'center' }}>
          <BrandMark size={38} showWordmark showTagline wordmarkSize={16} />
          <div className="sv-muted" style={{ fontSize: 12 }}>
            Initializing encrypted vault status…
          </div>
        </div>
      </div>
    );
  }

  const vaultExists = vaultStatus.vault_exists;
  const displayError = localErr ?? errorMsg;

  function clearSecrets() {
    setPassword('');
    setConfirmPassword('');
    setImportMnemonic('');
    if (unlockPwRef.current) unlockPwRef.current.value = '';
    if (newPwRef.current) newPwRef.current.value = '';
    if (confirmPwRef.current) confirmPwRef.current.value = '';
    if (mnemonicRef.current) mnemonicRef.current.value = '';
  }

  async function submitUnlock() {
    setLocalErr(null);
    onClearError();
    if (!password) return;
    const pw = password;
    clearSecrets();
    await onUnlock(pw);
  }

  async function submitCreateOrImport() {
    setLocalErr(null);
    onClearError();
    if (password.length < 12) {
      setLocalErr('Master password must be at least 12 characters.');
      return;
    }
    if (authMode === 'create' && password !== confirmPassword) {
      setLocalErr('Passwords do not match.');
      return;
    }
    if (authMode === 'import' && importMnemonic.trim().split(/\s+/).length < 12) {
      setLocalErr('Enter a valid BIP-39 recovery phrase.');
      return;
    }

    const pw = password;
    const phrase = importMnemonic;
    // Immediately clear passwords & mnemonic from React state + DOM before awaiting IPC (M3).
    clearSecrets();

    if (authMode === 'create') {
      await onCreateVault(pw, network);
    } else {
      await onImportVault(pw, phrase, network);
    }
  }

  return (
    <div className="sv-auth-shell">
      <div className="sv-auth-card">
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 10 }}>
          <BrandMark size={38} showWordmark showTagline wordmarkSize={16} />
          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'center', gap: 6, marginTop: 4 }}>
            <span className={`sv-tag ${vaultStatus.content_protected ? 'sv-tag-sage' : 'sv-tag-red'}`}>
              <span className={`sv-dot ${vaultStatus.content_protected ? 'sv-dot-sage' : 'sv-dot-red'}`} />
              Capture Lock {vaultStatus.content_protected ? 'On' : 'Off'}
            </span>
            <span className="sv-tag">{vaultStatus.os_protector_backend}</span>
            <span className="sv-tag">
              Win+V {vaultStatus.clipboard_privacy_supported ? 'Blocked' : 'N/A'}
            </span>
          </div>
        </div>

        {displayError && <div className="sv-notice sv-notice-red">{displayError}</div>}

        {vaultExists ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div>
              <label className="sv-field-label" htmlFor="auth-unlock-pw">
                Master Vault Password
              </label>
              <input
                ref={unlockPwRef}
                id="auth-unlock-pw"
                className="sv-input"
                type="password"
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !busy && password.length > 0) {
                    void submitUnlock();
                  }
                }}
                placeholder="Enter password to unlock…"
              />
            </div>
            <button
              type="button"
              className="sv-btn sv-btn-gold sv-btn-full"
              disabled={busy || password.length === 0}
              onClick={() => void submitUnlock()}
            >
              {busy ? 'Unlocking Encrypted Vault…' : 'Unlock Vault'}
            </button>
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="sv-scope-bar" style={{ marginBottom: 0 }}>
              <div className="sv-scope-tabs">
                <button
                  type="button"
                  className={`sv-scope-tab ${authMode === 'create' ? 'active' : ''}`}
                  onClick={() => {
                    setAuthMode('create');
                    clearSecrets();
                    setLocalErr(null);
                    onClearError();
                  }}
                >
                  Create Vault
                </button>
                <button
                  type="button"
                  className={`sv-scope-tab ${authMode === 'import' ? 'active' : ''}`}
                  onClick={() => {
                    setAuthMode('import');
                    clearSecrets();
                    setLocalErr(null);
                    onClearError();
                  }}
                >
                  Import Phrase
                </button>
              </div>
            </div>

            <div>
              <label className="sv-field-label" htmlFor="auth-cluster">
                Solana Cluster
              </label>
              <select
                id="auth-cluster"
                className="sv-select"
                value={network}
                onChange={(e) => setNetwork(e.target.value as NetworkKind)}
              >
                <option value="devnet">Solana Devnet (ATZj4jZ4…)</option>
                <option value="mainnet">Solana Mainnet-Beta (9fhQBbum…)</option>
              </select>
            </div>

            {authMode === 'import' && (
              <div>
                <label className="sv-field-label" htmlFor="auth-mnemonic">
                  24-Word BIP-39 Recovery Phrase
                </label>
                <textarea
                  ref={mnemonicRef}
                  id="auth-mnemonic"
                  className="sv-textarea sv-mono"
                  rows={3}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  value={importMnemonic}
                  onChange={(e) => setImportMnemonic(e.target.value)}
                  placeholder="Enter 24 space-separated words…"
                />
              </div>
            )}

            <div>
              <label className="sv-field-label" htmlFor="auth-new-pw">
                Master Password (min 12 chars · Argon2id + DPAPI)
              </label>
              <input
                ref={newPwRef}
                id="auth-new-pw"
                className="sv-input"
                type="password"
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="At least 12 characters…"
              />
            </div>

            {authMode === 'create' && (
              <div>
                <label className="sv-field-label" htmlFor="auth-confirm-pw">
                  Confirm Master Password
                </label>
                <input
                  ref={confirmPwRef}
                  id="auth-confirm-pw"
                  className="sv-input"
                  type="password"
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !busy && password.length >= 12) {
                      void submitCreateOrImport();
                    }
                  }}
                  placeholder="Repeat master password…"
                />
              </div>
            )}

            <button
              type="button"
              className="sv-btn sv-btn-gold sv-btn-full"
              disabled={busy || password.length < 12}
              onClick={() => void submitCreateOrImport()}
            >
              {busy
                ? 'Encrypting Sovereign Vault…'
                : authMode === 'create'
                  ? 'Initialize Self-Custodial Vault'
                  : 'Import & Encrypt Vault'}
            </button>
          </div>
        )}

        <div
          style={{
            paddingTop: 10,
            borderTop: '1px solid var(--sv-border-subtle)',
            display: 'flex',
            justifyContent: 'space-between',
            fontSize: 11,
          }}
          className="sv-muted-2 sv-mono"
        >
          <span>100% Solana L1</span>
          <span>DPAPI · XChaCha20 · 0 OpenSSL</span>
        </div>
      </div>
    </div>
  );
}
