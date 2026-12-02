/**
 * Centralized brand identity for the desktop Sovereign Vault interface.
 * Changing brand display constants here updates the lock screen, sidebar, modals, and wordmarks
 * while preserving internal storage/IPC identifiers (`org.zkwallet.desktop`, `org.zkwallet.bridge`).
 */
export const BRAND = {
  name: 'LATET',
  tagline: 'He who lives unseen, lives well.',
  wordmarkTracking: '0.20em',
  palette: {
    surface: '#F4F1EA',
    accent: '#C9A96E',
    accentBright: '#D6B97D',
    canvas: '#0B0B0D',
  },
} as const;
