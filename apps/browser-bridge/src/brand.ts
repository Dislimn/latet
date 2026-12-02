import type { WalletIcon } from '@wallet-standard/base';

/**
 * Centralized brand identity for the Zero-Key Chrome Companion Bridge.
 * Keep internal Chrome Native Messaging host ID (`org.zkwallet.bridge`) unchanged in `protocol.ts`.
 */
export const BRIDGE_BRAND = {
  name: 'LATET',
  walletDisplayName: 'LATET',
  tagline: 'He who lives unseen, lives well.',
  wordmarkTracking: '0.20em',
} as const;

/**
 * Recessed Horizon SVG emblem encoded as a self-contained Wallet Standard `WalletIcon` data URI
 * (zero external network fetches or remote icon URLs).
 */
export const LATET_WALLET_ICON: WalletIcon =
  'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA0MCA0MCIgZmlsbD0ibm9uZSI+PHJlY3Qgd2lkdGg9IjQwIiBoZWlnaHQ9IjQwIiByeD0iMTAiIGZpbGw9IiMwQjBCMEQiLz48cmVjdCB4PSI2IiB5PSIxOC4yIiB3aWR0aD0iMjgiIGhlaWdodD0iMi44IiByeD0iMS40IiBmaWxsPSIjRjRGMUVBIi8+PHBhdGggZD0iTTExLjUgMjQuNUMxMy40IDI4LjQgMTYuNSAzMC41IDIwIDMwLjVDMjMuNSAzMC41IDI2LjYgMjguNCAyOC41IDI0LjUiIHN0cm9rZT0iI0M5QTk2RSIgc3Ryb2tlLXdpZHRoPSIzLjEiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIvPjxwYXRoIGQ9Ik0xNS4yIDE0LjVDMTYuNiAxMi42IDE4LjIgMTEuNyAyMCAxMS43QzIxLjggMTEuNyAyMy40IDEyLjYgMjQuOCAxNC41IiBzdHJva2U9IiNGNEYxRUEiIHN0cm9rZS1vcGFjaXR5PSIwLjM1IiBzdHJva2Utd2lkdGg9IjIuMiIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIi8+PC9zdmc+';
