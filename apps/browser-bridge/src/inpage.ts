/**
 * MAIN-World MV3 Entrypoint — Registers `ZkGhostWallet` via `@wallet-standard/wallet`.
 *
 * Security invariants:
 * - Holds ZERO private keys, seeds, mnemonics, or viewing secrets.
 * - Never sends or relies on a page-claimed origin; Chrome's background service worker
 *   derives canonical origin strictly from trusted `sender.origin` / `sender.url`.
 * - Uses strict `window.location.origin` targetOrigin on `window.postMessage`.
 */

import { registerWallet } from '@wallet-standard/wallet';
import {
  WINDOW_CHANNEL_TAG,
  type BridgeRequestPayload,
  type BridgeResponseEnvelope,
  type PageBridgeRequestMessage,
  type PageBridgeResponseMessage,
} from './protocol';
import { ZkGhostWallet, type BridgeTransportClient } from './wallet';

// Strictly monotonic timeout hierarchy:
// 120s approval + 120s broadcast cap (25s jitter + 90s Tor) = 240s < 250s IPC_IO_TIMEOUT < 255s NATIVE_CALL_TIMEOUT_MS < 260s PAGE_RPC_TIMEOUT_MS.
const PAGE_RPC_TIMEOUT_MS = 260_000;

class WindowBridgeTransport implements BridgeTransportClient {
  readonly #pending = new Map<
    string,
    { resolve: (resp: BridgeResponseEnvelope) => void; timer: ReturnType<typeof setTimeout> }
  >();

  constructor() {
    window.addEventListener('message', (event: MessageEvent) => {
      if (event.source !== window) return;
      const data = event.data as Partial<PageBridgeResponseMessage> | null;
      if (
        !data ||
        typeof data !== 'object' ||
        data.channel !== WINDOW_CHANNEL_TAG ||
        data.direction !== 'extension_to_page' ||
        typeof data.id !== 'string' ||
        !data.response
      ) {
        return;
      }
      const entry = this.#pending.get(data.id);
      if (!entry) return;
      this.#pending.delete(data.id);
      clearTimeout(entry.timer);
      entry.resolve(data.response);
    });
  }

  request(payload: BridgeRequestPayload): Promise<BridgeResponseEnvelope> {
    const id =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `zk-${Date.now()}-${Math.random().toString(36).slice(2)}`;

    return new Promise<BridgeResponseEnvelope>((resolve) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        resolve({
          id,
          status: 'error',
          code: 'desktop_unavailable',
          message: 'Timed out waiting for ZK Desktop Wallet OS response',
        });
      }, PAGE_RPC_TIMEOUT_MS);

      this.#pending.set(id, { resolve, timer });

      const msg: PageBridgeRequestMessage = {
        channel: WINDOW_CHANNEL_TAG,
        direction: 'page_to_extension',
        id,
        payload,
      };
      window.postMessage(msg, window.location.origin);
    });
  }
}

const wallet = new ZkGhostWallet(new WindowBridgeTransport());
registerWallet(wallet);
