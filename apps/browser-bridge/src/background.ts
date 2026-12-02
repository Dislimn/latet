/**
 * MV3 Background Service Worker — Zero-Key Chrome Native Messaging Bridge.
 *
 * Security invariants:
 * - Holds ZERO private keys, mnemonics, seeds, or viewing secrets (manifest omits `storage`).
 * - Communicates EXCLUSIVELY via `chrome.runtime.connectNative("org.zkwallet.bridge")`
 *   (ZERO `fetch`, ZERO `WebSocket`, ZERO localhost TCP ports!).
 * - Derives canonical website origin EXCLUSIVELY from Chrome's trusted `sender.origin`/`sender.url`,
 *   completely ignoring any origin string sent by untrusted page/content scripts.
 */

import {
  canonicalizeTrustedWebOrigin,
  extractTrustedOriginFromSender,
  sanitizePagePayload,
} from './origin';
import {
  NATIVE_HOST_NAME,
  type BridgeResponseEnvelope,
  type NativeHostRequestEnvelope,
  type PopupStatusRequest,
} from './protocol';

interface PendingNativeCall {
  resolve: (resp: BridgeResponseEnvelope) => void;
  timer: ReturnType<typeof setTimeout>;
}

// Must exceed native IPC_IO_TIMEOUT (250s > 120s approval + 120s Tor broadcast timeout).
const NATIVE_CALL_TIMEOUT_MS = 255_000;

let nativePort: chrome.runtime.Port | null = null;
const pendingCalls = new Map<string, PendingNativeCall>();

function failAllPending(reason: string): void {
  for (const [id, entry] of pendingCalls.entries()) {
    clearTimeout(entry.timer);
    entry.resolve({
      id,
      status: 'error',
      code: 'desktop_unavailable',
      message: reason,
    });
  }
  pendingCalls.clear();
}

function ensureNativePort(): chrome.runtime.Port {
  if (nativePort) {
    return nativePort;
  }
  const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  port.onMessage.addListener((rawMsg: unknown) => {
    if (!rawMsg || typeof rawMsg !== 'object') return;
    const msg = rawMsg as BridgeResponseEnvelope;
    if (typeof msg.id !== 'string') return;
    const pending = pendingCalls.get(msg.id);
    if (!pending) return;
    pendingCalls.delete(msg.id);
    clearTimeout(pending.timer);
    pending.resolve(msg);
  });
  port.onDisconnect.addListener(() => {
    const errText =
      chrome.runtime.lastError?.message ??
      'Native Messaging host disconnected (is ZK Desktop Wallet OS running?)';
    nativePort = null;
    failAllPending(errText);
  });
  nativePort = port;
  return port;
}

function sendToNativeHost(req: NativeHostRequestEnvelope): Promise<BridgeResponseEnvelope> {
  return new Promise((resolve) => {
    let port: chrome.runtime.Port;
    try {
      port = ensureNativePort();
    } catch (err) {
      resolve({
        id: req.id,
        status: 'error',
        code: 'desktop_unavailable',
        message: err instanceof Error ? err.message : 'Unable to connect to ZK Desktop native host',
      });
      return;
    }

    const timer = setTimeout(() => {
      pendingCalls.delete(req.id);
      resolve({
        id: req.id,
        status: 'error',
        code: 'desktop_unavailable',
        message: 'Timed out waiting for ZK Desktop Wallet OS approval/response',
      });
    }, NATIVE_CALL_TIMEOUT_MS);

    pendingCalls.set(req.id, { resolve, timer });
    try {
      port.postMessage(req);
    } catch (err) {
      clearTimeout(timer);
      pendingCalls.delete(req.id);
      nativePort = null;
      resolve({
        id: req.id,
        status: 'error',
        code: 'desktop_unavailable',
        message: err instanceof Error ? err.message : 'Failed sending native message',
      });
    }
  });
}

function isPopupStatusRequest(msg: unknown): msg is PopupStatusRequest {
  return (
    Boolean(msg) &&
    typeof msg === 'object' &&
    (msg as Record<string, unknown>).kind === 'zk_popup_get_tab_status' &&
    typeof (msg as Record<string, unknown>).tabUrl === 'string'
  );
}

chrome.runtime.onMessage.addListener(
  (
    message: unknown,
    sender: chrome.runtime.MessageSender,
    sendResponse: (resp: BridgeResponseEnvelope) => void,
  ): boolean => {
    // 1. Read-only status query strictly from our own extension popup (`popup.html` exact URL).
    if (
      isPopupStatusRequest(message) &&
      sender.id === chrome.runtime.id &&
      sender.tab === undefined &&
      sender.url === chrome.runtime.getURL('popup.html')
    ) {
      const id = `popup-${crypto.randomUUID()}`;
      let origin: string;
      try {
        origin = canonicalizeTrustedWebOrigin(message.tabUrl);
      } catch (err) {
        sendResponse({
          id,
          status: 'error',
          code: 'invalid_origin',
          message: err instanceof Error ? err.message : 'Unsupported active tab origin',
        });
        return false;
      }
      void sendToNativeHost({
        id,
        origin,
        payload: { method: 'get_bound_account' },
      }).then(sendResponse);
      return true;
    }

    // 2. dApp content-script request: derive origin EXCLUSIVELY from Chrome's trusted `sender`!
    //    Any `origin` string placed inside `message` by the untrusted page is discarded.
    const rawId =
      message && typeof message === 'object' && typeof (message as Record<string, unknown>).id === 'string'
        ? ((message as Record<string, unknown>).id as string)
        : `req-${crypto.randomUUID()}`;

    let trustedOrigin: string;
    try {
      trustedOrigin = extractTrustedOriginFromSender(sender, chrome.runtime.id);
    } catch (err) {
      sendResponse({
        id: rawId,
        status: 'error',
        code: 'invalid_origin',
        message: err instanceof Error ? err.message : 'Rejected untrusted sender origin',
      });
      return false;
    }

    let payload;
    try {
      const rawPayload =
        message && typeof message === 'object'
          ? (message as Record<string, unknown>).payload
          : undefined;
      payload = sanitizePagePayload(rawPayload);
    } catch (err) {
      sendResponse({
        id: rawId,
        status: 'error',
        code: 'invalid_request',
        message: err instanceof Error ? err.message : 'Invalid bridge request payload',
      });
      return false;
    }

    // Generate a fresh host-side correlation ID so malicious pages cannot collide IDs across tabs.
    const nativeReqId = crypto.randomUUID();
    void sendToNativeHost({
      id: nativeReqId,
      origin: trustedOrigin,
      payload,
    }).then((resp) => {
      sendResponse({ ...resp, id: rawId });
    });
    return true;
  },
);
