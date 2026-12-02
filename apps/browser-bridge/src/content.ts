/**
 * ISOLATED-World MV3 Content Script Relay.
 *
 * Security invariants:
 * - Only accepts messages with `event.source === window` and exact `WINDOW_CHANNEL_TAG`.
 * - Never forwards page-supplied `origin` strings as authoritative; background service worker
 *   derives canonical origin strictly from Chrome's trusted `sender.origin`/`sender.url`.
 * - Holds ZERO keys and touches ZERO `chrome.storage`.
 */

import {
  WINDOW_CHANNEL_TAG,
  type BridgeResponseEnvelope,
  type PageBridgeRequestMessage,
  type PageBridgeResponseMessage,
} from './protocol';

function isValidPageRequest(data: unknown): data is PageBridgeRequestMessage {
  if (!data || typeof data !== 'object') return false;
  const obj = data as Record<string, unknown>;
  return (
    obj.channel === WINDOW_CHANNEL_TAG &&
    obj.direction === 'page_to_extension' &&
    typeof obj.id === 'string' &&
    obj.id.length > 0 &&
    obj.id.length <= 128 &&
    Boolean(obj.payload) &&
    typeof obj.payload === 'object'
  );
}

window.addEventListener('message', (event: MessageEvent) => {
  if (
    event.source !== window ||
    !window.location.origin ||
    window.location.origin === 'null' ||
    event.origin !== window.location.origin
  ) {
    return;
  }
  if (!isValidPageRequest(event.data)) {
    return;
  }

  const req = event.data;
  // Forward strictly `{ id, payload }` — never pass any page-controlled `origin` claim.
  chrome.runtime.sendMessage(
    {
      id: req.id,
      payload: req.payload,
    },
    (response?: BridgeResponseEnvelope) => {
      const safeResp: BridgeResponseEnvelope = response ?? {
        id: req.id,
        status: 'error',
        code: 'desktop_unavailable',
        message: chrome.runtime.lastError?.message ?? 'Bridge background unavailable',
      };
      const out: PageBridgeResponseMessage = {
        channel: WINDOW_CHANNEL_TAG,
        direction: 'extension_to_page',
        id: req.id,
        response: safeResp,
      };
      window.postMessage(out, window.location.origin);
    },
  );
});
