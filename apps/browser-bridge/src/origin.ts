/**
 * Anti-Spoofing Canonical Origin Validator for the MV3 Background Service Worker.
 *
 * CRITICAL SECURITY INVARIANT:
 * - The background service worker MUST derive canonical website origins EXCLUSIVELY from
 *   Chrome's trusted `chrome.runtime.MessageSender` (`sender.origin` / `sender.url`).
 * - NEVER trust any `origin` field coming from untrusted page/content-script payloads!
 * - Rejects `file://`, `chrome-extension://`, `chrome://`, `about:`, `data:`, `blob:`,
 *   `javascript:`, opaque `"null"` origins, non-localhost `http://`, sender/extension ID
 *   mismatches, and mismatches between `sender.origin` and `sender.url`.
 */

import type { BridgeRequestPayload } from './protocol';

export interface TrustedSenderLike {
  id?: string;
  frameId?: number;
  origin?: string;
  url?: string;
  tab?: {
    url?: string;
  };
}

/**
 * Validates and canonicalizes a website URL or origin string strictly into `scheme://host[:port]`.
 *
 * Throws on any forbidden scheme, opaque origin, credentials, or non-localhost plain HTTP.
 */
export function canonicalizeTrustedWebOrigin(rawUrlOrOrigin: string): string {
  const trimmed = rawUrlOrOrigin.trim();
  if (!trimmed || trimmed.toLowerCase() === 'null') {
    throw new Error('Rejected empty or opaque origin');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Rejected malformed origin URL');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Rejected origin containing URL credentials');
  }

  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== 'https:' && protocol !== 'http:') {
    throw new Error(`Rejected forbidden origin scheme: ${protocol}`);
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    throw new Error('Rejected origin missing hostname');
  }

  if (protocol === 'http:' && hostname !== 'localhost' && hostname !== '127.0.0.1') {
    throw new Error('Rejected insecure non-localhost http:// origin');
  }

  // `parsed.origin` is normalized by the WHATWG URL parser (`scheme://host[:non-default-port]`)
  // and strips path, query, and fragment automatically.
  const origin = parsed.origin.toLowerCase();
  if (!origin || origin === 'null') {
    throw new Error('Rejected opaque URL origin');
  }
  return origin;
}

/**
 * Extracts and cross-verifies the canonical website origin exclusively from Chrome's trusted
 * `MessageSender` metadata, rejecting extension mismatches, non-top-level frames (`frameId !== 0`),
 * `file://`, `chrome-extension://`, missing `sender.origin`, and discrepancies between
 * `sender.origin`, `sender.url`, and `sender.tab.url`.
 */
export function extractTrustedOriginFromSender(
  sender: TrustedSenderLike,
  expectedExtensionId: string,
): string {
  if (!expectedExtensionId || sender.id !== expectedExtensionId) {
    throw new Error('Rejected message from untrusted extension sender.id');
  }

  // Strictly require top-level frame (`frameId === 0`), blocking embedded third-party iframes.
  if (sender.frameId !== 0) {
    throw new Error('Rejected message from non-top-level frame (frameId !== 0)');
  }

  const rawOrigin = typeof sender.origin === 'string' ? sender.origin.trim() : '';
  const rawUrl = typeof sender.url === 'string' ? sender.url.trim() : '';
  const rawTabUrl = typeof sender.tab?.url === 'string' ? sender.tab.url.trim() : '';

  if (!rawOrigin) {
    throw new Error('Rejected message missing Chrome trusted sender.origin');
  }

  const fromOrigin = canonicalizeTrustedWebOrigin(rawOrigin);

  if (rawUrl) {
    const fromUrl = canonicalizeTrustedWebOrigin(rawUrl);
    if (fromOrigin !== fromUrl) {
      throw new Error('Rejected mismatched sender.origin and sender.url');
    }
  }

  if (rawTabUrl) {
    const fromTabUrl = canonicalizeTrustedWebOrigin(rawTabUrl);
    if (fromOrigin !== fromTabUrl) {
      throw new Error('Rejected mismatched sender.origin and sender.tab.url');
    }
  }

  return fromOrigin;
}

/**
 * Methods callable by untrusted webpage scripts (`inpage.ts` -> `content.ts` -> `background.ts`).
 *
 * Security invariant (H1):
 * - `get_bound_account` and `ping` are intentionally EXCLUDED from webpage access so arbitrary
 *   unconnected websites can NEVER probe bound Ghost pubkeys/labels or fingerprint wallet unlock
 *   state/network without explicit user Connect consent.
 */
const ALLOWED_PAGE_METHODS = new Set<string>([
  'connect',
  'disconnect',
  'sign_message',
  'sign_transaction',
  'sign_all_transactions',
  'sign_and_send_transaction',
]);

const MAX_PUBKEY_STR_LEN = 64;
const MAX_CHAIN_STR_LEN = 64;
/** 64 KiB binary message base64-encoded is ~87,384 chars; cap tightly at 90,000 chars. */
const MAX_MESSAGE_B64_LEN = 90_000;
/** 4,096 B SIMD-0385 v1 tx base64-encoded is ~5,464 chars; cap tightly at 6,000 chars. */
const MAX_TX_B64_LEN = 6_000;
/** Matches `MAX_SIGN_ALL_TX_BATCH = 16` in `apps/native-host/src/protocol.rs`. */
const MAX_SIGN_ALL_TX_BATCH = 16;

function validateBoundedString(
  val: unknown,
  field: string,
  minLen: number,
  maxLen: number,
): string {
  if (typeof val !== 'string' || val.length < minLen || val.length > maxLen) {
    throw new Error(`Invalid ${field} length`);
  }
  return val;
}

function validateOptionalChain(val: unknown): string | undefined {
  if (val === undefined) return undefined;
  return validateBoundedString(val, 'chain', 1, MAX_CHAIN_STR_LEN);
}

/**
 * Strips any untrusted fields (including any spoofed `origin` property injected by a malicious
 * page script!) and enforces strict payload byte/count caps BEFORE forwarding to `zk-native-host`
 * (preventing cross-tab DoS via oversized frames).
 */
export function sanitizePagePayload(raw: unknown): BridgeRequestPayload {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Malformed request payload');
  }
  const obj = raw as Record<string, unknown>;
  const method = obj.method;
  if (typeof method !== 'string' || !ALLOWED_PAGE_METHODS.has(method)) {
    throw new Error('Unsupported or privileged bridge method');
  }

  switch (method) {
    case 'connect':
      return { method: 'connect', silent: obj.silent === true };
    case 'disconnect':
      return { method: 'disconnect' };
    case 'sign_message':
      return {
        method: 'sign_message',
        account_pubkey: validateBoundedString(obj.account_pubkey, 'account_pubkey', 32, MAX_PUBKEY_STR_LEN),
        message_b64: validateBoundedString(obj.message_b64, 'message_b64', 0, MAX_MESSAGE_B64_LEN),
      };
    case 'sign_transaction':
      return {
        method: 'sign_transaction',
        account_pubkey: validateBoundedString(obj.account_pubkey, 'account_pubkey', 32, MAX_PUBKEY_STR_LEN),
        transaction_b64: validateBoundedString(obj.transaction_b64, 'transaction_b64', 1, MAX_TX_B64_LEN),
        chain: validateOptionalChain(obj.chain),
      };
    case 'sign_all_transactions': {
      const account_pubkey = validateBoundedString(
        obj.account_pubkey,
        'account_pubkey',
        32,
        MAX_PUBKEY_STR_LEN,
      );
      if (
        !Array.isArray(obj.transactions_b64) ||
        obj.transactions_b64.length === 0 ||
        obj.transactions_b64.length > MAX_SIGN_ALL_TX_BATCH
      ) {
        throw new Error('Invalid sign_all_transactions batch size');
      }
      const transactions_b64 = obj.transactions_b64.map((tx) =>
        validateBoundedString(tx, 'transactions_b64[]', 1, MAX_TX_B64_LEN),
      );
      return {
        method: 'sign_all_transactions',
        account_pubkey,
        transactions_b64,
        chain: validateOptionalChain(obj.chain),
      };
    }
    case 'sign_and_send_transaction':
      return {
        method: 'sign_and_send_transaction',
        account_pubkey: validateBoundedString(obj.account_pubkey, 'account_pubkey', 32, MAX_PUBKEY_STR_LEN),
        transaction_b64: validateBoundedString(obj.transaction_b64, 'transaction_b64', 1, MAX_TX_B64_LEN),
        chain: validateOptionalChain(obj.chain),
      };
    default:
      throw new Error('Unsupported or privileged bridge method');
  }
}
