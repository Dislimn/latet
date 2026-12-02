/**
 * Zero-Key Bridge Wire Protocol & pure binary encoding helpers.
 *
 * Security invariant:
 * - Holds ZERO private keys, mnemonics, seeds, or viewing keys.
 * - Matches `apps/native-host/src/protocol.rs` exactly.
 */

export const NATIVE_HOST_NAME = 'org.zkwallet.bridge';
export const WINDOW_CHANNEL_TAG = 'zk-wallet-os-bridge-v1';

export type BridgeRequestPayload =
  | { method: 'ping' }
  | { method: 'get_bound_account' }
  | { method: 'connect'; silent?: boolean }
  | { method: 'disconnect' }
  | { method: 'sign_message'; account_pubkey: string; message_b64: string }
  | {
      method: 'sign_transaction';
      account_pubkey: string;
      transaction_b64: string;
      chain?: string;
    }
  | {
      method: 'sign_all_transactions';
      account_pubkey: string;
      transactions_b64: string[];
      chain?: string;
    }
  | {
      method: 'sign_and_send_transaction';
      account_pubkey: string;
      transaction_b64: string;
      chain?: string;
    };

export interface NativeHostRequestEnvelope {
  id: string;
  /** Derived EXCLUSIVELY by MV3 background service worker from trusted Chrome `sender.origin`/`sender.url`. */
  origin: string;
  payload: BridgeRequestPayload;
}

export type BridgeResponseData =
  | {
      kind: 'pong';
      protocol_version: number;
      desktop_unlocked: boolean;
      network: 'mainnet' | 'devnet' | null;
    }
  | {
      kind: 'bound_account';
      ghost_id: string;
      label: string;
      pubkey_base58: string;
      bound_origin: string;
      chains: string[];
    }
  | {
      kind: 'connected';
      ghost_id: string;
      label: string;
      pubkey_base58: string;
      bound_origin: string;
      chains: string[];
    }
  | {
      kind: 'disconnected';
      bound_origin: string;
    }
  | {
      kind: 'signed_message';
      signed_message_b64: string;
      signature_b64: string;
      account_pubkey: string;
    }
  | {
      kind: 'signed_transaction';
      signed_transaction_b64: string;
      signature_b58: string;
      account_pubkey: string;
    }
  | {
      kind: 'signed_all_transactions';
      signed_transactions_b64: string[];
      signatures_b58: string[];
      account_pubkey: string;
    }
  | {
      kind: 'sent_transaction';
      signature_b58: string;
      signed_transaction_b64: string;
      account_pubkey: string;
    };

export type BridgeResponseEnvelope =
  | { id: string; status: 'ok'; data: BridgeResponseData }
  | { id: string; status: 'error'; code: string; message: string };

/** Page <-> Content Script message envelope (NEVER carries an authoritative origin). */
export interface PageBridgeRequestMessage {
  channel: typeof WINDOW_CHANNEL_TAG;
  direction: 'page_to_extension';
  id: string;
  payload: BridgeRequestPayload;
}

export interface PageBridgeResponseMessage {
  channel: typeof WINDOW_CHANNEL_TAG;
  direction: 'extension_to_page';
  id: string;
  response: BridgeResponseEnvelope;
}

/** Popup -> Background read-only query envelope. */
export interface PopupStatusRequest {
  kind: 'zk_popup_get_tab_status';
  tabUrl: string;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i += 1) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

/** Pure zero-dependency Base58 decoder strictly for 32-byte public keys and 64-byte signatures. */
export function decodeBase58(input: string): Uint8Array {
  if (input.length === 0) {
    throw new Error('empty base58 string');
  }
  let zeros = 0;
  while (zeros < input.length && input[zeros] === '1') {
    zeros += 1;
  }
  const bytes: number[] = [];
  for (let i = zeros; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 128 || BASE58_MAP[code] === -1) {
      throw new Error(`invalid base58 character at index ${i}`);
    }
    let carry = BASE58_MAP[code];
    for (let j = 0; j < bytes.length; j += 1) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[zeros + i] = bytes[bytes.length - 1 - i];
  }
  return out;
}
