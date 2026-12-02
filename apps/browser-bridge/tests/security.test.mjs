import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import {
  canonicalizeTrustedWebOrigin,
  extractTrustedOriginFromSender,
  sanitizePagePayload,
} from '../dist/lib/origin.js';
import { ZkGhostWallet } from '../dist/lib/wallet.js';
import { bytesToBase64 } from '../dist/lib/protocol.js';

const EXT_ID = 'abcdefghijklmnopabcdefghijklmnop';
// Valid 32-byte base58 Solana public key (32 bytes of 0x07 -> valid base58)
const SAMPLE_PUBKEY_B58 = 'B111111111111111111111111111111111111111111';
const SAMPLE_PUBKEY_32 = '9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD';
const SAMPLE_SIG_64_B58 =
  '5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW';

test('Origin anti-spoofing derives canonical origin strictly from trusted Chrome sender', () => {
  // Valid HTTPS origin canonicalized cleanly (path/query/fragment stripped, lowercased)
  assert.equal(
    extractTrustedOriginFromSender(
      {
        id: EXT_ID,
        frameId: 0,
        origin: 'https://JUP.AG',
        url: 'https://jup.ag/swap?in=SOL#top',
        tab: { url: 'https://jup.ag/swap' },
      },
      EXT_ID,
    ),
    'https://jup.ag',
  );

  // Valid localhost dev dApp
  assert.equal(
    extractTrustedOriginFromSender(
      {
        id: EXT_ID,
        frameId: 0,
        origin: 'http://localhost:3000',
        url: 'http://localhost:3000/app',
        tab: { url: 'http://localhost:3000/app' },
      },
      EXT_ID,
    ),
    'http://localhost:3000',
  );

  // Page-supplied spoofed `origin` field MUST be stripped completely by sanitizePagePayload!
  const sanitized = sanitizePagePayload({
    method: 'connect',
    silent: false,
    origin: 'https://jup.ag', // attacker page trying to spoof Jupiter!
    extraEvilField: true,
  });
  assert.deepEqual(sanitized, { method: 'connect', silent: false });
  assert.equal('origin' in sanitized, false);

  // H1: Unconnected webpages MUST NEVER be permitted to call `get_bound_account` or `ping`!
  assert.throws(() => sanitizePagePayload({ method: 'get_bound_account' }));
  assert.throws(() => sanitizePagePayload({ method: 'ping' }));

  // M1: Oversized / DoS payloads MUST be rejected BEFORE hitting zk-native-host!
  assert.throws(() =>
    sanitizePagePayload({
      method: 'sign_message',
      account_pubkey: SAMPLE_PUBKEY_32,
      message_b64: 'A'.repeat(90_001),
    }),
  );
  assert.throws(() =>
    sanitizePagePayload({
      method: 'sign_transaction',
      account_pubkey: SAMPLE_PUBKEY_32,
      transaction_b64: 'A'.repeat(6_001),
    }),
  );
  assert.throws(() =>
    sanitizePagePayload({
      method: 'sign_all_transactions',
      account_pubkey: SAMPLE_PUBKEY_32,
      transactions_b64: [],
    }),
  );
  assert.throws(() =>
    sanitizePagePayload({
      method: 'sign_all_transactions',
      account_pubkey: SAMPLE_PUBKEY_32,
      transactions_b64: Array.from({ length: 17 }, () => 'AQID'),
    }),
  );

  // M4: Reject non-top-level iframe (`frameId !== 0`), missing `frameId`, missing `sender.origin`,
  // and `sender.origin` vs `sender.tab.url` mismatch!
  assert.throws(() =>
    extractTrustedOriginFromSender(
      { id: EXT_ID, frameId: 1, origin: 'https://jup.ag', url: 'https://jup.ag/embed' },
      EXT_ID,
    ),
  );
  assert.throws(() =>
    extractTrustedOriginFromSender(
      { id: EXT_ID, origin: 'https://jup.ag', url: 'https://jup.ag' },
      EXT_ID,
    ),
  );
  assert.throws(() =>
    extractTrustedOriginFromSender(
      { id: EXT_ID, frameId: 0, url: 'https://jup.ag' },
      EXT_ID,
    ),
  );
  assert.throws(() =>
    extractTrustedOriginFromSender(
      {
        id: EXT_ID,
        frameId: 0,
        origin: 'https://jup.ag',
        url: 'https://jup.ag/swap',
        tab: { url: 'https://evil.com/phish' },
      },
      EXT_ID,
    ),
  );

  // Reject wrong sender extension ID
  assert.throws(() =>
    extractTrustedOriginFromSender(
      { id: 'pppppppppppppppppppppppppppppppp', frameId: 0, origin: 'https://jup.ag' },
      EXT_ID,
    ),
  );

  // Reject sender.origin vs sender.url mismatch
  assert.throws(() =>
    extractTrustedOriginFromSender(
      { id: EXT_ID, frameId: 0, origin: 'https://jup.ag', url: 'https://evil.com/phish' },
      EXT_ID,
    ),
  );

  // Reject forbidden schemes & malformed origins
  const forbidden = [
    'file:///C:/Users/victim/evil.html',
    `chrome-extension://${EXT_ID}/page.html`,
    'chrome://settings',
    'about:blank',
    'javascript:alert(1)',
    'data:text/html,<h1>hi</h1>',
    'blob:https://jup.ag/1234',
    'http://evil.com',
    'http://jup.ag',
    'https://user:pass@jup.ag',
    'null',
    '',
  ];
  for (const bad of forbidden) {
    assert.throws(
      () => canonicalizeTrustedWebOrigin(bad),
      `expected forbidden origin '${bad}' to be rejected`,
    );
  }
});

test('Wallet Standard provider supports connect, disconnect, signMessage, signTransaction, signAllTransactions, signAndSendTransaction and propagates user rejection', async () => {
  const seenPayloads = [];
  let rejectNext = false;

  const mockTransport = {
    async request(payload) {
      seenPayloads.push(payload);
      if (rejectNext) {
        rejectNext = false;
        return { id: '1', status: 'error', code: 'user_rejected', message: 'User rejected' };
      }
      switch (payload.method) {
        case 'connect':
          return {
            id: '1',
            status: 'ok',
            data: {
              kind: 'connected',
              ghost_id: 'ghost-1',
              label: 'Jupiter Ghost',
              pubkey_base58: SAMPLE_PUBKEY_32,
              bound_origin: 'https://jup.ag',
              chains: ['solana:mainnet'],
            },
          };
        case 'disconnect':
          return {
            id: '2',
            status: 'ok',
            data: { kind: 'disconnected', bound_origin: 'https://jup.ag' },
          };
        case 'sign_message':
          return {
            id: '3',
            status: 'ok',
            data: {
              kind: 'signed_message',
              signed_message_b64: payload.message_b64,
              signature_b64: bytesToBase64(new Uint8Array(64).fill(9)),
              account_pubkey: SAMPLE_PUBKEY_32,
            },
          };
        case 'sign_transaction':
          return {
            id: '4',
            status: 'ok',
            data: {
              kind: 'signed_transaction',
              signed_transaction_b64: payload.transaction_b64,
              signature_b58: SAMPLE_SIG_64_B58,
              account_pubkey: SAMPLE_PUBKEY_32,
            },
          };
        case 'sign_all_transactions':
          return {
            id: '5',
            status: 'ok',
            data: {
              kind: 'signed_all_transactions',
              signed_transactions_b64: payload.transactions_b64,
              signatures_b58: payload.transactions_b64.map(() => SAMPLE_SIG_64_B58),
              account_pubkey: SAMPLE_PUBKEY_32,
            },
          };
        case 'sign_and_send_transaction':
          return {
            id: '6',
            status: 'ok',
            data: {
              kind: 'sent_transaction',
              signature_b58: SAMPLE_SIG_64_B58,
              signed_transaction_b64: payload.transaction_b64,
              account_pubkey: SAMPLE_PUBKEY_32,
            },
          };
        default:
          throw new Error(`unexpected method ${payload.method}`);
      }
    },
  };

  const wallet = new ZkGhostWallet(mockTransport);
  let changeEvents = 0;
  const off = wallet.features['standard:events'].on('change', () => {
    changeEvents += 1;
  });

  // 1. Connect
  const { accounts } = await wallet.features['standard:connect'].connect();
  assert.equal(accounts.length, 1);
  assert.equal(accounts[0].address, SAMPLE_PUBKEY_32);
  assert.equal(accounts[0].publicKey.length, 32);
  assert.equal(changeEvents, 1);
  assert.deepEqual(wallet.features['solana:signTransaction'].supportedTransactionVersions, [
    'legacy',
    0,
    1,
  ]);

  // 2. SignMessage
  const msgBytes = new TextEncoder().encode('Auth challenge');
  const [msgOut] = await wallet.features['solana:signMessage'].signMessage({
    account: accounts[0],
    message: msgBytes,
  });
  assert.equal(msgOut.signature.length, 64);
  assert.equal(msgOut.signatureType, 'ed25519');

  // 3. SignTransaction (single)
  const tx1 = new Uint8Array([1, 2, 3, 4]);
  const [txOut] = await wallet.features['solana:signTransaction'].signTransaction({
    account: accounts[0],
    transaction: tx1,
    chain: 'solana:mainnet',
  });
  assert.deepEqual(txOut.signedTransaction, tx1);

  // 4. SignTransaction (multiple -> sign_all_transactions batch)
  const tx2 = new Uint8Array([5, 6, 7, 8]);
  const batchOut = await wallet.features['solana:signTransaction'].signTransaction(
    { account: accounts[0], transaction: tx1, chain: 'solana:mainnet' },
    { account: accounts[0], transaction: tx2, chain: 'solana:mainnet' },
  );
  assert.equal(batchOut.length, 2);
  assert.equal(seenPayloads.at(-1).method, 'sign_all_transactions');

  // 5. SignAndSendTransaction
  const [sentOut] = await wallet.features['solana:signAndSendTransaction'].signAndSendTransaction({
    account: accounts[0],
    transaction: tx1,
    chain: 'solana:mainnet',
  });
  assert.equal(sentOut.signature.length, 64);

  // 6. User rejection MUST throw cleanly (zero silent auto-sign)
  rejectNext = true;
  await assert.rejects(
    () =>
      wallet.features['solana:signMessage'].signMessage({
        account: accounts[0],
        message: msgBytes,
      }),
    /user_rejected/,
  );

  // 7. Unconnected / mismatched account MUST be rejected locally before even touching IPC
  await assert.rejects(
    () =>
      wallet.features['solana:signMessage'].signMessage({
        account: { ...accounts[0], address: SAMPLE_PUBKEY_B58 },
        message: msgBytes,
      }),
    /not connected/,
  );

  // 8. Disconnect clears accounts & notifies listeners
  await wallet.features['standard:disconnect'].disconnect();
  assert.equal(wallet.accounts.length, 0);
  assert.equal(changeEvents, 2);
  off();
});

test('Static Zero-Key, Zero-Storage, and Zero-Localhost-TCP audit on manifest.json and compiled dist/ bundles', () => {
  const manifest = JSON.parse(readFileSync(resolve('dist/manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ['nativeMessaging', 'activeTab']);
  assert.equal(manifest.permissions.includes('storage'), false, 'must NOT request chrome.storage');
  assert.match(manifest.content_security_policy.extension_pages, /connect-src 'none'/);

  // Ensure content_scripts NEVER match file:// or chrome-extension://
  for (const cs of manifest.content_scripts) {
    for (const pattern of cs.matches) {
      assert.equal(pattern.startsWith('file:'), false);
      assert.equal(pattern.startsWith('chrome'), false);
    }
  }

  const bundles = ['dist/background.js', 'dist/content.js', 'dist/inpage.js', 'dist/popup.js'];
  const forbiddenTokens = [
    'fetch(',
    'new WebSocket(',
    'XMLHttpRequest',
    'chrome.storage',
    'localStorage',
    'indexedDB',
    'ed25519-dalek',
    'tweetnacl',
    'bip39',
    'mnemonic',
    'privateKey',
    'secretKey',
    'http://127.0.0.1:',
    'http://localhost:',
    'ws://127.0.0.1',
    'ws://localhost',
  ];

  for (const relPath of bundles) {
    const src = readFileSync(resolve(relPath), 'utf8');
    for (const token of forbiddenTokens) {
      assert.equal(
        src.includes(token),
        false,
        `SECURITY VIOLATION: compiled bundle '${relPath}' contains forbidden token '${token}'`,
      );
    }
  }

  // Confirm background.js explicitly uses Chrome Native Messaging (`connectNative`)
  const bg = readFileSync(resolve('dist/background.js'), 'utf8');
  assert.equal(bg.includes('connectNative'), true, 'background.js must use chrome.runtime.connectNative');
});
