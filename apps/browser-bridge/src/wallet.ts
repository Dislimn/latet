/**
 * Zero-Key Solana Wallet Standard Provider (`@wallet-standard/base`, `@wallet-standard/features`,
 * `@solana/wallet-standard-features`).
 *
 * Security invariants:
 * - Holds ZERO private keys, mnemonics, seeds, or viewing secrets.
 * - Every signing call (`signMessage`, `signTransaction`, `signAllTransactions`,
 *   `signAndSendTransaction`) delegates over Chrome Native Messaging -> Owner-only Named Pipe
 *   to the ZK Desktop Wallet OS, where explicit user approval and `policy.rs` per-origin Ghost
 *   Compartment binding are enforced.
 */

import type { IdentifierArray, IdentifierString, Wallet, WalletAccount, WalletIcon } from '@wallet-standard/base';
import {
  StandardConnect,
  StandardDisconnect,
  StandardEvents,
  type StandardConnectFeature,
  type StandardConnectInput,
  type StandardConnectOutput,
  type StandardDisconnectFeature,
  type StandardEventsChangeProperties,
  type StandardEventsFeature,
  type StandardEventsListeners,
  type StandardEventsNames,
} from '@wallet-standard/features';
import { ReadonlyWalletAccount } from '@wallet-standard/wallet';
import { SOLANA_DEVNET_CHAIN, SOLANA_MAINNET_CHAIN } from '@solana/wallet-standard-chains';
import {
  SolanaSignAndSendTransaction,
  SolanaSignMessage,
  SolanaSignTransaction,
  type SolanaSignAndSendTransactionFeature,
  type SolanaSignAndSendTransactionInput,
  type SolanaSignAndSendTransactionOutput,
  type SolanaSignMessageFeature,
  type SolanaSignMessageInput,
  type SolanaSignMessageOutput,
  type SolanaSignTransactionFeature,
  type SolanaSignTransactionInput,
  type SolanaSignTransactionOutput,
  type SolanaTransactionVersion,
} from '@solana/wallet-standard-features';
import {
  base64ToBytes,
  bytesToBase64,
  decodeBase58,
  type BridgeRequestPayload,
  type BridgeResponseEnvelope,
} from './protocol';
import { BRIDGE_BRAND, LATET_WALLET_ICON } from './brand';

export interface BridgeTransportClient {
  request(payload: BridgeRequestPayload): Promise<BridgeResponseEnvelope>;
}

const SUPPORTED_TX_VERSIONS: readonly SolanaTransactionVersion[] = ['legacy', 0, 1];

const ACCOUNT_FEATURES: IdentifierArray = [
  SolanaSignTransaction,
  SolanaSignMessage,
  SolanaSignAndSendTransaction,
];

export type ZkWalletFeatures = StandardConnectFeature &
  StandardDisconnectFeature &
  StandardEventsFeature &
  SolanaSignTransactionFeature &
  SolanaSignMessageFeature &
  SolanaSignAndSendTransactionFeature;

export class ZkGhostWallet implements Wallet {
  readonly version = '1.0.0' as const;
  readonly name = BRIDGE_BRAND.walletDisplayName;
  readonly icon: WalletIcon = LATET_WALLET_ICON;
  readonly chains: IdentifierArray = [SOLANA_MAINNET_CHAIN, SOLANA_DEVNET_CHAIN];

  readonly #transport: BridgeTransportClient;
  #accounts: readonly WalletAccount[] = [];
  readonly #listeners = new Set<StandardEventsListeners['change']>();

  constructor(transport: BridgeTransportClient) {
    this.#transport = transport;
  }

  get accounts(): readonly WalletAccount[] {
    return this.#accounts;
  }

  get features(): ZkWalletFeatures {
    return {
      [StandardConnect]: {
        version: '1.0.0',
        connect: this.connect,
      },
      [StandardDisconnect]: {
        version: '1.0.0',
        disconnect: this.disconnect,
      },
      [StandardEvents]: {
        version: '1.0.0',
        on: this.on,
      },
      [SolanaSignTransaction]: {
        version: '1.0.0',
        supportedTransactionVersions: SUPPORTED_TX_VERSIONS,
        signTransaction: this.signTransaction,
      },
      [SolanaSignMessage]: {
        version: '1.1.0',
        signMessage: this.signMessage,
      },
      [SolanaSignAndSendTransaction]: {
        version: '1.0.0',
        supportedTransactionVersions: SUPPORTED_TX_VERSIONS,
        signAndSendTransaction: this.signAndSendTransaction,
      },
    };
  }

  readonly on = <E extends StandardEventsNames>(
    event: E,
    listener: StandardEventsListeners[E],
  ): (() => void) => {
    if (event === 'change') {
      this.#listeners.add(listener);
      return () => {
        this.#listeners.delete(listener);
      };
    }
    return () => {};
  };

  readonly connect = async (input?: StandardConnectInput): Promise<StandardConnectOutput> => {
    const resp = await this.#transport.request({
      method: 'connect',
      silent: input?.silent === true,
    });
    if (resp.status === 'error') {
      throw new Error(`${resp.code}: ${resp.message}`);
    }
    if (resp.data.kind !== 'connected') {
      throw new Error('Unexpected bridge response for connect');
    }

    const publicKeyBytes = decodeBase58(resp.data.pubkey_base58);
    if (publicKeyBytes.length !== 32) {
      throw new Error('Invalid 32-byte Solana public key from desktop host');
    }

    const chains = resp.data.chains as IdentifierString[];
    const account = new ReadonlyWalletAccount({
      address: resp.data.pubkey_base58,
      publicKey: publicKeyBytes,
      chains,
      features: ACCOUNT_FEATURES,
      label: resp.data.label,
      icon: this.icon,
    });

    this.#accounts = [account];
    this.#emitChange({ accounts: this.#accounts });
    return { accounts: this.#accounts };
  };

  readonly disconnect = async (): Promise<void> => {
    try {
      await this.#transport.request({ method: 'disconnect' });
    } finally {
      this.#accounts = [];
      this.#emitChange({ accounts: this.#accounts });
    }
  };

  readonly signMessage = async (
    ...inputs: readonly SolanaSignMessageInput[]
  ): Promise<readonly SolanaSignMessageOutput[]> => {
    if (inputs.length === 0) {
      return [];
    }
    const outputs: SolanaSignMessageOutput[] = [];
    for (const input of inputs) {
      const account = this.#requireConnectedAccount(input.account);
      const resp = await this.#transport.request({
        method: 'sign_message',
        account_pubkey: account.address,
        message_b64: bytesToBase64(input.message),
      });
      if (resp.status === 'error') {
        throw new Error(`${resp.code}: ${resp.message}`);
      }
      if (resp.data.kind !== 'signed_message') {
        throw new Error('Unexpected bridge response for sign_message');
      }
      outputs.push({
        signedMessage: base64ToBytes(resp.data.signed_message_b64),
        signature: base64ToBytes(resp.data.signature_b64),
        signatureType: 'ed25519',
      });
    }
    return outputs;
  };

  readonly signTransaction = async (
    ...inputs: readonly SolanaSignTransactionInput[]
  ): Promise<readonly SolanaSignTransactionOutput[]> => {
    if (inputs.length === 0) {
      return [];
    }
    if (inputs.length > 1) {
      return this.signAllTransactions(inputs);
    }
    const input = inputs[0];
    const account = this.#requireConnectedAccount(input.account);
    const resp = await this.#transport.request({
      method: 'sign_transaction',
      account_pubkey: account.address,
      transaction_b64: bytesToBase64(input.transaction),
      chain: input.chain,
    });
    if (resp.status === 'error') {
      throw new Error(`${resp.code}: ${resp.message}`);
    }
    if (resp.data.kind !== 'signed_transaction') {
      throw new Error('Unexpected bridge response for sign_transaction');
    }
    return [{ signedTransaction: base64ToBytes(resp.data.signed_transaction_b64) }];
  };

  /** Batch signing helper matching Wallet Standard multi-input `signTransaction(...inputs)` & `signAllTransactions`. */
  readonly signAllTransactions = async (
    inputs: readonly SolanaSignTransactionInput[],
  ): Promise<readonly SolanaSignTransactionOutput[]> => {
    if (inputs.length === 0) {
      return [];
    }
    const firstAccount = this.#requireConnectedAccount(inputs[0].account);
    const expectedChain = inputs[0].chain;
    const txsB64: string[] = [];
    for (const input of inputs) {
      const acc = this.#requireConnectedAccount(input.account);
      if (acc.address !== firstAccount.address) {
        throw new Error('All transactions in a batch must target the same bound Ghost account');
      }
      if (input.chain !== expectedChain) {
        throw new Error('All transactions in a batch must target the same Solana chain');
      }
      txsB64.push(bytesToBase64(input.transaction));
    }

    const resp = await this.#transport.request({
      method: 'sign_all_transactions',
      account_pubkey: firstAccount.address,
      transactions_b64: txsB64,
      chain: expectedChain,
    });
    if (resp.status === 'error') {
      throw new Error(`${resp.code}: ${resp.message}`);
    }
    if (resp.data.kind !== 'signed_all_transactions') {
      throw new Error('Unexpected bridge response for sign_all_transactions');
    }
    return resp.data.signed_transactions_b64.map((b64) => ({
      signedTransaction: base64ToBytes(b64),
    }));
  };

  readonly signAndSendTransaction = async (
    ...inputs: readonly SolanaSignAndSendTransactionInput[]
  ): Promise<readonly SolanaSignAndSendTransactionOutput[]> => {
    if (inputs.length === 0) {
      return [];
    }
    const outputs: SolanaSignAndSendTransactionOutput[] = [];
    for (const input of inputs) {
      const account = this.#requireConnectedAccount(input.account);
      const resp = await this.#transport.request({
        method: 'sign_and_send_transaction',
        account_pubkey: account.address,
        transaction_b64: bytesToBase64(input.transaction),
        chain: input.chain,
      });
      if (resp.status === 'error') {
        throw new Error(`${resp.code}: ${resp.message}`);
      }
      if (resp.data.kind !== 'sent_transaction') {
        throw new Error('Unexpected bridge response for sign_and_send_transaction');
      }
      const sigBytes = decodeBase58(resp.data.signature_b58);
      if (sigBytes.length !== 64) {
        throw new Error('Invalid 64-byte Solana signature returned by desktop host');
      }
      outputs.push({ signature: sigBytes });
    }
    return outputs;
  };

  #requireConnectedAccount(requested: WalletAccount): WalletAccount {
    const match = this.#accounts.find((a) => a.address === requested.address);
    if (!match) {
      throw new Error('Requested account is not connected for this website origin');
    }
    return match;
  }

  #emitChange(properties: StandardEventsChangeProperties): void {
    for (const listener of this.#listeners) {
      try {
        listener(properties);
      } catch {
        // Isolate dApp listener errors from wallet state.
      }
    }
  }
}
