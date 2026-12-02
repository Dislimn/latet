//! 100% Private Local Sync Engine (`PublicSyncCache` + `LocalPoseidonMerkleTree`).
//!
//! Eliminates `privacy-cash-sdk` Leaks #1, #2, and #3 by architectural construction:
//! - NEVER calls `/utxos/indices` (leaf indices are tracked strictly sequentially in local SQLite).
//! - NEVER calls `/merkle/proofv2?commitments=...` (Merkle paths computed 100% locally in Rust).
//! - NEVER issues per-user `getMultipleAccountsInfo` batches on owned nullifier PDAs (spent
//!   nullifiers are extracted from the public `transact` / `transact_spl` transaction stream
//!   touching the shared pool `tree_account` PDA, identical for every pool user).
//! - Note decryption happens strictly in volatile RAM; zero ownership flags or decrypted values
//!   are ever written to `PublicSyncCache`.

use crate::assets::{cache_rail_id, PrivacyCashAssetSpec, SPL_TOKEN_PROGRAM_ID_STR};
use crate::encryption::try_decrypt_owned_utxo;
use crate::merkle::LocalPoseidonMerkleTree;
use crate::protocol::{
    derive_global_config_pda, derive_sol_tree_pda, derive_spl_tree_pda,
    parse_commitment_events_from_logs, parse_transact_ix_data, AddressLookupTableAccount,
    EmittedCommitmentEvent, GlobalConfigState, MerkleTreeAccountState,
};
use crate::token_ops::{
    parse_token_account_data, ParsedTokenAccount, TOKEN_2022_PROGRAM_ID_STR,
};
use crate::utxo::{PrivacyCashKeyBundle, ShieldedUtxo};
use crate::RailError;
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zk_net_privacy::{
    parse_retry_after_secs, CompartmentIsolationKey, NetPrivacyError, PrivacyHttpMethod,
    PrivacyHttpRequest, PrivacyTransport,
};
use zk_wallet_core::{CommitmentRecord, NetworkKind, PublicSyncCache, SolanaPubkey};

/// Default chunk size for incremental SQLite checkpointing during pool history sync.
///
/// Kept compact (`8` transactions per atomic commit) so public RPC `HTTP 429` rate limits over
/// Tor never discard dozens of fetched transactions before checkpointing forward progress.
pub const DEFAULT_SYNC_TX_CHUNK_SIZE: usize = 8;

/// Proactive Tor circuit rotation cadence during sequential `PublicSyncStream` `getTransaction`
/// catch-up batches so no single Tor exit IP accumulates burst `HTTP 429` rate-limiting.
pub const PROACTIVE_SYNC_CIRCUIT_ROTATE_EVERY: usize = 10;

/// Lightweight inter-request pacing delay (`120ms`, skipped under `cfg!(test)`) between sequential
/// `getTransaction` fetches in `PrivateSolanaRpcFeed::fetch_public_pool_tx_batch`.
const SYNC_TX_INTER_REQUEST_PACING_MS: u64 = 120;

/// Safety-overlap signature window fetched from `getSignaturesForAddress(tree_pda, limit: 10)`
/// BEFORE fetching `MerkleTreeAccount` during zero-trust frontier bootstrap. Taking the oldest
/// confirmed signature in this window guarantees `anchor_sig` precedes `onchain_tree`, eliminating
/// lagging-RPC skew on the first incremental sync.
pub const FRONTIER_ANCHOR_SIGNATURE_WINDOW: usize = 10;

/// Policy controlling how an empty local SQLite rail bootstraps on first sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStartPolicy {
    /// Sync sequentially from leaf `0` (required for imported recovery phrases that may own older
    /// historical Privacy Cash notes).
    #[default]
    FullFromGenesis,
    /// Bootstrap in ~2 RPC calls from the cryptographically verified on-chain `MerkleTreeAccount`
    /// left-frontier (`subtrees`, `next_index`, `root`). Safe for newly created vaults (which own
    /// zero notes at `leaf_index < base_index`).
    FrontierFastForNewWallet,
}

/// Maximum number of oldest-first pool signatures processed per sync pass before re-paginating
/// from the updated `until` checkpoint. Kept strictly beneath `SplitPlanePrivacyTransport`'s
/// `MAX_OBSERVED_PUBLIC_POOL_SIGS` (`16_384`) so long Mainnet pools NEVER suffer mid-sync
/// `ObservedPoolSigRing` evictions (Red-Team MEDIUM-3).
pub const MAX_SYNC_PASS_SIGNATURES: usize = 16_000;

/// Cancellation poll cadence while waiting on RPC backoff so vault-lock aborts promptly (`<= 25ms`).
const BACKOFF_CANCEL_POLL_MS: u64 = 25;

/// Bounded exponential backoff policy for public Solana RPC `429` / `Retry-After` / transient
/// gateway (`502`/`503`/`504`) errors during zero-leak sequential sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcRetryPolicy {
    pub max_retries: usize,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    pub max_retry_after_secs: u64,
    pub jitter_ms: u64,
}

impl Default for RpcRetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 4,
            base_delay_ms: 400,
            max_delay_ms: 10_000,
            max_retry_after_secs: 15,
            jitter_ms: 250,
        }
    }
}

impl RpcRetryPolicy {
    /// Computes the next bounded retry delay for `attempt` (`0`-indexed retry number) honoring any
    /// bounded `Retry-After` header plus CSPRNG jitter.
    pub fn next_delay(&self, attempt: usize, retry_after_secs: Option<u64>) -> Duration {
        let shift = (attempt as u32).min(10);
        let exp_ms = self
            .base_delay_ms
            .saturating_mul(1u64 << shift)
            .min(self.max_delay_ms);
        let ra_ms = retry_after_secs
            .map(|s| s.min(self.max_retry_after_secs).saturating_mul(1_000))
            .unwrap_or(0);
        let jitter = if self.jitter_ms > 0 {
            OsRng.gen_range(0..=self.jitter_ms)
        } else {
            0
        };
        Duration::from_millis(exp_ms.max(ra_ms).saturating_add(jitter))
    }
}

/// Returns `true` iff `sig` is a syntactically valid Base58 Solana transaction signature
/// (`64..=96` Base58 characters), matching `zk-net-privacy::split_plane`'s Plane 1 allowlist.
pub fn is_valid_solana_signature(sig: &str) -> bool {
    (64..=96).contains(&sig.len())
        && sig.bytes().all(|b| {
            matches!(
                b,
                b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
            )
        })
}

/// Strict allowlist of idempotent read-only Solana JSON-RPC methods permitted to auto-retry
/// (and rotate Tor circuits on blocked/stalled exits).
///
/// CRITICAL SAFETY INVARIANT: Non-idempotent state-mutating broadcast calls (`sendTransaction`,
/// `sendRawTransaction`, `requestAirdrop`) MUST NEVER appear in this allowlist!
pub fn is_idempotent_read_only_rpc_method(method: &str) -> bool {
    matches!(
        method,
        "getAccountInfo"
            | "getBalance"
            | "getTokenAccountsByOwner"
            | "getSignaturesForAddress"
            | "getTransaction"
            | "getLatestBlockhash"
            | "getMinimumBalanceForRentExemption"
            | "getSignatureStatuses"
            | "getSlot"
            | "getHealth"
            | "getBlockHeight"
            | "getEpochInfo"
            | "simulateTransaction"
    )
}

fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 502 | 503 | 504)
}

/// Retryable HTTP statuses on **read-only** privacy-routed requests (`PrivateSolanaRpcFeed` and
/// `PrivateRelayerTransport::fetch_config`). Includes HTTP `403` because Cloudflare / RPC WAFs
/// frequently block individual Tor exit IPs, which self-heals immediately on circuit rotation.
pub(crate) fn is_retryable_read_http_status(status: u16) -> bool {
    matches!(status, 403 | 408 | 429 | 502 | 503 | 504)
}

fn is_retryable_rpc_error(err: &Value) -> bool {
    if let Some(code) = err.get("code").and_then(Value::as_i64) {
        if matches!(code, -32005 | -32429) {
            return true;
        }
    }
    if let Some(msg) = err.get("message").and_then(Value::as_str) {
        let lower = msg.to_ascii_lowercase();
        if lower.contains("429")
            || lower.contains("too many requests")
            || lower.contains("rate limit")
            || lower.contains("try again")
        {
            return true;
        }
    }
    false
}

pub(crate) fn is_retryable_net_privacy_error(err: &NetPrivacyError) -> bool {
    match err {
        NetPrivacyError::TorFailed(msg) | NetPrivacyError::RequestFailed(msg) => {
            let lower = msg.to_ascii_lowercase();
            !lower.contains("vault locked") && !lower.contains("cancelled")
        }
        NetPrivacyError::HttpStatus { status } => is_retryable_read_http_status(*status),
        NetPrivacyError::OhttpRelayError { status, .. } => is_retryable_http_status(*status),
        _ => false,
    }
}

/// Returns `true` ONLY when `getSignaturesForAddress` explicitly failed because the RPC rejected
/// an unknown/pruned `until` signature parameter (e.g., JSON-RPC `-32602` / `"Invalid param"` /
/// `"not found"`). Never swallows HTTP `429`/`5xx`, `FailClosedUnavailable`, `PlanePolicyViolation`,
/// Tor failures, or vault-lock cancellations (Red-Team HIGH-2).
fn is_invalid_until_signature_error(err: &RailError) -> bool {
    let RailError::Transport(msg) = err else {
        return false;
    };
    if !msg.starts_with("RPC getSignaturesForAddress error:") {
        return false;
    }
    let lower = msg.to_ascii_lowercase();
    lower.contains("-32602")
        || lower.contains("invalid param")
        || lower.contains("not found")
        || lower.contains("pruned")
        || lower.contains("could not find")
}

pub(crate) async fn sleep_with_cancel(
    delay: Duration,
    cancel_check: Option<&Arc<dyn Fn() -> bool + Send + Sync>>,
) -> Result<(), RailError> {
    if let Some(check) = cancel_check {
        if check() {
            return Err(RailError::Transport(
                "RPC operation aborted: vault locked or session cancelled".to_string(),
            ));
        }
    }
    if delay.is_zero() {
        return Ok(());
    }
    let deadline = Instant::now() + delay;
    loop {
        if let Some(check) = cancel_check {
            if check() {
                return Err(RailError::Transport(
                    "RPC backoff aborted: vault locked or session cancelled".to_string(),
                ));
            }
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(Duration::from_millis(BACKOFF_CANCEL_POLL_MS));
        tokio::time::sleep(step).await;
    }
    if let Some(check) = cancel_check {
        if check() {
            return Err(RailError::Transport(
                "RPC backoff aborted: vault locked or session cancelled".to_string(),
            ));
        }
    }
    Ok(())
}

/// Live incremental progress telemetry emitted during chunked zero-leak sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncProgressUpdate {
    pub asset_symbol: String,
    pub rail_id: String,
    pub synced_leaf_count: u64,
    pub onchain_next_index: u64,
    pub new_commitments: u64,
    pub new_nullifiers: u64,
    pub last_slot: u64,
    pub last_signature: Option<String>,
}

/// Public on-chain transaction data touching a Privacy Cash `tree_account` PDA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicPoolTransaction {
    pub signature: String,
    pub slot: u64,
    pub log_messages: Vec<String>,
    /// Raw instruction data payloads targeting the Privacy Cash program (outer + inner).
    pub program_instructions: Vec<Vec<u8>>,
}

/// Summary returned after syncing one asset tree into `PublicSyncCache` + `LocalPoseidonMerkleTree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetSyncReport {
    pub asset_symbol: String,
    pub rail_id: String,
    pub new_commitments: u64,
    pub new_nullifiers: u64,
    pub total_commitments: u64,
    pub total_nullifiers: u64,
    pub onchain_next_index: u64,
    #[serde(default)]
    pub frontier_base_index: u64,
    #[serde(default)]
    pub last_signature: Option<String>,
    pub local_root: [u8; 32],
    pub onchain_root: [u8; 32],
    pub root_verified: bool,
    pub max_deposit_amount: u64,
}

/// Confirmation state returned by Solana `getSignatureStatuses` for a broadcast transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SignatureConfirmationState {
    /// Signature has not been observed by the RPC node yet.
    NotFound,
    /// Transaction reached `processed` commitment with no error, not yet `confirmed`/`finalized`.
    Processed { slot: Option<u64> },
    /// Transaction reached `confirmed` or `finalized` commitment with `err == null`.
    Confirmed { slot: Option<u64> },
    /// Transaction landed on-chain with a non-null runtime error (`status.Err` / `err`).
    Failed { slot: Option<u64>, err_json: String },
}

fn parse_signature_status_response(res: &Value) -> Result<SignatureConfirmationState, RailError> {
    let entries = res.get("value").and_then(Value::as_array).ok_or_else(|| {
        RailError::Transport("getSignatureStatuses response missing 'value' array".to_string())
    })?;
    let Some(entry) = entries.first() else {
        return Ok(SignatureConfirmationState::NotFound);
    };
    if entry.is_null() {
        return Ok(SignatureConfirmationState::NotFound);
    }
    let slot = entry.get("slot").and_then(Value::as_u64);
    if let Some(err_val) = entry.get("err") {
        if !err_val.is_null() {
            return Ok(SignatureConfirmationState::Failed {
                slot,
                err_json: err_val.to_string(),
            });
        }
    }
    if let Some(status_str) = entry.get("confirmationStatus").and_then(Value::as_str) {
        return match status_str {
            "confirmed" | "finalized" => Ok(SignatureConfirmationState::Confirmed { slot }),
            "processed" => Ok(SignatureConfirmationState::Processed { slot }),
            _ => Ok(SignatureConfirmationState::NotFound),
        };
    }
    // Fallback for RPC nodes omitting `confirmationStatus`: Solana encodes finalized as
    // `"confirmations": null`.
    if entry
        .get("confirmations")
        .is_some_and(Value::is_null)
    {
        return Ok(SignatureConfirmationState::Confirmed { slot });
    }
    if entry
        .get("confirmations")
        .and_then(Value::as_u64)
        .is_some_and(|c| c >= 1)
    {
        return Ok(SignatureConfirmationState::Processed { slot });
    }
    Ok(SignatureConfirmationState::NotFound)
}

/// Strictly public Solana L1 data feed (contains ZERO user-identifying endpoints).
#[async_trait]
pub trait PublicChainFeed: Send + Sync {
    async fn fetch_tree_account(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<MerkleTreeAccountState, RailError>;

    /// Fetches `MerkleTreeAccount` along with the RPC response `context.slot` when available
    /// (used to detect and reject lagging-RPC skew during frontier bootstrap).
    async fn fetch_tree_account_with_slot(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<(MerkleTreeAccountState, Option<u64>), RailError> {
        let state = self.fetch_tree_account(tree_pda).await?;
        Ok((state, None))
    }

    async fn fetch_global_config(
        &self,
        global_config_pda: &SolanaPubkey,
    ) -> Result<GlobalConfigState, RailError>;

    /// Fetches confirmed public transactions referencing `tree_pda` with `slot >= after_slot`,
    /// ordered oldest-first so commitments append sequentially.
    async fn fetch_public_pool_txs(
        &self,
        tree_pda: &SolanaPubkey,
        program_id: &SolanaPubkey,
        after_slot: u64,
    ) -> Result<Vec<PublicPoolTransaction>, RailError>;

    /// Returns `true` when this feed supports incremental signature discovery + chunked
    /// transaction fetching for resumable SQLite checkpointing.
    fn supports_chunked_sync(&self) -> bool {
        false
    }

    /// Returns `true` when this feed supports zero-trust on-chain frontier anchor discovery
    /// (`fetch_recent_pool_signatures`).
    fn supports_frontier_sync(&self) -> bool {
        false
    }

    /// Fetches up to `limit` (`1..=1000`) newest confirmed non-errored `(signature, slot)` pairs
    /// touching `tree_pda`, ordered newest-first (matching Solana `getSignaturesForAddress`).
    /// Used strictly for race-safe frontier anchor discovery.
    async fn fetch_recent_pool_signatures(
        &self,
        _tree_pda: &SolanaPubkey,
        _limit: usize,
    ) -> Result<Vec<(String, u64)>, RailError> {
        Err(RailError::Internal(
            "frontier anchor signature lookup is not supported by this PublicChainFeed".to_string(),
        ))
    }

    /// Fetches confirmed public pool transaction `(signature, slot)` pairs touching `tree_pda`
    /// strictly newer than `until_signature` (when valid Base58) and with `slot >= after_slot`,
    /// ordered chronologically oldest-first.
    async fn fetch_public_pool_signatures(
        &self,
        _tree_pda: &SolanaPubkey,
        _after_slot: u64,
        _until_signature: Option<&str>,
    ) -> Result<Vec<(String, u64)>, RailError> {
        Err(RailError::Internal(
            "chunked signature sync is not supported by this PublicChainFeed".to_string(),
        ))
    }

    /// Fetches a bounded chronological chunk of confirmed public pool transactions for `sigs`.
    async fn fetch_public_pool_tx_batch(
        &self,
        _program_id: &SolanaPubkey,
        _sigs: &[(String, u64)],
    ) -> Result<Vec<PublicPoolTransaction>, RailError> {
        Err(RailError::Internal(
            "chunked transaction batch sync is not supported by this PublicChainFeed".to_string(),
        ))
    }

    async fn fetch_latest_blockhash(&self) -> Result<[u8; 32], RailError>;

    /// Queries lamport balance of a public account (e.g., verifying rent-exemption of a relayer's
    /// `fee_recipient` before allowing a micro-merge, or inspecting a single Stealth/Ghost address).
    async fn fetch_account_lamports(&self, pubkey: &SolanaPubkey) -> Result<u64, RailError>;

    /// Fetches all SPL Token (`Tokenkeg...`) and Token-2022 (`TokenzQd...`) token accounts owned
    /// by a single Ghost or Stealth wallet address for Clean Sweep & Stealth Receive planning.
    ///
    /// Privacy rule: queries strictly one isolated compartment address at a time (never batches
    /// multiple user wallets or nullifier PDAs via `getMultipleAccounts`).
    async fn fetch_owner_token_accounts(
        &self,
        owner: &SolanaPubkey,
    ) -> Result<Vec<ParsedTokenAccount>, RailError>;

    /// Fetches and deserializes a public on-chain Solana Address Lookup Table account via
    /// `getAccountInfo` (used to compress Versioned v0 deposit transactions `<= 1,232` bytes).
    async fn fetch_address_lookup_table(
        &self,
        alt_address: &SolanaPubkey,
    ) -> Result<AddressLookupTableAccount, RailError>;

    /// Broadcasts a signed raw Solana wire transaction directly via `sendTransaction`.
    async fn send_raw_transaction(&self, tx_bytes: &[u8]) -> Result<String, RailError>;

    /// Queries live on-chain minimum rent-exemption lamports for an account of `data_len` bytes
    /// via `getMinimumBalanceForRentExemption([data_len])`.
    ///
    /// Default implementation returns Solana's legacy linear formula `(128 + data_len) * 6_960`
    /// (`0 -> 890_880`, `9 -> 953_520`, `165 -> 2_039_280`) for offline mock feeds.
    async fn fetch_rent_exemption_lamports(&self, data_len: usize) -> Result<u64, RailError> {
        let len_u64 = u64::try_from(data_len).map_err(|_| {
            RailError::Protocol("rent exemption data_len exceeds u64".to_string())
        })?;
        len_u64
            .checked_add(128)
            .and_then(|bytes| bytes.checked_mul(6_960))
            .ok_or_else(|| RailError::Protocol("rent exemption calculation overflow".to_string()))
    }

    /// Queries live on-chain rent exemption for Privacy Cash's two 9-byte `NullifierAccount` PDAs
    /// (`2 × getMinimumBalanceForRentExemption(9)`).
    ///
    /// Live Solana Mainnet/Devnet rent can change via runtime upgrades (e.g., Mainnet
    /// `695,960 × 2 = 1,391,920` and Devnet `352,775 × 2 = 705,550` vs legacy `1,907,040`).
    /// Using live rent guarantees exact `0 SOL` post-sweep conservation without triggering
    /// `InsufficientFundsForRent`.
    async fn fetch_nullifier_pair_rent_lamports(&self) -> Result<u64, RailError> {
        self.fetch_rent_exemption_lamports(9)
            .await?
            .checked_mul(2)
            .ok_or_else(|| RailError::Protocol("nullifier pair rent overflow".to_string()))
    }

    /// Queries confirmation status for a single broadcast transaction signature via
    /// `getSignatureStatuses([[signature], { "searchTransactionHistory": true }])`.
    ///
    /// Privacy rule: MUST only be invoked on a Plane 2 compartment-isolated feed (NEVER on
    /// Plane 1 `PublicSyncStream`). Default returns `Confirmed { slot: None }` for offline mocks.
    async fn fetch_signature_status(
        &self,
        _signature: &str,
    ) -> Result<SignatureConfirmationState, RailError> {
        Ok(SignatureConfirmationState::Confirmed { slot: None })
    }
}

/// Pure-Rust zero-OpenSSL (`reqwest` + `rustls-tls`) Solana JSON-RPC client implementing
/// `PublicChainFeed` using exclusively public shared-pool queries.
pub struct SolanaRpcPublicFeed {
    rpc_url: String,
    http: reqwest::Client,
    retry_policy: RpcRetryPolicy,
}

impl SolanaRpcPublicFeed {
    pub fn new(rpc_url: impl Into<String>) -> Result<Self, RailError> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| RailError::Transport(format!("failed to build rustls HTTP client: {e}")))?;
        Ok(Self {
            rpc_url: rpc_url.into(),
            http,
            retry_policy: RpcRetryPolicy::default(),
        })
    }

    pub fn with_retry_policy(mut self, policy: RpcRetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    /// Runs `simulateTransaction` on a raw signed Solana wire transaction without broadcasting it.
    pub async fn simulate_transaction(&self, tx_bytes: &[u8]) -> Result<Value, RailError> {
        let b64 = BASE64.encode(tx_bytes);
        self.rpc_call(
            "simulateTransaction",
            serde_json::json!([
                b64,
                {
                    "encoding": "base64",
                    "commitment": "confirmed",
                    "sigVerify": true,
                    "replaceRecentBlockhash": false
                }
            ]),
        )
        .await
    }

    /// Requests a Devnet SOL airdrop (`requestAirdrop`) for testing on Devnet only.
    pub async fn request_devnet_airdrop(
        &self,
        pubkey: &SolanaPubkey,
        lamports: u64,
    ) -> Result<String, RailError> {
        let res = self
            .rpc_call(
                "requestAirdrop",
                serde_json::json!([pubkey.to_base58(), lamports]),
            )
            .await?;
        res.as_str()
            .map(ToString::to_string)
            .ok_or_else(|| RailError::Transport("requestAirdrop returned non-string signature".to_string()))
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, RailError> {
        // Hard runtime invariant: NEVER allow per-user getMultipleAccounts batching on this feed.
        if method == "getMultipleAccounts" {
            return Err(RailError::PrivacyViolation(
                "getMultipleAccounts is forbidden on PublicChainFeed (prevents nullifier RPC clustering)"
                    .to_string(),
            ));
        }

        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });

        let can_retry = is_idempotent_read_only_rpc_method(method);
        let mut attempt = 0usize;
        loop {
            let resp_res = self.http.post(&self.rpc_url).json(&body).send().await;
            let resp = match resp_res {
                Ok(r) => r,
                Err(e) => {
                    if can_retry && attempt < self.retry_policy.max_retries {
                        let delay = self.retry_policy.next_delay(attempt, None);
                        attempt += 1;
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Err(RailError::Transport(format!("RPC {method} request failed: {e}")));
                }
            };

            let status = resp.status().as_u16();
            let retry_after_secs = parse_retry_after_secs(
                resp.headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
            );
            if can_retry
                && is_retryable_http_status(status)
                && attempt < self.retry_policy.max_retries
            {
                let delay = self.retry_policy.next_delay(attempt, retry_after_secs);
                attempt += 1;
                tokio::time::sleep(delay).await;
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(RailError::Transport(format!(
                    "RPC {method} returned HTTP {status}"
                )));
            }

            let json: Value = resp
                .json()
                .await
                .map_err(|e| RailError::Transport(format!("RPC {method} decode failed: {e}")))?;
            if let Some(err) = json.get("error") {
                if can_retry
                    && is_retryable_rpc_error(err)
                    && attempt < self.retry_policy.max_retries
                {
                    let delay = self.retry_policy.next_delay(attempt, retry_after_secs);
                    attempt += 1;
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Err(RailError::Transport(format!("RPC {method} error: {err}")));
            }
            return json
                .get("result")
                .cloned()
                .ok_or_else(|| RailError::Transport(format!("RPC {method} missing result")));
        }
    }

    async fn fetch_account_data_raw_with_slot(
        &self,
        pubkey: &SolanaPubkey,
    ) -> Result<(Vec<u8>, Option<u64>), RailError> {
        let result = self
            .rpc_call(
                "getAccountInfo",
                serde_json::json!([pubkey.to_base58(), { "encoding": "base64", "commitment": "confirmed" }]),
            )
            .await?;
        let context_slot = result.pointer("/context/slot").and_then(Value::as_u64);
        let data_b64 = result
            .get("value")
            .and_then(|v| v.get("data"))
            .and_then(|d| d.get(0))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RailError::Protocol(format!("account {} not found on-chain", pubkey.to_base58()))
            })?;
        let raw = BASE64
            .decode(data_b64)
            .map_err(|e| RailError::Protocol(format!("base64 decode account data: {e}")))?;
        Ok((raw, context_slot))
    }

    async fn fetch_account_data_raw(&self, pubkey: &SolanaPubkey) -> Result<Vec<u8>, RailError> {
        Ok(self.fetch_account_data_raw_with_slot(pubkey).await?.0)
    }
}

#[async_trait]
impl PublicChainFeed for SolanaRpcPublicFeed {
    async fn fetch_tree_account(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<MerkleTreeAccountState, RailError> {
        let data = self.fetch_account_data_raw(tree_pda).await?;
        MerkleTreeAccountState::from_account_data(&data)
    }

    async fn fetch_tree_account_with_slot(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<(MerkleTreeAccountState, Option<u64>), RailError> {
        let (data, slot) = self.fetch_account_data_raw_with_slot(tree_pda).await?;
        Ok((MerkleTreeAccountState::from_account_data(&data)?, slot))
    }

    async fn fetch_global_config(
        &self,
        global_config_pda: &SolanaPubkey,
    ) -> Result<GlobalConfigState, RailError> {
        let data = self.fetch_account_data_raw(global_config_pda).await?;
        GlobalConfigState::from_account_data(&data)
    }

    async fn fetch_address_lookup_table(
        &self,
        alt_address: &SolanaPubkey,
    ) -> Result<AddressLookupTableAccount, RailError> {
        let data = self.fetch_account_data_raw(alt_address).await?;
        AddressLookupTableAccount::from_account_data(*alt_address, &data)
    }

    fn supports_chunked_sync(&self) -> bool {
        true
    }

    fn supports_frontier_sync(&self) -> bool {
        true
    }

    async fn fetch_recent_pool_signatures(
        &self,
        tree_pda: &SolanaPubkey,
        limit: usize,
    ) -> Result<Vec<(String, u64)>, RailError> {
        let page_limit = limit.clamp(1, 1000) as u64;
        let mut before: Option<String> = None;
        let mut confirmed = Vec::new();
        // Typically completes in 1 single RPC call; paginates at most 3 pages ONLY if every
        // entry in the small window was an errored transaction (`err != null`).
        for _ in 0..3 {
            let mut opts = serde_json::Map::new();
            opts.insert("limit".to_string(), Value::from(page_limit));
            opts.insert("commitment".to_string(), Value::from("confirmed"));
            if let Some(ref b) = before {
                opts.insert("before".to_string(), Value::from(b.clone()));
            }
            let res = self
                .rpc_call(
                    "getSignaturesForAddress",
                    serde_json::json!([tree_pda.to_base58(), Value::Object(opts)]),
                )
                .await?;
            let entries = res.as_array().ok_or_else(|| {
                RailError::Transport("getSignaturesForAddress expected JSON array".to_string())
            })?;
            if entries.is_empty() {
                break;
            }
            let mut last_sig: Option<String> = None;
            for entry in entries {
                let sig = entry
                    .get("signature")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let slot = entry.get("slot").and_then(Value::as_u64).unwrap_or(0);
                let is_err = entry.get("err").is_some_and(|v| !v.is_null());
                if !sig.is_empty() {
                    last_sig = Some(sig.clone());
                    if !is_err && is_valid_solana_signature(&sig) {
                        confirmed.push((sig, slot));
                    }
                }
            }
            if !confirmed.is_empty() || (entries.len() as u64) < page_limit {
                break;
            }
            before = last_sig;
        }
        Ok(confirmed)
    }

    async fn fetch_public_pool_signatures(
        &self,
        tree_pda: &SolanaPubkey,
        after_slot: u64,
        until_signature: Option<&str>,
    ) -> Result<Vec<(String, u64)>, RailError> {
        let valid_until = until_signature.filter(|s| is_valid_solana_signature(s));
        let mut use_until = valid_until;
        let mut retried_without_until = false;

        loop {
            let mut all_sigs: Vec<(String, u64)> = Vec::new();
            let mut before: Option<String> = None;
            let mut until_failed = false;

            loop {
                let mut opts = serde_json::Map::new();
                opts.insert("limit".to_string(), Value::from(1000u64));
                opts.insert("commitment".to_string(), Value::from("confirmed"));
                if let Some(ref b) = before {
                    opts.insert("before".to_string(), Value::from(b.clone()));
                }
                if let Some(u) = use_until {
                    opts.insert("until".to_string(), Value::from(u));
                }
                let res = match self
                    .rpc_call(
                        "getSignaturesForAddress",
                        serde_json::json!([tree_pda.to_base58(), Value::Object(opts)]),
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(err)
                        if use_until.is_some()
                            && before.is_none()
                            && !retried_without_until
                            && is_invalid_until_signature_error(&err) =>
                    {
                        // Gracefully fall back ONLY when a pruned RPC explicitly rejects `until`
                        // on the first page (Red-Team HIGH-2).
                        until_failed = true;
                        break;
                    }
                    Err(err) => return Err(err),
                };
                let entries = res.as_array().ok_or_else(|| {
                    RailError::Transport("getSignaturesForAddress expected JSON array".to_string())
                })?;
                if entries.is_empty() {
                    break;
                }

                let mut reached_checkpoint = false;
                let mut last_sig: Option<String> = None;
                for entry in entries {
                    let sig = entry
                        .get("signature")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let slot = entry.get("slot").and_then(Value::as_u64).unwrap_or(0);
                    let is_err = entry.get("err").is_some_and(|v| !v.is_null());
                    last_sig = Some(sig.clone());
                    if Some(sig.as_str()) == valid_until {
                        reached_checkpoint = true;
                        break;
                    }
                    if slot < after_slot {
                        reached_checkpoint = true;
                        break;
                    }
                    if !is_err && !sig.is_empty() {
                        all_sigs.push((sig, slot));
                    }
                }
                if reached_checkpoint || entries.len() < 1000 {
                    break;
                }
                before = last_sig;
            }

            if until_failed {
                use_until = None;
                retried_without_until = true;
                continue;
            }

            // Reverse to chronological oldest-first order and deduplicate any overlap.
            all_sigs.reverse();
            let mut seen = HashSet::with_capacity(all_sigs.len());
            all_sigs.retain(|(sig, _)| seen.insert(sig.clone()));
            return Ok(all_sigs);
        }
    }

    async fn fetch_public_pool_tx_batch(
        &self,
        program_id: &SolanaPubkey,
        sigs: &[(String, u64)],
    ) -> Result<Vec<PublicPoolTransaction>, RailError> {
        let program_b58 = program_id.to_base58();
        let mut txs = Vec::with_capacity(sigs.len());
        for (sig, slot) in sigs {
            let mut null_attempt = 0usize;
            let tx_val = loop {
                let v = self
                    .rpc_call(
                        "getTransaction",
                        serde_json::json!([
                            sig,
                            {
                                "encoding": "json",
                                "commitment": "confirmed",
                                "maxSupportedTransactionVersion": 1
                            }
                        ]),
                    )
                    .await?;
                if !v.is_null() {
                    break v;
                }
                if null_attempt < self.retry_policy.max_retries {
                    let delay = self.retry_policy.next_delay(null_attempt, None);
                    null_attempt += 1;
                    sleep_with_cancel(delay, None).await?;
                    continue;
                }
                // Never silently skip a confirmed non-errored signature returning `null` —
                // advancing `tail_cursor` past a missing/pruned tx would permanently corrupt sync
                // (Red-Team HIGH-1).
                return Err(RailError::Transport(format!(
                    "getTransaction returned null for confirmed pool signature {sig} at slot {slot} (RPC lagging or history pruned)"
                )));
            };
            if tx_val
                .pointer("/meta/err")
                .is_some_and(|v| !v.is_null())
            {
                continue;
            }
            let log_messages: Vec<String> = tx_val
                .pointer("/meta/logMessages")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();

            let program_instructions =
                extract_program_instructions_from_rpc_tx(&tx_val, &program_b58);
            txs.push(PublicPoolTransaction {
                signature: sig.clone(),
                slot: *slot,
                log_messages,
                program_instructions,
            });
        }
        Ok(txs)
    }

    async fn fetch_public_pool_txs(
        &self,
        tree_pda: &SolanaPubkey,
        program_id: &SolanaPubkey,
        after_slot: u64,
    ) -> Result<Vec<PublicPoolTransaction>, RailError> {
        let sigs = self
            .fetch_public_pool_signatures(tree_pda, after_slot, None)
            .await?;
        self.fetch_public_pool_tx_batch(program_id, &sigs).await
    }

    async fn fetch_latest_blockhash(&self) -> Result<[u8; 32], RailError> {
        let res = self
            .rpc_call(
                "getLatestBlockhash",
                serde_json::json!([{ "commitment": "confirmed" }]),
            )
            .await?;
        let bh_str = res
            .pointer("/value/blockhash")
            .and_then(Value::as_str)
            .ok_or_else(|| RailError::Transport("missing blockhash in RPC response".to_string()))?;
        let decoded = bs58::decode(bh_str)
            .into_vec()
            .map_err(|e| RailError::Protocol(format!("invalid blockhash base58: {e}")))?;
        decoded
            .try_into()
            .map_err(|_| RailError::Protocol("blockhash must be 32 bytes".to_string()))
    }

    async fn fetch_account_lamports(&self, pubkey: &SolanaPubkey) -> Result<u64, RailError> {
        let res = self
            .rpc_call(
                "getAccountInfo",
                serde_json::json!([pubkey.to_base58(), { "encoding": "base64", "commitment": "confirmed" }]),
            )
            .await?;
        Ok(res
            .pointer("/value/lamports")
            .and_then(Value::as_u64)
            .unwrap_or(0))
    }

    async fn fetch_owner_token_accounts(
        &self,
        owner: &SolanaPubkey,
    ) -> Result<Vec<ParsedTokenAccount>, RailError> {
        let mut parsed = Vec::new();
        for program_str in [SPL_TOKEN_PROGRAM_ID_STR, TOKEN_2022_PROGRAM_ID_STR] {
            let program_pk = SolanaPubkey::from_base58(program_str)
                .expect("static SPL / Token-2022 program ID");
            let res = self
                .rpc_call(
                    "getTokenAccountsByOwner",
                    serde_json::json!([
                        owner.to_base58(),
                        { "programId": program_str },
                        { "encoding": "base64", "commitment": "confirmed" }
                    ]),
                )
                .await?;
            let Some(entries) = res.get("value").and_then(Value::as_array) else {
                continue;
            };
            for entry in entries {
                let Some(addr_str) = entry.get("pubkey").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(addr_pk) = SolanaPubkey::from_base58(addr_str) else {
                    continue;
                };
                let lamports = entry
                    .pointer("/account/lamports")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let Some(data_b64) = entry
                    .pointer("/account/data/0")
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let Ok(raw) = BASE64.decode(data_b64) else {
                    continue;
                };
                parsed.push(parse_token_account_data(addr_pk, program_pk, lamports, &raw)?);
            }
        }
        Ok(parsed)
    }

    async fn send_raw_transaction(&self, tx_bytes: &[u8]) -> Result<String, RailError> {
        let b64 = BASE64.encode(tx_bytes);
        let res = self
            .rpc_call(
                "sendTransaction",
                serde_json::json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]),
            )
            .await?;
        res.as_str()
            .map(ToString::to_string)
            .ok_or_else(|| RailError::Transport("sendTransaction returned non-string signature".to_string()))
    }

    async fn fetch_rent_exemption_lamports(&self, data_len: usize) -> Result<u64, RailError> {
        let len_u64 = u64::try_from(data_len).map_err(|_| {
            RailError::Protocol("rent exemption data_len exceeds u64".to_string())
        })?;
        let res = self
            .rpc_call(
                "getMinimumBalanceForRentExemption",
                serde_json::json!([len_u64]),
            )
            .await?;
        res.as_u64().ok_or_else(|| {
            RailError::Transport(format!(
                "getMinimumBalanceForRentExemption({len_u64}) returned non-u64"
            ))
        })
    }

    async fn fetch_signature_status(
        &self,
        signature: &str,
    ) -> Result<SignatureConfirmationState, RailError> {
        if !is_valid_solana_signature(signature) {
            return Err(RailError::Protocol(format!(
                "invalid Solana transaction signature for getSignatureStatuses: '{signature}'"
            )));
        }
        let res = self
            .rpc_call(
                "getSignatureStatuses",
                serde_json::json!([[signature], { "searchTransactionHistory": true }]),
            )
            .await?;
        parse_signature_status_response(&res)
    }
}

/// Fail-closed privacy-preserving Solana JSON-RPC client implementing `PublicChainFeed`
/// exclusively over `zk_net_privacy::PrivacyTransport` (RFC 9458 OHTTP or embedded Arti Tor).
///
/// Security guarantees:
/// - Holds ZERO `reqwest::Client` handle — cannot fall back to clearnet IP connections.
/// - Enforces strict per-compartment `CompartmentIsolationKey` (maps 1:1 to Tor `IsolationToken`).
/// - Blocks `getMultipleAccounts` at runtime to prevent nullifier RPC clustering.
#[derive(Clone)]
pub struct PrivateSolanaRpcFeed {
    rpc_url: String,
    transport: Arc<dyn PrivacyTransport>,
    isolation: CompartmentIsolationKey,
    retry_policy: RpcRetryPolicy,
    cancel_check: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// Tracks sequential `PublicSyncStream` `getTransaction` calls across 8-tx chunks so we
    /// proactively rotate Tor circuits every `PROACTIVE_SYNC_CIRCUIT_ROTATE_EVERY` calls.
    public_sync_tx_counter: Arc<AtomicUsize>,
}

impl PrivateSolanaRpcFeed {
    pub fn new(
        rpc_url: impl Into<String>,
        transport: Arc<dyn PrivacyTransport>,
        isolation: CompartmentIsolationKey,
    ) -> Self {
        Self {
            rpc_url: rpc_url.into(),
            transport,
            isolation,
            retry_policy: RpcRetryPolicy::default(),
            cancel_check: None,
            public_sync_tx_counter: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn with_retry_policy(mut self, policy: RpcRetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    /// Attaches a session cancellation predicate (e.g., vault-lock epoch check) so HTTP `429` /
    /// transient backoff aborts promptly (`<= 25ms`) without stalling vault lock.
    pub fn with_cancel_check(mut self, cancel_check: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        self.cancel_check = Some(cancel_check);
        self
    }

    /// Returns a handle sharing the same privacy transport bound to a different compartment
    /// isolation key (e.g., dedicated Ghost Compartment or Stealth Receive circuit).
    pub fn with_isolation(&self, isolation: CompartmentIsolationKey) -> Self {
        Self {
            rpc_url: self.rpc_url.clone(),
            transport: Arc::clone(&self.transport),
            isolation,
            retry_policy: self.retry_policy,
            cancel_check: self.cancel_check.clone(),
            public_sync_tx_counter: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    pub fn isolation(&self) -> CompartmentIsolationKey {
        self.isolation
    }

    /// Runs `simulateTransaction` strictly over the active fail-closed privacy transport (NEVER
    /// broadcasts or spends funds).
    pub async fn simulate_transaction(&self, tx_bytes: &[u8]) -> Result<Value, RailError> {
        let b64 = BASE64.encode(tx_bytes);
        self.rpc_call(
            "simulateTransaction",
            serde_json::json!([
                b64,
                {
                    "encoding": "base64",
                    "commitment": "confirmed",
                    "sigVerify": true,
                    "replaceRecentBlockhash": false
                }
            ]),
        )
        .await
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, RailError> {
        if method == "getMultipleAccounts" {
            return Err(RailError::PrivacyViolation(
                "getMultipleAccounts is forbidden on PrivateSolanaRpcFeed (prevents nullifier RPC clustering)"
                    .to_string(),
            ));
        }
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let raw_body = serde_json::to_vec(&body)
            .map_err(|e| RailError::Transport(format!("RPC {method} serialize failed: {e}")))?;

        // STRICTLY ONLY idempotent read-only methods may retry or rotate Tor circuits;
        // state-mutating broadcasts (`sendTransaction`) NEVER auto-retry!
        let can_retry = is_idempotent_read_only_rpc_method(method);
        let mut attempt_isolation = self.isolation;
        let mut attempt = 0usize;
        loop {
            if let Some(ref check) = self.cancel_check {
                if check() {
                    return Err(RailError::Transport(format!(
                        "privacy RPC {method} aborted: vault locked or session cancelled"
                    )));
                }
            }

            let resp = match self
                .transport
                .send_request(
                    attempt_isolation,
                    PrivacyHttpRequest {
                        method: PrivacyHttpMethod::Post,
                        url: self.rpc_url.clone(),
                        content_type: Some("application/json".to_string()),
                        body: raw_body.clone(),
                        extra_headers: BTreeMap::new(),
                    },
                )
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    if can_retry
                        && is_retryable_net_privacy_error(&err)
                        && attempt < self.retry_policy.max_retries
                    {
                        self.transport.rotate_circuit(attempt_isolation);
                        if matches!(
                            self.isolation,
                            CompartmentIsolationKey::EphemeralOperation { .. }
                        ) {
                            attempt_isolation = CompartmentIsolationKey::EphemeralOperation {
                                op_id: uuid::Uuid::new_v4(),
                            };
                        }
                        let delay = self.retry_policy.next_delay(attempt, None);
                        attempt += 1;
                        sleep_with_cancel(delay, self.cancel_check.as_ref()).await?;
                        continue;
                    }
                    return Err(RailError::Transport(format!(
                        "privacy RPC {method} failed: {err}"
                    )));
                }
            };

            if can_retry
                && is_retryable_read_http_status(resp.status)
                && attempt < self.retry_policy.max_retries
            {
                self.transport.rotate_circuit(attempt_isolation);
                if matches!(
                    self.isolation,
                    CompartmentIsolationKey::EphemeralOperation { .. }
                ) {
                    attempt_isolation = CompartmentIsolationKey::EphemeralOperation {
                        op_id: uuid::Uuid::new_v4(),
                    };
                }
                let delay = self
                    .retry_policy
                    .next_delay(attempt, resp.retry_after_secs);
                attempt += 1;
                sleep_with_cancel(delay, self.cancel_check.as_ref()).await?;
                continue;
            }
            if !(200..300).contains(&resp.status) {
                return Err(RailError::Transport(format!(
                    "privacy RPC {method} failed: target HTTP status {}",
                    resp.status
                )));
            }

            let json: Value = serde_json::from_slice(&resp.body)
                .map_err(|e| RailError::Transport(format!("RPC {method} decode failed: {e}")))?;
            if let Some(err) = json.get("error") {
                if can_retry
                    && is_retryable_rpc_error(err)
                    && attempt < self.retry_policy.max_retries
                {
                    self.transport.rotate_circuit(attempt_isolation);
                    if matches!(
                        self.isolation,
                        CompartmentIsolationKey::EphemeralOperation { .. }
                    ) {
                        attempt_isolation = CompartmentIsolationKey::EphemeralOperation {
                            op_id: uuid::Uuid::new_v4(),
                        };
                    }
                    let delay = self
                        .retry_policy
                        .next_delay(attempt, resp.retry_after_secs);
                    attempt += 1;
                    sleep_with_cancel(delay, self.cancel_check.as_ref()).await?;
                    continue;
                }
                return Err(RailError::Transport(format!("RPC {method} error: {err}")));
            }
            return json
                .get("result")
                .cloned()
                .ok_or_else(|| RailError::Transport(format!("RPC {method} missing result")));
        }
    }

    async fn fetch_account_data_raw_with_slot(
        &self,
        pubkey: &SolanaPubkey,
    ) -> Result<(Vec<u8>, Option<u64>), RailError> {
        let result = self
            .rpc_call(
                "getAccountInfo",
                serde_json::json!([pubkey.to_base58(), { "encoding": "base64", "commitment": "confirmed" }]),
            )
            .await?;
        let context_slot = result.pointer("/context/slot").and_then(Value::as_u64);
        let data_b64 = result
            .get("value")
            .and_then(|v| v.get("data"))
            .and_then(|d| d.get(0))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RailError::Protocol(format!("account {} not found on-chain", pubkey.to_base58()))
            })?;
        let raw = BASE64
            .decode(data_b64)
            .map_err(|e| RailError::Protocol(format!("base64 decode account data: {e}")))?;
        Ok((raw, context_slot))
    }

    async fn fetch_account_data_raw(&self, pubkey: &SolanaPubkey) -> Result<Vec<u8>, RailError> {
        Ok(self.fetch_account_data_raw_with_slot(pubkey).await?.0)
    }
}

#[async_trait]
impl PublicChainFeed for PrivateSolanaRpcFeed {
    async fn fetch_tree_account(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<MerkleTreeAccountState, RailError> {
        let data = self.fetch_account_data_raw(tree_pda).await?;
        MerkleTreeAccountState::from_account_data(&data)
    }

    async fn fetch_tree_account_with_slot(
        &self,
        tree_pda: &SolanaPubkey,
    ) -> Result<(MerkleTreeAccountState, Option<u64>), RailError> {
        let (data, slot) = self.fetch_account_data_raw_with_slot(tree_pda).await?;
        Ok((MerkleTreeAccountState::from_account_data(&data)?, slot))
    }

    async fn fetch_global_config(
        &self,
        global_config_pda: &SolanaPubkey,
    ) -> Result<GlobalConfigState, RailError> {
        let data = self.fetch_account_data_raw(global_config_pda).await?;
        GlobalConfigState::from_account_data(&data)
    }

    async fn fetch_address_lookup_table(
        &self,
        alt_address: &SolanaPubkey,
    ) -> Result<AddressLookupTableAccount, RailError> {
        let data = self.fetch_account_data_raw(alt_address).await?;
        AddressLookupTableAccount::from_account_data(*alt_address, &data)
    }

    fn supports_chunked_sync(&self) -> bool {
        true
    }

    fn supports_frontier_sync(&self) -> bool {
        true
    }

    async fn fetch_recent_pool_signatures(
        &self,
        tree_pda: &SolanaPubkey,
        limit: usize,
    ) -> Result<Vec<(String, u64)>, RailError> {
        let page_limit = limit.clamp(1, 1000) as u64;
        let mut before: Option<String> = None;
        let mut confirmed = Vec::new();
        for _ in 0..3 {
            if let Some(ref check) = self.cancel_check {
                if check() {
                    return Err(RailError::Transport(
                        "frontier anchor scan aborted: vault locked or session cancelled"
                            .to_string(),
                    ));
                }
            }
            let mut opts = serde_json::Map::new();
            opts.insert("limit".to_string(), Value::from(page_limit));
            opts.insert("commitment".to_string(), Value::from("confirmed"));
            if let Some(ref b) = before {
                opts.insert("before".to_string(), Value::from(b.clone()));
            }
            let res = self
                .rpc_call(
                    "getSignaturesForAddress",
                    serde_json::json!([tree_pda.to_base58(), Value::Object(opts)]),
                )
                .await?;
            let entries = res.as_array().ok_or_else(|| {
                RailError::Transport("getSignaturesForAddress expected JSON array".to_string())
            })?;
            if entries.is_empty() {
                break;
            }
            let mut last_sig: Option<String> = None;
            for entry in entries {
                let sig = entry
                    .get("signature")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let slot = entry.get("slot").and_then(Value::as_u64).unwrap_or(0);
                let is_err = entry.get("err").is_some_and(|v| !v.is_null());
                if !sig.is_empty() {
                    last_sig = Some(sig.clone());
                    if !is_err && is_valid_solana_signature(&sig) {
                        confirmed.push((sig, slot));
                    }
                }
            }
            if !confirmed.is_empty() || (entries.len() as u64) < page_limit {
                break;
            }
            before = last_sig;
        }
        Ok(confirmed)
    }

    async fn fetch_public_pool_signatures(
        &self,
        tree_pda: &SolanaPubkey,
        after_slot: u64,
        until_signature: Option<&str>,
    ) -> Result<Vec<(String, u64)>, RailError> {
        let valid_until = until_signature.filter(|s| is_valid_solana_signature(s));
        let mut use_until = valid_until;
        let mut retried_without_until = false;

        loop {
            let mut all_sigs: Vec<(String, u64)> = Vec::new();
            let mut before: Option<String> = None;
            let mut until_failed = false;

            loop {
                if let Some(ref check) = self.cancel_check {
                    if check() {
                        return Err(RailError::Transport(
                            "sync signature scan aborted: vault locked or session cancelled"
                                .to_string(),
                        ));
                    }
                }
                let mut opts = serde_json::Map::new();
                opts.insert("limit".to_string(), Value::from(1000u64));
                opts.insert("commitment".to_string(), Value::from("confirmed"));
                if let Some(ref b) = before {
                    opts.insert("before".to_string(), Value::from(b.clone()));
                }
                if let Some(u) = use_until {
                    opts.insert("until".to_string(), Value::from(u));
                }
                let res = match self
                    .rpc_call(
                        "getSignaturesForAddress",
                        serde_json::json!([tree_pda.to_base58(), Value::Object(opts)]),
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(err)
                        if use_until.is_some()
                            && before.is_none()
                            && !retried_without_until
                            && is_invalid_until_signature_error(&err) =>
                    {
                        // Gracefully fall back ONLY when a pruned RPC explicitly rejects `until`
                        // on the first page (Red-Team HIGH-2).
                        until_failed = true;
                        break;
                    }
                    Err(err) => return Err(err),
                };
                let entries = res.as_array().ok_or_else(|| {
                    RailError::Transport("getSignaturesForAddress expected JSON array".to_string())
                })?;
                if entries.is_empty() {
                    break;
                }
                let mut reached_checkpoint = false;
                let mut last_sig: Option<String> = None;
                for entry in entries {
                    let sig = entry
                        .get("signature")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let slot = entry.get("slot").and_then(Value::as_u64).unwrap_or(0);
                    let is_err = entry.get("err").is_some_and(|v| !v.is_null());
                    last_sig = Some(sig.clone());
                    if Some(sig.as_str()) == valid_until {
                        reached_checkpoint = true;
                        break;
                    }
                    if slot < after_slot {
                        reached_checkpoint = true;
                        break;
                    }
                    if !is_err && !sig.is_empty() {
                        all_sigs.push((sig, slot));
                    }
                }
                if reached_checkpoint || entries.len() < 1000 {
                    break;
                }
                before = last_sig;
            }

            if until_failed {
                use_until = None;
                retried_without_until = true;
                continue;
            }

            all_sigs.reverse();
            let mut seen = HashSet::with_capacity(all_sigs.len());
            all_sigs.retain(|(sig, _)| seen.insert(sig.clone()));
            return Ok(all_sigs);
        }
    }

    async fn fetch_public_pool_tx_batch(
        &self,
        program_id: &SolanaPubkey,
        sigs: &[(String, u64)],
    ) -> Result<Vec<PublicPoolTransaction>, RailError> {
        let program_b58 = program_id.to_base58();
        let mut txs = Vec::with_capacity(sigs.len());
        for (tx_idx, (sig, slot)) in sigs.iter().enumerate() {
            if let Some(ref check) = self.cancel_check {
                if check() {
                    return Err(RailError::Transport(
                        "sync transaction fetch aborted: vault locked or session cancelled"
                            .to_string(),
                    ));
                }
            }
            if tx_idx > 0 && !cfg!(test) {
                sleep_with_cancel(
                    Duration::from_millis(SYNC_TX_INTER_REQUEST_PACING_MS),
                    self.cancel_check.as_ref(),
                )
                .await?;
            }
            let mut null_attempt = 0usize;
            let tx_val = loop {
                let v = self
                    .rpc_call(
                        "getTransaction",
                        serde_json::json!([
                            sig,
                            {
                                "encoding": "json",
                                "commitment": "confirmed",
                                "maxSupportedTransactionVersion": 1
                            }
                        ]),
                    )
                    .await?;
                if !v.is_null() {
                    break v;
                }
                if null_attempt < self.retry_policy.max_retries {
                    // Rotate circuit before retrying so a lagging geo-load-balanced RPC replica
                    // can be escaped cleanly (Red-Team LOW-3); still fails closed after max_retries.
                    self.transport.rotate_circuit(self.isolation);
                    let delay = self.retry_policy.next_delay(null_attempt, None);
                    null_attempt += 1;
                    sleep_with_cancel(delay, self.cancel_check.as_ref()).await?;
                    continue;
                }
                // Never silently skip a confirmed non-errored signature returning `null` —
                // advancing `tail_cursor` past a missing/pruned tx would permanently corrupt sync
                // (Red-Team HIGH-1).
                return Err(RailError::Transport(format!(
                    "getTransaction returned null for confirmed pool signature {sig} at slot {slot} (RPC lagging or history pruned)"
                )));
            };
            if self.isolation == CompartmentIsolationKey::PublicSyncStream {
                let completed = self
                    .public_sync_tx_counter
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                if completed.is_multiple_of(PROACTIVE_SYNC_CIRCUIT_ROTATE_EVERY) {
                    self.transport.rotate_circuit(self.isolation);
                }
            }
            if tx_val
                .pointer("/meta/err")
                .is_some_and(|v| !v.is_null())
            {
                continue;
            }
            let log_messages: Vec<String> = tx_val
                .pointer("/meta/logMessages")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let program_instructions =
                extract_program_instructions_from_rpc_tx(&tx_val, &program_b58);
            txs.push(PublicPoolTransaction {
                signature: sig.clone(),
                slot: *slot,
                log_messages,
                program_instructions,
            });
        }
        Ok(txs)
    }

    async fn fetch_public_pool_txs(
        &self,
        tree_pda: &SolanaPubkey,
        program_id: &SolanaPubkey,
        after_slot: u64,
    ) -> Result<Vec<PublicPoolTransaction>, RailError> {
        let sigs = self
            .fetch_public_pool_signatures(tree_pda, after_slot, None)
            .await?;
        self.fetch_public_pool_tx_batch(program_id, &sigs).await
    }

    async fn fetch_latest_blockhash(&self) -> Result<[u8; 32], RailError> {
        let res = self
            .rpc_call(
                "getLatestBlockhash",
                serde_json::json!([{ "commitment": "confirmed" }]),
            )
            .await?;
        let bh_str = res
            .pointer("/value/blockhash")
            .and_then(Value::as_str)
            .ok_or_else(|| RailError::Transport("missing blockhash in RPC response".to_string()))?;
        let decoded = bs58::decode(bh_str)
            .into_vec()
            .map_err(|e| RailError::Protocol(format!("invalid blockhash base58: {e}")))?;
        decoded
            .try_into()
            .map_err(|_| RailError::Protocol("blockhash must be 32 bytes".to_string()))
    }

    async fn fetch_account_lamports(&self, pubkey: &SolanaPubkey) -> Result<u64, RailError> {
        let res = self
            .rpc_call(
                "getAccountInfo",
                serde_json::json!([pubkey.to_base58(), { "encoding": "base64", "commitment": "confirmed" }]),
            )
            .await?;
        Ok(res
            .pointer("/value/lamports")
            .and_then(Value::as_u64)
            .unwrap_or(0))
    }

    async fn fetch_owner_token_accounts(
        &self,
        owner: &SolanaPubkey,
    ) -> Result<Vec<ParsedTokenAccount>, RailError> {
        let mut parsed = Vec::new();
        for program_str in [SPL_TOKEN_PROGRAM_ID_STR, TOKEN_2022_PROGRAM_ID_STR] {
            let program_pk = SolanaPubkey::from_base58(program_str)
                .expect("static SPL / Token-2022 program ID");
            let res = self
                .rpc_call(
                    "getTokenAccountsByOwner",
                    serde_json::json!([
                        owner.to_base58(),
                        { "programId": program_str },
                        { "encoding": "base64", "commitment": "confirmed" }
                    ]),
                )
                .await?;
            let Some(entries) = res.get("value").and_then(Value::as_array) else {
                continue;
            };
            for entry in entries {
                let Some(addr_str) = entry.get("pubkey").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(addr_pk) = SolanaPubkey::from_base58(addr_str) else {
                    continue;
                };
                let lamports = entry
                    .pointer("/account/lamports")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let Some(data_b64) = entry
                    .pointer("/account/data/0")
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let Ok(raw) = BASE64.decode(data_b64) else {
                    continue;
                };
                parsed.push(parse_token_account_data(addr_pk, program_pk, lamports, &raw)?);
            }
        }
        Ok(parsed)
    }

    async fn send_raw_transaction(&self, tx_bytes: &[u8]) -> Result<String, RailError> {
        let b64 = BASE64.encode(tx_bytes);
        let res = self
            .rpc_call(
                "sendTransaction",
                serde_json::json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]),
            )
            .await?;
        res.as_str()
            .map(ToString::to_string)
            .ok_or_else(|| {
                RailError::Transport("sendTransaction returned non-string signature".to_string())
            })
    }

    async fn fetch_rent_exemption_lamports(&self, data_len: usize) -> Result<u64, RailError> {
        let len_u64 = u64::try_from(data_len).map_err(|_| {
            RailError::Protocol("rent exemption data_len exceeds u64".to_string())
        })?;
        let res = self
            .rpc_call(
                "getMinimumBalanceForRentExemption",
                serde_json::json!([len_u64]),
            )
            .await?;
        res.as_u64().ok_or_else(|| {
            RailError::Transport(format!(
                "getMinimumBalanceForRentExemption({len_u64}) returned non-u64"
            ))
        })
    }

    async fn fetch_signature_status(
        &self,
        signature: &str,
    ) -> Result<SignatureConfirmationState, RailError> {
        if !is_valid_solana_signature(signature) {
            return Err(RailError::Protocol(format!(
                "invalid Solana transaction signature for getSignatureStatuses: '{signature}'"
            )));
        }
        let res = self
            .rpc_call(
                "getSignatureStatuses",
                serde_json::json!([[signature], { "searchTransactionHistory": true }]),
            )
            .await?;
        parse_signature_status_response(&res)
    }
}

/// Extracts all raw instruction byte payloads targeting `program_b58` from a Solana RPC
/// `getTransaction(..., encoding="json")` object (both top-level and CPI inner instructions).
pub fn extract_program_instructions_from_rpc_tx(tx_val: &Value, program_b58: &str) -> Vec<Vec<u8>> {
    let mut keys: Vec<String> = Vec::new();
    if let Some(arr) = tx_val
        .pointer("/transaction/message/accountKeys")
        .and_then(Value::as_array)
    {
        for k in arr {
            if let Some(s) = k.as_str() {
                keys.push(s.to_string());
            } else if let Some(s) = k.get("pubkey").and_then(Value::as_str) {
                keys.push(s.to_string());
            }
        }
    }
    // Append ALT loaded addresses for v0 transactions (`meta.loadedAddresses.{writable, readonly}`).
    for path in [
        "/meta/loadedAddresses/writable",
        "/meta/loadedAddresses/readonly",
    ] {
        if let Some(arr) = tx_val.pointer(path).and_then(Value::as_array) {
            for k in arr {
                if let Some(s) = k.as_str() {
                    keys.push(s.to_string());
                }
            }
        }
    }

    let mut out = Vec::new();
    let collect_ix = |ix: &Value, out: &mut Vec<Vec<u8>>| {
        let Some(prog_idx) = ix.get("programIdIndex").and_then(Value::as_u64) else {
            return;
        };
        if keys.get(prog_idx as usize).map(String::as_str) != Some(program_b58) {
            return;
        }
        if let Some(data_b58) = ix.get("data").and_then(Value::as_str) {
            if let Ok(bytes) = bs58::decode(data_b58).into_vec() {
                out.push(bytes);
            }
        }
    };

    if let Some(ixs) = tx_val
        .pointer("/transaction/message/instructions")
        .and_then(Value::as_array)
    {
        for ix in ixs {
            collect_ix(ix, &mut out);
        }
    }
    if let Some(inner_groups) = tx_val
        .pointer("/meta/innerInstructions")
        .and_then(Value::as_array)
    {
        for group in inner_groups {
            if let Some(ixs) = group.get("instructions").and_then(Value::as_array) {
                for ix in ixs {
                    collect_ix(ix, &mut out);
                }
            }
        }
    }
    out
}

/// Hydrates a `LocalPoseidonMerkleTree` from `PublicSyncCache` for `rail_id`.
///
/// If a public on-chain frontier snapshot is persisted for `rail_id`, reconstructs & cryptographically
/// re-verifies `LocalPoseidonMerkleTree::from_privacy_cash_frontier` (failing closed if the cached
/// frontier subtrees do not hash to `frontier_root`!) and replays only post-frontier commitments
/// (`>= frontier_base_index`) in milliseconds. Otherwise replays sequentially from leaf `0`.
pub fn hydrate_local_merkle_tree(
    cache: &PublicSyncCache,
    rail_id: &str,
) -> Result<LocalPoseidonMerkleTree, RailError> {
    let mut tree = if let Some(frontier) = cache
        .get_frontier_snapshot(rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?
    {
        LocalPoseidonMerkleTree::from_privacy_cash_frontier(
            frontier.base_index,
            &frontier.subtrees,
            frontier.frontier_root,
        )?
    } else {
        LocalPoseidonMerkleTree::new_privacy_cash()?
    };

    let existing = cache
        .load_commitments_from(rail_id, tree.frontier_base_index())
        .map_err(|e| RailError::Cache(e.to_string()))?;
    for rec in existing {
        if rec.leaf_index != tree.next_index() {
            return Err(RailError::Cache(format!(
                "non-sequential commitment in SQLite: expected {}, got {}",
                tree.next_index(),
                rec.leaf_index
            )));
        }
        tree.append(rec.commitment)?;
    }
    Ok(tree)
}

/// Cryptographically verifies an on-chain `MerkleTreeAccountState` left-frontier, commits it
/// atomically into `PublicSyncCache` together with its `(anchor_slot, anchor_signature)` overlap
/// checkpoint, and returns `(hydrated_tree, AssetSyncReport)`.
///
/// Fails closed with `RailError::MerkleRootMismatch` if `recomputed_root(next_index, subtrees) != root`,
/// BEFORE writing a single byte to SQLite.
#[allow(clippy::too_many_arguments)]
pub fn bootstrap_frontier_snapshot_sync(
    cache: &mut PublicSyncCache,
    network: NetworkKind,
    asset: &PrivacyCashAssetSpec,
    onchain_tree: &MerkleTreeAccountState,
    anchor_slot: u64,
    anchor_signature: Option<&str>,
) -> Result<(LocalPoseidonMerkleTree, AssetSyncReport), RailError> {
    let rail_id = cache_rail_id(network, asset);
    let tree = LocalPoseidonMerkleTree::from_privacy_cash_frontier(
        onchain_tree.next_index,
        &onchain_tree.subtrees,
        onchain_tree.root,
    )
    .map_err(|err| match err {
        RailError::MerkleRootMismatch {
            local_root_hex,
            onchain_root_hex,
            local_next_index,
            onchain_next_index,
            ..
        } => RailError::MerkleRootMismatch {
            rail_id: rail_id.clone(),
            local_root_hex,
            onchain_root_hex,
            local_next_index,
            onchain_next_index,
        },
        other => other,
    })?;

    let net_label = match network {
        NetworkKind::Mainnet => "mainnet",
        NetworkKind::Devnet => "devnet",
    };

    cache
        .init_frontier_snapshot(
            &rail_id,
            net_label,
            onchain_tree.next_index,
            &onchain_tree.subtrees,
            &onchain_tree.root,
            anchor_slot,
            anchor_signature,
        )
        .map_err(|e| RailError::Cache(e.to_string()))?;

    let total_nullifiers = cache
        .spent_nullifier_count_for_rail(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?;

    let report = AssetSyncReport {
        asset_symbol: asset.symbol.to_string(),
        rail_id,
        new_commitments: 0,
        new_nullifiers: 0,
        total_commitments: onchain_tree.next_index,
        total_nullifiers,
        onchain_next_index: onchain_tree.next_index,
        frontier_base_index: onchain_tree.next_index,
        last_signature: anchor_signature.map(ToString::to_string),
        local_root: tree.root(),
        onchain_root: onchain_tree.root,
        root_verified: true,
        max_deposit_amount: onchain_tree.max_deposit_amount,
    };

    Ok((tree, report))
}

/// Result of atomically persisting one chronological chunk of public pool transactions into
/// `PublicSyncCache` and advancing `LocalPoseidonMerkleTree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncChunkOutcome {
    pub new_commitments: u64,
    pub new_nullifiers: u64,
    pub last_slot: u64,
    pub last_signature: Option<String>,
    pub local_next_index: u64,
}

/// Synchronously applies ONE chronological chunk of public pool transactions into `PublicSyncCache`
/// and `LocalPoseidonMerkleTree` inside a single atomic SQLite transaction, persisting the
/// `(last_slot, last_leaf_index, last_root_hex, last_signature)` checkpoint so an interrupted or
/// rate-limited sync resumes cleanly from the next signature without re-fetching processed history.
///
/// NOTE: Does NOT write to `merkle_roots` — callers MUST finish with
/// `finalize_public_sync_root_verification` confirming the computed Poseidon root matches on-chain state.
#[allow(clippy::too_many_arguments)]
pub fn apply_public_sync_chunk(
    cache: &mut PublicSyncCache,
    local_tree: &mut LocalPoseidonMerkleTree,
    network: NetworkKind,
    asset: &PrivacyCashAssetSpec,
    txs: &[PublicPoolTransaction],
    prev_slot: u64,
    prev_signature: Option<&str>,
    chunk_tail_cursor: Option<(&str, u64)>,
) -> Result<SyncChunkOutcome, RailError> {
    let rail_id = cache_rail_id(network, asset);

    // Ensure in-memory tree matches SQLite frontier and is caught up with cached chunks (Red-Team LOW-1).
    let cached_frontier_base = cache
        .get_frontier_snapshot(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?
        .map(|f| f.base_index)
        .unwrap_or(0);
    let cached_next = cache
        .next_expected_leaf_index(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?;
    if local_tree.frontier_base_index() != cached_frontier_base
        || local_tree.next_index() > cached_next
    {
        *local_tree = hydrate_local_merkle_tree(cache, &rail_id)?;
    } else if local_tree.next_index() < cached_next {
        let missing = cache
            .load_commitments_from(&rail_id, local_tree.next_index())
            .map_err(|e| RailError::Cache(e.to_string()))?;
        for rec in missing {
            local_tree.append(rec.commitment)?;
        }
    }

    let expected_mint = if asset.is_native_sol {
        None
    } else {
        Some(asset.mint_pubkey(network))
    };

    let mut max_slot = prev_slot;
    let mut last_sig: Option<String> = prev_signature.map(ToString::to_string);
    let mut indexed_events: BTreeMap<u64, (EmittedCommitmentEvent, u64, String)> = BTreeMap::new();
    let mut nullifiers_batch: Vec<([u8; 32], u64, String)> = Vec::new();

    for tx in txs {
        if tx.slot >= max_slot {
            max_slot = tx.slot;
            if !tx.signature.is_empty() {
                last_sig = Some(tx.signature.clone());
            }
        }
        for ix_bytes in &tx.program_instructions {
            if let Some(parsed) = parse_transact_ix_data(ix_bytes)? {
                if parsed.is_spl == !asset.is_native_sol {
                    nullifiers_batch.push((
                        parsed.proof.input_nullifiers[0],
                        tx.slot,
                        tx.signature.clone(),
                    ));
                    nullifiers_batch.push((
                        parsed.proof.input_nullifiers[1],
                        tx.slot,
                        tx.signature.clone(),
                    ));
                }
            }
        }
        for ev in parse_commitment_events_from_logs(&tx.log_messages)? {
            if ev.mint_address == expected_mint && ev.index >= local_tree.next_index() {
                indexed_events
                    .entry(ev.index)
                    .or_insert((ev, tx.slot, tx.signature.clone()));
            }
        }
    }

    if let Some((tail_sig, tail_slot)) = chunk_tail_cursor {
        if tail_slot >= max_slot {
            max_slot = tail_slot;
            if !tail_sig.is_empty() {
                last_sig = Some(tail_sig.to_string());
            }
        }
    }

    // Build strictly contiguous batch starting at `local_tree.next_index()`.
    let mut to_insert = Vec::with_capacity(indexed_events.len());
    for (expected_idx, (idx, (ev, slot, sig))) in
        (local_tree.next_index()..).zip(indexed_events)
    {
        if idx != expected_idx {
            return Err(RailError::SyncGap {
                rail_id: rail_id.clone(),
                expected_leaf: expected_idx,
                observed_leaf: idx,
            });
        }
        to_insert.push(CommitmentRecord {
            rail_id: rail_id.clone(),
            leaf_index: ev.index,
            commitment: ev.commitment,
            encrypted_output: ev.encrypted_output,
            slot,
            tx_signature: sig,
        });
    }

    // Compute post-chunk tree state on a clone first so a tree error never leaves SQLite ahead,
    // then commit SQLite atomically and swap in the updated tree.
    let mut next_tree = local_tree.clone();
    for rec in &to_insert {
        next_tree.append(rec.commitment)?;
    }

    let net_label = match network {
        NetworkKind::Mainnet => "mainnet",
        NetworkKind::Devnet => "devnet",
    };
    let next_leaf_count = next_tree.next_index();
    let last_leaf = next_leaf_count.checked_sub(1);
    let root_hex = hex::encode(next_tree.root());

    let (new_commitments, new_nullifiers_usize) = cache
        .commit_sync_chunk(
            &rail_id,
            net_label,
            &to_insert,
            &nullifiers_batch,
            max_slot,
            last_leaf,
            &root_hex,
            last_sig.as_deref(),
        )
        .map_err(|e| RailError::Cache(e.to_string()))?;

    *local_tree = next_tree;

    Ok(SyncChunkOutcome {
        new_commitments,
        new_nullifiers: new_nullifiers_usize as u64,
        last_slot: max_slot,
        last_signature: last_sig,
        local_next_index: local_tree.next_index(),
    })
}

/// Cryptographically verifies that `local_tree`'s Poseidon Merkle root equals `onchain_tree.root`
/// (or sits in `onchain_tree.root_history`), records the verified root & checkpoint in
/// `PublicSyncCache`, and builds the final `AssetSyncReport`.
///
/// Security invariant (Red-Team CRITICAL-1): fails closed on any mismatch AND atomically rolls
/// back any unverified tail leaves/nullifiers/checkpoints in SQLite so forged RPC responses can
/// NEVER spoof balances or permanently brick the cache!
#[allow(clippy::too_many_arguments)]
pub fn finalize_public_sync_root_verification(
    cache: &mut PublicSyncCache,
    local_tree: &LocalPoseidonMerkleTree,
    network: NetworkKind,
    asset: &PrivacyCashAssetSpec,
    onchain_tree: &MerkleTreeAccountState,
    new_commitments: u64,
    new_nullifiers: u64,
    last_slot: u64,
    last_signature: Option<&str>,
) -> Result<AssetSyncReport, RailError> {
    let rail_id = cache_rail_id(network, asset);
    let local_root = local_tree.root();
    let root_verified =
        local_root == onchain_tree.root || onchain_tree.root_history.contains(&local_root);

    if !root_verified {
        let _ = cache.rollback_unverified_tail(&rail_id);
        return Err(RailError::MerkleRootMismatch {
            rail_id,
            local_root_hex: hex::encode(local_root),
            onchain_root_hex: hex::encode(onchain_tree.root),
            local_next_index: local_tree.next_index(),
            onchain_next_index: onchain_tree.next_index,
        });
    }

    let leaf_count = local_tree.next_index();
    let last_leaf = leaf_count.checked_sub(1);
    let root_hex = hex::encode(local_root);
    let net_label = match network {
        NetworkKind::Mainnet => "mainnet",
        NetworkKind::Devnet => "devnet",
    };

    cache
        .record_merkle_root(
            &rail_id,
            local_tree.root_index() as u64,
            &local_root,
            leaf_count,
        )
        .map_err(|e| RailError::Cache(e.to_string()))?;
    cache
        .upsert_checkpoint_with_signature(
            &rail_id,
            net_label,
            last_slot,
            last_leaf,
            &root_hex,
            last_signature,
        )
        .map_err(|e| RailError::Cache(e.to_string()))?;

    let total_commitments = local_tree.next_index();
    let total_nullifiers = cache
        .spent_nullifier_count_for_rail(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?;

    Ok(AssetSyncReport {
        asset_symbol: asset.symbol.to_string(),
        rail_id,
        new_commitments,
        new_nullifiers,
        total_commitments,
        total_nullifiers,
        onchain_next_index: onchain_tree.next_index,
        frontier_base_index: local_tree.frontier_base_index(),
        last_signature: last_signature.map(ToString::to_string),
        local_root,
        onchain_root: onchain_tree.root,
        root_verified,
        max_deposit_amount: onchain_tree.max_deposit_amount,
    })
}

/// Synchronously applies a fetched public on-chain snapshot + transaction stream into
/// `PublicSyncCache` and `LocalPoseidonMerkleTree`, verifying root consistency.
///
/// Keeping this synchronous allows callers to hold a `std::sync::MutexGuard<PublicSyncCache>`
/// without ever crossing an `.await` point.
pub fn apply_public_sync_snapshot(
    cache: &mut PublicSyncCache,
    local_tree: &mut LocalPoseidonMerkleTree,
    network: NetworkKind,
    asset: &PrivacyCashAssetSpec,
    onchain_tree: &MerkleTreeAccountState,
    txs: &[PublicPoolTransaction],
    after_slot: u64,
) -> Result<AssetSyncReport, RailError> {
    let rail_id = cache_rail_id(network, asset);
    let existing_sig = cache
        .get_checkpoint(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?
        .and_then(|c| c.last_signature);

    // Ensure in-memory tree matches SQLite frontier and is caught up with cached chunks (Red-Team LOW-1).
    let cached_frontier_base = cache
        .get_frontier_snapshot(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?
        .map(|f| f.base_index)
        .unwrap_or(0);
    let cached_next = cache
        .next_expected_leaf_index(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?;
    if local_tree.frontier_base_index() != cached_frontier_base
        || local_tree.next_index() > cached_next
    {
        *local_tree = hydrate_local_merkle_tree(cache, &rail_id)?;
    } else if local_tree.next_index() < cached_next {
        let missing = cache
            .load_commitments_from(&rail_id, local_tree.next_index())
            .map_err(|e| RailError::Cache(e.to_string()))?;
        for rec in missing {
            local_tree.append(rec.commitment)?;
        }
    }

    let mut working_tree = local_tree.clone();
    let (new_commitments, new_nullifiers, max_slot, last_sig) =
        if working_tree.next_index() < onchain_tree.next_index {
            let outcome = match apply_public_sync_chunk(
                cache,
                &mut working_tree,
                network,
                asset,
                txs,
                after_slot,
                existing_sig.as_deref(),
                None,
            ) {
                Ok(o) => o,
                Err(err) => {
                    let _ = cache.rollback_unverified_tail(&rail_id);
                    return Err(err);
                }
            };
            (
                outcome.new_commitments,
                outcome.new_nullifiers,
                outcome.last_slot,
                outcome.last_signature,
            )
        } else {
            (0, 0, after_slot, existing_sig)
        };

    let report = finalize_public_sync_root_verification(
        cache,
        &working_tree,
        network,
        asset,
        onchain_tree,
        new_commitments,
        new_nullifiers,
        max_slot,
        last_sig.as_deref(),
    )?;
    *local_tree = working_tree;
    Ok(report)
}

/// Performs a 100% leak-free sequential public sync for a single Privacy Cash asset tree:
/// 1. Hydrates `local_tree` from `PublicSyncCache` if needed.
/// 2. Reads public on-chain `MerkleTreeAccount` & confirmed public pool transactions.
/// 3. Appends strictly sequential commitments AND all public spent nullifiers into `PublicSyncCache`.
/// 4. Advances `local_tree` and verifies its computed Poseidon root matches on-chain state.
pub async fn sync_asset_tree_public(
    chain: &dyn PublicChainFeed,
    cache: &mut PublicSyncCache,
    local_tree: &mut LocalPoseidonMerkleTree,
    network: NetworkKind,
    program_id: &SolanaPubkey,
    asset: &PrivacyCashAssetSpec,
) -> Result<AssetSyncReport, RailError> {
    let rail_id = cache_rail_id(network, asset);
    let tree_pda = if asset.is_native_sol {
        derive_sol_tree_pda(program_id)?.0
    } else {
        derive_spl_tree_pda(program_id, &asset.mint_pubkey(network))?.0
    };

    let onchain_tree = chain.fetch_tree_account(&tree_pda).await?;
    let after_slot = cache
        .get_checkpoint(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?
        .map(|c| c.last_slot)
        .unwrap_or(0);

    let txs = if local_tree.next_index() < onchain_tree.next_index {
        chain
            .fetch_public_pool_txs(&tree_pda, program_id, after_slot)
            .await?
    } else {
        Vec::new()
    };

    apply_public_sync_snapshot(
        cache,
        local_tree,
        network,
        asset,
        &onchain_tree,
        &txs,
        after_slot,
    )
}

/// Scans `PublicSyncCache` strictly locally in RAM to discover owned unspent UTXOs for `asset`
/// using `keys` and checks spent nullifiers 100% locally against `PublicSyncCache` (ZERO RPC!).
///
/// Security invariant (Red-Team CRITICAL-1): strictly bounds scanning to leaves covered by a
/// cryptographically verified on-chain Poseidon Merkle root (`leaf_index < verified_leaf_count`)
/// so unverified partial-sync chunks can NEVER spoof balances or inject replayed notes.
pub fn scan_local_unspent_utxos(
    cache: &PublicSyncCache,
    keys: &PrivacyCashKeyBundle,
    network: NetworkKind,
    asset: &PrivacyCashAssetSpec,
) -> Result<Vec<ShieldedUtxo>, RailError> {
    let rail_id = cache_rail_id(network, asset);
    let verified_leaf_count = cache
        .verified_leaf_count_for_rail(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?;
    if verified_leaf_count == 0 {
        return Ok(Vec::new());
    }
    let frontier_base = cache
        .get_frontier_snapshot(&rail_id)
        .map_err(|e| RailError::Cache(e.to_string()))?
        .map(|f| f.base_index)
        .unwrap_or(0);
    let expected_mint = asset.mint_pubkey(network);
    let commitments = cache
        .load_commitments_range(&rail_id, frontier_base, verified_leaf_count)
        .map_err(|e| RailError::Cache(e.to_string()))?;

    let mut unspent = Vec::new();
    for rec in commitments {
        if let Some(utxo) =
            try_decrypt_owned_utxo(keys, &rec.encrypted_output, rec.leaf_index, &rec.commitment)
        {
            if utxo.amount == 0 || utxo.mint != expected_mint {
                continue;
            }
            let kp = keys
                .utxo_keypair(utxo.version)
                .ok_or_else(|| RailError::Crypto("missing matching UTXO key version".to_string()))?;
            let nullifier = utxo.nullifier_be(kp)?;
            let spent = cache
                .is_nullifier_spent(&rail_id, &nullifier)
                .map_err(|e| RailError::Cache(e.to_string()))?;
            if !spent {
                unspent.push(utxo);
            }
        }
    }

    Ok(unspent)
}

/// Fetches the on-chain `GlobalConfig` for `program_id`.
pub async fn fetch_onchain_global_config(
    chain: &dyn PublicChainFeed,
    program_id: &SolanaPubkey,
) -> Result<GlobalConfigState, RailError> {
    let (global_config_pda, _) = derive_global_config_pda(program_id)?;
    chain.fetch_global_config(&global_config_pda).await
}
