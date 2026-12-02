//! Desktop Zero-Key Chrome Companion Bridge service.
//!
//! Security guarantees enforced on EVERY request:
//! 1. **Strict Origin Validation:** Re-canonicalizes and validates `req.origin` in Rust (never
//!    blindly trusts IPC strings). Rejects `file://`, `chrome-extension://`, `data:`, `javascript:`,
//!    non-localhost plain `http://`, paths, queries, fragments, and credentials.
//! 2. **Strict Per-Origin Ghost Binding (`zk_wallet_core::policy::check_origin_binding`):**
//!    Every website origin is locked 1:1 to its bound active Ghost Compartment. Unbound origins,
//!    cross-origin requests, pubkey mismatches, and retired Ghosts are unconditionally rejected.
//! 3. **Mandatory Explicit User Approval:** `SignMessage`, `SignTransaction`, `SignAllTransactions`,
//!    and `SignAndSendTransaction` ALWAYS pause on `BridgeApprovalGate::request_approval(...)`
//!    (ZERO silent auto-signing).
//! 4. **Zero Key Leakage:** Only public addresses, Ed25519 signatures, and signed transactions ever
//!    leave `UnlockedVault`; private seeds, mnemonics, and viewing keys NEVER cross IPC.

use crate::protocol::{
    wallet_standard_chain_for_network, BridgeErrorCode, BridgeRequestEnvelope,
    BridgeRequestPayload, BridgeResponseData, BridgeResponseEnvelope, BRIDGE_PROTOCOL_VERSION,
    MAX_SIGN_ALL_TX_BATCH, MAX_SIGN_MESSAGE_BYTES,
};
use crate::tx_signer::{inspect_tx_for_ghost_signing, sign_solana_wire_tx, TxInspectionSummary};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;
use uuid::Uuid;
use zk_net_privacy::CompartmentIsolationKey;
use zk_privacy_rails::{PrivateSolanaRpcFeed, PublicChainFeed};
use zk_wallet_core::ghost::{canonicalize_origin, GhostCompartment, GhostStatus};
use zk_wallet_core::policy::{check_ghost_sign, check_origin_binding, PolicyViolation};
use zk_wallet_core::{SolanaPubkey, UnlockedVault, WalletError};

/// Default timeout waiting for the desktop user to approve or reject a signing prompt.
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Strict upper bound on `PrivacyRpcBridgeBroadcaster::broadcast_signed_tx` (120s — strictly
/// exceeds `MAX_BROADCAST_JITTER_MS (25s) + ArtiTorConfig.timeout (90s) = 115s`) so worst-case
/// `DEFAULT_APPROVAL_TIMEOUT (120s) + DEFAULT_BROADCAST_TIMEOUT (120s) = 240s` strictly stays
/// below `IPC_IO_TIMEOUT (250s) < NATIVE_CALL_TIMEOUT_MS (255s) < PAGE_RPC_TIMEOUT_MS (260s)`.
pub const DEFAULT_BROADCAST_TIMEOUT: Duration = Duration::from_secs(120);

/// Strict upper bound on simultaneously queued pending desktop approval prompts (prevents spam DoS).
pub const MAX_PENDING_APPROVALS: usize = 16;

/// Human-readable operation summary shown in the Desktop App approval modal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalOperation {
    Connect,
    SignMessage {
        message_len: usize,
        utf8_preview: Option<String>,
        message_sha256_hex: String,
    },
    SignTransaction {
        summary: TxInspectionSummary,
    },
    SignAllTransactions {
        summaries: Vec<TxInspectionSummary>,
    },
    SignAndSendTransaction {
        summary: TxInspectionSummary,
    },
}

/// Explicit approval prompt surfaced to the user in the Desktop App before any signing occurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeApprovalRequest {
    /// Server-generated unforgeable UUIDv4 identifying this exact approval prompt.
    ///
    /// NEVER derived from caller-supplied IPC `req.id` (prevents `request_id` collision hijacking).
    pub approval_id: String,
    /// Original wire correlation ID (informational only; never used as queue key).
    pub request_id: String,
    pub canonical_origin: String,
    pub ghost_id: String,
    pub ghost_label: String,
    pub ghost_pubkey: String,
    pub operation: ApprovalOperation,
}

/// User decision returned by `BridgeApprovalGate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approved,
    Rejected,
}

/// Async user-confirmation gate required before any signing or non-silent connection proceeds.
#[async_trait]
pub trait BridgeApprovalGate: Send + Sync {
    async fn request_approval(&self, req: BridgeApprovalRequest) -> ApprovalDecision;
}

/// Fail-closed broadcaster for `solana:signAndSendTransaction` routing strictly through
/// the bound Ghost Compartment's isolated `PrivacyTransport` circuit.
#[async_trait]
pub trait BridgeTxBroadcaster: Send + Sync {
    async fn broadcast_signed_tx(
        &self,
        ghost_id: Uuid,
        signed_tx_bytes: &[u8],
    ) -> Result<String, String>;
}

/// Production `BridgeTxBroadcaster` backed by `PrivateSolanaRpcFeed` (OHTTP / Arti Tor),
/// isolating each Ghost Compartment onto its own `CompartmentIsolationKey::GhostCompartment`.
pub struct PrivacyRpcBridgeBroadcaster {
    base_feed: PrivateSolanaRpcFeed,
}

impl PrivacyRpcBridgeBroadcaster {
    pub fn new(base_feed: PrivateSolanaRpcFeed) -> Self {
        Self { base_feed }
    }
}

#[async_trait]
impl BridgeTxBroadcaster for PrivacyRpcBridgeBroadcaster {
    async fn broadcast_signed_tx(
        &self,
        ghost_id: Uuid,
        signed_tx_bytes: &[u8],
    ) -> Result<String, String> {
        let isolated_feed = self
            .base_feed
            .with_isolation(CompartmentIsolationKey::GhostCompartment { ghost_id });
        tokio::time::timeout(
            DEFAULT_BROADCAST_TIMEOUT,
            isolated_feed.send_raw_transaction(signed_tx_bytes),
        )
        .await
        .map_err(|_| {
            format!(
                "privacy RPC broadcast timed out after {}s",
                DEFAULT_BROADCAST_TIMEOUT.as_secs()
            )
        })?
        .map_err(|e| e.to_string())
    }
}

/// Callback notified whenever a new explicit Chrome Bridge approval prompt enters the queue.
pub type PromptNotifyCallback = Arc<dyn Fn(&BridgeApprovalRequest) + Send + Sync>;

struct PendingApprovalEntry {
    approval_id: String,
    request: BridgeApprovalRequest,
    tx: oneshot::Sender<ApprovalDecision>,
}

/// Thread-safe, strictly FIFO-ordered, bounded pending approval queue used by the Tauri Desktop App UI.
///
/// Security invariants:
/// - Assigns a fresh server-generated UUIDv4 `approval_id` on enqueue so untrusted callers can
///   NEVER overwrite or hijack an in-flight approval prompt via duplicate `req.id`.
/// - Strictly FIFO (`VecDeque`) so incoming prompts from other tabs can NEVER reorder the front
///   prompt under the user's cursor.
/// - Hard-capped at `MAX_PENDING_APPROVALS` (failing closed to `Rejected` when saturated).
/// - Supports immediate bulk revocation on vault lock (`reject_all`) or Ghost retirement
///   (`reject_for_ghost`).
pub struct DesktopApprovalQueue {
    pending: Mutex<VecDeque<PendingApprovalEntry>>,
    timeout: Duration,
    on_new_prompt: Option<PromptNotifyCallback>,
}

impl DesktopApprovalQueue {
    pub fn new(timeout: Duration, on_new_prompt: Option<PromptNotifyCallback>) -> Self {
        Self {
            pending: Mutex::new(VecDeque::new()),
            timeout,
            on_new_prompt,
        }
    }

    /// Lists all currently pending user approval requests in strict FIFO order for Desktop App UI.
    pub fn list_pending(&self) -> Vec<BridgeApprovalRequest> {
        self.pending
            .lock()
            .map(|g| g.iter().map(|e| e.request.clone()).collect())
            .unwrap_or_default()
    }

    /// Resolves a pending request strictly by its server-generated `approval_id`.
    pub fn resolve(&self, approval_id: &str, approved: bool) -> bool {
        let removed = self.pending.lock().ok().and_then(|mut g| {
            let pos = g.iter().position(|e| e.approval_id == approval_id)?;
            g.remove(pos)
        });
        if let Some(entry) = removed {
            let decision = if approved {
                ApprovalDecision::Approved
            } else {
                ApprovalDecision::Rejected
            };
            let _ = entry.tx.send(decision);
            true
        } else {
            false
        }
    }

    /// Immediately rejects and clears ALL pending approval prompts (called on `lock_vault`).
    pub fn reject_all(&self) -> usize {
        let drained: Vec<PendingApprovalEntry> = self
            .pending
            .lock()
            .map(|mut g| g.drain(..).collect())
            .unwrap_or_default();
        let count = drained.len();
        for entry in drained {
            let _ = entry.tx.send(ApprovalDecision::Rejected);
        }
        count
    }

    /// Immediately rejects and removes all pending prompts targeting `ghost_id`
    /// (called on `retire_ghost_compartment`).
    pub fn reject_for_ghost(&self, ghost_id: Uuid) -> usize {
        let target = ghost_id.to_string();
        let mut rejected = Vec::new();
        if let Ok(mut guard) = self.pending.lock() {
            let mut i = 0;
            while i < guard.len() {
                if guard[i].request.ghost_id == target {
                    if let Some(entry) = guard.remove(i) {
                        rejected.push(entry);
                    }
                } else {
                    i += 1;
                }
            }
        }
        let count = rejected.len();
        for entry in rejected {
            let _ = entry.tx.send(ApprovalDecision::Rejected);
        }
        count
    }
}

#[async_trait]
impl BridgeApprovalGate for DesktopApprovalQueue {
    async fn request_approval(&self, mut req: BridgeApprovalRequest) -> ApprovalDecision {
        // Always assign a fresh unforgeable server-side `approval_id`, never trusting caller IDs.
        let approval_id = Uuid::new_v4().to_string();
        req.approval_id = approval_id.clone();

        let (tx, rx) = oneshot::channel();
        {
            let Ok(mut guard) = self.pending.lock() else {
                return ApprovalDecision::Rejected;
            };
            if guard.len() >= MAX_PENDING_APPROVALS {
                return ApprovalDecision::Rejected;
            }
            guard.push_back(PendingApprovalEntry {
                approval_id: approval_id.clone(),
                request: req.clone(),
                tx,
            });
        }
        if let Some(ref notify) = self.on_new_prompt {
            notify(&req);
        }
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(decision)) => decision,
            _ => {
                if let Ok(mut guard) = self.pending.lock() {
                    if let Some(pos) = guard.iter().position(|e| e.approval_id == approval_id) {
                        guard.remove(pos);
                    }
                }
                ApprovalDecision::Rejected
            }
        }
    }
}

/// Validates and canonicalizes a Chrome Bridge website origin strictly in Rust.
///
/// Enforces:
/// - `https://host[:port]` for all remote origins.
/// - `http://localhost[:port]` or `http://127.0.0.1[:port]` ONLY for local dev dApps.
/// - Rejects `file://`, `chrome-extension://`, `data:`, `javascript:`, `http://<non-local>`,
///   paths, queries, fragments, credentials, and whitespace.
pub fn validate_bridge_origin(raw: &str) -> Result<(String, [u8; 32]), String> {
    let (canonical, hash) = canonicalize_origin(raw).map_err(|e| e.to_string())?;
    if let Some(rest) = canonical.strip_prefix("http://") {
        let host = rest.split(':').next().unwrap_or_default();
        if host != "localhost" && host != "127.0.0.1" {
            return Err(
                "non-localhost http:// origins are rejected by Chrome Bridge (HTTPS required)"
                    .to_string(),
            );
        }
    }
    Ok((canonical, hash))
}

/// Core desktop bridge handler executing Wallet Standard requests against an `UnlockedVault`
/// with strict `policy.rs` per-origin binding and mandatory explicit user approvals.
pub struct DesktopBridgeService {
    unlocked_vault: Arc<Mutex<Option<UnlockedVault>>>,
    approval_gate: Arc<dyn BridgeApprovalGate>,
    broadcaster: Mutex<Option<Arc<dyn BridgeTxBroadcaster>>>,
    connected_sessions: Mutex<HashSet<(String, Uuid)>>,
}

impl DesktopBridgeService {
    pub fn new(
        unlocked_vault: Arc<Mutex<Option<UnlockedVault>>>,
        approval_gate: Arc<dyn BridgeApprovalGate>,
        broadcaster: Option<Arc<dyn BridgeTxBroadcaster>>,
    ) -> Self {
        Self {
            unlocked_vault,
            approval_gate,
            broadcaster: Mutex::new(broadcaster),
            connected_sessions: Mutex::new(HashSet::new()),
        }
    }

    pub fn set_broadcaster(&self, broadcaster: Option<Arc<dyn BridgeTxBroadcaster>>) {
        if let Ok(mut guard) = self.broadcaster.lock() {
            *guard = broadcaster;
        }
    }

    /// Clears all active dApp connected sessions (must be invoked when locking the Desktop Vault).
    pub fn clear_all_sessions(&self) {
        if let Ok(mut sessions) = self.connected_sessions.lock() {
            sessions.clear();
        }
    }

    /// Revokes any connected dApp session bound to `ghost_id` (must be invoked on Ghost retirement).
    pub fn revoke_ghost(&self, ghost_id: Uuid) {
        if let Ok(mut sessions) = self.connected_sessions.lock() {
            sessions.retain(|(_, id)| *id != ghost_id);
        }
    }

    /// Processes a single framed `BridgeRequestEnvelope` and returns a zero-key `BridgeResponseEnvelope`.
    pub async fn handle_request(&self, req: BridgeRequestEnvelope) -> BridgeResponseEnvelope {
        let req_id = req.id.clone();

        if matches!(req.payload, BridgeRequestPayload::Ping) {
            let (unlocked, network) = match self.unlocked_vault.lock() {
                Ok(guard) => match guard.as_ref() {
                    Some(v) => (true, Some(v.network())),
                    None => (false, None),
                },
                Err(_) => {
                    return BridgeResponseEnvelope::err(
                        req_id,
                        BridgeErrorCode::InternalError,
                        "vault lock unavailable",
                    );
                }
            };
            return BridgeResponseEnvelope::ok(
                req_id,
                BridgeResponseData::Pong {
                    protocol_version: BRIDGE_PROTOCOL_VERSION,
                    desktop_unlocked: unlocked,
                    network,
                },
            );
        }

        // Every non-Ping request MUST present a strictly valid canonical website origin.
        let (canonical_origin, origin_hash) = match validate_bridge_origin(&req.origin) {
            Ok(pair) => pair,
            Err(msg) => {
                return BridgeResponseEnvelope::err(req_id, BridgeErrorCode::InvalidOrigin, msg);
            }
        };

        if matches!(req.payload, BridgeRequestPayload::Disconnect) {
            if let Ok(mut sessions) = self.connected_sessions.lock() {
                sessions.retain(|(orig, _)| orig != &canonical_origin);
            }
            return BridgeResponseEnvelope::ok(
                req_id,
                BridgeResponseData::Disconnected {
                    bound_origin: canonical_origin,
                },
            );
        }

        // Resolve the bound Ghost Compartment strictly via `zk_wallet_core::policy::check_origin_binding`.
        let (ghost, network) = match self.resolve_bound_ghost(&canonical_origin, origin_hash) {
            Ok(found) => found,
            Err((code, msg)) => return BridgeResponseEnvelope::err(req_id, code, msg),
        };
        let chains = vec![wallet_standard_chain_for_network(network).to_string()];

        match req.payload {
            BridgeRequestPayload::Ping | BridgeRequestPayload::Disconnect => unreachable!(),
            BridgeRequestPayload::GetBoundAccount => BridgeResponseEnvelope::ok(
                req_id,
                BridgeResponseData::BoundAccount {
                    ghost_id: ghost.id.to_string(),
                    label: ghost.label,
                    pubkey_base58: ghost.pubkey.to_base58(),
                    bound_origin: canonical_origin,
                    chains,
                },
            ),
            BridgeRequestPayload::Connect { silent } => {
                let already_connected = self
                    .connected_sessions
                    .lock()
                    .map(|s| s.contains(&(canonical_origin.clone(), ghost.id)))
                    .unwrap_or(false);

                if !already_connected {
                    if silent {
                        return BridgeResponseEnvelope::err(
                            req_id,
                            BridgeErrorCode::NotConnected,
                            "origin has no active approved session (explicit connect required)",
                        );
                    }
                    let decision = self
                        .approval_gate
                        .request_approval(BridgeApprovalRequest {
                            approval_id: Uuid::new_v4().to_string(),
                            request_id: req_id.clone(),
                            canonical_origin: canonical_origin.clone(),
                            ghost_id: ghost.id.to_string(),
                            ghost_label: ghost.label.clone(),
                            ghost_pubkey: ghost.pubkey.to_base58(),
                            operation: ApprovalOperation::Connect,
                        })
                        .await;
                    if decision != ApprovalDecision::Approved {
                        return BridgeResponseEnvelope::err(
                            req_id,
                            BridgeErrorCode::UserRejected,
                            "user rejected connection request",
                        );
                    }
                    if let Ok(mut sessions) = self.connected_sessions.lock() {
                        sessions.insert((canonical_origin.clone(), ghost.id));
                    }
                }

                BridgeResponseEnvelope::ok(
                    req_id,
                    BridgeResponseData::Connected {
                        ghost_id: ghost.id.to_string(),
                        label: ghost.label,
                        pubkey_base58: ghost.pubkey.to_base58(),
                        bound_origin: canonical_origin,
                        chains,
                    },
                )
            }
            BridgeRequestPayload::SignMessage {
                account_pubkey,
                message_b64,
            } => {
                if let Err((code, msg)) = self.verify_connected_account(
                    &canonical_origin,
                    &ghost,
                    &account_pubkey,
                ) {
                    return BridgeResponseEnvelope::err(req_id, code, msg);
                }

                let msg_bytes = match BASE64.decode(&message_b64) {
                    Ok(b) if b.len() <= MAX_SIGN_MESSAGE_BYTES => b,
                    Ok(_) => {
                        return BridgeResponseEnvelope::err(
                            req_id,
                            BridgeErrorCode::InvalidRequest,
                            format!("message exceeds {} byte limit", MAX_SIGN_MESSAGE_BYTES),
                        );
                    }
                    Err(_) => {
                        return BridgeResponseEnvelope::err(
                            req_id,
                            BridgeErrorCode::InvalidRequest,
                            "invalid base64 message payload",
                        );
                    }
                };

                let preview = std::str::from_utf8(&msg_bytes)
                    .ok()
                    .map(|s| s.chars().take(160).collect::<String>());
                let digest_hex = {
                    use sha2::{Digest, Sha256};
                    hex::encode(Sha256::digest(&msg_bytes))
                };

                // Mandatory explicit user approval — ZERO silent auto-signing.
                let decision = self
                    .approval_gate
                    .request_approval(BridgeApprovalRequest {
                        approval_id: Uuid::new_v4().to_string(),
                        request_id: req_id.clone(),
                        canonical_origin: canonical_origin.clone(),
                        ghost_id: ghost.id.to_string(),
                        ghost_label: ghost.label.clone(),
                        ghost_pubkey: ghost.pubkey.to_base58(),
                        operation: ApprovalOperation::SignMessage {
                            message_len: msg_bytes.len(),
                            utf8_preview: preview,
                            message_sha256_hex: digest_hex,
                        },
                    })
                    .await;
                if decision != ApprovalDecision::Approved {
                    return BridgeResponseEnvelope::err(
                        req_id,
                        BridgeErrorCode::UserRejected,
                        "user rejected message signing request",
                    );
                }

                // Re-verify policy & retirement right before touching the key (TOCTOU guard!).
                match self.sign_message_verified(ghost.id, origin_hash, &msg_bytes) {
                    Ok(sig_bytes) => BridgeResponseEnvelope::ok(
                        req_id,
                        BridgeResponseData::SignedMessage {
                            signed_message_b64: BASE64.encode(&msg_bytes),
                            signature_b64: BASE64.encode(sig_bytes),
                            account_pubkey: ghost.pubkey.to_base58(),
                        },
                    ),
                    Err((code, msg)) => BridgeResponseEnvelope::err(req_id, code, msg),
                }
            }
            BridgeRequestPayload::SignTransaction {
                account_pubkey,
                transaction_b64,
                chain,
            } => {
                if let Err((code, msg)) = self.verify_connected_and_chain(
                    &canonical_origin,
                    &ghost,
                    &account_pubkey,
                    chain.as_deref(),
                    network,
                ) {
                    return BridgeResponseEnvelope::err(req_id, code, msg);
                }

                let tx_bytes = match BASE64.decode(&transaction_b64) {
                    Ok(b) => b,
                    Err(_) => {
                        return BridgeResponseEnvelope::err(
                            req_id,
                            BridgeErrorCode::InvalidTransaction,
                            "invalid base64 transaction payload",
                        );
                    }
                };
                let parsed = match inspect_tx_for_ghost_signing(&tx_bytes, ghost.pubkey) {
                    Ok(p) => p,
                    Err(e) => {
                        return BridgeResponseEnvelope::err(
                            req_id,
                            BridgeErrorCode::InvalidTransaction,
                            e.to_string(),
                        );
                    }
                };

                // Mandatory explicit user approval with decoded transaction summary.
                let decision = self
                    .approval_gate
                    .request_approval(BridgeApprovalRequest {
                        approval_id: Uuid::new_v4().to_string(),
                        request_id: req_id.clone(),
                        canonical_origin: canonical_origin.clone(),
                        ghost_id: ghost.id.to_string(),
                        ghost_label: ghost.label.clone(),
                        ghost_pubkey: ghost.pubkey.to_base58(),
                        operation: ApprovalOperation::SignTransaction {
                            summary: parsed.summary,
                        },
                    })
                    .await;
                if decision != ApprovalDecision::Approved {
                    return BridgeResponseEnvelope::err(
                        req_id,
                        BridgeErrorCode::UserRejected,
                        "user rejected transaction signing request",
                    );
                }

                match self.sign_tx_verified(ghost.id, ghost.pubkey, origin_hash, &tx_bytes) {
                    Ok((signed_bytes, sig_b58)) => BridgeResponseEnvelope::ok(
                        req_id,
                        BridgeResponseData::SignedTransaction {
                            signed_transaction_b64: BASE64.encode(&signed_bytes),
                            signature_b58: sig_b58,
                            account_pubkey: ghost.pubkey.to_base58(),
                        },
                    ),
                    Err((code, msg)) => BridgeResponseEnvelope::err(req_id, code, msg),
                }
            }
            BridgeRequestPayload::SignAllTransactions {
                account_pubkey,
                transactions_b64,
                chain,
            } => {
                if let Err((code, msg)) = self.verify_connected_and_chain(
                    &canonical_origin,
                    &ghost,
                    &account_pubkey,
                    chain.as_deref(),
                    network,
                ) {
                    return BridgeResponseEnvelope::err(req_id, code, msg);
                }
                if transactions_b64.is_empty() || transactions_b64.len() > MAX_SIGN_ALL_TX_BATCH {
                    return BridgeResponseEnvelope::err(
                        req_id,
                        BridgeErrorCode::InvalidRequest,
                        format!(
                            "signAllTransactions requires 1..={MAX_SIGN_ALL_TX_BATCH} transactions"
                        ),
                    );
                }

                let mut decoded_txs = Vec::with_capacity(transactions_b64.len());
                let mut summaries = Vec::with_capacity(transactions_b64.len());
                for b64 in &transactions_b64 {
                    let raw = match BASE64.decode(b64) {
                        Ok(b) => b,
                        Err(_) => {
                            return BridgeResponseEnvelope::err(
                                req_id,
                                BridgeErrorCode::InvalidTransaction,
                                "invalid base64 transaction in batch",
                            );
                        }
                    };
                    let parsed = match inspect_tx_for_ghost_signing(&raw, ghost.pubkey) {
                        Ok(p) => p,
                        Err(e) => {
                            return BridgeResponseEnvelope::err(
                                req_id,
                                BridgeErrorCode::InvalidTransaction,
                                e.to_string(),
                            );
                        }
                    };
                    decoded_txs.push(raw);
                    summaries.push(parsed.summary);
                }

                // Mandatory explicit user approval covering the entire batch.
                let decision = self
                    .approval_gate
                    .request_approval(BridgeApprovalRequest {
                        approval_id: Uuid::new_v4().to_string(),
                        request_id: req_id.clone(),
                        canonical_origin: canonical_origin.clone(),
                        ghost_id: ghost.id.to_string(),
                        ghost_label: ghost.label.clone(),
                        ghost_pubkey: ghost.pubkey.to_base58(),
                        operation: ApprovalOperation::SignAllTransactions { summaries },
                    })
                    .await;
                if decision != ApprovalDecision::Approved {
                    return BridgeResponseEnvelope::err(
                        req_id,
                        BridgeErrorCode::UserRejected,
                        "user rejected batch transaction signing request",
                    );
                }

                let mut signed_b64 = Vec::with_capacity(decoded_txs.len());
                let mut sigs_b58 = Vec::with_capacity(decoded_txs.len());
                for raw in &decoded_txs {
                    match self.sign_tx_verified(ghost.id, ghost.pubkey, origin_hash, raw) {
                        Ok((signed_bytes, sig_b58)) => {
                            signed_b64.push(BASE64.encode(&signed_bytes));
                            sigs_b58.push(sig_b58);
                        }
                        Err((code, msg)) => return BridgeResponseEnvelope::err(req_id, code, msg),
                    }
                }

                BridgeResponseEnvelope::ok(
                    req_id,
                    BridgeResponseData::SignedAllTransactions {
                        signed_transactions_b64: signed_b64,
                        signatures_b58: sigs_b58,
                        account_pubkey: ghost.pubkey.to_base58(),
                    },
                )
            }
            BridgeRequestPayload::SignAndSendTransaction {
                account_pubkey,
                transaction_b64,
                chain,
            } => {
                if let Err((code, msg)) = self.verify_connected_and_chain(
                    &canonical_origin,
                    &ghost,
                    &account_pubkey,
                    chain.as_deref(),
                    network,
                ) {
                    return BridgeResponseEnvelope::err(req_id, code, msg);
                }

                let tx_bytes = match BASE64.decode(&transaction_b64) {
                    Ok(b) => b,
                    Err(_) => {
                        return BridgeResponseEnvelope::err(
                            req_id,
                            BridgeErrorCode::InvalidTransaction,
                            "invalid base64 transaction payload",
                        );
                    }
                };
                let parsed = match inspect_tx_for_ghost_signing(&tx_bytes, ghost.pubkey) {
                    Ok(p) => p,
                    Err(e) => {
                        return BridgeResponseEnvelope::err(
                            req_id,
                            BridgeErrorCode::InvalidTransaction,
                            e.to_string(),
                        );
                    }
                };

                // Fast pre-approval fail-closed check (avoid prompting the user when no privacy
                // broadcaster is configured). We ALSO re-read `self.broadcaster` AFTER approval
                // so any mid-prompt vault lock or OHTTP/Tor switch takes effect immediately!
                let has_broadcaster = self
                    .broadcaster
                    .lock()
                    .ok()
                    .is_some_and(|g| g.is_some());
                if !has_broadcaster {
                    return BridgeResponseEnvelope::err(
                        req_id,
                        BridgeErrorCode::BroadcastFailed,
                        "fail-closed: privacy RPC broadcaster (OHTTP/Tor) is not configured",
                    );
                }

                // Mandatory explicit user approval BEFORE signing & broadcasting.
                let decision = self
                    .approval_gate
                    .request_approval(BridgeApprovalRequest {
                        approval_id: Uuid::new_v4().to_string(),
                        request_id: req_id.clone(),
                        canonical_origin: canonical_origin.clone(),
                        ghost_id: ghost.id.to_string(),
                        ghost_label: ghost.label.clone(),
                        ghost_pubkey: ghost.pubkey.to_base58(),
                        operation: ApprovalOperation::SignAndSendTransaction {
                            summary: parsed.summary,
                        },
                    })
                    .await;
                if decision != ApprovalDecision::Approved {
                    return BridgeResponseEnvelope::err(
                        req_id,
                        BridgeErrorCode::UserRejected,
                        "user rejected signAndSendTransaction request",
                    );
                }

                let (signed_bytes, _local_sig) =
                    match self.sign_tx_verified(ghost.id, ghost.pubkey, origin_hash, &tx_bytes) {
                        Ok(pair) => pair,
                        Err((code, msg)) => return BridgeResponseEnvelope::err(req_id, code, msg),
                    };

                // Re-acquire the live privacy broadcaster AFTER approval & signing (M1 TOCTOU fix):
                // if transport was cleared (e.g. vault locked or config cleared) or switched from
                // OHTTP to Arti Tor while the modal was open, never broadcast over a stale handle!
                let live_broadcaster = match self.broadcaster.lock() {
                    Ok(g) => g.clone(),
                    Err(_) => None,
                };
                let Some(broadcaster) = live_broadcaster else {
                    return BridgeResponseEnvelope::err(
                        req_id,
                        BridgeErrorCode::BroadcastFailed,
                        "fail-closed: privacy RPC broadcaster was cleared before broadcast",
                    );
                };

                match broadcaster.broadcast_signed_tx(ghost.id, &signed_bytes).await {
                    Ok(rpc_sig) => BridgeResponseEnvelope::ok(
                        req_id,
                        BridgeResponseData::SentTransaction {
                            signature_b58: rpc_sig,
                            signed_transaction_b64: BASE64.encode(&signed_bytes),
                            account_pubkey: ghost.pubkey.to_base58(),
                        },
                    ),
                    Err(err_msg) => BridgeResponseEnvelope::err(
                        req_id,
                        BridgeErrorCode::BroadcastFailed,
                        err_msg,
                    ),
                }
            }
        }
    }

    fn resolve_bound_ghost(
        &self,
        canonical_origin: &str,
        origin_hash: [u8; 32],
    ) -> Result<(GhostCompartment, zk_wallet_core::NetworkKind), (BridgeErrorCode, String)> {
        let guard = self.unlocked_vault.lock().map_err(|_| {
            (
                BridgeErrorCode::InternalError,
                "vault lock poisoned".to_string(),
            )
        })?;
        let vault = guard.as_ref().ok_or_else(|| {
            (
                BridgeErrorCode::VaultLocked,
                "Desktop vault is locked; unlock in ZK Wallet OS first".to_string(),
            )
        })?;

        // 1. Prefer an Active Ghost strictly bound to `origin_hash`.
        if let Some(active) = vault.list_ghost_compartments().iter().find(|g| {
            matches!(g.status, GhostStatus::Active) && g.bound_origin_hash == Some(origin_hash)
        }) {
            // Mandatory pure-policy delegation!
            check_origin_binding(active.policy_state(), origin_hash)
                .map_err(map_policy_violation)?;
            check_ghost_sign(active.policy_state()).map_err(map_policy_violation)?;
            return Ok((active.clone(), vault.network()));
        }

        // 2. If a Retired Ghost was bound to this origin, enforce `check_origin_binding` so we
        //    explicitly return `GhostRetired` (never silently binding an unbound Ghost!).
        if let Some(retired) = vault
            .list_ghost_compartments()
            .iter()
            .find(|g| g.bound_origin_hash == Some(origin_hash))
        {
            if let Err(v) = check_origin_binding(retired.policy_state(), origin_hash) {
                return Err(map_policy_violation(v));
            }
        }

        Err((
            BridgeErrorCode::OriginNotBound,
            format!(
                "no active Ghost Compartment is strictly bound to origin '{canonical_origin}'; create one in ZK Desktop Wallet OS"
            ),
        ))
    }

    fn verify_connected_account(
        &self,
        canonical_origin: &str,
        ghost: &GhostCompartment,
        account_pubkey: &str,
    ) -> Result<(), (BridgeErrorCode, String)> {
        let connected = self
            .connected_sessions
            .lock()
            .map(|s| s.contains(&(canonical_origin.to_string(), ghost.id)))
            .unwrap_or(false);
        if !connected {
            return Err((
                BridgeErrorCode::NotConnected,
                "origin must connect before requesting signatures".to_string(),
            ));
        }
        if account_pubkey.trim() != ghost.pubkey.to_base58() {
            return Err((
                BridgeErrorCode::AccountMismatch,
                "requested account does not match this origin's strictly bound Ghost Compartment"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn verify_connected_and_chain(
        &self,
        canonical_origin: &str,
        ghost: &GhostCompartment,
        account_pubkey: &str,
        requested_chain: Option<&str>,
        network: zk_wallet_core::NetworkKind,
    ) -> Result<(), (BridgeErrorCode, String)> {
        self.verify_connected_account(canonical_origin, ghost, account_pubkey)?;
        if let Some(chain) = requested_chain {
            let expected = wallet_standard_chain_for_network(network);
            if chain != expected {
                return Err((
                    BridgeErrorCode::InvalidRequest,
                    format!("chain mismatch: vault is on '{expected}', request asked for '{chain}'"),
                ));
            }
        }
        Ok(())
    }

    fn sign_message_verified(
        &self,
        ghost_id: Uuid,
        origin_hash: [u8; 32],
        message: &[u8],
    ) -> Result<[u8; 64], (BridgeErrorCode, String)> {
        let guard = self.unlocked_vault.lock().map_err(|_| {
            (
                BridgeErrorCode::InternalError,
                "vault lock poisoned".to_string(),
            )
        })?;
        let vault = guard.as_ref().ok_or_else(|| {
            (
                BridgeErrorCode::VaultLocked,
                "vault was locked before signing completed".to_string(),
            )
        })?;
        let ghost = vault.get_ghost_compartment(ghost_id).ok_or_else(|| {
            (
                BridgeErrorCode::OriginNotBound,
                "bound Ghost Compartment no longer exists".to_string(),
            )
        })?;
        // Re-check pure policy right before signing (prevents TOCTOU if retired mid-prompt!).
        check_origin_binding(ghost.policy_state(), origin_hash).map_err(map_policy_violation)?;
        check_ghost_sign(ghost.policy_state()).map_err(map_policy_violation)?;
        let sig = vault
            .sign_with_ghost(ghost_id, message)
            .map_err(map_wallet_error)?;
        Ok(sig.to_bytes())
    }

    fn sign_tx_verified(
        &self,
        ghost_id: Uuid,
        ghost_pubkey: SolanaPubkey,
        origin_hash: [u8; 32],
        tx_bytes: &[u8],
    ) -> Result<(Vec<u8>, String), (BridgeErrorCode, String)> {
        let guard = self.unlocked_vault.lock().map_err(|_| {
            (
                BridgeErrorCode::InternalError,
                "vault lock poisoned".to_string(),
            )
        })?;
        let vault = guard.as_ref().ok_or_else(|| {
            (
                BridgeErrorCode::VaultLocked,
                "vault was locked before signing completed".to_string(),
            )
        })?;
        let ghost = vault.get_ghost_compartment(ghost_id).ok_or_else(|| {
            (
                BridgeErrorCode::OriginNotBound,
                "bound Ghost Compartment no longer exists".to_string(),
            )
        })?;
        // Re-check pure policy right before signing (prevents TOCTOU if retired mid-prompt!).
        check_origin_binding(ghost.policy_state(), origin_hash).map_err(map_policy_violation)?;
        check_ghost_sign(ghost.policy_state()).map_err(map_policy_violation)?;
        if ghost.pubkey != ghost_pubkey {
            return Err((
                BridgeErrorCode::AccountMismatch,
                "Ghost pubkey changed unexpectedly".to_string(),
            ));
        }

        let (signed_bytes, sig_b58, _summary) =
            sign_solana_wire_tx(tx_bytes, ghost_pubkey, |signable, _ver| {
                vault.sign_with_ghost(ghost_id, signable).map_err(|e| e.to_string())
            })
            .map_err(|e| (BridgeErrorCode::InvalidTransaction, e.to_string()))?;

        Ok((signed_bytes, sig_b58))
    }
}

fn map_policy_violation(v: PolicyViolation) -> (BridgeErrorCode, String) {
    match v {
        PolicyViolation::GhostRetired => (BridgeErrorCode::GhostRetired, v.to_string()),
        PolicyViolation::OriginBindingMismatch => {
            (BridgeErrorCode::OriginBindingMismatch, v.to_string())
        }
        PolicyViolation::OriginBindingRequired => (BridgeErrorCode::OriginNotBound, v.to_string()),
        other => (BridgeErrorCode::InvalidRequest, other.to_string()),
    }
}

fn map_wallet_error(e: WalletError) -> (BridgeErrorCode, String) {
    match e {
        WalletError::PolicyViolation(v) => map_policy_violation(v),
        WalletError::GhostRetired => (BridgeErrorCode::GhostRetired, e.to_string()),
        WalletError::VaultLocked => (BridgeErrorCode::VaultLocked, e.to_string()),
        other => (BridgeErrorCode::InternalError, other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::tempdir;
    use zk_wallet_core::types::NetworkKind;
    use zk_wallet_core::vault::{Argon2Params, VaultStorage};

    struct CountingBroadcaster {
        tag: &'static str,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl BridgeTxBroadcaster for CountingBroadcaster {
        async fn broadcast_signed_tx(
            &self,
            _ghost_id: Uuid,
            _signed_tx_bytes: &[u8],
        ) -> Result<String, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(format!("sig-from-{}", self.tag))
        }
    }

    struct CallbackApprovalGate {
        on_sign_and_send: Box<dyn Fn() + Send + Sync>,
    }

    #[async_trait]
    impl BridgeApprovalGate for CallbackApprovalGate {
        async fn request_approval(&self, req: BridgeApprovalRequest) -> ApprovalDecision {
            if matches!(req.operation, ApprovalOperation::SignAndSendTransaction { .. }) {
                (self.on_sign_and_send)();
            }
            ApprovalDecision::Approved
        }
    }

    fn build_minimal_legacy_tx(signer: SolanaPubkey) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.push(1); // 1 signature slot
        tx.extend_from_slice(&[0u8; 64]); // unsigned placeholder
        // Message header: 1 required sig, 0 ro signed, 1 ro unsigned
        tx.extend_from_slice(&[1, 0, 1]);
        tx.push(2); // 2 static keys: [signer, MemoProgram]
        tx.extend_from_slice(&signer.to_bytes());
        let memo_prog = SolanaPubkey::from_base58("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")
            .expect("memo program");
        tx.extend_from_slice(&memo_prog.to_bytes());
        tx.extend_from_slice(&[0x11u8; 32]); // recent blockhash
        tx.push(1); // 1 instruction
        tx.push(1); // program id index = 1 (Memo)
        tx.push(1); // 1 account index
        tx.push(0); // signer index = 0
        tx.push(4); // 4 bytes data
        tx.extend_from_slice(b"ping");
        tx
    }

    #[tokio::test]
    async fn sign_and_send_reacquires_live_broadcaster_after_approval() {
        let dir = tempdir().expect("tempdir");
        let storage = VaultStorage::with_config(
            dir.path().join("test.vault"),
            Argon2Params::fast_for_tests(),
            zk_wallet_core::default_os_key_protector(),
        );
        let (mut vault, _mnemonic) = storage
            .create_new("Bridge-M1-Test-2026!", NetworkKind::Devnet)
            .expect("create");
        let origin = "https://jup.ag".to_string();
        let ghost = vault
            .create_ghost_compartment("Jup Ghost".to_string(), 1_000_000_000, Some(origin.clone()))
            .expect("ghost");
        let tx_b64 = BASE64.encode(build_minimal_legacy_tx(ghost.pubkey));
        let unlocked = Arc::new(Mutex::new(Some(vault)));

        // Case 1: Broadcaster is cleared to `None` while the approval modal is open -> MUST fail closed!
        let stale_bc = Arc::new(CountingBroadcaster {
            tag: "stale-ohttp",
            calls: AtomicUsize::new(0),
        });
        let svc_holder: Arc<Mutex<Option<Arc<DesktopBridgeService>>>> = Arc::new(Mutex::new(None));
        let svc_holder_cb = Arc::clone(&svc_holder);
        let gate_clear = Arc::new(CallbackApprovalGate {
            on_sign_and_send: Box::new(move || {
                if let Some(svc) = svc_holder_cb.lock().expect("lock").as_ref() {
                    svc.set_broadcaster(None);
                }
            }),
        });
        let svc1 = Arc::new(DesktopBridgeService::new(
            Arc::clone(&unlocked),
            gate_clear,
            Some(Arc::clone(&stale_bc) as _),
        ));
        *svc_holder.lock().expect("lock") = Some(Arc::clone(&svc1));

        let connect_resp = svc1
            .handle_request(BridgeRequestEnvelope {
                id: "c1".to_string(),
                origin: origin.clone(),
                payload: BridgeRequestPayload::Connect { silent: false },
            })
            .await;
        assert!(matches!(
            connect_resp.result,
            crate::protocol::BridgeResponseResult::Ok { .. }
        ));

        let resp_cleared = svc1
            .handle_request(BridgeRequestEnvelope {
                id: "s1".to_string(),
                origin: origin.clone(),
                payload: BridgeRequestPayload::SignAndSendTransaction {
                    account_pubkey: ghost.pubkey.to_base58(),
                    transaction_b64: tx_b64.clone(),
                    chain: Some("solana:devnet".to_string()),
                },
            })
            .await;
        assert!(matches!(
            resp_cleared.result,
            crate::protocol::BridgeResponseResult::Error {
                code: BridgeErrorCode::BroadcastFailed,
                ..
            }
        ));
        assert_eq!(
            stale_bc.calls.load(Ordering::SeqCst),
            0,
            "cleared broadcaster MUST NEVER be invoked after approval"
        );

        // Case 2: Broadcaster is swapped from OHTTP -> Arti Tor while approval modal is open ->
        // MUST broadcast over the newly swapped broadcaster!
        let old_bc = Arc::new(CountingBroadcaster {
            tag: "old-ohttp",
            calls: AtomicUsize::new(0),
        });
        let new_bc = Arc::new(CountingBroadcaster {
            tag: "new-arti-tor",
            calls: AtomicUsize::new(0),
        });
        let svc2_holder: Arc<Mutex<Option<Arc<DesktopBridgeService>>>> = Arc::new(Mutex::new(None));
        let svc2_holder_cb = Arc::clone(&svc2_holder);
        let new_bc_cb = Arc::clone(&new_bc);
        let gate_swap = Arc::new(CallbackApprovalGate {
            on_sign_and_send: Box::new(move || {
                if let Some(svc) = svc2_holder_cb.lock().expect("lock").as_ref() {
                    svc.set_broadcaster(Some(Arc::clone(&new_bc_cb) as _));
                }
            }),
        });
        let svc2 = Arc::new(DesktopBridgeService::new(
            Arc::clone(&unlocked),
            gate_swap,
            Some(Arc::clone(&old_bc) as _),
        ));
        *svc2_holder.lock().expect("lock") = Some(Arc::clone(&svc2));

        let c2 = svc2
            .handle_request(BridgeRequestEnvelope {
                id: "c2".to_string(),
                origin: origin.clone(),
                payload: BridgeRequestPayload::Connect { silent: false },
            })
            .await;
        assert!(matches!(
            c2.result,
            crate::protocol::BridgeResponseResult::Ok { .. }
        ));

        let resp_swapped = svc2
            .handle_request(BridgeRequestEnvelope {
                id: "s2".to_string(),
                origin,
                payload: BridgeRequestPayload::SignAndSendTransaction {
                    account_pubkey: ghost.pubkey.to_base58(),
                    transaction_b64: tx_b64,
                    chain: Some("solana:devnet".to_string()),
                },
            })
            .await;
        assert!(matches!(
            resp_swapped.result,
            crate::protocol::BridgeResponseResult::Ok {
                data: BridgeResponseData::SentTransaction { ref signature_b58, .. }
            } if signature_b58 == "sig-from-new-arti-tor"
        ));
        assert_eq!(old_bc.calls.load(Ordering::SeqCst), 0);
        assert_eq!(new_bc.calls.load(Ordering::SeqCst), 1);
    }
}
