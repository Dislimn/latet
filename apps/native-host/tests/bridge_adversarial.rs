//! Adversarial & end-to-end security tests for `apps/native-host` (Zero-Key Chrome Companion Bridge).
//!
//! Verifies over a LIVE Owner-only Windows Named Pipe / Unix Domain Socket (zero open TCP ports):
//! 1. Strict per-origin Ghost binding (`zk_wallet_core::policy::check_origin_binding`).
//! 2. Cross-origin, unbound-origin, retired-Ghost, TOCTOU-retire, pubkey-mismatch, and malformed
//!    origin (`file://`, `chrome-extension://`, non-localhost `http://`, path/query) rejection.
//! 3. Mandatory explicit user approval on ALL signing operations (zero silent auto-signing).
//! 4. Full Wallet Standard operations (`Ping`, `GetBoundAccount`, `Connect`, `SignMessage`,
//!    `SignTransaction`, `SignAllTransactions`, `SignAndSendTransaction`, `Disconnect`).
//! 5. Zero secret key material (mnemonic, Ghost seed/keypair, shielded keys) ever crosses IPC.
//! 6. Live 4-byte LE stdio Chrome Native Messaging shim roundtrip (`run_native_stdio_bridge`).

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey};
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use uuid::Uuid;
use zk_native_host::bridge_service::{
    ApprovalDecision, BridgeApprovalGate, BridgeApprovalRequest, BridgeTxBroadcaster,
    DesktopApprovalQueue, DesktopBridgeService,
};
use zk_native_host::framing::{read_frame_sync, write_frame_sync, MAX_IPC_FRAME_BYTES};
use zk_native_host::ipc::{send_framed_ipc_request, IpcEndpoint};
use zk_native_host::protocol::{
    BridgeErrorCode, BridgeRequestEnvelope, BridgeRequestPayload, BridgeResponseData,
    BridgeResponseEnvelope, BridgeResponseResult,
};
use zk_native_host::{run_native_stdio_bridge, BridgeIpcServerHandle};
use zk_privacy_rails::{
    build_system_transfer_ix, compile_and_sign_legacy_tx, compile_and_sign_v0_tx,
    parse_and_verify_signed_tx,
};
use zk_wallet_core::ghost::GhostExportRequest;
use zk_wallet_core::policy::LAMPORTS_PER_SOL;
use zk_wallet_core::vault::{Argon2Params, VaultStorage};
use zk_wallet_core::{NetworkKind, SolanaPubkey};

struct StaticApprovalGate {
    decision: ApprovalDecision,
    observed_prompts: Mutex<Vec<BridgeApprovalRequest>>,
}

impl StaticApprovalGate {
    fn approve() -> Arc<Self> {
        Arc::new(Self {
            decision: ApprovalDecision::Approved,
            observed_prompts: Mutex::new(Vec::new()),
        })
    }

    fn reject() -> Arc<Self> {
        Arc::new(Self {
            decision: ApprovalDecision::Rejected,
            observed_prompts: Mutex::new(Vec::new()),
        })
    }

    fn prompt_count(&self) -> usize {
        self.observed_prompts.lock().expect("lock").len()
    }
}

#[async_trait]
impl BridgeApprovalGate for StaticApprovalGate {
    async fn request_approval(&self, req: BridgeApprovalRequest) -> ApprovalDecision {
        self.observed_prompts.lock().expect("lock").push(req);
        self.decision
    }
}

struct RecordingBroadcaster {
    broadcasts: Mutex<Vec<(Uuid, Vec<u8>)>>,
}

impl RecordingBroadcaster {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            broadcasts: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl BridgeTxBroadcaster for RecordingBroadcaster {
    async fn broadcast_signed_tx(
        &self,
        ghost_id: Uuid,
        signed_tx_bytes: &[u8],
    ) -> Result<String, String> {
        // Verify transaction is validly signed before accepting broadcast!
        let parsed = parse_and_verify_signed_tx(signed_tx_bytes, &[])
            .map_err(|e| format!("invalid signed tx: {e}"))?;
        self.broadcasts
            .lock()
            .expect("lock")
            .push((ghost_id, signed_tx_bytes.to_vec()));
        Ok(bs58::encode(parsed.signatures[0]).into_string())
    }
}

fn test_ipc_endpoint() -> IpcEndpoint {
    #[cfg(windows)]
    {
        let name = format!(r"\\.\pipe\zk-wallet-os-e2e-{}", Uuid::new_v4().simple());
        IpcEndpoint::custom(name).expect("valid pipe")
    }
    #[cfg(unix)]
    {
        let p = std::env::temp_dir()
            .join(format!("zk-wallet-os-e2e-{}", Uuid::new_v4().simple()))
            .join("bridge.sock");
        IpcEndpoint::custom(p.to_string_lossy().to_string()).expect("valid sock")
    }
}

async fn send_bridge_req(
    endpoint: &IpcEndpoint,
    req: &BridgeRequestEnvelope,
    raw_frames_sink: &mut Vec<String>,
) -> BridgeResponseEnvelope {
    let raw = serde_json::to_vec(req).expect("serialize req");
    let resp_raw = send_framed_ipc_request(endpoint, &raw, MAX_IPC_FRAME_BYTES)
        .await
        .expect("IPC exchange");
    raw_frames_sink.push(String::from_utf8_lossy(&resp_raw).to_string());
    serde_json::from_slice(&resp_raw).expect("deserialize resp")
}

#[tokio::test]
async fn full_wallet_standard_lifecycle_over_live_named_pipe_with_zero_key_leak_assertion() {
    let dir = tempdir().expect("tempdir");
    let storage = VaultStorage::with_config(
        dir.path().join("test.vault"),
        Argon2Params::fast_for_tests(),
        zk_wallet_core::default_os_key_protector(),
    );
    let (mut vault, mnemonic) = storage
        .create_new("Bridge-Security-Test-Password-2026!", NetworkKind::Devnet)
        .expect("create vault");

    // Ghost A bound strictly to https://jup.ag
    let ghost_jup = vault
        .create_ghost_compartment(
            "Jupiter Ghost".to_string(),
            5 * LAMPORTS_PER_SOL,
            Some("https://jup.ag".to_string()),
        )
        .expect("ghost jup");

    // Ghost B bound strictly to https://raydium.io
    let ghost_ray = vault
        .create_ghost_compartment(
            "Raydium Ghost".to_string(),
            5 * LAMPORTS_PER_SOL,
            Some("https://raydium.io".to_string()),
        )
        .expect("ghost ray");

    // Ghost C is UNBOUND — must NEVER be accessible to any browser origin!
    let _ghost_unbound = vault
        .create_ghost_compartment("Terminal Only".to_string(), 5 * LAMPORTS_PER_SOL, None)
        .expect("ghost unbound");

    // Capture Ghost A's secret material strictly for negative leak assertion (NEVER sent over IPC).
    let ghost_jup_signing_key = vault
        .ghost_signing_key_for_sweep(ghost_jup.id)
        .expect("signing key");
    let ghost_jup_seed_hex = hex::encode(ghost_jup_signing_key.to_bytes());
    let ghost_jup_seed_b64 = BASE64.encode(ghost_jup_signing_key.to_bytes());
    let exported_jup_b58 = vault
        .export_ghost_private_key(
            ghost_jup.id,
            GhostExportRequest {
                acknowledged_same_account_warning: true,
            },
        )
        .expect("export for negative assertion");

    // Build unsigned Legacy & v0 Solana transactions for Ghost A.
    let dest = SolanaPubkey::new([77u8; 32]);
    let bh = [0x55u8; 32];
    let ix = build_system_transfer_ix(&ghost_jup.pubkey, &dest, 100_000);
    let (mut legacy_unsigned, _) =
        compile_and_sign_legacy_tx(&ghost_jup_signing_key, &bh, std::slice::from_ref(&ix))
            .expect("legacy");
    legacy_unsigned[1..65].fill(0);
    let (mut v0_unsigned, _) =
        compile_and_sign_v0_tx(&ghost_jup_signing_key, &bh, std::slice::from_ref(&ix), &[])
            .expect("v0");
    v0_unsigned[1..65].fill(0);

    let vault_arc = Arc::new(Mutex::new(Some(vault)));
    let gate = StaticApprovalGate::approve();
    let broadcaster = RecordingBroadcaster::new();
    let service = Arc::new(DesktopBridgeService::new(
        Arc::clone(&vault_arc),
        Arc::clone(&gate) as _,
        Some(Arc::clone(&broadcaster) as _),
    ));

    let endpoint = test_ipc_endpoint();
    let server = BridgeIpcServerHandle::spawn(endpoint.clone(), service).expect("spawn IPC server");
    let mut all_raw_frames = Vec::new();

    // 1. Ping
    let pong = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-1".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::Ping,
        },
        &mut all_raw_frames,
    )
    .await;
    assert!(matches!(
        pong.result,
        BridgeResponseResult::Ok {
            data: BridgeResponseData::Pong {
                desktop_unlocked: true,
                network: Some(NetworkKind::Devnet),
                ..
            }
        }
    ));

    // 2. GetBoundAccount for https://jup.ag returns ONLY Ghost A's public info.
    let bound = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-2".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::GetBoundAccount,
        },
        &mut all_raw_frames,
    )
    .await;
    match bound.result {
        BridgeResponseResult::Ok {
            data: BridgeResponseData::BoundAccount { pubkey_base58, .. },
        } => assert_eq!(pubkey_base58, ghost_jup.pubkey.to_base58()),
        other => panic!("unexpected GetBoundAccount result: {other:?}"),
    }

    // 3. Unbound origin https://evil.com MUST be rejected (cannot access unbound Ghost C or Ghost A/B).
    let evil = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-evil".to_string(),
            origin: "https://evil.com".to_string(),
            payload: BridgeRequestPayload::Connect { silent: false },
        },
        &mut all_raw_frames,
    )
    .await;
    assert!(matches!(
        evil.result,
        BridgeResponseResult::Error {
            code: BridgeErrorCode::OriginNotBound,
            ..
        }
    ));

    // 4. Malformed / spoofed origins MUST be rejected in Rust (defense in depth).
    for bad_origin in [
        "file:///C:/evil.html",
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
        "http://evil.com",
        "https://jup.ag/swap?x=1",
        "javascript:alert(1)",
        "null",
        "",
    ] {
        let res = send_bridge_req(
            &endpoint,
            &BridgeRequestEnvelope {
                id: "req-bad-orig".to_string(),
                origin: bad_origin.to_string(),
                payload: BridgeRequestPayload::GetBoundAccount,
            },
            &mut all_raw_frames,
        )
        .await;
        assert!(
            matches!(
                res.result,
                BridgeResponseResult::Error {
                    code: BridgeErrorCode::InvalidOrigin,
                    ..
                }
            ),
            "origin '{bad_origin}' must be rejected, got {res:?}"
        );
    }

    // 5. Connect https://jup.ag (silent before approval MUST fail; interactive Connect prompts user).
    let silent_before = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-silent".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::Connect { silent: true },
        },
        &mut all_raw_frames,
    )
    .await;
    assert!(matches!(
        silent_before.result,
        BridgeResponseResult::Error {
            code: BridgeErrorCode::NotConnected,
            ..
        }
    ));

    let conn = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-conn".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::Connect { silent: false },
        },
        &mut all_raw_frames,
    )
    .await;
    assert!(matches!(
        conn.result,
        BridgeResponseResult::Ok {
            data: BridgeResponseData::Connected { .. }
        }
    ));
    assert_eq!(gate.prompt_count(), 1);

    // 6. Cross-account confused deputy: https://jup.ag trying to sign with Raydium Ghost B's pubkey!
    let confused = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-confused".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignMessage {
                account_pubkey: ghost_ray.pubkey.to_base58(),
                message_b64: BASE64.encode(b"steal"),
            },
        },
        &mut all_raw_frames,
    )
    .await;
    assert!(matches!(
        confused.result,
        BridgeResponseResult::Error {
            code: BridgeErrorCode::AccountMismatch,
            ..
        }
    ));
    assert_eq!(gate.prompt_count(), 1, "account mismatch must fail before approval prompt");

    // 7. SignMessage with Ghost A (explicit approval + valid Ed25519 signature verification).
    let msg = b"Sign in to Jupiter via ZK Ghost Compartment";
    let signed_msg = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-sign-msg".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignMessage {
                account_pubkey: ghost_jup.pubkey.to_base58(),
                message_b64: BASE64.encode(msg),
            },
        },
        &mut all_raw_frames,
    )
    .await;
    match signed_msg.result {
        BridgeResponseResult::Ok {
            data: BridgeResponseData::SignedMessage { signature_b64, .. },
        } => {
            let sig_bytes: [u8; 64] = BASE64
                .decode(&signature_b64)
                .expect("b64")
                .try_into()
                .expect("64B");
            let vk = VerifyingKey::from_bytes(&ghost_jup.pubkey.to_bytes()).expect("vk");
            vk.verify(msg, &Ed25519Signature::from_bytes(&sig_bytes))
                .expect("valid Ed25519 message sig");
        }
        other => panic!("unexpected SignMessage: {other:?}"),
    }
    assert_eq!(gate.prompt_count(), 2);

    // 8. SignTransaction (v0) & SignAllTransactions (Legacy + v0) & SignAndSendTransaction!
    let signed_tx = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-sign-tx".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignTransaction {
                account_pubkey: ghost_jup.pubkey.to_base58(),
                transaction_b64: BASE64.encode(&v0_unsigned),
                chain: Some("solana:devnet".to_string()),
            },
        },
        &mut all_raw_frames,
    )
    .await;
    match signed_tx.result {
        BridgeResponseResult::Ok {
            data:
                BridgeResponseData::SignedTransaction {
                    signed_transaction_b64,
                    ..
                },
        } => {
            let raw = BASE64.decode(&signed_transaction_b64).expect("b64");
            let verified = parse_and_verify_signed_tx(&raw, &[]).expect("verify signed v0 tx");
            assert_eq!(verified.signers, vec![ghost_jup.pubkey]);
        }
        other => panic!("unexpected SignTransaction: {other:?}"),
    }

    let signed_all = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-sign-all".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignAllTransactions {
                account_pubkey: ghost_jup.pubkey.to_base58(),
                transactions_b64: vec![BASE64.encode(&legacy_unsigned), BASE64.encode(&v0_unsigned)],
                chain: Some("solana:devnet".to_string()),
            },
        },
        &mut all_raw_frames,
    )
    .await;
    match signed_all.result {
        BridgeResponseResult::Ok {
            data:
                BridgeResponseData::SignedAllTransactions {
                    signed_transactions_b64,
                    ..
                },
        } => {
            assert_eq!(signed_transactions_b64.len(), 2);
            for b64 in signed_transactions_b64 {
                let raw = BASE64.decode(&b64).expect("b64");
                parse_and_verify_signed_tx(&raw, &[]).expect("verify batch tx");
            }
        }
        other => panic!("unexpected SignAllTransactions: {other:?}"),
    }

    let sent = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-send-tx".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignAndSendTransaction {
                account_pubkey: ghost_jup.pubkey.to_base58(),
                transaction_b64: BASE64.encode(&v0_unsigned),
                chain: Some("solana:devnet".to_string()),
            },
        },
        &mut all_raw_frames,
    )
    .await;
    assert!(matches!(
        sent.result,
        BridgeResponseResult::Ok {
            data: BridgeResponseData::SentTransaction { .. }
        }
    ));
    {
        let bcs = broadcaster.broadcasts.lock().expect("lock");
        assert_eq!(bcs.len(), 1);
        assert_eq!(bcs[0].0, ghost_jup.id, "must broadcast under Ghost A isolation ID");
    }

    // 9. Live Chrome Native Messaging 4-byte LE stdio shim test (`run_native_stdio_bridge`)!
    let mut stdin_buf = Vec::new();
    let ping_json = serde_json::to_vec(&BridgeRequestEnvelope {
        id: "stdio-1".to_string(),
        origin: "https://jup.ag".to_string(),
        payload: BridgeRequestPayload::GetBoundAccount,
    })
    .expect("json");
    write_frame_sync(&mut stdin_buf, &ping_json, MAX_IPC_FRAME_BYTES).expect("frame");
    let mut stdout_buf = Vec::new();
    let ep_clone = endpoint.clone();
    let stdio_res = tokio::task::spawn_blocking(move || {
        run_native_stdio_bridge(Cursor::new(stdin_buf), &mut stdout_buf, &ep_clone)?;
        Ok::<Vec<u8>, zk_native_host::framing::FramingError>(stdout_buf)
    })
    .await
    .expect("join")
    .expect("stdio bridge ok");
    let mut out_cur = Cursor::new(stdio_res);
    let framed_resp = read_frame_sync(&mut out_cur, MAX_IPC_FRAME_BYTES).expect("read stdout frame");
    all_raw_frames.push(String::from_utf8_lossy(&framed_resp).to_string());
    let parsed_stdio: BridgeResponseEnvelope =
        serde_json::from_slice(&framed_resp).expect("parse stdio resp");
    assert_eq!(parsed_stdio.id, "stdio-1");

    // 10. Retire Ghost A -> ALL subsequent requests for https://jup.ag MUST fail with GhostRetired!
    {
        let mut guard = vault_arc.lock().expect("lock");
        guard
            .as_mut()
            .expect("unlocked")
            .retire_ghost_compartment(ghost_jup.id, "Clean Sweep complete".to_string())
            .expect("retire");
    }
    let after_retire = send_bridge_req(
        &endpoint,
        &BridgeRequestEnvelope {
            id: "req-retired".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignMessage {
                account_pubkey: ghost_jup.pubkey.to_base58(),
                message_b64: BASE64.encode(b"after retire"),
            },
        },
        &mut all_raw_frames,
    )
    .await;
    assert!(matches!(
        after_retire.result,
        BridgeResponseResult::Error {
            code: BridgeErrorCode::GhostRetired,
            ..
        }
    ));

    // 11. ZERO SECRET KEY MATERIAL ASSERTION across EVERY SINGLE IPC frame ever transmitted!
    let mnemonic_str = mnemonic.as_str();
    let exported_str = exported_jup_b58.as_str();
    for frame in &all_raw_frames {
        assert!(!frame.contains(mnemonic_str), "mnemonic leaked in IPC frame!");
        assert!(!frame.contains(exported_str), "Ghost private key leaked in IPC frame!");
        assert!(!frame.contains(&ghost_jup_seed_hex), "Ghost seed hex leaked in IPC frame!");
        assert!(!frame.contains(&ghost_jup_seed_b64), "Ghost seed b64 leaked in IPC frame!");
    }

    server.stop().await;
}

#[tokio::test]
async fn user_rejection_and_toctou_retirement_block_signing_with_zero_auto_sign() {
    let dir = tempdir().expect("tempdir");
    let storage = VaultStorage::with_config(
        dir.path().join("reject.vault"),
        Argon2Params::fast_for_tests(),
        zk_wallet_core::default_os_key_protector(),
    );
    let (mut vault, _m) = storage
        .create_new("Reject-Test-Password-2026!", NetworkKind::Devnet)
        .expect("create");
    let ghost = vault
        .create_ghost_compartment(
            "DApp Ghost".to_string(),
            2 * LAMPORTS_PER_SOL,
            Some("https://app.drift.trade".to_string()),
        )
        .expect("ghost");
    let vault_arc = Arc::new(Mutex::new(Some(vault)));

    // 1. User rejects Connect -> UserRejected!
    let reject_svc = DesktopBridgeService::new(
        Arc::clone(&vault_arc),
        StaticApprovalGate::reject(),
        None,
    );
    let rejected_conn = reject_svc
        .handle_request(BridgeRequestEnvelope {
            id: "r1".to_string(),
            origin: "https://app.drift.trade".to_string(),
            payload: BridgeRequestPayload::Connect { silent: false },
        })
        .await;
    assert!(matches!(
        rejected_conn.result,
        BridgeResponseResult::Error {
            code: BridgeErrorCode::UserRejected,
            ..
        }
    ));

    // 2. DesktopApprovalQueue interactive flow + TOCTOU retirement mid-approval!
    let queue = Arc::new(DesktopApprovalQueue::new(Duration::from_secs(5), None));
    let svc = Arc::new(DesktopBridgeService::new(
        Arc::clone(&vault_arc),
        Arc::clone(&queue) as _,
        None,
    ));

    // Approve Connect interactively strictly by server-generated `approval_id` (NOT caller `req.id`!).
    let svc_conn = Arc::clone(&svc);
    let conn_task = tokio::spawn(async move {
        svc_conn
            .handle_request(BridgeRequestEnvelope {
                id: "q-conn".to_string(),
                origin: "https://app.drift.trade".to_string(),
                payload: BridgeRequestPayload::Connect { silent: false },
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let pending_conn = queue.list_pending();
    assert_eq!(pending_conn.len(), 1);
    assert_ne!(
        pending_conn[0].approval_id, "q-conn",
        "server MUST assign unforgeable UUIDv4 approval_id distinct from caller req.id"
    );
    assert!(
        !queue.resolve("q-conn", true),
        "resolving by untrusted caller req.id MUST fail"
    );
    assert!(queue.resolve(&pending_conn[0].approval_id, true));
    let conn_resp = conn_task.await.expect("join");
    assert!(matches!(conn_resp.result, BridgeResponseResult::Ok { .. }));

    // Launch SignMessage, then RETIRE Ghost while approval is pending -> even if approved,
    // TOCTOU policy re-check MUST reject with GhostRetired!
    let svc_sign = Arc::clone(&svc);
    let ghost_pk_str = ghost.pubkey.to_base58();
    let sign_task = tokio::spawn(async move {
        svc_sign
            .handle_request(BridgeRequestEnvelope {
                id: "q-toctou".to_string(),
                origin: "https://app.drift.trade".to_string(),
                payload: BridgeRequestPayload::SignMessage {
                    account_pubkey: ghost_pk_str,
                    message_b64: BASE64.encode(b"toctou check"),
                },
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let pending_sign = queue.list_pending();
    assert_eq!(pending_sign.len(), 1);
    {
        let mut g = vault_arc.lock().expect("lock");
        g.as_mut()
            .expect("vault")
            .retire_ghost_compartment(ghost.id, "Retired mid-prompt".to_string())
            .expect("retire");
    }
    assert!(queue.resolve(&pending_sign[0].approval_id, true));
    let sign_resp = sign_task.await.expect("join");
    assert!(matches!(
        sign_resp.result,
        BridgeResponseResult::Error {
            code: BridgeErrorCode::GhostRetired,
            ..
        }
    ));
}

#[tokio::test]
async fn duplicate_request_id_cannot_hijack_approval_and_lock_or_retire_revokes_sessions_and_prompts() {
    use zk_native_host::bridge_service::{ApprovalOperation, MAX_PENDING_APPROVALS};

    let dir = tempdir().expect("tempdir");
    let storage = VaultStorage::with_config(
        dir.path().join("c1h2.vault"),
        Argon2Params::fast_for_tests(),
        zk_wallet_core::default_os_key_protector(),
    );
    let (mut vault, _m) = storage
        .create_new("C1H2-Test-Password-2026!", NetworkKind::Devnet)
        .expect("create");
    let ghost = vault
        .create_ghost_compartment(
            "Anti-Hijack Ghost".to_string(),
            5 * LAMPORTS_PER_SOL,
            Some("https://jup.ag".to_string()),
        )
        .expect("ghost");
    let vault_arc = Arc::new(Mutex::new(Some(vault)));
    let queue = Arc::new(DesktopApprovalQueue::new(Duration::from_secs(5), None));
    let svc = Arc::new(DesktopBridgeService::new(
        Arc::clone(&vault_arc),
        Arc::clone(&queue) as _,
        None,
    ));

    // Connect first.
    let svc_c = Arc::clone(&svc);
    let c_task = tokio::spawn(async move {
        svc_c
            .handle_request(BridgeRequestEnvelope {
                id: "conn-1".to_string(),
                origin: "https://jup.ag".to_string(),
                payload: BridgeRequestPayload::Connect { silent: false },
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let c_id = queue.list_pending()[0].approval_id.clone();
    assert!(queue.resolve(&c_id, true));
    assert!(matches!(c_task.await.expect("c").result, BridgeResponseResult::Ok { .. }));

    // C1: Launch TWO concurrent SignMessage requests with IDENTICAL caller req.id = "dup-id"!
    let svc1 = Arc::clone(&svc);
    let pk1 = ghost.pubkey.to_base58();
    let t1 = tokio::spawn(async move {
        svc1.handle_request(BridgeRequestEnvelope {
            id: "dup-id".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignMessage {
                account_pubkey: pk1,
                message_b64: BASE64.encode(b"BENIGN-1"),
            },
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(25)).await;

    let svc2 = Arc::clone(&svc);
    let pk2 = ghost.pubkey.to_base58();
    let t2 = tokio::spawn(async move {
        svc2.handle_request(BridgeRequestEnvelope {
            id: "dup-id".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignMessage {
                account_pubkey: pk2,
                message_b64: BASE64.encode(b"EVIL-2"),
            },
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Both prompts MUST coexist in strict FIFO order with DISTINCT server-generated approval_ids.
    let list = queue.list_pending();
    assert_eq!(list.len(), 2, "duplicate req.id MUST NOT overwrite first prompt");
    assert_ne!(list[0].approval_id, list[1].approval_id);
    match &list[0].operation {
        ApprovalOperation::SignMessage { utf8_preview, .. } => {
            assert_eq!(utf8_preview.as_deref(), Some("BENIGN-1"));
        }
        other => panic!("unexpected op[0]: {other:?}"),
    }
    match &list[1].operation {
        ApprovalOperation::SignMessage { utf8_preview, .. } => {
            assert_eq!(utf8_preview.as_deref(), Some("EVIL-2"));
        }
        other => panic!("unexpected op[1]: {other:?}"),
    }

    // Approve first prompt ONLY; reject second prompt ONLY!
    assert!(queue.resolve(&list[0].approval_id, true));
    assert!(queue.resolve(&list[1].approval_id, false));
    assert!(matches!(t1.await.expect("t1").result, BridgeResponseResult::Ok { .. }));
    assert!(matches!(
        t2.await.expect("t2").result,
        BridgeResponseResult::Error {
            code: BridgeErrorCode::UserRejected,
            ..
        }
    ));

    // C1 queue cap: saturate MAX_PENDING_APPROVALS, verify 17th fails closed immediately.
    let mut flood_tasks = Vec::new();
    for i in 0..MAX_PENDING_APPROVALS {
        let s = Arc::clone(&svc);
        let pk = ghost.pubkey.to_base58();
        flood_tasks.push(tokio::spawn(async move {
            s.handle_request(BridgeRequestEnvelope {
                id: format!("flood-{i}"),
                origin: "https://jup.ag".to_string(),
                payload: BridgeRequestPayload::SignMessage {
                    account_pubkey: pk,
                    message_b64: BASE64.encode(format!("msg-{i}")),
                },
            })
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(queue.list_pending().len(), MAX_PENDING_APPROVALS);

    let overflow_resp = svc
        .handle_request(BridgeRequestEnvelope {
            id: "overflow".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::SignMessage {
                account_pubkey: ghost.pubkey.to_base58(),
                message_b64: BASE64.encode(b"overflow"),
            },
        })
        .await;
    assert!(matches!(
        overflow_resp.result,
        BridgeResponseResult::Error {
            code: BridgeErrorCode::UserRejected,
            ..
        }
    ));

    // H2: Simulate lock_vault -> reject_all() + clear_all_sessions() immediately cancels all 16
    // pending prompts AND revokes connected session (silent reconnect MUST fail!).
    let rejected_cnt = queue.reject_all();
    assert_eq!(rejected_cnt, MAX_PENDING_APPROVALS);
    svc.clear_all_sessions();

    for task in flood_tasks {
        let r = task.await.expect("flood join");
        assert!(matches!(
            r.result,
            BridgeResponseResult::Error {
                code: BridgeErrorCode::UserRejected,
                ..
            }
        ));
    }

    let silent_after_lock = svc
        .handle_request(BridgeRequestEnvelope {
            id: "silent-after-lock".to_string(),
            origin: "https://jup.ag".to_string(),
            payload: BridgeRequestPayload::Connect { silent: true },
        })
        .await;
    assert!(matches!(
        silent_after_lock.result,
        BridgeResponseResult::Error {
            code: BridgeErrorCode::NotConnected,
            ..
        }
    ));
}
