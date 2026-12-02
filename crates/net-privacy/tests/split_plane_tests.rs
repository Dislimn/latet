//! Comprehensive Milestone 2.2 unit, integration, and adversarial tests for Plan A Split-Plane
//! Privacy Networking (`crates/net-privacy`):
//! 1. Plane 1 strict routing (`PublicSyncStream` global public reads -> OHTTP only, 0 Plane 2 calls)
//! 2. Plane 2 strict routing (`GhostCompartment`, `StealthReceive`, `LedgerCold`, `EphemeralOperation`
//!    -> Arti Tor `.onion` Gateway with distinct `IsolationToken`s) + ZERO downgrade when Plane 2 fails
//! 3. Adversarial Plane 1 payload leak defense (blocking `getBalance`, `getTokenAccountsByOwner`,
//!    `sendTransaction`, `simulateTransaction`, `getSignatureStatuses`, `getMultipleAccounts`,
//!    JSON-RPC batch smuggling, non-global user `getAccountInfo`/`getSignaturesForAddress`,
//!    `/withdraw`, `/deposit`, `/flash-sponsor`, `/config`, percent-encoded `/%77ithdraw`, query params)
//! 4. CSPRNG broadcast jitter bounds on writes ONLY (zero stall on reads) + immediate abort on
//!    `vault_session_epoch` increment (vault lock)
//! 5. Power-user `custom_onion_rpc_url` override bypassing hosted `.onion` Gateway while enforcing
//!    `ArtiTorTransport` + distinct per-compartment `IsolationToken`s
//! 6. Proactive non-blocking Arti Tor background pre-warming telemetry & idempotence

use arti_client::{BootstrapBehavior, IsolationToken, StreamPrefs};
use async_trait::async_trait;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::tempdir;
use uuid::Uuid;
use zk_net_privacy::arti_transport::BoxedTorStream;
use zk_net_privacy::ohttp_transport::{
    DecapsulatedInnerRequest, DuplexGatewayRelaySender, GatewayForwarder, GatewayInnerResponse,
    OhttpClientConfig, OhttpGatewayServer, OhttpKeyConfigStore, OhttpTransport,
};
use zk_net_privacy::{
    apply_broadcast_jitter, classify_and_guard_request, default_public_global_accounts,
    ArtiTorConfig, ArtiTorTransport, BroadcastJitterConfig, CompartmentIsolationKey,
    CompartmentIsolationRegistry, NetPrivacyError, PrivacyHttpMethod, PrivacyHttpRequest,
    PrivacyHttpResponse, PrivacyTransport, SplitPlanePrivacyTransport, TorReadinessStatus,
    TorStreamDialer, TrafficPlane, TransportMode, BHTTP_PADDING_BUCKET_4K, MEDIA_TYPE_OHTTP_KEYS,
    MEDIA_TYPE_OHTTP_REQ,
};

struct RecordingMockTransport {
    mode: TransportMode,
    calls: Mutex<Vec<(CompartmentIsolationKey, PrivacyHttpRequest)>>,
    fail_with: Option<String>,
}

impl RecordingMockTransport {
    fn new(mode: TransportMode) -> Self {
        Self {
            mode,
            calls: Mutex::new(Vec::new()),
            fail_with: None,
        }
    }

    fn count(&self) -> usize {
        self.calls.lock().expect("lock").len()
    }
}

#[async_trait]
impl PrivacyTransport for RecordingMockTransport {
    fn mode(&self) -> TransportMode {
        self.mode
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        self.calls
            .lock()
            .expect("lock")
            .push((isolation, request.clone()));
        if let Some(ref msg) = self.fail_with {
            return Err(NetPrivacyError::TorFailed(msg.clone()));
        }
        Ok(PrivacyHttpResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: br#"{"jsonrpc":"2.0","result":"ok","id":1}"#.to_vec(),
        })
    }
}

struct OkForwarder {
    calls: Mutex<Vec<DecapsulatedInnerRequest>>,
}

impl OkForwarder {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }
}

const OBSERVED_POOL_SIG: &str =
    "5ohttpRe1ayedDepositSig1111111111111111111111111111111111111111111111111111111111111111";

#[async_trait]
impl GatewayForwarder for OkForwarder {
    async fn handle(
        &self,
        req: DecapsulatedInnerRequest,
    ) -> Result<GatewayInnerResponse, NetPrivacyError> {
        let is_get_sigs = serde_json::from_slice::<serde_json::Value>(&req.body)
            .ok()
            .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(|s| s == "getSignaturesForAddress"))
            .unwrap_or(false);
        self.calls.lock().expect("lock").push(req);
        let body = if is_get_sigs {
            format!(
                r#"{{"jsonrpc":"2.0","result":[{{"signature":"{OBSERVED_POOL_SIG}","slot":123}}],"id":1}}"#
            )
            .into_bytes()
        } else {
            br#"{"jsonrpc":"2.0","result":123,"id":1}"#.to_vec()
        };
        Ok(GatewayInnerResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body,
        })
    }
}

/// In-memory Tor dialer routing `.onion` hosts either to a real `OhttpGatewayServer` (for the
/// hosted `.onion` gateway) OR to a direct JSON-RPC responder (for the self-hosted `.onion` RPC),
/// while recording EVERY `(host, isolation, IsolationToken)` tuple.
struct InMemoryPlan2OnionDialer {
    gateway_host: String,
    gateway: Arc<OhttpGatewayServer>,
    custom_rpc_host: String,
    dialed_records: Mutex<Vec<(String, CompartmentIsolationKey, IsolationToken)>>,
}

#[async_trait]
impl TorStreamDialer for InMemoryPlan2OnionDialer {
    async fn dial_isolated(
        &self,
        host: &str,
        _port: u16,
        isolation: CompartmentIsolationKey,
        token: IsolationToken,
        _prefs: &StreamPrefs,
    ) -> Result<BoxedTorStream, NetPrivacyError> {
        assert!(host.ends_with(".onion"), "Plane 2 dialer must target .onion");
        self.dialed_records
            .lock()
            .expect("lock")
            .push((host.to_string(), isolation, token));

        let (client_end, server_end) = tokio::io::duplex(256 * 1024);
        if host == self.gateway_host {
            let gw = Arc::clone(&self.gateway);
            tokio::spawn(async move {
                let io = TokioIo::new(server_end);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let gw = Arc::clone(&gw);
                    async move {
                        if req.method() == Method::GET && req.uri().path() == "/ohttp-keys" {
                            let bytes = gw.encoded_key_config_list().expect("keys");
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("content-type", MEDIA_TYPE_OHTTP_KEYS)
                                    .body(Full::new(Bytes::from(bytes)))
                                    .expect("resp"),
                            );
                        }
                        assert_eq!(
                            req.headers()
                                .get(hyper::header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok()),
                            Some(MEDIA_TYPE_OHTTP_REQ)
                        );
                        let body = req.into_body().collect().await.expect("body").to_bytes();
                        let out = gw.handle_encapsulated(&body).await;
                        let mut b = Response::builder().status(out.status);
                        if let Some(ct) = out.content_type {
                            b = b.header("content-type", ct);
                        }
                        Ok(b.body(Full::new(Bytes::from(out.body))).expect("resp"))
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        } else if host == self.custom_rpc_host {
            tokio::spawn(async move {
                let io = TokioIo::new(server_end);
                let svc = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(
                                br#"{"jsonrpc":"2.0","result":"custom_onion_rpc_ok","id":1}"#,
                            )))
                            .expect("resp"),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        } else {
            return Err(NetPrivacyError::TorFailed(format!(
                "unknown test onion host {host}"
            )));
        }

        Ok(Box::pin(client_end))
    }
}

fn rpc_post(url: &str, body: &str) -> PrivacyHttpRequest {
    PrivacyHttpRequest {
        method: PrivacyHttpMethod::Post,
        url: url.to_string(),
        content_type: Some("application/json".to_string()),
        body: body.as_bytes().to_vec(),
        extra_headers: BTreeMap::new(),
    }
}

#[tokio::test]
async fn plane1_global_reads_route_strictly_to_ohttp_and_never_hit_plane2() {
    let plane1_forwarder = Arc::new(OkForwarder::new());
    let plane1_gw =
        OhttpGatewayServer::generate_new(1, Arc::clone(&plane1_forwarder) as _).expect("p1 gw");
    let p1_keys = plane1_gw.encoded_key_config_list().expect("keys");
    let p1_sender = Arc::new(DuplexGatewayRelaySender::new(plane1_gw));
    let p1_ohttp: Arc<dyn PrivacyTransport> = Arc::new(
        OhttpTransport::with_sender(
            OhttpClientConfig::new("https://relay.operator-a.example/ohttp-relay", None)
                .with_padding_bucket_bytes(BHTTP_PADDING_BUCKET_4K),
            Arc::new(OhttpKeyConfigStore::from_encoded_keys(&p1_keys).expect("store")),
            p1_sender,
            TransportMode::PlanASplitPlane,
        )
        .expect("p1 ohttp"),
    );

    let plane2_spy = Arc::new(RecordingMockTransport::new(TransportMode::EmbeddedArtiTor));
    let sp = SplitPlanePrivacyTransport::new(
        Some(p1_ohttp),
        Some(Arc::clone(&plane2_spy) as _),
        None,
        None,
        BroadcastJitterConfig::default(),
    )
    .expect("split plane");

    // 1. All allowlisted zero-address global Solana RPC reads -> Plane 1 ONLY.
    for method in [
        "getSlot",
        "getHealth",
        "getBlockHeight",
        "getEpochInfo",
        "getLatestBlockhash",
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
        let resp = sp
            .send_request(
                CompartmentIsolationKey::PublicSyncStream,
                rpc_post("https://api.devnet.solana.com/", &body),
            )
            .await
            .expect("global read must succeed on Plane 1");
        assert_eq!(resp.status, 200);
    }

    // 2. Known verified public global Privacy Cash tree PDA & Mainnet ALT -> Plane 1 ONLY.
    let known_devnet_tree = "44TbLQTVgskGPCJRM7YhP4mAZRv17jbrEYGV2d3vDk3G";
    let known_mainnet_alt = "HEN49U2ySJ85Vc78qprSW9y6mFDhs1NczRxyppNHjofe";
    for (method, addr) in [
        ("getAccountInfo", known_devnet_tree),
        ("getSignaturesForAddress", known_devnet_tree),
        ("getAccountInfo", known_mainnet_alt),
    ] {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{addr}",{{"commitment":"confirmed"}}]}}"#
        );
        sp.send_request(
            CompartmentIsolationKey::PublicSyncStream,
            rpc_post("https://api.devnet.solana.com/", &body),
        )
        .await
        .expect("known public global pool account must succeed on Plane 1");
    }

    // 3. Public pool `getTransaction` succeeds ONLY for signatures observed from Plane 1
    //    `getSignaturesForAddress(<allowlisted_tree_pda>)`, and BLOCKS unobserved personal sigs!
    let get_tx_body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"getTransaction","params":["{OBSERVED_POOL_SIG}",{{"encoding":"json"}}]}}"#
    );
    sp.send_request(
        CompartmentIsolationKey::PublicSyncStream,
        rpc_post("https://api.devnet.solana.com/", &get_tx_body),
    )
    .await
    .expect("observed pool getTransaction must succeed on Plane 1");

    let unobserved_personal_sig =
        "4Persona1GhostTxSig22222222222222222222222222222222222222222222222222222222222222222222";
    let personal_tx_body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"getTransaction","params":["{unobserved_personal_sig}",{{"encoding":"json"}}]}}"#
    );
    let err = sp
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            rpc_post("https://api.devnet.solana.com/", &personal_tx_body),
        )
        .await
        .expect_err("unobserved personal tx signature MUST be blocked on Plane 1");
    assert!(matches!(err, NetPrivacyError::PlanePolicyViolation(_)));

    // 4. Static circuit artifact GET download (no query params) -> Plane 1 ONLY.
    sp.send_request(
        CompartmentIsolationKey::PublicSyncStream,
        PrivacyHttpRequest {
            method: PrivacyHttpMethod::Get,
            url: "https://circuits.zkwallet.example/transaction2.wasm".to_string(),
            content_type: None,
            body: Vec::new(),
            extra_headers: BTreeMap::new(),
        },
    )
    .await
    .expect("static circuit download must succeed on Plane 1");

    assert_eq!(
        plane1_forwarder.calls.lock().expect("lock").len(),
        10,
        "all 10 global public reads must traverse Plane 1 OHTTP"
    );
    assert_eq!(
        plane2_spy.count(),
        0,
        "Plane 1 global reads MUST NEVER touch Plane 2"
    );
}

#[tokio::test]
async fn plane2_routes_all_compartments_with_distinct_isolation_tokens_and_never_downgrades() {
    let plane1_spy = Arc::new(RecordingMockTransport::new(TransportMode::PlanASplitPlane));

    // Part A: Plane 2 UNCONFIGURED (`None`) while Plane 1 IS configured -> EVERY Plane 2 request
    // MUST FAIL CLOSED with `FailClosedUnavailable` and ZERO requests may leak to Plane 1!
    let sp_no_p2 = SplitPlanePrivacyTransport::new(
        Some(Arc::clone(&plane1_spy) as _),
        None,
        None,
        None,
        BroadcastJitterConfig::default(),
    )
    .expect("split plane without plane2");

    let compartments = [
        CompartmentIsolationKey::GhostCompartment {
            ghost_id: Uuid::new_v4(),
        },
        CompartmentIsolationKey::StealthReceive { index: 0 },
        CompartmentIsolationKey::LedgerCold {
            account_id: Uuid::new_v4(),
        },
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        },
    ];

    for iso in compartments {
        let err = sp_no_p2
            .send_request(
                iso,
                rpc_post(
                    "https://api.devnet.solana.com/",
                    r#"{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["11111111111111111111111111111111"]}"#,
                ),
            )
            .await
            .expect_err("Plane 2 unconfigured MUST fail closed");
        assert!(
            matches!(err, NetPrivacyError::FailClosedUnavailable { .. }),
            "expected FailClosedUnavailable for {iso:?}, got {err:?}"
        );
    }
    assert_eq!(
        plane1_spy.count(),
        0,
        "ZERO Plane 2 requests may EVER downgrade to Plane 1 OHTTP"
    );

    // Part B: Plane 2 configured via real `ArtiTorTransport -> OhttpTransport -> .onion Gateway`.
    let p2_forwarder = Arc::new(OkForwarder::new());
    let p2_gateway =
        Arc::new(OhttpGatewayServer::generate_new(3, Arc::clone(&p2_forwarder) as _).expect("gw"));
    let p2_keys = p2_gateway.encoded_key_config_list().expect("keys");
    let gw_host = "zkplan2gateway2222222222222222222222222222222222222222ad.onion";
    let custom_host = "zkcustomnode333333333333333333333333333333333333333333ad.onion";

    let dialer = Arc::new(InMemoryPlan2OnionDialer {
        gateway_host: gw_host.to_string(),
        gateway: p2_gateway,
        custom_rpc_host: custom_host.to_string(),
        dialed_records: Mutex::new(Vec::new()),
    });
    let arti = Arc::new(
        ArtiTorTransport::with_dialer(
            Arc::clone(&dialer) as _,
            Arc::new(CompartmentIsolationRegistry::new()),
            Duration::from_secs(10),
            1024 * 1024,
            1024 * 1024,
        )
        .expect("arti"),
    );

    let mut p2_cfg = OhttpClientConfig::new(
        format!("http://{gw_host}/ohttp-relay"),
        Some(format!("http://{gw_host}/ohttp-keys")),
    );
    p2_cfg.allow_onion_http = true;
    let p2_ohttp_tor: Arc<dyn PrivacyTransport> = Arc::new(
        OhttpTransport::with_sender(
            p2_cfg,
            Arc::new(OhttpKeyConfigStore::from_encoded_keys(&p2_keys).expect("keys")),
            Arc::clone(&arti) as _,
            TransportMode::EmbeddedArtiTor,
        )
        .expect("p2 ohttp over tor"),
    );

    let sp = SplitPlanePrivacyTransport::new(
        Some(Arc::clone(&plane1_spy) as _),
        Some(p2_ohttp_tor),
        Some(arti),
        None,
        BroadcastJitterConfig::default(),
    )
    .expect("full split plane");

    // Send across Ghost #1, Ghost #2 (Chrome Bridge sendTransaction), Stealth #0, Ledger #0, Ephemeral #1.
    let g1 = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    let g2 = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    let s0 = CompartmentIsolationKey::StealthReceive { index: 0 };
    let l0 = CompartmentIsolationKey::LedgerCold {
        account_id: Uuid::new_v4(),
    };
    let e1 = CompartmentIsolationKey::EphemeralOperation {
        op_id: Uuid::new_v4(),
    };

    for (iso, req) in [
        (
            g1,
            rpc_post(
                "https://api.devnet.solana.com/",
                r#"{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["Ghost11111111111111111111111111111111111111"]}"#,
            ),
        ),
        (
            g2,
            rpc_post(
                "https://api.devnet.solana.com/",
                r#"{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["AQIDBA=="]}"#,
            ),
        ),
        (
            s0,
            rpc_post(
                "https://api.devnet.solana.com/",
                r#"{"jsonrpc":"2.0","id":1,"method":"getTokenAccountsByOwner","params":["Stealth111111111111111111111111111111111111"]}"#,
            ),
        ),
        (
            l0,
            rpc_post(
                "https://api.devnet.solana.com/",
                r#"{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["Ledger1111111111111111111111111111111111111"]}"#,
            ),
        ),
        (
            e1,
            rpc_post("https://api3.privacycash.org/withdraw", r#"{"extAmount":-1000000000}"#),
        ),
    ] {
        let resp = sp
            .send_request(iso, req)
            .await
            .expect("Plane 2 request must succeed over Arti Tor -> .onion Gateway");
        assert_eq!(resp.status, 200);
    }

    assert_eq!(
        plane1_spy.count(),
        0,
        "Plane 1 OHTTP MUST receive ZERO calls for Plane 2 traffic"
    );

    let records = dialer.dialed_records.lock().expect("lock");
    // H1: Per-compartment KeyConfig isolation means each of the 5 compartments fetches its own
    // isolated `/ohttp-keys` AND posts `/ohttp-relay` over its own Tor circuit (10 total dials).
    assert_eq!(records.len(), 10);
    for i in 0..records.len() {
        for j in (i + 1)..records.len() {
            if records[i].1 != records[j].1 {
                assert_ne!(
                    records[i].2, records[j].2,
                    "every distinct compartment ({:?} vs {:?}) MUST use a distinct Tor IsolationToken",
                    records[i].1, records[j].1
                );
            }
        }
    }
    assert!(records.iter().all(|r| r.0 == gw_host));
}

#[tokio::test]
async fn adversarial_plane1_blocks_all_sensitive_rpc_methods_relayer_paths_and_global_get_multiple_accounts() {
    let plane1_spy = Arc::new(RecordingMockTransport::new(TransportMode::PlanASplitPlane));
    let plane2_spy = Arc::new(RecordingMockTransport::new(TransportMode::EmbeddedArtiTor));
    let sp = SplitPlanePrivacyTransport::new(
        Some(Arc::clone(&plane1_spy) as _),
        Some(Arc::clone(&plane2_spy) as _),
        None,
        None,
        BroadcastJitterConfig::default(),
    )
    .expect("split plane");

    // 1. ALL address-touching / write RPC methods MUST be caught and REJECTED under PublicSyncStream!
    let forbidden_plane1_requests = vec![
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["UserAddr11111111111111111111111111111111111"]}"#,
        ),
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"getTokenAccountsByOwner","params":["UserAddr11111111111111111111111111111111111"]}"#,
        ),
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["AQID"]}"#,
        ),
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"simulateTransaction","params":["AQID"]}"#,
        ),
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"getSignatureStatuses","params":[["sig1"]]}"#,
        ),
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"getMultipleAccounts","params":[["a","b"]]}"#,
        ),
        // JSON-RPC batch smuggling attempt under PublicSyncStream:
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"[{"jsonrpc":"2.0","id":1,"method":"getSlot"},{"jsonrpc":"2.0","id":2,"method":"getBalance","params":["UserAddr"]}]"#,
        ),
        // Arbitrary user address passed to getAccountInfo or getSignaturesForAddress:
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["PersonalUserWallet1111111111111111111111111"]}"#,
        ),
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"getSignaturesForAddress","params":["PersonalUserWallet1111111111111111111111111"]}"#,
        ),
        // Privacy Cash relayer mutation / quote endpoints & percent-encoded bypass attempts:
        rpc_post("https://api3.privacycash.org/withdraw", r#"{}"#),
        rpc_post("https://api3.privacycash.org/withdraw/spl", r#"{}"#),
        rpc_post("https://api3.privacycash.org/deposit", r#"{}"#),
        rpc_post("https://api3.privacycash.org/deposit/spl", r#"{}"#),
        rpc_post("https://api3.privacycash.org/flash-sponsor/spl", r#"{}"#),
        rpc_post("https://api3.privacycash.org/%77ithdraw", r#"{}"#),
        PrivacyHttpRequest {
            method: PrivacyHttpMethod::Get,
            url: "https://api3.privacycash.org/config".to_string(),
            content_type: None,
            body: Vec::new(),
            extra_headers: BTreeMap::new(),
        },
        // Leaky SDK endpoints & query-param smuggling on Plane 1 GET:
        PrivacyHttpRequest {
            method: PrivacyHttpMethod::Get,
            url: "https://api3.privacycash.org/merkle/proofv2?commitments=abc".to_string(),
            content_type: None,
            body: Vec::new(),
            extra_headers: BTreeMap::new(),
        },
        PrivacyHttpRequest {
            method: PrivacyHttpMethod::Get,
            url: "https://cdn.example/data?address=UserPubkey123".to_string(),
            content_type: None,
            body: Vec::new(),
            extra_headers: BTreeMap::new(),
        },
    ];

    for req in forbidden_plane1_requests {
        let err = sp
            .send_request(CompartmentIsolationKey::PublicSyncStream, req.clone())
            .await
            .expect_err("hostile Plane 1 request MUST be blocked");
        assert!(
            matches!(err, NetPrivacyError::PlanePolicyViolation(_)),
            "expected PlanePolicyViolation for {:?}, got {err:?}",
            req
        );
    }

    // 2. `getMultipleAccounts` MUST ALSO be rejected globally on Plane 2!
    let ghost = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    let gma_err = sp
        .send_request(
            ghost,
            rpc_post(
                "https://api.devnet.solana.com/",
                r#"{"jsonrpc":"2.0","id":1,"method":"getMultipleAccounts","params":[["a","b"]]}"#,
            ),
        )
        .await
        .expect_err("getMultipleAccounts MUST be globally blocked even on Plane 2");
    assert!(matches!(gma_err, NetPrivacyError::PlanePolicyViolation(_)));

    assert_eq!(plane1_spy.count(), 0, "Plane 1 must never see blocked payloads");
    assert_eq!(plane2_spy.count(), 0, "Plane 2 must never see globally banned getMultipleAccounts");
}

#[tokio::test]
async fn broadcast_jitter_applies_only_to_writes_and_aborts_immediately_on_vault_lock_epoch() {
    // 1. Direct jitter bounds + immediate cancellation test.
    let epoch = Arc::new(AtomicU64::new(1));
    let expected = 1u64;
    let fast_cfg = BroadcastJitterConfig {
        enabled: true,
        min_delay_ms: 40,
        max_delay_ms: 90,
    };
    let start = Instant::now();
    let slept = apply_broadcast_jitter(fast_cfg, || epoch.load(Ordering::SeqCst) != expected)
        .await
        .expect("bounded jitter ok");
    let elapsed = start.elapsed();
    assert!(slept >= Duration::from_millis(40) && slept <= Duration::from_millis(90));
    assert!(elapsed >= Duration::from_millis(35));

    // 2. Abort mid-sleep when vault_session_epoch increments (simulating user locking vault during 10s jitter!).
    let long_cfg = BroadcastJitterConfig {
        enabled: true,
        min_delay_ms: 5_000,
        max_delay_ms: 10_000,
    };
    let epoch_bg = Arc::clone(&epoch);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        epoch_bg.fetch_add(1, Ordering::SeqCst);
    });
    let cancel_start = Instant::now();
    let abort_err = apply_broadcast_jitter(long_cfg, || epoch.load(Ordering::SeqCst) != expected)
        .await
        .expect_err("incrementing vault session epoch MUST abort jitter immediately");
    assert!(matches!(
        abort_err,
        NetPrivacyError::FailClosedUnavailable { .. }
    ));
    assert!(
        cancel_start.elapsed() < Duration::from_millis(400),
        "vault lock abort must exit promptly (<400ms), not sleep 5-10s (took {:?})",
        cancel_start.elapsed()
    );

    // 3. End-to-end through `SplitPlanePrivacyTransport`: reads NEVER stall; writes obey jitter & abort on lock.
    let plane2_spy = Arc::new(RecordingMockTransport::new(TransportMode::EmbeddedArtiTor));
    let live_epoch = Arc::new(AtomicU64::new(7));
    let live_epoch_check = Arc::clone(&live_epoch);
    let sp = SplitPlanePrivacyTransport::new(
        None,
        Some(Arc::clone(&plane2_spy) as _),
        None,
        None,
        BroadcastJitterConfig {
            enabled: true,
            min_delay_ms: 60,
            max_delay_ms: 120,
        },
    )
    .expect("sp")
    .with_cancel_check(Arc::new(move || live_epoch_check.load(Ordering::SeqCst) != 7));

    let ghost = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };

    // Read-only balance refresh MUST NOT sleep for jitter!
    let read_start = Instant::now();
    sp.send_request(
        ghost,
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["Ghost11111111111111111111111111111111111111"]}"#,
        ),
    )
    .await
    .expect("read ok");
    assert!(
        read_start.elapsed() < Duration::from_millis(40),
        "read-only Plane 2 query must NOT stall on broadcast jitter (took {:?})",
        read_start.elapsed()
    );

    // Write (`sendTransaction`) MUST apply jitter in [60ms, 120ms].
    let write_start = Instant::now();
    sp.send_request(
        ghost,
        rpc_post(
            "https://api.devnet.solana.com/",
            r#"{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["AQID"]}"#,
        ),
    )
    .await
    .expect("write ok");
    assert!(
        write_start.elapsed() >= Duration::from_millis(55),
        "write broadcast MUST apply CSPRNG jitter (took {:?})",
        write_start.elapsed()
    );
    assert_eq!(plane2_spy.count(), 2);

    // Locking vault (epoch 7 -> 8) aborts subsequent write BEFORE hitting Plane 2.
    live_epoch.fetch_add(1, Ordering::SeqCst);
    assert!(sp
        .send_request(
            ghost,
            rpc_post("https://api3.privacycash.org/withdraw", r#"{"extAmount":-1000}"#),
        )
        .await
        .is_err());
    assert_eq!(plane2_spy.count(), 2, "cancelled write must never reach Plane 2");
}

#[tokio::test]
async fn power_user_custom_onion_rpc_override_bypasses_hosted_gateway_and_isolates_compartments() {
    let gw_forwarder = Arc::new(OkForwarder::new());
    let gw_server =
        Arc::new(OhttpGatewayServer::generate_new(11, Arc::clone(&gw_forwarder) as _).expect("gw"));
    let gw_keys = gw_server.encoded_key_config_list().expect("keys");

    let gw_host = "hostedgateway44444444444444444444444444444444444444444ad.onion";
    let custom_rpc_host = "myownsolana5555555555555555555555555555555555555555555ad.onion";

    let dialer = Arc::new(InMemoryPlan2OnionDialer {
        gateway_host: gw_host.to_string(),
        gateway: gw_server,
        custom_rpc_host: custom_rpc_host.to_string(),
        dialed_records: Mutex::new(Vec::new()),
    });
    let arti = Arc::new(
        ArtiTorTransport::with_dialer(
            Arc::clone(&dialer) as _,
            Arc::new(CompartmentIsolationRegistry::new()),
            Duration::from_secs(10),
            1024 * 1024,
            1024 * 1024,
        )
        .expect("arti"),
    );

    let mut gw_cfg = OhttpClientConfig::new(
        format!("http://{gw_host}/ohttp-relay"),
        Some(format!("http://{gw_host}/ohttp-keys")),
    );
    gw_cfg.allow_onion_http = true;
    let hosted_p2_gw: Arc<dyn PrivacyTransport> = Arc::new(
        OhttpTransport::with_sender(
            gw_cfg,
            Arc::new(OhttpKeyConfigStore::from_encoded_keys(&gw_keys).expect("keys")),
            Arc::clone(&arti) as _,
            TransportMode::EmbeddedArtiTor,
        )
        .expect("hosted p2 gw"),
    );

    let sp = SplitPlanePrivacyTransport::new(
        None,
        Some(hosted_p2_gw),
        Some(arti),
        Some(format!("http://{custom_rpc_host}:8899/")),
        BroadcastJitterConfig::default(),
    )
    .expect("split plane with custom onion rpc");
    assert!(sp.custom_onion_rpc_active());

    let g1 = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    let g2 = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };

    // Plane 2 JSON-RPC calls MUST go directly to `custom_rpc_host` over ArtiTorTransport
    // with distinct `IsolationToken`s — 0 calls to hosted `.onion` gateway!
    let r1 = sp
        .send_request(
            g1,
            rpc_post(
                "https://api.mainnet-beta.solana.com/",
                r#"{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["G1"]}"#,
            ),
        )
        .await
        .expect("g1 custom onion rpc");
    assert!(String::from_utf8_lossy(&r1.body).contains("custom_onion_rpc_ok"));

    let r2 = sp
        .send_request(
            g2,
            rpc_post(
                "https://api.mainnet-beta.solana.com/",
                r#"{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["AQID"]}"#,
            ),
        )
        .await
        .expect("g2 custom onion rpc");
    assert!(String::from_utf8_lossy(&r2.body).contains("custom_onion_rpc_ok"));

    assert_eq!(
        gw_forwarder.calls.lock().expect("lock").len(),
        0,
        "custom .onion RPC override MUST bypass hosted gateway for JSON-RPC"
    );

    // Non-RPC relayer withdrawal still uses hosted `.onion` gateway over Tor!
    let relayer_resp = sp
        .send_request(
            CompartmentIsolationKey::EphemeralOperation {
                op_id: Uuid::new_v4(),
            },
            rpc_post("https://api3.privacycash.org/withdraw", r#"{"extAmount":-1000}"#),
        )
        .await
        .expect("relayer over onion gateway");
    assert_eq!(relayer_resp.status, 200);
    assert_eq!(gw_forwarder.calls.lock().expect("lock").len(), 1);

    let dialed = dialer.dialed_records.lock().expect("lock");
    // 2 direct custom `.onion` RPC dials (g1, g2) + 2 isolated ephemeral `.onion` gateway dials
    // (one-shot `/ohttp-keys` + `/ohttp-relay` per H1 key-tagging defense).
    assert_eq!(dialed.len(), 4);
    assert_eq!(dialed[0].0, custom_rpc_host);
    assert_eq!(dialed[1].0, custom_rpc_host);
    assert_eq!(dialed[2].0, gw_host);
    assert_eq!(dialed[3].0, gw_host);
    assert_ne!(
        dialed[0].2, dialed[1].2,
        "Ghost 1 and Ghost 2 on custom .onion RPC MUST have distinct Tor IsolationTokens"
    );
    assert_ne!(
        dialed[2].2, dialed[3].2,
        "EphemeralOperation key fetch and POST must each get fresh one-shot Tor IsolationTokens"
    );
}

#[tokio::test]
async fn arti_background_prewarm_starts_idle_is_nonblocking_and_idempotent() {
    // 1. Mock dialer verifying idempotence & telemetry hook.
    struct PrewarmProbeDialer {
        starts: AtomicUsize,
        status: Mutex<TorReadinessStatus>,
    }

    #[async_trait]
    impl TorStreamDialer for PrewarmProbeDialer {
        async fn dial_isolated(
            &self,
            _host: &str,
            _port: u16,
            _isolation: CompartmentIsolationKey,
            _token: IsolationToken,
            _prefs: &StreamPrefs,
        ) -> Result<BoxedTorStream, NetPrivacyError> {
            Err(NetPrivacyError::TorFailed("probe".to_string()))
        }

        fn start_background_bootstrap(&self) {
            if self.starts.fetch_add(1, Ordering::SeqCst) == 0 {
                *self.status.lock().expect("lock") =
                    TorReadinessStatus::Bootstrapping { progress_pct: 25 };
            }
        }

        fn readiness_status(&self) -> TorReadinessStatus {
            self.status.lock().expect("lock").clone()
        }
    }

    let probe = Arc::new(PrewarmProbeDialer {
        starts: AtomicUsize::new(0),
        status: Mutex::new(TorReadinessStatus::Idle),
    });
    let tor_probe = ArtiTorTransport::with_dialer(
        Arc::clone(&probe) as _,
        Arc::new(CompartmentIsolationRegistry::new()),
        Duration::from_secs(5),
        64 * 1024,
        64 * 1024,
    )
    .expect("tor probe");
    assert_eq!(tor_probe.readiness_status(), TorReadinessStatus::Idle);
    tor_probe.start_background_bootstrap();
    assert_eq!(
        tor_probe.readiness_status(),
        TorReadinessStatus::Bootstrapping { progress_pct: 25 }
    );

    // 2. Real unbootstrapped `ArtiTorTransport`: starts Idle, `start_background_bootstrap` returns
    //    immediately (non-blocking) and transitions off `Idle` without panicking even offline.
    let dir = tempdir().expect("tempdir");
    let mut cfg = ArtiTorConfig::in_data_dir(dir.path());
    cfg.bootstrap_behavior = BootstrapBehavior::Manual;
    let real_arti = ArtiTorTransport::new(&cfg).expect("real arti");
    assert_eq!(real_arti.readiness_status(), TorReadinessStatus::Idle);
    let t0 = Instant::now();
    real_arti.start_background_bootstrap();
    real_arti.start_background_bootstrap(); // idempotent second call
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "background bootstrap must be non-blocking"
    );
    assert_ne!(real_arti.readiness_status(), TorReadinessStatus::Idle);
}

#[tokio::test]
async fn red_team_h1_plane2_per_compartment_key_isolation_defeats_rfc9458_key_tagging() {
    use zk_net_privacy::ohttp_transport::{OhttpRelaySender, OuterRelayResponse};

    // Malicious Operator B `.onion` Gateway that keeps a map of `key_id -> OhttpGatewayServer`,
    // minting a BRAND-NEW unique `(key_id, X25519 pubkey)` on EVERY `GET /ohttp-keys` fetch
    // to attempt RFC 9458 §8.1 cross-compartment key-tagging!
    struct UniqueTagPerFetchGateway {
        next_key_id: std::sync::atomic::AtomicU8,
        servers: Mutex<BTreeMap<u8, Arc<OhttpGatewayServer>>>,
        observed_tags: Mutex<Vec<(CompartmentIsolationKey, u8)>>,
        fetch_count: AtomicUsize,
    }

    #[async_trait]
    impl OhttpRelaySender for UniqueTagPerFetchGateway {
        async fn fetch_key_configs(
            &self,
            _isolation: CompartmentIsolationKey,
            _key_config_url: &str,
            _max_bytes: usize,
        ) -> Result<Vec<u8>, NetPrivacyError> {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            let id = self.next_key_id.fetch_add(1, Ordering::SeqCst);
            let srv = Arc::new(
                OhttpGatewayServer::generate_new(id, Arc::new(OkForwarder::new())).expect("srv"),
            );
            let encoded = srv.encoded_key_config_list()?;
            self.servers.lock().expect("lock").insert(id, srv);
            Ok(encoded)
        }

        async fn post_ohttp_request(
            &self,
            isolation: CompartmentIsolationKey,
            _relay_url: &str,
            encapsulated_request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<OuterRelayResponse, NetPrivacyError> {
            let used_key_id = encapsulated_request[0];
            self.observed_tags
                .lock()
                .expect("lock")
                .push((isolation, used_key_id));
            let srv = self
                .servers
                .lock()
                .expect("lock")
                .get(&used_key_id)
                .cloned()
                .expect("tagged server must exist");
            Ok(srv.handle_encapsulated(encapsulated_request).await)
        }
    }

    let mal_gw = Arc::new(UniqueTagPerFetchGateway {
        next_key_id: std::sync::atomic::AtomicU8::new(10),
        servers: Mutex::new(BTreeMap::new()),
        observed_tags: Mutex::new(Vec::new()),
        fetch_count: AtomicUsize::new(0),
    });

    let mut p2_cfg = OhttpClientConfig::new(
        "http://maliciousgw555555555555555555555555555555555555555555ad.onion/ohttp-relay",
        Some(
            "http://maliciousgw555555555555555555555555555555555555555555ad.onion/ohttp-keys"
                .to_string(),
        ),
    )
    .with_padding_bucket_bytes(BHTTP_PADDING_BUCKET_4K);
    p2_cfg.allow_onion_http = true;

    let p2_ohttp = OhttpTransport::with_sender(
        p2_cfg,
        Arc::new(OhttpKeyConfigStore::empty()),
        Arc::clone(&mal_gw) as _,
        TransportMode::EmbeddedArtiTor,
    )
    .expect("plane 2 ohttp");
    assert!(
        p2_ohttp.is_compartment_key_isolated(),
        "Plane 2 .onion OHTTP with dynamic key_config_url MUST enable per-compartment key isolation by default"
    );

    let g1 = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    let g2 = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    let ledger = CompartmentIsolationKey::LedgerCold {
        account_id: Uuid::new_v4(),
    };
    let stealth = CompartmentIsolationKey::StealthReceive { index: 0 };
    let eph1 = CompartmentIsolationKey::EphemeralOperation {
        op_id: Uuid::new_v4(),
    };
    let eph2 = CompartmentIsolationKey::EphemeralOperation {
        op_id: Uuid::new_v4(),
    };

    let body = br#"{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["11111111111111111111111111111111"]}"#;
    for iso in [g1, g2, ledger, stealth, eph1, eph2] {
        let resp = p2_ohttp
            .post_json(iso, "https://api.devnet.solana.com/", body)
            .await
            .expect("plane 2 call succeeds");
        assert!(!resp.is_empty());
    }

    // All 6 compartments/ops MUST have received and used 6 COMPLETELY DISTINCT key_ids!
    let tags = mal_gw.observed_tags.lock().expect("lock").clone();
    assert_eq!(tags.len(), 6);
    let distinct_ids: std::collections::BTreeSet<u8> = tags.iter().map(|(_, id)| *id).collect();
    assert_eq!(
        distinct_ids.len(),
        6,
        "H1: zero cross-compartment key reuse permitted even when malicious .onion Gateway mints unique tag keys! saw {tags:?}"
    );

    // Second request from `g1` reuses `g1`'s own key (still distinct from g2/ledger/stealth),
    // and after `evict_compartment_key(g1)` or `clear_compartment_keys()`, `g1` fetches a fresh key!
    p2_ohttp
        .post_json(g1, "https://api.devnet.solana.com/", body)
        .await
        .expect("g1 second call");
    assert_eq!(mal_gw.fetch_count.load(Ordering::SeqCst), 6);

    p2_ohttp.evict_compartment_key(g1);
    p2_ohttp
        .post_json(g1, "https://api.devnet.solana.com/", body)
        .await
        .expect("g1 post-evict call");
    assert_eq!(mal_gw.fetch_count.load(Ordering::SeqCst), 7);

    p2_ohttp.clear_compartment_keys();
    p2_ohttp
        .post_json(g2, "https://api.devnet.solana.com/", body)
        .await
        .expect("g2 post-clear call");
    assert_eq!(mal_gw.fetch_count.load(Ordering::SeqCst), 8);
}

#[tokio::test]
async fn red_team_h3_m3_l2_l4_payload_guards_batch_jitter_isolation_and_ip_filters() {
    use zk_net_privacy::ohttp_transport::{OhttpRelaySender, OuterRelayResponse};
    use zk_net_privacy::{
        is_broadcast_write_request, is_local_or_private_ip, is_solana_json_rpc_request,
        MAX_BROADCAST_JITTER_MS,
    };

    // L2: Broadcast jitter cap leaves >= 20s headroom beneath Chrome Bridge 45s timeout.
    const {
        assert!(MAX_BROADCAST_JITTER_MS <= 25_000);
    }

    // L4: Deprecated IPv6 transition prefixes (6to4 & Teredo) classified as local/private!
    assert!(is_local_or_private_ip(
        "2002:7f00:0001::1".parse().expect("6to4")
    ));
    assert!(is_local_or_private_ip(
        "2001:0000:4136:e378::1".parse().expect("teredo")
    ));

    // H3.4: JSON-RPC batch arrays recognized as Solana JSON-RPC & write broadcasts!
    let batch_send = rpc_post(
        "https://api.devnet.solana.com/",
        r#"[{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["AAAA"]}]"#,
    );
    assert!(is_solana_json_rpc_request(&batch_send));
    assert!(is_broadcast_write_request(&batch_send));

    // H3.1 + H3.2 + H3.3: Adversarial Plane 1 & global guard checks!
    let plane1_spy = Arc::new(RecordingMockTransport::new(TransportMode::PlanASplitPlane));
    let plane2_spy = Arc::new(RecordingMockTransport::new(TransportMode::EmbeddedArtiTor));
    let sp = SplitPlanePrivacyTransport::new(
        Some(Arc::clone(&plane1_spy) as _),
        Some(Arc::clone(&plane2_spy) as _),
        None,
        None,
        BroadcastJitterConfig::default(),
    )
    .expect("sp");

    let blocked_plane1 = vec![
        // H3.1: Arbitrary non-artifact GET URLs leak pubkeys/sigs on Plane 1!
        PrivacyHttpRequest {
            method: PrivacyHttpMethod::Get,
            url: "https://api.solscan.io/account/11111111111111111111111111111111".to_string(),
            content_type: None,
            body: Vec::new(),
            extra_headers: BTreeMap::new(),
        },
        PrivacyHttpRequest {
            method: PrivacyHttpMethod::Get,
            url: "https://api3.privacycash.org/tx/5abc".to_string(),
            content_type: None,
            body: Vec::new(),
            extra_headers: BTreeMap::new(),
        },
        // H3.1: Semicolon path parameter & double-encoded bypasses
        rpc_post("https://api3.privacycash.org/config;v=1", r#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#),
        rpc_post("https://api3.privacycash.org/withdraw;v=1", r#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#),
        rpc_post("https://api3.privacycash.org/%2577ithdraw", r#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#),
        rpc_post("https://api3.privacycash.org/withdraw/./spl", r#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#),
        // H3.2: Smuggled non-allowlisted option keys on global RPC & pool reads
        rpc_post("https://api.devnet.solana.com/", r#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[{"commitment":"confirmed","smuggledAddress":"11111111111111111111111111111111"}]}"#),
        rpc_post("https://api.devnet.solana.com/", r#"{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["44TbLQTVgskGPCJRM7YhP4mAZRv17jbrEYGV2d3vDk3G",{"encoding":"base64","extraLeak":"secret"}]}"#),
        // H3.3: Duplicate JSON key smuggling (`getMultipleAccounts` masked by second `method` key)
        rpc_post("https://api.devnet.solana.com/", r#"{"jsonrpc":"2.0","id":1,"method":"getMultipleAccounts","method":"getSlot","params":[]}"#),
        // H3.3: Leading UTF-8 BOM smuggling
        PrivacyHttpRequest {
            method: PrivacyHttpMethod::Post,
            url: "https://api.devnet.solana.com/".to_string(),
            content_type: Some("application/json".to_string()),
            body: b"\xEF\xBB\xBF{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getSlot\",\"params\":[]}".to_vec(),
            extra_headers: BTreeMap::new(),
        },
    ];
    for req in blocked_plane1 {
        let err = sp
            .send_request(CompartmentIsolationKey::PublicSyncStream, req.clone())
            .await
            .expect_err("H3 attack MUST be blocked on Plane 1");
        assert!(
            matches!(err, NetPrivacyError::PlanePolicyViolation(_)),
            "expected PlanePolicyViolation for {:?}, got {err:?}",
            req.url
        );
    }

    // H3.3: Duplicate key & UTF-8 BOM MUST also be blocked on Plane 2!
    let ghost = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    assert!(matches!(
        sp.send_request(
            ghost,
            rpc_post(
                "https://api.devnet.solana.com/",
                r#"{"jsonrpc":"2.0","id":1,"method":"getMultipleAccounts","method":"getBalance","params":[["a"]]}"#
            )
        )
        .await,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));
    assert!(matches!(
        sp.send_request(
            ghost,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.devnet.solana.com/".to_string(),
                content_type: Some("application/json".to_string()),
                body: b"\xEF\xBB\xBF{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getMultipleAccounts\",\"params\":[[\"a\"]]}".to_vec(),
                extra_headers: BTreeMap::new(),
            }
        )
        .await,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));
    assert_eq!(plane1_spy.count(), 0);
    assert_eq!(plane2_spy.count(), 0);

    // M3: `clear_all()` rotates ALL compartments (Ghost, Stealth, Ledger, PublicSyncStream);
    // `rotate_compartment(EphemeralOperation)` never caches into the map.
    let reg = CompartmentIsolationRegistry::new();
    let g_tok1 = reg.token_for(ghost).expect("ghost tok1");
    let s_tok1 = reg
        .token_for(CompartmentIsolationKey::StealthReceive { index: 0 })
        .expect("stealth tok1");
    let l_id = Uuid::new_v4();
    let l_tok1 = reg
        .token_for(CompartmentIsolationKey::LedgerCold { account_id: l_id })
        .expect("ledger tok1");
    reg.clear_all().expect("clear_all");
    assert_ne!(g_tok1, reg.token_for(ghost).expect("ghost tok2"));
    assert_ne!(
        s_tok1,
        reg.token_for(CompartmentIsolationKey::StealthReceive { index: 0 })
            .expect("stealth tok2")
    );
    assert_ne!(
        l_tok1,
        reg.token_for(CompartmentIsolationKey::LedgerCold { account_id: l_id })
            .expect("ledger tok2")
    );
    let eph = CompartmentIsolationKey::EphemeralOperation {
        op_id: Uuid::new_v4(),
    };
    let e1 = reg.rotate_compartment(eph).expect("eph rot1");
    let e2 = reg.token_for(eph).expect("eph tok2");
    assert_ne!(e1, e2);

    // L4: OHTTP key-rotation retry checks session cancellation (`cancel_check`) BEFORE refreshing!
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    struct CancelOnFirstPostSender {
        cancelled: Arc<std::sync::atomic::AtomicBool>,
        fetches: AtomicUsize,
        posts: AtomicUsize,
    }
    #[async_trait]
    impl OhttpRelaySender for CancelOnFirstPostSender {
        async fn fetch_key_configs(
            &self,
            _isolation: CompartmentIsolationKey,
            _url: &str,
            _max_bytes: usize,
        ) -> Result<Vec<u8>, NetPrivacyError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            let gw = OhttpGatewayServer::generate_new(1, Arc::new(OkForwarder::new()))?;
            gw.encoded_key_config_list()
        }
        async fn post_ohttp_request(
            &self,
            _isolation: CompartmentIsolationKey,
            _url: &str,
            _body: &[u8],
            _max_response_bytes: usize,
        ) -> Result<OuterRelayResponse, NetPrivacyError> {
            self.posts.fetch_add(1, Ordering::SeqCst);
            // Simulate vault locking while attempt 1 is in flight and returning `ohttp-key` rotation!
            self.cancelled.store(true, Ordering::SeqCst);
            Ok(OuterRelayResponse {
                status: 400,
                content_type: Some("application/problem+json".to_string()),
                body: br#"{"type":"https://iana.org/assignments/http-problem-types#ohttp-key"}"#
                    .to_vec(),
            })
        }
    }
    let cancel_sender = Arc::new(CancelOnFirstPostSender {
        cancelled: Arc::clone(&cancelled),
        fetches: AtomicUsize::new(0),
        posts: AtomicUsize::new(0),
    });
    let flag_clone = Arc::clone(&cancelled);
    let ohttp_cancel = OhttpTransport::with_sender(
        OhttpClientConfig::new(
            "https://relay.operator-a.example/ohttp-relay",
            Some("https://relay.operator-a.example/ohttp-keys".to_string()),
        ),
        Arc::new(OhttpKeyConfigStore::empty()),
        Arc::clone(&cancel_sender) as _,
        TransportMode::PlanASplitPlane,
    )
    .expect("ohttp")
    .with_cancel_check(Arc::new(move || flag_clone.load(Ordering::SeqCst)));

    let err = ohttp_cancel
        .post_json(
            CompartmentIsolationKey::PublicSyncStream,
            "https://api.devnet.solana.com/",
            br#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[]}"#,
        )
        .await
        .expect_err("vault lock during attempt 1 MUST abort before key-rotation refresh/retry");
    assert!(matches!(err, NetPrivacyError::FailClosedUnavailable { .. }));
    assert_eq!(cancel_sender.fetches.load(Ordering::SeqCst), 1, "must NOT re-fetch keys after cancel");
    assert_eq!(cancel_sender.posts.load(Ordering::SeqCst), 1, "must NOT send retry POST after cancel");
}

#[test]
fn plane1_allows_get_minimum_balance_for_rent_exemption_integer_only_and_rejects_addresses() {
    let allowed_accounts = default_public_global_accounts();

    for valid_len in [0u64, 9, 165, 4_136, 10_485_760] {
        let req = PrivacyHttpRequest {
            method: PrivacyHttpMethod::Post,
            url: "https://api.mainnet-beta.solana.com/".to_string(),
            content_type: Some("application/json".to_string()),
            body: serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getMinimumBalanceForRentExemption",
                "params": [valid_len]
            }))
            .expect("json"),
            extra_headers: BTreeMap::new(),
        };
        let plane = classify_and_guard_request(
            CompartmentIsolationKey::PublicSyncStream,
            &req,
            &allowed_accounts,
        )
        .expect("valid integer getMinimumBalanceForRentExemption must be allowed on Plane 1");
        assert_eq!(plane, TrafficPlane::Plane1PublicGlobalRead);
    }

    let adversarial_payloads = [
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption"}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":null}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":[]}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":[-1]}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":[9.5]}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":["9"]}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":["6VVKJ44WTJGCksTGJHjf1kJWZaMf9Nswgj6w7Dtrw55D"]}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":[9, {"commitment":"confirmed"}]}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":[10_485_761u64]}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":[{"len":9}]}),
        // Red-Team LOW-2: string `id` smuggling and arbitrary extra top-level keys MUST be blocked on Plane 1!
        serde_json::json!({"jsonrpc":"2.0","id":"6VVKJ44WTJGCksTGJHjf1kJWZaMf9Nswgj6w7Dtrw55D","method":"getMinimumBalanceForRentExemption","params":[0]}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":[0],"x":"6VVKJ44WTJGCksTGJHjf1kJWZaMf9Nswgj6w7Dtrw55D"}),
        serde_json::json!({"jsonrpc":"1.0","id":1,"method":"getSlot","params":[]}),
    ];
    for payload in adversarial_payloads {
        let req = PrivacyHttpRequest {
            method: PrivacyHttpMethod::Post,
            url: "https://api.mainnet-beta.solana.com/".to_string(),
            content_type: Some("application/json".to_string()),
            body: serde_json::to_vec(&payload).expect("json"),
            extra_headers: BTreeMap::new(),
        };
        assert!(
            matches!(
                classify_and_guard_request(
                    CompartmentIsolationKey::PublicSyncStream,
                    &req,
                    &allowed_accounts
                ),
                Err(NetPrivacyError::PlanePolicyViolation(_))
            ),
            "Plane 1 MUST reject adversarial getMinimumBalanceForRentExemption payload: {payload}"
        );
    }
}

#[test]
fn get_signature_statuses_blocked_on_plane1_and_allowed_on_plane2() {
    let allowed_accounts = default_public_global_accounts();
    let sig = bs58::encode([0x42u8; 64]).into_string();
    let req = PrivacyHttpRequest {
        method: PrivacyHttpMethod::Post,
        url: "https://api.mainnet-beta.solana.com/".to_string(),
        content_type: Some("application/json".to_string()),
        body: serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getSignatureStatuses",
            "params": [[sig], {"searchTransactionHistory": true}]
        }))
        .expect("json"),
        extra_headers: BTreeMap::new(),
    };

    assert!(matches!(
        classify_and_guard_request(
            CompartmentIsolationKey::PublicSyncStream,
            &req,
            &allowed_accounts
        ),
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));
    assert_eq!(
        classify_and_guard_request(
            CompartmentIsolationKey::LedgerCold {
                account_id: Uuid::new_v4()
            },
            &req,
            &allowed_accounts
        )
        .expect("Plane 2 LedgerCold must allow getSignatureStatuses"),
        TrafficPlane::Plane2PrivateCompartment
    );
}
