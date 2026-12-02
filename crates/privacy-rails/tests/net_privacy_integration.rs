//! End-to-end integration tests wiring `zk-net-privacy` (RFC 9458 OHTTP + embedded Arti Tor)
//! into `zk-privacy-rails` (`PrivateSolanaRpcFeed` + `PrivateRelayerTransport`).

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;
use zk_net_privacy::ohttp_transport::{
    DecapsulatedInnerRequest, DuplexGatewayRelaySender, GatewayForwarder, GatewayInnerResponse,
    OhttpClientConfig, OhttpGatewayServer, OhttpKeyConfigStore, OhttpTransport,
};
use zk_net_privacy::{
    ArtiTorTransport, CompartmentIsolationKey, CompartmentIsolationRegistry,
    HybridPrivacyTransport, NetPrivacyError, PrivacyTransport, TorStreamDialer, TransportMode,
};
use zk_privacy_rails::{
    PrivateRelayerTransport, PrivateSolanaRpcFeed, PublicChainFeed, RelayerConfigResponse,
    RelayerEndpointConfig, RelayerSignedDepositRequest, RelayerTransport,
};
use zk_wallet_core::{NetworkKind, SolanaPubkey};

struct MockUpstreamRpcAndRelayer {
    recorded_requests: Mutex<Vec<DecapsulatedInnerRequest>>,
}

impl MockUpstreamRpcAndRelayer {
    fn new() -> Self {
        Self {
            recorded_requests: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl GatewayForwarder for MockUpstreamRpcAndRelayer {
    async fn handle(
        &self,
        req: DecapsulatedInnerRequest,
    ) -> Result<GatewayInnerResponse, NetPrivacyError> {
        self.recorded_requests
            .lock()
            .expect("lock")
            .push(req.clone());

        if req.method == "GET" && req.path == "/config" {
            let body = serde_json::to_vec(&RelayerConfigResponse::default_static())
                .expect("serialize config");
            return Ok(GatewayInnerResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body,
            });
        }

        if req.method == "POST" && req.path == "/deposit" {
            return Ok(GatewayInnerResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: br#"{"success":true,"signature":"5ohttpRelayedDepositSig1111111111111111111"}"#
                    .to_vec(),
            });
        }

        // Solana JSON-RPC mock
        if let Ok(json) = serde_json::from_slice::<Value>(&req.body) {
            let method = json.get("method").and_then(Value::as_str).unwrap_or("");
            if method == "getLatestBlockhash" {
                let bh = bs58::encode([0x42u8; 32]).into_string();
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "value": { "blockhash": bh } }
                });
                return Ok(GatewayInnerResponse {
                    status: 200,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                retry_after_secs: None,
                    body: serde_json::to_vec(&resp).expect("json"),
                });
            }
            if method == "sendTransaction" {
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": "4ohttpRpcSendTxSig22222222222222222222222222"
                });
                return Ok(GatewayInnerResponse {
                    status: 200,
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                retry_after_secs: None,
                    body: serde_json::to_vec(&resp).expect("json"),
                });
            }
        }

        Ok(GatewayInnerResponse {
            status: 404,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: br#"{"error":"not_found"}"#.to_vec(),
        })
    }
}

#[tokio::test]
async fn privacy_rails_rpc_and_relayer_route_cleanly_over_rfc9458_ohttp_and_fail_closed() {
    let upstream = Arc::new(MockUpstreamRpcAndRelayer::new());
    let gateway =
        OhttpGatewayServer::generate_new(11, Arc::clone(&upstream) as _).expect("gateway");
    let keys = gateway.encoded_key_config_list().expect("keys");
    let sender = Arc::new(DuplexGatewayRelaySender::new(gateway));

    let cfg = OhttpClientConfig::new(
        "https://relay.zkwallet.example/ohttp-relay",
        Some("https://relay.zkwallet.example/ohttp-keys".to_string()),
    );
    let store = Arc::new(OhttpKeyConfigStore::from_encoded_keys(&keys).expect("store"));
    let ohttp: Arc<dyn PrivacyTransport> = Arc::new(
        OhttpTransport::with_sender(
            cfg,
            store,
            Arc::clone(&sender) as _,
            TransportMode::HybridOhttpDefault,
        )
        .expect("ohttp transport"),
    );
    let hybrid: Arc<dyn PrivacyTransport> = Arc::new(HybridPrivacyTransport::new(
        TransportMode::HybridOhttpDefault,
        Some(ohttp),
        None,
    ));

    // 1. PrivateSolanaRpcFeed routes JSON-RPC through RFC 9458 OHTTP.
    let rpc_feed = PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com/",
        Arc::clone(&hybrid),
        CompartmentIsolationKey::PublicSyncStream,
    );
    let bh = rpc_feed
        .fetch_latest_blockhash()
        .await
        .expect("OHTTP getLatestBlockhash");
    assert_eq!(bh, [0x42u8; 32]);

    let ghost_rpc = rpc_feed.with_isolation(CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    });
    let tx_sig = ghost_rpc
        .send_raw_transaction(&[1, 2, 3, 4])
        .await
        .expect("OHTTP sendTransaction");
    assert_eq!(tx_sig, "4ohttpRpcSendTxSig22222222222222222222222222");

    // 2. PrivateRelayerTransport routes /config & /deposit through RFC 9458 OHTTP.
    let relayer_transport = PrivateRelayerTransport::new(
        Arc::clone(&hybrid),
        CompartmentIsolationKey::GhostCompartment {
            ghost_id: Uuid::new_v4(),
        },
    );
    let relayer_cfg = RelayerEndpointConfig::privacy_cash_hosted(NetworkKind::Devnet);
    let fetched_cfg = relayer_transport
        .fetch_config(&relayer_cfg)
        .await
        .expect("OHTTP relayer /config");
    assert!((fetched_cfg.withdraw_fee_rate - 0.0035).abs() < 1e-9);

    let deposit_sig = relayer_transport
        .submit_signed_deposit(
            &relayer_cfg,
            false,
            &RelayerSignedDepositRequest {
                signed_transaction: BASE64.encode([9u8; 32]),
                sender_address: SolanaPubkey::new([5u8; 32]).to_base58(),
                mint_address: None,
            },
        )
        .await
        .expect("OHTTP relayer /deposit");
    assert_eq!(deposit_sig, "5ohttpRelayedDepositSig1111111111111111111");

    // Verify ZERO identifying headers ever reached the gateway upstream.
    {
        let reqs = upstream.recorded_requests.lock().expect("lock");
        assert_eq!(reqs.len(), 4);
        for req in reqs.iter() {
            assert!(!req.headers.contains_key("cookie"));
            assert!(!req.headers.contains_key("user-agent"));
            assert!(!req.headers.contains_key("x-forwarded-for"));
        }
    }

    // 3. Take OHTTP relay offline -> MUST fail closed (never fall back to direct clearnet RPC/relayer).
    sender.set_offline(true);
    let err = rpc_feed
        .fetch_latest_blockhash()
        .await
        .expect_err("offline OHTTP relay must fail closed");
    assert!(err.to_string().contains("privacy RPC getLatestBlockhash failed"));
}

/// Composes RFC 9458 OHTTP directly over `ArtiTorTransport` targeting a `.onion` OHTTP Gateway,
/// confirming distinct Tor `IsolationToken`s per Ghost Compartment with zero clearnet fallback.
#[tokio::test]
async fn ohttp_over_arti_tor_onion_gateway_isolates_compartments() {
    use arti_client::{IsolationToken, StreamPrefs};
    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Method, Request, Response};
    use hyper_util::rt::TokioIo;
    use zk_net_privacy::arti_transport::BoxedTorStream;
    use zk_net_privacy::{MEDIA_TYPE_OHTTP_KEYS, MEDIA_TYPE_OHTTP_REQ};

    let upstream = Arc::new(MockUpstreamRpcAndRelayer::new());
    let gateway =
        Arc::new(OhttpGatewayServer::generate_new(9, Arc::clone(&upstream) as _).expect("gw"));
    let keys = gateway.encoded_key_config_list().expect("keys");

    struct OnionGatewayDialer {
        gw: Arc<OhttpGatewayServer>,
        tokens_seen: Mutex<BTreeMap<String, IsolationToken>>,
    }

    #[async_trait]
    impl TorStreamDialer for OnionGatewayDialer {
        async fn dial_isolated(
            &self,
            host: &str,
            _port: u16,
            isolation: CompartmentIsolationKey,
            token: IsolationToken,
            _prefs: &StreamPrefs,
        ) -> Result<BoxedTorStream, NetPrivacyError> {
            assert!(host.ends_with(".onion"), "must route to .onion gateway");
            self.tokens_seen
                .lock()
                .expect("lock")
                .insert(format!("{isolation:?}"), token);

            let (client_end, server_end) = tokio::io::duplex(64 * 1024);
            let gw = Arc::clone(&self.gw);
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
            Ok(Box::pin(client_end))
        }
    }

    let dialer = Arc::new(OnionGatewayDialer {
        gw: gateway,
        tokens_seen: Mutex::new(BTreeMap::new()),
    });
    let registry = Arc::new(CompartmentIsolationRegistry::new());
    let arti = Arc::new(
        ArtiTorTransport::with_dialer(
            Arc::clone(&dialer) as _,
            registry,
            Duration::from_secs(10),
            1024 * 1024,
            1024 * 1024,
        )
        .expect("arti"),
    );

    let onion_relay_url =
        "http://zkwalletgatewaydemo222222222222222222222222222222222222ad.onion/ohttp-relay";
    let onion_keys_url =
        "http://zkwalletgatewaydemo222222222222222222222222222222222222ad.onion/ohttp-keys";
    let mut cfg = OhttpClientConfig::new(onion_relay_url, Some(onion_keys_url.to_string()));
    cfg.allow_onion_http = true;
    // Verify clearnet OhttpTransport::new strictly rejects allow_onion_http!
    assert!(OhttpTransport::new(
        cfg.clone(),
        Arc::new(OhttpKeyConfigStore::from_encoded_keys(&keys).expect("store")),
    )
    .is_err());

    let store = Arc::new(OhttpKeyConfigStore::from_encoded_keys(&keys).expect("store"));
    let ohttp_over_tor: Arc<dyn PrivacyTransport> = Arc::new(
        OhttpTransport::with_sender(cfg, store, arti, TransportMode::EmbeddedArtiTor)
            .expect("ohttp over tor"),
    );

    let g1 = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    let g2 = CompartmentIsolationKey::GhostCompartment {
        ghost_id: Uuid::new_v4(),
    };
    let feed_g1 = PrivateSolanaRpcFeed::new(
        "https://api.devnet.solana.com/",
        Arc::clone(&ohttp_over_tor),
        g1,
    );
    let feed_g2 = feed_g1.with_isolation(g2);

    assert_eq!(
        feed_g1.fetch_latest_blockhash().await.expect("g1 via ohttp+tor"),
        [0x42u8; 32]
    );
    assert_eq!(
        feed_g2.fetch_latest_blockhash().await.expect("g2 via ohttp+tor"),
        [0x42u8; 32]
    );

    let tokens = dialer.tokens_seen.lock().expect("lock");
    assert_eq!(tokens.len(), 2);
    let vals: Vec<_> = tokens.values().copied().collect();
    assert_ne!(
        vals[0], vals[1],
        "Ghost 1 and Ghost 2 OHTTP-over-Tor requests MUST use distinct IsolationTokens"
    );
}

#[test]
fn split_plane_default_public_global_accounts_matches_all_derived_privacy_cash_pdas() {
    use zk_privacy_rails::{
        derive_global_config_pda, derive_sol_tree_pda, derive_spl_tree_pda, derive_tree_token_pda,
        privacy_cash_program_id, PRIVACY_CASH_ASSETS, PRIVACY_CASH_MAINNET_ALT,
    };

    let allowlist = zk_net_privacy::default_public_global_accounts();
    let mut missing = Vec::new();
    for network in [NetworkKind::Mainnet, NetworkKind::Devnet] {
        let prog = SolanaPubkey::from_base58(privacy_cash_program_id(network)).expect("prog");
        let (sol_tree, _) = derive_sol_tree_pda(&prog).expect("sol_tree");
        let (tree_tok, _) = derive_tree_token_pda(&prog).expect("tree_tok");
        let (gcfg, _) = derive_global_config_pda(&prog).expect("gcfg");
        for (label, pk) in [
            ("SOL merkle_tree", sol_tree),
            ("SOL tree_token", tree_tok),
            ("global_config", gcfg),
        ] {
            let b58 = pk.to_base58();
            if !allowlist.contains(&b58) {
                missing.push(format!("{network:?} {label}: {b58}"));
            }
        }
        for asset in PRIVACY_CASH_ASSETS.iter().filter(|a| !a.is_native_sol) {
            let mint = asset.mint_pubkey(network);
            let (spl_tree, _) = derive_spl_tree_pda(&prog, &mint).expect("spl_tree");
            let b58 = spl_tree.to_base58();
            if !allowlist.contains(&b58) {
                missing.push(format!("{network:?} {} merkle_tree: {b58}", asset.symbol));
            }
        }
    }
    if !allowlist.contains(PRIVACY_CASH_MAINNET_ALT) {
        missing.push(format!("Mainnet ALT: {PRIVACY_CASH_MAINNET_ALT}"));
    }
    assert!(
        missing.is_empty(),
        "missing derived Privacy Cash PDAs from DEFAULT_PUBLIC_GLOBAL_ACCOUNTS:\n{}",
        missing.join("\n")
    );
}
