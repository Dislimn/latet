//! End-to-end integration & adversarial security tests for the deployable stateless
//! `zk-ohttp-relay` -> `zk-privacy-gateway` (`OhttpGatewayServer` + `AllowlistedHttpForwarder`)
//! pipeline.
//!
//! Verifies:
//! 1. Full `OhttpTransport` -> `zk-ohttp-relay` -> `zk-privacy-gateway` -> Upstream RPC roundtrip
//!    with RFC 9292 4 KiB BHTTP fixed-size request & response padding.
//! 2. `zk-ohttp-relay` strips 100% of client-identifying & proxy headers (`X-Forwarded-For`,
//!    `Forwarded`, `Cookie`, `User-Agent`, `CF-Connecting-IP`, `Via`) before forwarding to Gateway.
//! 3. Live Gateway X25519 key rotation invalidates Relay `/ohttp-keys` cache and succeeds via
//!    client's single bounded RFC 9458 rotation retry.
//! 4. `AllowlistedHttpForwarder` strictly blocks SSRF, cloud metadata (`169.254.169.254`),
//!    loopback/private hosts in production config, non-allowlisted upstream hosts (HTTP 403),
//!    leaky Privacy Cash SDK paths, and `getMultipleAccounts`.

use async_trait::async_trait;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use zk_net_privacy::ohttp_transport::{
    DecapsulatedInnerRequest, GatewayForwarder, GatewayInnerResponse, OhttpClientConfig,
    OhttpGatewayServer, OhttpKeyConfigStore, OhttpRelaySender, OhttpTransport, OuterRelayResponse,
};
use zk_net_privacy::{
    handle_http_gateway_request, CompartmentIsolationKey, NetPrivacyError, PrivacyHttpMethod,
    PrivacyHttpRequest, PrivacyTransport, TransportMode, BHTTP_PADDING_BUCKET_4K,
    MAX_OHTTP_REQUEST_BYTES, MAX_OHTTP_RESPONSE_BYTES, MEDIA_TYPE_OHTTP_KEYS, MEDIA_TYPE_OHTTP_REQ,
    MEDIA_TYPE_OHTTP_RES,
};
use zk_ohttp_relay::{
    handle_relay_http_request, spawn_ohttp_relay, OhttpRelayConfig, OhttpRelayState,
    RelayUpstreamTransport,
};
use zk_privacy_gateway::{
    spawn_privacy_gateway, AllowlistedHttpForwarder, PrivacyGatewayConfig,
};

#[tokio::test]
async fn allowlisted_forwarder_blocks_ssrf_metadata_private_hosts_non_allowlisted_and_leaky_paths()
{
    // Production config (`allow_loopback_for_tests = false`) rejects private/loopback entries upfront.
    assert!(
        AllowlistedHttpForwarder::new(["127.0.0.1"], Duration::from_secs(5)).is_err(),
        "production allowlist must reject loopback IP"
    );
    assert!(
        AllowlistedHttpForwarder::new(["169.254.169.254"], Duration::from_secs(5)).is_err(),
        "production allowlist must reject cloud metadata link-local IP"
    );
    assert!(
        AllowlistedHttpForwarder::new(["localhost"], Duration::from_secs(5)).is_err(),
        "production allowlist must reject localhost"
    );
    assert!(
        AllowlistedHttpForwarder::new(["[::ffff:127.0.0.1]"], Duration::from_secs(5)).is_err(),
        "production allowlist must reject IPv4-mapped loopback"
    );
    assert!(
        AllowlistedHttpForwarder::new(["evilgateway7777777.onion"], Duration::from_secs(5)).is_err(),
        "L4: clearnet gateway allowlist must reject .onion hosts to prevent OS DNS leaks"
    );
    assert!(
        AllowlistedHttpForwarder::new(Vec::<String>::new(), Duration::from_secs(5)).is_err(),
        "empty upstream allowlist must fail closed"
    );

    let fwd = AllowlistedHttpForwarder::new(
        ["api.devnet.solana.com", "api3.privacycash.org"],
        Duration::from_secs(5),
    )
    .expect("valid production forwarder");

    let blocked_cases = vec![
        // Non-allowlisted external host (open proxy attempt)
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "evil-ssrf.example".to_string(),
            path: "/steal".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        // Cloud metadata SSRF (`169.254.169.254`)
        DecapsulatedInnerRequest {
            method: "GET".to_string(),
            scheme: "http".to_string(),
            authority: "169.254.169.254".to_string(),
            path: "/latest/meta-data/".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        // Loopback SSRF over HTTPS
        DecapsulatedInnerRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "127.0.0.1:8080".to_string(),
            path: "/ohttp-keys".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        // Plaintext HTTP downgrade to allowlisted host
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "http".to_string(),
            authority: "api.devnet.solana.com".to_string(),
            path: "/".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        // Userinfo credential smuggling
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "attacker@api.devnet.solana.com".to_string(),
            path: "/".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        // Path traversal
        DecapsulatedInnerRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/../secret".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        // Leaky Privacy Cash SDK paths
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/utxos/indices".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        DecapsulatedInnerRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/merkle/proofv2?commitments=abc".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        // Percent-encoded path traversal & leaky endpoint bypass attempts
        DecapsulatedInnerRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/%2e%2e/secret".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/%75txos/indices".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "//utxos//indices".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        // H2: Dot-segment normalization bypasses, double-percent-encoding, semicolon params & arbitrary ports
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/utxos/./indices".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/utxos/%2e/indices".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        DecapsulatedInnerRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/merkle/./proofv2?commitments=abc".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/%2575txos/indices".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org".to_string(),
            path: "/utxos/indices;v=1".to_string(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        },
        DecapsulatedInnerRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "api3.privacycash.org:8443".to_string(),
            path: "/metrics".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        },
        // H3.3: Duplicate JSON key & leading UTF-8 BOM smuggling to mask `getMultipleAccounts`
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api.devnet.solana.com".to_string(),
            path: "/".to_string(),
            headers: BTreeMap::new(),
            body: br#"{"jsonrpc":"2.0","id":1,"method":"getMultipleAccounts","method":"getSlot","params":[["a"]]}"#
                .to_vec(),
        },
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api.devnet.solana.com".to_string(),
            path: "/".to_string(),
            headers: BTreeMap::new(),
            body: b"\xEF\xBB\xBF{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getMultipleAccounts\",\"params\":[[\"a\"]]}"
                .to_vec(),
        },
        // Globally banned `getMultipleAccounts` RPC method
        DecapsulatedInnerRequest {
            method: "POST".to_string(),
            scheme: "https".to_string(),
            authority: "api.devnet.solana.com".to_string(),
            path: "/".to_string(),
            headers: BTreeMap::new(),
            body: br#"{"jsonrpc":"2.0","id":1,"method":"getMultipleAccounts","params":[["a"]]}"#
                .to_vec(),
        },
    ];

    for req in blocked_cases {
        let resp = fwd
            .handle(req.clone())
            .await
            .expect("rejected requests return clean HTTP 400/403 inner responses");
        assert!(
            resp.status == 400 || resp.status == 403,
            "expected HTTP 400 or 403 for {:?}, got {}",
            req,
            resp.status
        );
    }

    // Red-Team MEDIUM-4: Default Gateway allowlist pins `raw.githubusercontent.com` strictly to
    // GET + empty body + no query string + the exact two pinned Privacy Cash circuit paths.
    let default_cfg = PrivacyGatewayConfig::default();
    let default_fwd = AllowlistedHttpForwarder::new(
        default_cfg.allowed_upstream_hosts,
        Duration::from_secs(5),
    )
    .expect("default gateway forwarder");
    for pinned_path in AllowlistedHttpForwarder::OFFICIAL_CIRCUIT_RAW_GITHUB_PATHS {
        let ok_req = DecapsulatedInnerRequest {
            method: "GET".to_string(),
            scheme: "https".to_string(),
            authority: "raw.githubusercontent.com".to_string(),
            path: pinned_path.to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        assert!(
            default_fwd.validate_inner_request(&ok_req).is_ok(),
            "pinned circuit path must be allowed: {pinned_path}"
        );
    }
    let bad_raw_github_cases = [
        (
            "GET",
            "/some-attacker/repo/main/giant-payload.bin",
            Vec::new(),
            403u16,
        ),
        (
            "GET",
            "/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.wasm?token=leak",
            Vec::new(),
            403u16,
        ),
        (
            "POST",
            "/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.wasm",
            Vec::new(),
            405u16,
        ),
        (
            "GET",
            "/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.wasm",
            b"unexpected-body".to_vec(),
            400u16,
        ),
    ];
    for (method, path, body, expected_status) in bad_raw_github_cases {
        let req = DecapsulatedInnerRequest {
            method: method.to_string(),
            scheme: "https".to_string(),
            authority: "raw.githubusercontent.com".to_string(),
            path: path.to_string(),
            headers: BTreeMap::new(),
            body,
        };
        let err = default_fwd
            .validate_inner_request(&req)
            .expect_err("non-pinned raw.githubusercontent.com request MUST be blocked");
        assert_eq!(err.status, expected_status, "path={path} method={method}");
    }
}

async fn send_http1_over_duplex_to_gateway(
    gw: Arc<OhttpGatewayServer>,
    seen_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    req: Request<Full<Bytes>>,
) -> (u16, Option<String>, Vec<u8>) {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let io = TokioIo::new(server_io);
        let svc = service_fn(move |incoming: Request<Incoming>| {
            let gw = Arc::clone(&gw);
            let seen_headers = Arc::clone(&seen_headers);
            async move {
                let mut map = BTreeMap::new();
                for (k, v) in incoming.headers() {
                    map.insert(
                        k.as_str().to_ascii_lowercase(),
                        v.to_str().unwrap_or_default().to_string(),
                    );
                }
                seen_headers.lock().expect("lock").push(map);
                handle_http_gateway_request(gw, incoming).await
            }
        });
        let _ = http1::Builder::new().serve_connection(io, svc).await;
    });

    let (mut sender, conn) = client_http1::handshake(TokioIo::new(client_io))
        .await
        .expect("gw duplex handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.expect("gw duplex response");
    let status = resp.status().as_u16();
    let ct = resp
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, ct, body)
}

async fn send_http1_over_duplex_to_relay(
    relay: Arc<OhttpRelayState>,
    req: Request<Full<Bytes>>,
) -> (u16, Option<String>, Vec<u8>) {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let io = TokioIo::new(server_io);
        let svc = service_fn(move |incoming: Request<Incoming>| {
            let relay = Arc::clone(&relay);
            async move { handle_relay_http_request(relay, incoming).await }
        });
        let _ = http1::Builder::new().serve_connection(io, svc).await;
    });

    let (mut sender, conn) = client_http1::handshake(TokioIo::new(client_io))
        .await
        .expect("relay duplex handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(req)
        .await
        .expect("relay duplex response");
    let status = resp.status().as_u16();
    let ct = resp
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, ct, body)
}

struct DuplexGatewayUpstream {
    gw: Arc<OhttpGatewayServer>,
    gateway_seen_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
}

#[async_trait]
impl RelayUpstreamTransport for DuplexGatewayUpstream {
    async fn fetch_upstream_keys(
        &self,
        _key_config_url: &str,
        max_bytes: usize,
    ) -> Result<(u16, Option<String>, Vec<u8>), u16> {
        let req = Request::builder()
            .method("GET")
            .uri("/ohttp-keys")
            .header("host", "gateway.invalid")
            .header("accept", MEDIA_TYPE_OHTTP_KEYS)
            .body(Full::new(Bytes::new()))
            .map_err(|_| 502u16)?;
        let (st, ct, body) = send_http1_over_duplex_to_gateway(
            Arc::clone(&self.gw),
            Arc::clone(&self.gateway_seen_headers),
            req,
        )
        .await;
        if body.len() > max_bytes {
            return Err(502);
        }
        Ok((st, ct, body))
    }

    async fn post_upstream_ohttp(
        &self,
        _gateway_url: &str,
        encapsulated_body: Bytes,
        max_response_bytes: usize,
    ) -> Result<(u16, Option<String>, Vec<u8>), u16> {
        let req = Request::builder()
            .method("POST")
            .uri("/ohttp-relay")
            .header("host", "gateway.invalid")
            .header("content-type", MEDIA_TYPE_OHTTP_REQ)
            .header("accept", MEDIA_TYPE_OHTTP_RES)
            .body(Full::new(encapsulated_body))
            .map_err(|_| 502u16)?;
        let (st, ct, body) = send_http1_over_duplex_to_gateway(
            Arc::clone(&self.gw),
            Arc::clone(&self.gateway_seen_headers),
            req,
        )
        .await;
        if body.len() > max_response_bytes {
            return Err(502);
        }
        Ok((st, ct, body))
    }
}

struct DuplexRelayClientSender {
    relay: Arc<OhttpRelayState>,
}

#[async_trait]
impl OhttpRelaySender for DuplexRelayClientSender {
    async fn post_ohttp_request(
        &self,
        _isolation: CompartmentIsolationKey,
        _relay_url: &str,
        encapsulated_request: &[u8],
        max_response_bytes: usize,
    ) -> Result<OuterRelayResponse, NetPrivacyError> {
        // Deliberately inject hostile client-identifying outer headers to prove Relay strips them!
        let req = Request::builder()
            .method("POST")
            .uri("/ohttp-relay")
            .header("host", "relay.invalid")
            .header("content-type", MEDIA_TYPE_OHTTP_REQ)
            .header("accept", MEDIA_TYPE_OHTTP_RES)
            .header("x-forwarded-for", "203.0.113.55")
            .header("forwarded", "for=203.0.113.55")
            .header("cookie", "client_track=1")
            .header("user-agent", "HostileClient/9.9")
            .header("cf-connecting-ip", "198.51.100.77")
            .header("via", "1.1 my-router")
            .body(Full::new(Bytes::copy_from_slice(encapsulated_request)))
            .map_err(|e| NetPrivacyError::RequestFailed(e.to_string()))?;
        let (status, content_type, body) =
            send_http1_over_duplex_to_relay(Arc::clone(&self.relay), req).await;
        if body.len() > max_response_bytes {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: body.len(),
                limit: max_response_bytes,
            });
        }
        Ok(OuterRelayResponse {
            status,
            content_type,
            body,
        })
    }

    async fn fetch_key_configs(
        &self,
        _isolation: CompartmentIsolationKey,
        _key_config_url: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, NetPrivacyError> {
        let req = Request::builder()
            .method("GET")
            .uri("/ohttp-keys")
            .header("host", "relay.invalid")
            .header("accept", MEDIA_TYPE_OHTTP_KEYS)
            .header("x-forwarded-for", "203.0.113.55")
            .header("cookie", "track=keys")
            .header("user-agent", "HostileClient/9.9")
            .body(Full::new(Bytes::new()))
            .map_err(|e| NetPrivacyError::RequestFailed(e.to_string()))?;
        let (status, _ct, body) =
            send_http1_over_duplex_to_relay(Arc::clone(&self.relay), req).await;
        if !(200..300).contains(&status) {
            return Err(NetPrivacyError::HttpStatus { status });
        }
        if body.len() > max_bytes {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: body.len(),
                limit: max_bytes,
            });
        }
        Ok(body)
    }
}

struct PolicyValidatedMockUpstream {
    policy: AllowlistedHttpForwarder,
    seen_inner_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
}

#[async_trait]
impl GatewayForwarder for PolicyValidatedMockUpstream {
    async fn handle(
        &self,
        req: DecapsulatedInnerRequest,
    ) -> Result<GatewayInnerResponse, NetPrivacyError> {
        if let Err(rejected) = self.policy.validate_inner_request(&req) {
            return Ok(rejected);
        }
        self.seen_inner_headers
            .lock()
            .expect("lock")
            .push(req.headers.clone());
        Ok(GatewayInnerResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: br#"{"jsonrpc":"2.0","result":987654,"id":1}"#.to_vec(),
        })
    }
}

#[tokio::test]
async fn e2e_duplex_ohttp_client_to_relay_to_gateway_strips_headers_rotates_keys_and_enforces_ssrf()
{
    let seen_inner_headers = Arc::new(Mutex::new(Vec::new()));
    let policy = AllowlistedHttpForwarder::new(["api.devnet.solana.com"], Duration::from_secs(5))
        .expect("production allowlist policy");
    let gw = Arc::new(
        OhttpGatewayServer::generate_new(
            1,
            Arc::new(PolicyValidatedMockUpstream {
                policy,
                seen_inner_headers: Arc::clone(&seen_inner_headers),
            }),
        )
        .expect("gateway")
        .with_padding_bucket_bytes(BHTTP_PADDING_BUCKET_4K)
        .expect("4K padding"),
    );

    let gateway_seen_headers = Arc::new(Mutex::new(Vec::new()));
    let relay_cfg = OhttpRelayConfig {
        bind_addr: "127.0.0.1:0".parse().expect("addr"),
        upstream_gateway_url: "https://gateway.example/ohttp-relay".to_string(),
        upstream_key_config_url: "https://gateway.example/ohttp-keys".to_string(),
        key_cache_ttl: Duration::from_secs(300),
        key_invalidation_cooldown: Duration::ZERO,
        upstream_timeout: Duration::from_secs(5),
        max_request_bytes: MAX_OHTTP_REQUEST_BYTES,
        max_response_bytes: MAX_OHTTP_RESPONSE_BYTES,
        max_concurrent_connections: 32,
        allow_loopback_http: false,
    };
    let relay_state = Arc::new(
        OhttpRelayState::with_upstream(
            &relay_cfg,
            Arc::new(DuplexGatewayUpstream {
                gw: Arc::clone(&gw),
                gateway_seen_headers: Arc::clone(&gateway_seen_headers),
            }),
        )
        .expect("relay state"),
    );

    let client_cfg = OhttpClientConfig::new(
        "https://relay.example/ohttp-relay",
        Some("https://relay.example/ohttp-keys".to_string()),
    )
    .with_gateway_url("https://gateway.example/ohttp-relay")
    .with_padding_bucket_bytes(BHTTP_PADDING_BUCKET_4K);
    let key_store = Arc::new(OhttpKeyConfigStore::empty());
    let ohttp_client = OhttpTransport::with_sender(
        client_cfg,
        Arc::clone(&key_store),
        Arc::new(DuplexRelayClientSender {
            relay: Arc::clone(&relay_state),
        }),
        TransportMode::PlanASplitPlane,
    )
    .expect("ohttp client");

    // 1. Full OHTTP -> Relay -> Gateway -> Allowlisted Upstream roundtrip with hostile inner headers.
    let mut hostile_inner = BTreeMap::new();
    hostile_inner.insert("Cookie".to_string(), "inner=leak".to_string());
    hostile_inner.insert("User-Agent".to_string(), "InnerLeak/1.0".to_string());
    let rpc_resp = ohttp_client
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.devnet.solana.com/".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[]}"#.to_vec(),
                extra_headers: hostile_inner,
            },
        )
        .await
        .expect("duplex OHTTP -> Relay -> Gateway roundtrip must succeed");
    assert_eq!(rpc_resp.status, 200);
    assert_eq!(rpc_resp.body, br#"{"jsonrpc":"2.0","result":987654,"id":1}"#);
    assert_eq!(key_store.generation(), 1);

    // 2. Verify Relay stripped 100% of client-identifying headers before Gateway saw any request!
    {
        let seen = gateway_seen_headers.lock().expect("lock");
        assert_eq!(seen.len(), 2, "expected /ohttp-keys + /ohttp-relay calls");
        for hdrs in seen.iter() {
            for forbidden in [
                "x-forwarded-for",
                "forwarded",
                "cookie",
                "user-agent",
                "cf-connecting-ip",
                "via",
            ] {
                assert!(
                    !hdrs.contains_key(forbidden),
                    "Relay MUST strip '{forbidden}' before forwarding to Gateway; saw {hdrs:?}"
                );
            }
        }
    }

    // Verify inner identifying headers were stripped before upstream saw the request!
    {
        let inner = seen_inner_headers.lock().expect("lock");
        assert_eq!(inner.len(), 1);
        assert!(!inner[0].contains_key("cookie"));
        assert!(!inner[0].contains_key("user-agent"));
    }

    // 3. SSRF non-allowlisted target returns HTTP 403 wrapped inside OHTTP response!
    let ssrf_resp = ohttp_client
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://not-in-allowlist.example/steal".to_string(),
                content_type: Some("application/json".to_string()),
                body: b"{}".to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await
        .expect("gateway returns inner 403");
    assert_eq!(ssrf_resp.status, 403);
    assert!(String::from_utf8_lossy(&ssrf_resp.body).contains("upstream_host_not_allowed"));

    // 4. Live Gateway key rotation (drop old key_id=1, activate key_id=9) -> Relay invalidates
    //    `/ohttp-keys` cache on RFC 9458 `ohttp-key` problem response -> client auto-rotates & succeeds!
    let _ = gw.rotate_key_keeping_last(9, 1).expect("rotate key");
    let rotated = ohttp_client
        .post_json(
            CompartmentIsolationKey::PublicSyncStream,
            "https://api.devnet.solana.com/",
            br#"{"jsonrpc":"2.0","id":1,"method":"getHealth","params":[]}"#,
        )
        .await
        .expect("auto key rotation through Relay -> Gateway must succeed");
    assert_eq!(rotated, br#"{"jsonrpc":"2.0","result":987654,"id":1}"#);
    assert_eq!(key_store.generation(), 2);
}

#[tokio::test]
async fn e2e_ohttp_client_to_relay_to_gateway_strips_client_headers_rotates_keys_and_enforces_ssrf()
{
    // 1. Spawn mock upstream Solana RPC server on ephemeral loopback port.
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream rpc");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let upstream_seen_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let upstream_hdrs_bg = Arc::clone(&upstream_seen_headers);
    let upstream_task = tokio::spawn(async move {
        while let Ok((stream, _)) = upstream_listener.accept().await {
            let hdrs = Arc::clone(&upstream_hdrs_bg);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hdrs = Arc::clone(&hdrs);
                    async move {
                        let mut map = BTreeMap::new();
                        for (k, v) in req.headers() {
                            map.insert(
                                k.as_str().to_ascii_lowercase(),
                                v.to_str().unwrap_or_default().to_string(),
                            );
                        }
                        hdrs.lock().expect("lock").push(map);
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    br#"{"jsonrpc":"2.0","result":987654,"id":1}"#,
                                )))
                                .expect("resp"),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    // 2. Spawn stateless `zk-privacy-gateway` allowlisting ONLY `127.0.0.1` (for loopback test).
    let gw = spawn_privacy_gateway(PrivacyGatewayConfig {
        bind_addr: "127.0.0.1:0".parse().expect("addr"),
        allowed_upstream_hosts: vec!["127.0.0.1".to_string()],
        padding_bucket_bytes: BHTTP_PADDING_BUCKET_4K,
        max_request_bytes: MAX_OHTTP_REQUEST_BYTES,
        upstream_timeout: Duration::from_secs(10),
        key_rotation_interval: Duration::ZERO, // manually triggered below
        max_retained_keys: 2,
        max_concurrent_connections: 32,
        allow_loopback_for_tests: true,
    })
    .await
    .expect("spawn privacy gateway");

    // 3. Insert a transparent header-recording proxy between `zk-ohttp-relay` and `zk-privacy-gateway`
    //    so we can verify `zk-ohttp-relay` stripped EVERY client-identifying HTTP header!
    let spy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind spy proxy");
    let spy_addr = spy_listener.local_addr().expect("spy addr");
    let gateway_seen_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let gw_hdrs_bg = Arc::clone(&gateway_seen_headers);
    let real_gw_addr = gw.local_addr();
    let spy_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("spy client");
    let spy_task = tokio::spawn(async move {
        while let Ok((stream, _)) = spy_listener.accept().await {
            let hdrs = Arc::clone(&gw_hdrs_bg);
            let client = spy_client.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hdrs = Arc::clone(&hdrs);
                    let client = client.clone();
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let mut map = BTreeMap::new();
                        for (k, v) in req.headers() {
                            map.insert(
                                k.as_str().to_ascii_lowercase(),
                                v.to_str().unwrap_or_default().to_string(),
                            );
                        }
                        hdrs.lock().expect("lock").push(map);
                        let ct = req
                            .headers()
                            .get(hyper::header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();

                        let url = format!("http://{real_gw_addr}{path}");
                        let mut rb = client.request(method, url);
                        if let Some(c) = ct {
                            rb = rb.header(reqwest::header::CONTENT_TYPE, c);
                        }
                        let resp = rb.body(body).send().await.expect("forward to gw");
                        let st = resp.status().as_u16();
                        let resp_ct = resp
                            .headers()
                            .get(reqwest::header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        let resp_body = resp.bytes().await.expect("bytes");
                        let mut b = Response::builder().status(st);
                        if let Some(rct) = resp_ct {
                            b = b.header("content-type", rct);
                        }
                        Ok::<_, std::convert::Infallible>(
                            b.body(Full::new(resp_body)).expect("resp"),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    // 4. Spawn independent stateless `zk-ohttp-relay` pointing at the gateway (via header spy).
    let relay = spawn_ohttp_relay(OhttpRelayConfig {
        bind_addr: "127.0.0.1:0".parse().expect("addr"),
        upstream_gateway_url: format!("http://{spy_addr}/ohttp-relay"),
        upstream_key_config_url: format!("http://{spy_addr}/ohttp-keys"),
        key_cache_ttl: Duration::from_secs(300),
        key_invalidation_cooldown: Duration::ZERO,
        upstream_timeout: Duration::from_secs(10),
        max_request_bytes: MAX_OHTTP_REQUEST_BYTES,
        max_response_bytes: MAX_OHTTP_RESPONSE_BYTES,
        max_concurrent_connections: 32,
        allow_loopback_http: true,
    })
    .await
    .expect("spawn ohttp relay");

    let relay_base = format!("http://{}", relay.local_addr());

    // 5. Send a raw request to `zk-ohttp-relay` laden with identifying headers (`X-Forwarded-For`,
    //    `Forwarded`, `Cookie`, `User-Agent`, `CF-Connecting-IP`, `Via`) and confirm the Gateway
    //    receives ZERO of them!
    let raw_client = reqwest::Client::builder().no_proxy().build().expect("http");
    let keys_resp = raw_client
        .get(format!("{relay_base}/ohttp-keys"))
        .header("X-Forwarded-For", "203.0.113.55")
        .header("Cookie", "client_track=1")
        .header("User-Agent", "HostileBrowser/9.0")
        .header("CF-Connecting-IP", "198.51.100.22")
        .header("Via", "1.1 my-home-router")
        .send()
        .await
        .expect("fetch keys");
    assert_eq!(keys_resp.status().as_u16(), 200);
    assert_eq!(
        keys_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(MEDIA_TYPE_OHTTP_KEYS)
    );
    let initial_keys = keys_resp.bytes().await.expect("keys bytes");

    // Verify zero client headers leaked to Gateway on `/ohttp-keys`!
    {
        let seen = gateway_seen_headers.lock().expect("lock");
        assert_eq!(seen.len(), 1);
        for forbidden in [
            "x-forwarded-for",
            "forwarded",
            "cookie",
            "user-agent",
            "cf-connecting-ip",
            "via",
        ] {
            assert!(
                !seen[0].contains_key(forbidden),
                "Relay MUST strip header '{forbidden}' before forwarding to Gateway; saw {:?}",
                seen[0]
            );
        }
    }

    // Also verify hostile client headers on `POST /ohttp-relay` are completely stripped!
    let mut cfg = OhttpClientConfig::new(
        format!("{relay_base}/ohttp-relay"),
        Some(format!("{relay_base}/ohttp-keys")),
    )
    .with_padding_bucket_bytes(BHTTP_PADDING_BUCKET_4K);
    cfg.allow_loopback_http = true;
    let key_store =
        Arc::new(OhttpKeyConfigStore::from_encoded_keys(&initial_keys).expect("valid keys"));
    let ohttp_client = OhttpTransport::new(cfg, Arc::clone(&key_store)).expect("ohttp client");

    // 6. Full E2E: OhttpTransport -> zk-ohttp-relay -> zk-privacy-gateway -> mock upstream Solana RPC!
    let mut hostile_inner_headers = BTreeMap::new();
    hostile_inner_headers.insert("Cookie".to_string(), "inner=leak".to_string());
    hostile_inner_headers.insert("User-Agent".to_string(), "InnerLeak/1.0".to_string());
    let rpc_resp = ohttp_client
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: format!("http://{upstream_addr}/"),
                content_type: Some("application/json".to_string()),
                body: br#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[]}"#.to_vec(),
                extra_headers: hostile_inner_headers,
            },
        )
        .await
        .expect("E2E OHTTP -> Relay -> Gateway -> RPC must succeed");
    assert_eq!(rpc_resp.status, 200);
    assert_eq!(rpc_resp.body, br#"{"jsonrpc":"2.0","result":987654,"id":1}"#);

    // Send another raw encapsulated POST carrying hostile outer headers to confirm Relay strips them too.
    let raw_post_resp = raw_client
        .post(format!("{relay_base}/ohttp-relay"))
        .header("Content-Type", MEDIA_TYPE_OHTTP_REQ)
        .header("Accept", MEDIA_TYPE_OHTTP_RES)
        .header("X-Forwarded-For", "203.0.113.99")
        .header("Forwarded", "for=203.0.113.99")
        .header("Cookie", "track=outer")
        .header("User-Agent", "OuterLeak/2.0")
        .header("Via", "1.1 proxy")
        .header("CF-Connecting-IP", "198.51.100.44")
        .body(vec![0xFFu8; 32])
        .send()
        .await
        .expect("raw post");
    assert_eq!(raw_post_resp.status().as_u16(), 400); // unknown key_id 0xFF -> RFC 9458 problem

    {
        let seen = gateway_seen_headers.lock().expect("lock");
        assert!(seen.len() >= 3);
        for hdr_map in seen.iter() {
            for forbidden in [
                "x-forwarded-for",
                "forwarded",
                "cookie",
                "user-agent",
                "cf-connecting-ip",
                "via",
            ] {
                assert!(
                    !hdr_map.contains_key(forbidden),
                    "Relay MUST strip '{forbidden}' on every request to Gateway"
                );
            }
        }
    }

    // Verify upstream RPC saw ZERO identifying headers either!
    {
        let up_seen = upstream_seen_headers.lock().expect("lock");
        assert_eq!(up_seen.len(), 1);
        assert!(!up_seen[0].contains_key("cookie"));
        assert!(!up_seen[0].contains_key("user-agent"));
        assert!(!up_seen[0].contains_key("x-forwarded-for"));
    }

    // 7. Non-allowlisted SSRF target through full OHTTP -> Relay -> Gateway -> MUST return inner HTTP 403!
    let ssrf_resp = ohttp_client
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://not-in-allowlist.example/steal".to_string(),
                content_type: Some("application/json".to_string()),
                body: b"{}".to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await
        .expect("gateway wraps 403 inside OHTTP response");
    assert_eq!(ssrf_resp.status, 403);
    assert!(String::from_utf8_lossy(&ssrf_resp.body).contains("upstream_host_not_allowed"));

    // 8. Live Gateway key rotation (drop old key_id=1, activate key_id=9) -> Relay invalidates cache
    //    on RFC 9458 `ohttp-key` problem response, client auto-fetches new keys & succeeds!
    let _ = gw
        .gateway()
        .rotate_key_keeping_last(9, 1)
        .expect("rotate gateway key");
    assert_eq!(key_store.generation(), 1);

    let rotated_resp = ohttp_client
        .post_json(
            CompartmentIsolationKey::PublicSyncStream,
            &format!("http://{upstream_addr}/"),
            br#"{"jsonrpc":"2.0","id":1,"method":"getHealth","params":[]}"#,
        )
        .await
        .expect("auto-rotation through Relay -> Gateway must succeed");
    assert_eq!(rotated_resp, br#"{"jsonrpc":"2.0","result":987654,"id":1}"#);
    assert_eq!(key_store.generation(), 2);

    relay.shutdown().await;
    gw.shutdown().await;
    spy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn red_team_m2_relay_cooldown_blocks_cache_busting_and_single_flight_prevents_stampede() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zk_ohttp_relay::DEFAULT_KEY_INVALIDATION_COOLDOWN;

    struct SlowCountingUpstream {
        gw: Arc<OhttpGatewayServer>,
        key_fetches: AtomicUsize,
    }

    #[async_trait]
    impl RelayUpstreamTransport for SlowCountingUpstream {
        async fn fetch_upstream_keys(
            &self,
            _key_config_url: &str,
            _max_bytes: usize,
        ) -> Result<(u16, Option<String>, Vec<u8>), u16> {
            self.key_fetches.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(60)).await;
            let bytes = self.gw.encoded_key_config_list().map_err(|_| 502u16)?;
            Ok((200, Some(MEDIA_TYPE_OHTTP_KEYS.to_string()), bytes))
        }

        async fn post_upstream_ohttp(
            &self,
            _gateway_url: &str,
            encapsulated_body: Bytes,
            _max_response_bytes: usize,
        ) -> Result<(u16, Option<String>, Vec<u8>), u16> {
            let out = self.gw.handle_encapsulated(&encapsulated_body).await;
            Ok((out.status, out.content_type, out.body))
        }
    }

    struct DummyFwd;
    #[async_trait]
    impl GatewayForwarder for DummyFwd {
        async fn handle(
            &self,
            _req: DecapsulatedInnerRequest,
        ) -> Result<GatewayInnerResponse, zk_net_privacy::NetPrivacyError> {
            Ok(GatewayInnerResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: b"{}".to_vec(),
            })
        }
    }

    let gw = Arc::new(OhttpGatewayServer::generate_new(1, Arc::new(DummyFwd)).expect("gw"));
    let upstream = Arc::new(SlowCountingUpstream {
        gw,
        key_fetches: AtomicUsize::new(0),
    });

    let relay_cfg = OhttpRelayConfig {
        bind_addr: "127.0.0.1:0".parse().expect("addr"),
        upstream_gateway_url: "https://gateway.example/ohttp-relay".to_string(),
        upstream_key_config_url: "https://gateway.example/ohttp-keys".to_string(),
        key_cache_ttl: Duration::from_secs(300),
        key_invalidation_cooldown: DEFAULT_KEY_INVALIDATION_COOLDOWN, // 5 seconds
        upstream_timeout: Duration::from_secs(5),
        max_request_bytes: MAX_OHTTP_REQUEST_BYTES,
        max_response_bytes: MAX_OHTTP_RESPONSE_BYTES,
        max_concurrent_connections: 32,
        allow_loopback_http: false,
    };
    let relay = Arc::new(
        OhttpRelayState::with_upstream(&relay_cfg, Arc::clone(&upstream) as _).expect("relay"),
    );

    // 1. Thundering-herd test: 16 concurrent `/ohttp-keys` requests against cold cache MUST coalesce
    //    into EXACTLY 1 upstream Gateway fetch!
    let mut handles = Vec::new();
    for _ in 0..16 {
        let r = Arc::clone(&relay);
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/ohttp-keys")
                .header("host", "relay.invalid")
                .body(Full::new(Bytes::new()))
                .expect("req");
            let (st, _ct, body) = send_http1_over_duplex_to_relay(r, req).await;
            assert_eq!(st, 200);
            assert!(!body.is_empty());
        }));
    }
    for h in handles {
        h.await.expect("join");
    }
    assert_eq!(
        upstream.key_fetches.load(Ordering::SeqCst),
        1,
        "M2: single-flight coalescing must prevent /ohttp-keys stampede"
    );

    // 2. Unauthenticated cache-busting attack: send garbage `[0xFF]` POST triggering gateway
    //    `400 application/problem+json` `ohttp-key` error during cooldown -> cache MUST survive!
    for _ in 0..5 {
        let attack_req = Request::builder()
            .method("POST")
            .uri("/ohttp-relay")
            .header("host", "relay.invalid")
            .header("content-type", MEDIA_TYPE_OHTTP_REQ)
            .body(Full::new(Bytes::from_static(&[0xFFu8; 32])))
            .expect("req");
        let (st, _ct, _body) =
            send_http1_over_duplex_to_relay(Arc::clone(&relay), attack_req).await;
        assert_eq!(st, 400);
    }

    // Subsequent `/ohttp-keys` fetch MUST still be served from cache (upstream fetch count stays 1)!
    let req = Request::builder()
        .method("GET")
        .uri("/ohttp-keys")
        .header("host", "relay.invalid")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let (st, _ct, _body) = send_http1_over_duplex_to_relay(Arc::clone(&relay), req).await;
    assert_eq!(st, 200);
    assert_eq!(
        upstream.key_fetches.load(Ordering::SeqCst),
        1,
        "M2: rapid unauthenticated [0xFF] probes during cooldown MUST NOT bust Relay key cache"
    );
}
