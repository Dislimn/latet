//! Live Tor network shakedown tests (marked `#[ignore]` so default `cargo test --workspace`
//! remains 100% deterministic and offline-safe).
//!
//! Run explicitly with:
//! `cargo test -p zk-net-privacy --test live_tor_shakedown -- --ignored --nocapture`

use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tempfile::tempdir;
use uuid::Uuid;
use zk_net_privacy::{
    ArtiTorConfig, ArtiTorTransport, CompartmentIsolationKey, PrivacyHttpMethod,
    PrivacyHttpRequest, PrivacyTransport,
};

#[tokio::test]
#[ignore = "requires live internet and Tor network bootstrap"]
async fn live_arti_tor_bootstrap_and_rpc_relayer_circuit_compatibility() {
    let dir = tempdir().expect("tempdir");
    let mut cfg = ArtiTorConfig::in_data_dir(dir.path());
    cfg.timeout = Duration::from_secs(60);

    let tor = ArtiTorTransport::new(&cfg).expect("ArtiTorTransport::new");
    let boot_start = Instant::now();

    // Trigger background bootstrap and wait up to 90s for Ready
    tor.start_background_bootstrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let status = tor.readiness_status();
        println!(
            "[Tor bootstrap t={:.2}s] {:?}",
            boot_start.elapsed().as_secs_f64(),
            status
        );
        match status {
            zk_net_privacy::TorReadinessStatus::Ready => break,
            zk_net_privacy::TorReadinessStatus::Failed { reason } => {
                panic!("Tor bootstrap failed: {reason}");
            }
            _ => {
                if Instant::now() >= deadline {
                    panic!("Tor bootstrap timed out after 90s (last={status:?})");
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    println!(
        "LIVE ARTI TOR BOOTSTRAPPED in {:.2}s",
        boot_start.elapsed().as_secs_f64()
    );

    // 1. Live Devnet RPC `getSlot` over isolated Tor circuit
    let t1 = Instant::now();
    let devnet_res = tor
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.devnet.solana.com/".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[{"commitment":"confirmed"}]}"#.to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await;
    match &devnet_res {
        Ok(r) => println!(
            "LIVE TOR -> api.devnet.solana.com: HTTP {} ct={:?} len={} ({:.2}s) body={}",
            r.status,
            r.content_type,
            r.body.len(),
            t1.elapsed().as_secs_f64(),
            String::from_utf8_lossy(&r.body[..r.body.len().min(200)])
        ),
        Err(e) => println!(
            "LIVE TOR -> api.devnet.solana.com: ERR ({:.2}s): {e}",
            t1.elapsed().as_secs_f64()
        ),
    }

    // 2. Live Mainnet RPC `getSlot` over distinct ephemeral Tor circuit
    let t2 = Instant::now();
    let mainnet_res = tor
        .send_request(
            CompartmentIsolationKey::EphemeralOperation {
                op_id: Uuid::new_v4(),
            },
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.mainnet-beta.solana.com/".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[{"commitment":"confirmed"}]}"#.to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await;
    match &mainnet_res {
        Ok(r) => println!(
            "LIVE TOR -> api.mainnet-beta.solana.com: HTTP {} ct={:?} len={} ({:.2}s) body={}",
            r.status,
            r.content_type,
            r.body.len(),
            t2.elapsed().as_secs_f64(),
            String::from_utf8_lossy(&r.body[..r.body.len().min(200)])
        ),
        Err(e) => println!(
            "LIVE TOR -> api.mainnet-beta.solana.com: ERR ({:.2}s): {e}",
            t2.elapsed().as_secs_f64()
        ),
    }

    // 3. Live Privacy Cash Relayer `/config` over distinct ephemeral Tor circuit
    let t3 = Instant::now();
    let relayer_res = tor
        .send_request(
            CompartmentIsolationKey::EphemeralOperation {
                op_id: Uuid::new_v4(),
            },
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Get,
                url: "https://api3.privacycash.org/config".to_string(),
                content_type: None,
                body: Vec::new(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await;
    match &relayer_res {
        Ok(r) => println!(
            "LIVE TOR -> api3.privacycash.org/config: HTTP {} ct={:?} len={} ({:.2}s) body={}",
            r.status,
            r.content_type,
            r.body.len(),
            t3.elapsed().as_secs_f64(),
            String::from_utf8_lossy(&r.body[..r.body.len().min(200)])
        ),
        Err(e) => println!(
            "LIVE TOR -> api3.privacycash.org/config: ERR ({:.2}s): {e}",
            t3.elapsed().as_secs_f64()
        ),
    }

    // 4. Live GitHub Raw circuit artifact HTTP Range (bytes=0-63) over Tor
    let t4 = Instant::now();
    let mut range_hdrs = BTreeMap::new();
    range_hdrs.insert("accept".to_string(), "application/octet-stream".to_string());
    range_hdrs.insert("range".to_string(), "bytes=0-63".to_string());
    let circuit_res = tor
        .send_request(
            CompartmentIsolationKey::PublicSyncStream,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Get,
                url: "https://raw.githubusercontent.com/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.wasm".to_string(),
                content_type: None,
                body: Vec::new(),
                extra_headers: range_hdrs,
            },
        )
        .await;
    match &circuit_res {
        Ok(r) => println!(
            "LIVE TOR -> raw.githubusercontent.com Range 0-63: HTTP {} ct={:?} content_range={:?} len={} ({:.2}s)",
            r.status,
            r.content_type,
            r.content_range,
            r.body.len(),
            t4.elapsed().as_secs_f64()
        ),
        Err(e) => println!(
            "LIVE TOR -> raw.githubusercontent.com Range 0-63: ERR ({:.2}s): {e}",
            t4.elapsed().as_secs_f64()
        ),
    }

    // Assertions: Devnet RPC and GitHub Range MUST succeed cleanly over live Arti Tor;
    // Mainnet RPC and Cloudflare-fronted api3.privacycash.org MUST complete TLS+HTTP/1.1 framing
    // cleanly (even if a Tor exit receives HTTP 403/429 from Cloudflare/public RPC).
    let dev_resp = devnet_res.expect("Devnet RPC over live Arti Tor must return HTTP response");
    assert!(
        dev_resp.status == 200 || dev_resp.status == 429 || dev_resp.status == 403,
        "unexpected Devnet status over Tor: {}",
        dev_resp.status
    );
    if dev_resp.status == 200 {
        let json: serde_json::Value =
            serde_json::from_slice(&dev_resp.body).expect("valid JSON-RPC from Devnet over Tor");
        assert!(
            json.get("result").and_then(|v| v.as_u64()).unwrap_or(0) > 0,
            "expected positive Devnet slot over Tor: {json}"
        );
    }

    let main_resp = mainnet_res.expect("Mainnet RPC over live Arti Tor must return HTTP response");
    assert!(
        main_resp.status == 200 || main_resp.status == 429 || main_resp.status == 403,
        "unexpected Mainnet status over Tor: {}",
        main_resp.status
    );

    let rel_resp = relayer_res.expect("api3.privacycash.org over live Arti Tor must return HTTP response");
    assert!(
        rel_resp.status == 200 || rel_resp.status == 403 || rel_resp.status == 429,
        "unexpected relayer status over Tor: {}",
        rel_resp.status
    );

    let circ_resp = circuit_res.expect("GitHub raw circuit Range over live Arti Tor must succeed");
    assert_eq!(circ_resp.status, 206, "expected HTTP 206 Partial Content over Tor");
    assert_eq!(circ_resp.body.len(), 64);
    assert_eq!(
        circ_resp.content_range.as_deref(),
        Some("bytes 0-63/3208099")
    );
}

#[tokio::test]
#[ignore = "requires live internet and Tor network bootstrap"]
async fn live_arti_tor_jupiter_swap_v2_order_and_execute_schema_probe() {
    let dir = tempdir().expect("tempdir");
    let mut cfg = ArtiTorConfig::in_data_dir(dir.path());
    cfg.timeout = Duration::from_secs(60);

    let tor = ArtiTorTransport::new(&cfg).expect("ArtiTorTransport::new");
    let boot_start = Instant::now();
    tor.start_background_bootstrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let status = tor.readiness_status();
        match status {
            zk_net_privacy::TorReadinessStatus::Ready => break,
            zk_net_privacy::TorReadinessStatus::Failed { reason } => {
                panic!("Tor bootstrap failed: {reason}");
            }
            _ => {
                if Instant::now() >= deadline {
                    panic!("Tor bootstrap timed out after 90s (last={status:?})");
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    println!(
        "LIVE ARTI TOR BOOTSTRAPPED in {:.2}s",
        boot_start.elapsed().as_secs_f64()
    );

    // 1. Read-only GET https://api.jup.ag/swap/v2/order (0.1 SOL -> USDC, no taker, 0% fee)
    let order_url = "https://api.jup.ag/swap/v2/order?inputMint=So11111111111111111111111111111111111111112&outputMint=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v&amount=100000000";
    let mut last_order_resp = None;
    for attempt in 0..3 {
        let iso = CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        };
        let t0 = Instant::now();
        match tor
            .send_request(
                iso,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Get,
                    url: order_url.to_string(),
                    content_type: None,
                    body: Vec::new(),
                    extra_headers: BTreeMap::new(),
                },
            )
            .await
        {
            Ok(r) => {
                println!(
                    "[attempt {attempt}] GET api.jup.ag/swap/v2/order: HTTP {} ct={:?} len={} ({:.2}s) body={}",
                    r.status,
                    r.content_type,
                    r.body.len(),
                    t0.elapsed().as_secs_f64(),
                    String::from_utf8_lossy(&r.body[..r.body.len().min(1200)])
                );
                let status = r.status;
                last_order_resp = Some(r);
                if status == 200 || status == 401 {
                    break;
                }
            }
            Err(e) => {
                println!(
                    "[attempt {attempt}] GET api.jup.ag/swap/v2/order ERR ({:.2}s): {e}",
                    t0.elapsed().as_secs_f64()
                );
            }
        }
    }

    // 2. Also probe lite-api.jup.ag/ultra/v1/order if api.jup.ag returned 401/403 (diagnostic only)
    let order_resp = last_order_resp.expect("expected HTTP response from api.jup.ag/swap/v2/order");
    println!("api.jup.ag/swap/v2/order status={}", order_resp.status);

    // 3. Probe POST https://api.jup.ag/swap/v2/execute with empty/dummy payload (0 funds spent)
    let exec_iso = CompartmentIsolationKey::EphemeralOperation {
        op_id: Uuid::new_v4(),
    };
    let t1 = Instant::now();
    let exec_res = tor
        .send_request(
            exec_iso,
            PrivacyHttpRequest {
                method: PrivacyHttpMethod::Post,
                url: "https://api.jup.ag/swap/v2/execute".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"signedTransaction":"","requestId":"00000000-0000-0000-0000-000000000000"}"#.to_vec(),
                extra_headers: BTreeMap::new(),
            },
        )
        .await;
    match &exec_res {
        Ok(r) => println!(
            "POST api.jup.ag/swap/v2/execute (dummy): HTTP {} ct={:?} len={} ({:.2}s) body={}",
            r.status,
            r.content_type,
            r.body.len(),
            t1.elapsed().as_secs_f64(),
            String::from_utf8_lossy(&r.body[..r.body.len().min(600)])
        ),
        Err(e) => println!(
            "POST api.jup.ag/swap/v2/execute ERR ({:.2}s): {e}",
            t1.elapsed().as_secs_f64()
        ),
    }

    assert!(
        order_resp.status == 200,
        "expected HTTP 200 from api.jup.ag/swap/v2/order over live Arti Tor, got {}",
        order_resp.status
    );
    let json: serde_json::Value =
        serde_json::from_slice(&order_resp.body).expect("valid JSON from Jupiter V2 order");
    assert_eq!(
        json.get("inputMint").and_then(|v| v.as_str()),
        Some("So11111111111111111111111111111111111111112")
    );
    assert_eq!(
        json.get("outputMint").and_then(|v| v.as_str()),
        Some("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
    );
    assert!(
        json.get("outAmount")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
            > 0,
        "expected positive outAmount in Jupiter V2 order response: {json}"
    );
}
