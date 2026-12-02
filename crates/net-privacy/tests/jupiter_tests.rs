//! Deterministic unit & adversarial tests for the Tor-only 0%-fee Jupiter Swap API V2 client.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zk_net_privacy::{
    CompartmentIsolationKey, JupiterOrderRequest, JupiterSwapClient, NetPrivacyError,
    PrivacyHttpResponse, TorApiMethod, TorAuthHeader, TorAuthenticatedHttp,
    JUPITER_WRAPPED_SOL_MINT, MAX_JUPITER_SLIPPAGE_BPS,
};

const USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const SAMPLE_TAKER: &str = "Grr9WnZdcetQywtFXog81UhqmnJyvFhb4AT3ipw44mZP";

#[derive(Debug, Clone)]
struct RecordedCall {
    isolation: CompartmentIsolationKey,
    method: TorApiMethod,
    url: String,
    body: Vec<u8>,
    had_x_api_key: bool,
}

struct MockTorHttp {
    responses: Mutex<VecDeque<Result<PrivacyHttpResponse, NetPrivacyError>>>,
    calls: Mutex<Vec<RecordedCall>>,
    rotations: Mutex<Vec<CompartmentIsolationKey>>,
}

impl MockTorHttp {
    fn new(responses: Vec<Result<PrivacyHttpResponse, NetPrivacyError>>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses.into()),
            calls: Mutex::new(Vec::new()),
            rotations: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap().clone()
    }

    fn rotation_count(&self) -> usize {
        self.rotations.lock().unwrap().len()
    }
}

fn json_ok(status: u16, body: &str) -> Result<PrivacyHttpResponse, NetPrivacyError> {
    Ok(PrivacyHttpResponse {
        status,
        content_type: Some("application/json".to_string()),
        content_range: None,
        retry_after_secs: None,
        body: body.as_bytes().to_vec(),
    })
}

#[async_trait]
impl TorAuthenticatedHttp for MockTorHttp {
    async fn send_authenticated_tor_request(
        &self,
        isolation: CompartmentIsolationKey,
        method: TorApiMethod,
        url: &str,
        _content_type: Option<&str>,
        body: Vec<u8>,
        auth: Option<&TorAuthHeader>,
        _extra_headers: &BTreeMap<String, String>,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        self.calls.lock().unwrap().push(RecordedCall {
            isolation,
            method,
            url: url.to_string(),
            body,
            had_x_api_key: matches!(auth, Some(TorAuthHeader::XApiKey(_))),
        });
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(NetPrivacyError::RequestFailed("mock exhausted".to_string())))
    }

    fn rotate_tor_circuit(&self, isolation: CompartmentIsolationKey) {
        self.rotations.lock().unwrap().push(isolation);
    }
}

fn sample_live_v2_order_json(tx_b64: Option<&str>, req_id: Option<&str>, slippage_bps: u16) -> String {
    let tx_json = match tx_b64 {
        Some(t) => format!("\"{t}\""),
        None => "null".to_string(),
    };
    let rid_json = match req_id {
        Some(r) => format!("\"{r}\""),
        None => "null".to_string(),
    };
    format!(
        r#"{{
            "inputMint": "{JUPITER_WRAPPED_SOL_MINT}",
            "outputMint": "{USDC_MINT}",
            "inAmount": "100000000",
            "outAmount": "7244268",
            "otherAmountThreshold": "7208046",
            "swapMode": "ExactIn",
            "slippageBps": {slippage_bps},
            "priceImpactPct": "-0.00018063647879179855",
            "routePlan": [
                {{
                    "percent": 100,
                    "bps": 10000,
                    "swapInfo": {{
                        "ammKey": "{SAMPLE_TAKER}",
                        "label": "JupiterZ",
                        "inputMint": "{JUPITER_WRAPPED_SOL_MINT}",
                        "outputMint": "{USDC_MINT}",
                        "inAmount": "100000000",
                        "outAmount": "7244268"
                    }}
                }}
            ],
            "feeBps": 2,
            "transaction": {tx_json},
            "gasless": true,
            "signatureFeeLamports": 0,
            "prioritizationFeeLamports": 0,
            "rentFeeLamports": 0,
            "requestId": {rid_json},
            "lastValidBlockHeight": "345678900",
            "swapType": "rfq",
            "router": "jupiterz",
            "inUsdValue": 7.241,
            "outUsdValue": 7.244
        }}"#
    )
}

#[tokio::test]
async fn keyless_order_parses_live_v2_schema_and_omits_all_fee_or_referral_params() {
    let body = sample_live_v2_order_json(None, None, 0);
    let mock = MockTorHttp::new(vec![json_ok(200, &body)]);
    let client = JupiterSwapClient::new(Arc::clone(&mock) as _);

    let req = JupiterOrderRequest {
        input_mint: JUPITER_WRAPPED_SOL_MINT.to_string(),
        output_mint: USDC_MINT.to_string(),
        amount: 100_000_000,
        taker: None,
        slippage_bps: None, // Auto/RTSE
    };
    let order = client.get_order(&req, None).await.expect("order ok");
    assert_eq!(order.input_mint, JUPITER_WRAPPED_SOL_MINT);
    assert_eq!(order.output_mint, USDC_MINT);
    assert_eq!(order.in_amount, 100_000_000);
    assert_eq!(order.out_amount, 7_244_268);
    assert_eq!(order.other_amount_threshold, 7_208_046);
    assert_eq!(order.slippage_bps, 0);
    assert!(order.gasless);
    assert_eq!(order.router.as_deref(), Some("jupiterz"));
    assert_eq!(order.swap_type.as_deref(), Some("rfq"));
    assert_eq!(order.route_labels, vec!["JupiterZ".to_string()]);
    assert_eq!(order.last_valid_block_height, Some(345_678_900));
    assert!(order.in_usd_value.unwrap() > 7.0);
    assert!(order.out_usd_value.unwrap() > 7.0);
    // Red-Team HIGH-3: `priceImpactPct: "-0.0001806..."` (decimal ratio) normalizes to `-0.01806...%`
    let impact = order.price_impact_pct.expect("impact present");
    assert!(
        (impact - (-0.018063647879179855)).abs() < 1e-9,
        "expected normalized percentage points (-0.018%), got {impact}"
    );

    let calls = mock.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, TorApiMethod::Get);
    assert!(!calls[0].had_x_api_key);
    assert!(matches!(
        calls[0].isolation,
        CompartmentIsolationKey::EphemeralOperation { .. }
    ));
    let url_lower = calls[0].url.to_ascii_lowercase();
    assert!(url_lower.starts_with("https://api.jup.ag/swap/v2/order?"));
    assert!(
        !url_lower.contains("referral")
            && !url_lower.contains("feeaccount")
            && !url_lower.contains("platformfeebps")
            && !url_lower.contains("slippagebps"),
        "URL must NEVER contain referral/fee params or slippageBps when Auto is chosen: {}",
        calls[0].url
    );
}

#[tokio::test]
async fn order_rejects_mint_amount_slippage_threshold_oversized_tx_and_missing_taker_tx() {
    let valid_tx = BASE64.encode(vec![0x01u8; 180]);

    // 1. Tampered outputMint
    let bad_mint = sample_live_v2_order_json(Some(&valid_tx), Some("req-1"), 50)
        .replace(USDC_MINT, "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB");
    let mock = MockTorHttp::new(vec![json_ok(200, &bad_mint)]);
    let client = JupiterSwapClient::new(mock);
    let req = JupiterOrderRequest {
        input_mint: JUPITER_WRAPPED_SOL_MINT.to_string(),
        output_mint: USDC_MINT.to_string(),
        amount: 100_000_000,
        taker: Some(SAMPLE_TAKER.to_string()),
        slippage_bps: Some(50),
    };
    assert!(matches!(
        client.get_order(&req, None).await,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));

    // 2. Tampered inAmount
    let bad_amt = sample_live_v2_order_json(Some(&valid_tx), Some("req-2"), 50)
        .replace("\"inAmount\": \"100000000\"", "\"inAmount\": \"200000000\"");
    let client = JupiterSwapClient::new(MockTorHttp::new(vec![json_ok(200, &bad_amt)]));
    assert!(matches!(
        client.get_order(&req, None).await,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));

    // 3. Widened slippageBps beyond requested manual cap (50 -> 200)
    let widened_slip = sample_live_v2_order_json(Some(&valid_tx), Some("req-3"), 200);
    let client = JupiterSwapClient::new(MockTorHttp::new(vec![json_ok(200, &widened_slip)]));
    assert!(matches!(
        client.get_order(&req, None).await,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));

    // 4. Slippage above 10% hard ceiling even under Auto
    let huge_slip = sample_live_v2_order_json(None, None, MAX_JUPITER_SLIPPAGE_BPS + 1);
    let client = JupiterSwapClient::new(MockTorHttp::new(vec![json_ok(200, &huge_slip)]));
    let auto_req = JupiterOrderRequest {
        taker: None,
        slippage_bps: None,
        ..req.clone()
    };
    assert!(matches!(
        client.get_order(&auto_req, None).await,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));

    // 5. Missing transaction when taker is supplied
    let missing_tx = sample_live_v2_order_json(None, Some("req-5"), 50);
    let client = JupiterSwapClient::new(MockTorHttp::new(vec![json_ok(200, &missing_tx)]));
    assert!(client.get_order(&req, None).await.is_err());

    // 6. Oversized transaction > 1232 bytes
    let huge_tx = BASE64.encode(vec![0xAAu8; 1_233]);
    let oversized = sample_live_v2_order_json(Some(&huge_tx), Some("req-6"), 50);
    let client = JupiterSwapClient::new(MockTorHttp::new(vec![json_ok(200, &oversized)]));
    assert!(matches!(
        client.get_order(&req, None).await,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));

    // 7. PublicSyncStream isolation is strictly rejected
    let ok_body = sample_live_v2_order_json(None, None, 0);
    let client = JupiterSwapClient::new(MockTorHttp::new(vec![json_ok(200, &ok_body)]));
    assert!(matches!(
        client
            .get_order_with_isolation(CompartmentIsolationKey::PublicSyncStream, &auto_req, None)
            .await,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));
}

#[tokio::test]
async fn get_order_retries_with_tor_circuit_rotation_on_429_and_503() {
    let ok_body = sample_live_v2_order_json(None, None, 50);
    let mock = MockTorHttp::new(vec![
        json_ok(429, r#"{"error":"rate limited"}"#),
        json_ok(503, r#"{"error":"upstream busy"}"#),
        json_ok(200, &ok_body),
    ]);
    let client = JupiterSwapClient::new(Arc::clone(&mock) as _);

    let req = JupiterOrderRequest {
        input_mint: JUPITER_WRAPPED_SOL_MINT.to_string(),
        output_mint: USDC_MINT.to_string(),
        amount: 100_000_000,
        taker: None,
        slippage_bps: Some(50),
    };
    let order = client
        .get_order(&req, Some("optional-jup-key-123"))
        .await
        .expect("3rd attempt succeeds after rotation");
    assert_eq!(order.out_amount, 7_244_268);

    let calls = mock.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(mock.rotation_count(), 2);
    assert!(calls.iter().all(|c| c.had_x_api_key));
    assert!(calls[0].url.contains("slippageBps=50"));
    assert_ne!(calls[0].isolation, calls[1].isolation);
    assert_ne!(calls[1].isolation, calls[2].isolation);
}

#[tokio::test]
async fn execute_order_has_strictly_zero_auto_retries_even_on_429_or_503_or_tor_error() {
    let tx_b64 = BASE64.encode(vec![0x02u8; 200]);

    // 1. Transient HTTP 503 -> MUST NOT retry!
    let mock_503 = MockTorHttp::new(vec![
        json_ok(503, r#"{"status":"Failed","error":"temporary gateway hiccup"}"#),
        json_ok(200, r#"{"status":"Success","signature":"should-never-be-reached"}"#),
    ]);
    let client_503 = JupiterSwapClient::new(Arc::clone(&mock_503) as _);
    let res = client_503
        .execute_order(&tx_b64, "req-exec-1", Some(123_456), None)
        .await
        .expect("structured failure parsed without retry");
    assert!(!res.is_success);
    assert_eq!(res.status, "Failed");
    assert_eq!(mock_503.calls().len(), 1, "POST /execute MUST NEVER retry");
    assert_eq!(mock_503.rotation_count(), 0);

    // 2. Tor stream failure -> MUST NOT retry!
    let mock_err = MockTorHttp::new(vec![
        Err(NetPrivacyError::TorFailed("circuit dropped".to_string())),
        json_ok(200, r#"{"status":"Success","signature":"should-never-be-reached"}"#),
    ]);
    let client_err = JupiterSwapClient::new(Arc::clone(&mock_err) as _);
    assert!(client_err
        .execute_order(&tx_b64, "req-exec-2", None, None)
        .await
        .is_err());
    assert_eq!(mock_err.calls().len(), 1, "POST /execute MUST NEVER retry on TorFailed");

    // 3. Success response parses signature & executed amounts cleanly
    let mock_ok = MockTorHttp::new(vec![json_ok(
        200,
        r#"{
            "status": "Success",
            "signature": "5xSampleJupiterSwapSignature11111111111111111111111111111111111111111111111111",
            "inputAmountResult": "100000000",
            "outputAmountResult": "7244268"
        }"#,
    )]);
    let client_ok = JupiterSwapClient::new(Arc::clone(&mock_ok) as _);
    let exec_iso = CompartmentIsolationKey::EphemeralOperation {
        op_id: Uuid::new_v4(),
    };
    let ok_res = client_ok
        .execute_order_with_isolation(exec_iso, &tx_b64, "req-exec-3", Some(999_111), None)
        .await
        .expect("success");
    assert!(ok_res.is_success);
    assert_eq!(ok_res.input_amount_result, Some(100_000_000));
    assert_eq!(ok_res.output_amount_result, Some(7_244_268));
    assert!(ok_res.signature.is_some());
    let calls = mock_ok.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, TorApiMethod::Post);
    assert_eq!(calls[0].isolation, exec_iso);
    let body_json: serde_json::Value = serde_json::from_slice(&calls[0].body).unwrap();
    assert_eq!(body_json["requestId"], "req-exec-3");
    assert_eq!(body_json["lastValidBlockHeight"], "999111");
}

#[test]
fn with_base_url_rejects_plaintext_http_loopback_private_and_credentials() {
    let mock = MockTorHttp::new(vec![]);
    assert!(JupiterSwapClient::with_base_url(Arc::clone(&mock) as _, "http://api.jup.ag/swap/v2").is_err());
    assert!(JupiterSwapClient::with_base_url(Arc::clone(&mock) as _, "https://127.0.0.1/swap/v2").is_err());
    assert!(JupiterSwapClient::with_base_url(Arc::clone(&mock) as _, "https://localhost/swap/v2").is_err());
    assert!(JupiterSwapClient::with_base_url(Arc::clone(&mock) as _, "https://10.0.0.1/swap/v2").is_err());
    assert!(JupiterSwapClient::with_base_url(Arc::clone(&mock) as _, "https://u:p@api.jup.ag/swap/v2").is_err());
    assert!(JupiterSwapClient::with_base_url(mock, "https://api.jup.ag/swap/v2").is_ok());
}

#[tokio::test]
async fn red_team_high3_med3_low3_price_impact_normalization_exact_out_block_and_null_gasless() {
    let req = JupiterOrderRequest {
        input_mint: JUPITER_WRAPPED_SOL_MINT.to_string(),
        output_mint: USDC_MINT.to_string(),
        amount: 100_000_000,
        taker: None,
        slippage_bps: None,
    };

    // 1. MED-3: Reject `swapMode: "ExactOut"` (would invert `otherAmountThreshold` semantics!)
    let exact_out = sample_live_v2_order_json(None, None, 50)
        .replace("\"swapMode\": \"ExactIn\"", "\"swapMode\": \"ExactOut\"");
    let client = JupiterSwapClient::new(MockTorHttp::new(vec![json_ok(200, &exact_out)]));
    assert!(matches!(
        client.get_order(&req, None).await,
        Err(NetPrivacyError::PlanePolicyViolation(_))
    ));

    // 2. HIGH-3: `priceImpactPct: "-0.50"` (50% decimal ratio) normalizes to `-50.0%` (NOT `-0.50%`!)
    let huge_impact = sample_live_v2_order_json(None, None, 50)
        .replace("\"-0.00018063647879179855\"", "\"-0.50\"");
    let client = JupiterSwapClient::new(MockTorHttp::new(vec![json_ok(200, &huge_impact)]));
    let parsed = client.get_order(&req, None).await.expect("parse ok");
    assert!((parsed.price_impact_pct.unwrap() - (-50.0)).abs() < 1e-6);

    // 3. LOW-3: Explicit `"gasless": null` deserializes cleanly as `false`
    let null_gasless = sample_live_v2_order_json(None, None, 50)
        .replace("\"gasless\": true", "\"gasless\": null");
    let client = JupiterSwapClient::new(MockTorHttp::new(vec![json_ok(200, &null_gasless)]));
    let parsed_null = client.get_order(&req, None).await.expect("null gasless ok");
    assert!(!parsed_null.gasless);
}
