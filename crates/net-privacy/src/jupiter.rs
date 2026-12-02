//! Tor-only 0%-fee Jupiter Swap API V2 client (`https://api.jup.ag/swap/v2/*`).
//!
//! Security & Privacy Guarantees:
//! - **100% Fail-Closed Tor Routing:** Structurally requires `Arc<dyn TorAuthenticatedHttp>`
//!   (`ArtiTorTransport` or `Mullvad -> Arti Tor`) using a fresh `CompartmentIsolationKey::EphemeralOperation`
//!   per swap session — NEVER routes over clearnet or Plane 1 OHTTP, and follows ZERO HTTP redirects.
//! - **Strict 0% LATET Fee:** NEVER attaches `referralAccount`, `referralFee`, `feeAccount`, or
//!   `platformFeeBps` to Jupiter requests (eliminates on-chain `feeAccount` user fingerprinting and
//!   keeps LATET 100% fee-free open source).
//! - **Strict Response Validation:** Verifies echoed `inputMint`, `outputMint`, `inAmount`, positive
//!   `outAmount` & `otherAmountThreshold <= outAmount`, `slippageBps <= 1000` (10% hard cap and
//!   never wider than manual `slippage_bps`), and valid base64 `<= 1,232 B` transaction + non-empty
//!   `requestId` whenever `taker` is supplied.
//! - **Read-Only Retry Only:** Bounded retry + Tor circuit rotation on transient `403`/`429`/`5xx`
//!   or Tor stream failures for read-only `GET /order`; **STRICTLY ZERO auto-retries** on
//!   state-mutating `POST /execute`.

use crate::arti_transport::{parse_tor_target, TorApiMethod, TorAuthHeader, TorAuthenticatedHttp};
use crate::{CompartmentIsolationKey, NetPrivacyError};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Pinned official Jupiter Swap API V2 base URL (verified live over embedded Arti Tor).
pub const JUPITER_SWAP_V2_BASE_URL: &str = "https://api.jup.ag/swap/v2";

/// Canonical Wrapped SOL SPL mint used by Jupiter Swap API V2 for native SOL legs.
pub const JUPITER_WRAPPED_SOL_MINT: &str = "So11111111111111111111111111111111111111112";

/// Hard upper ceiling on accepted slippage in basis points (`1000` bps = `10.00%`).
pub const MAX_JUPITER_SLIPPAGE_BPS: u16 = 1_000;

/// Maximum Solana Legacy/v0 wire transaction size (MTU ceiling) accepted from Jupiter `/order`.
pub const MAX_JUPITER_WIRE_TX_BYTES: usize = 1_232;

/// Maximum read-only attempts (initial + 2 circuit-rotated retries) for `GET /swap/v2/order`.
pub const MAX_JUPITER_ORDER_READ_ATTEMPTS: usize = 3;

/// Maximum safe error detail length surfaced from upstream JSON error fields.
const MAX_ERROR_DETAIL_CHARS: usize = 200;

/// Validated request for Jupiter Swap API V2 `GET /swap/v2/order`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JupiterOrderRequest {
    /// Input SPL mint address (use `JUPITER_WRAPPED_SOL_MINT` for SOL).
    pub input_mint: String,
    /// Output SPL mint address (use `JUPITER_WRAPPED_SOL_MINT` for SOL).
    pub output_mint: String,
    /// Exact input amount in atomic base units (`u64 > 0`).
    pub amount: u64,
    /// Optional taker Solana pubkey (disposable burner Ghost). When `Some`, Jupiter returns an
    /// assembled base64 `v0` transaction + `requestId` ready for local inspection & signing.
    pub taker: Option<String>,
    /// Optional manual slippage ceiling in basis points (`1..=1000`). When `None`, omitted so
    /// Jupiter's Auto/RTSE router selects slippage (still hard-capped at `<= 1000` bps on response).
    pub slippage_bps: Option<u16>,
}

/// Inner AMM/RFQ leg metadata returned in Jupiter Swap V2 `routePlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JupiterRouteSwapInfo {
    pub amm_key: Option<String>,
    pub label: Option<String>,
    pub input_mint: Option<String>,
    pub output_mint: Option<String>,
    pub in_amount: Option<String>,
    pub out_amount: Option<String>,
}

/// One route hop in Jupiter Swap V2 `routePlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JupiterRouteLeg {
    pub percent: Option<u8>,
    pub bps: Option<u16>,
    pub swap_info: Option<JupiterRouteSwapInfo>,
}

/// Strictly validated response from Jupiter Swap API V2 `GET /swap/v2/order`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JupiterOrderResponse {
    pub input_mint: String,
    pub output_mint: String,
    pub in_amount: u64,
    pub out_amount: u64,
    pub other_amount_threshold: u64,
    pub swap_mode: Option<String>,
    pub slippage_bps: u16,
    pub price_impact_pct: Option<f64>,
    pub route_plan: Vec<JupiterRouteLeg>,
    pub route_labels: Vec<String>,
    /// Base64-encoded unsigned (or maker/fee-payer partially signed) Solana `v0` transaction.
    pub transaction: Option<String>,
    pub request_id: Option<String>,
    pub last_valid_block_height: Option<u64>,
    pub swap_type: Option<String>,
    pub router: Option<String>,
    pub gasless: bool,
    pub signature_fee_lamports: u64,
    pub prioritization_fee_lamports: u64,
    pub rent_fee_lamports: u64,
    /// Upstream Jupiter router fee in basis points (LATET adds strictly `0` bps).
    pub router_fee_bps: u16,
    pub in_usd_value: Option<f64>,
    pub out_usd_value: Option<f64>,
}

/// Response from Jupiter Swap API V2 `POST /swap/v2/execute`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JupiterExecuteResponse {
    pub status: String,
    pub is_success: bool,
    pub signature: Option<String>,
    pub input_amount_result: Option<u64>,
    pub output_amount_result: Option<u64>,
    pub code: Option<i64>,
    pub error: Option<String>,
}

/// Tor-only 0%-fee Jupiter Swap API V2 client.
pub struct JupiterSwapClient {
    tor_http: Arc<dyn TorAuthenticatedHttp>,
    base_url: String,
}

impl JupiterSwapClient {
    /// Creates a production Jupiter Swap API V2 client pinned to `https://api.jup.ag/swap/v2`
    /// routed strictly through `tor_http` (`ArtiTorTransport` or `Mullvad -> Arti Tor`).
    pub fn new(tor_http: Arc<dyn TorAuthenticatedHttp>) -> Self {
        Self {
            tor_http,
            base_url: JUPITER_SWAP_V2_BASE_URL.to_string(),
        }
    }

    /// Creates a Jupiter Swap API V2 client targeting a validated HTTPS base URL (useful for
    /// deterministic mock tests; rejects plaintext HTTP, loopback, private IPs, and credentials).
    pub fn with_base_url(
        tor_http: Arc<dyn TorAuthenticatedHttp>,
        base_url: impl Into<String>,
    ) -> Result<Self, NetPrivacyError> {
        let normalized = base_url.into().trim().trim_end_matches('/').to_string();
        let target = parse_tor_target(&normalized)?;
        if !target.use_tls {
            return Err(NetPrivacyError::InvalidUrl(
                "JupiterSwapClient strictly requires an HTTPS endpoint".to_string(),
            ));
        }
        Ok(Self {
            tor_http,
            base_url: normalized,
        })
    }

    /// Creates a fresh one-shot ephemeral Tor isolation key for a swap session.
    pub fn new_ephemeral_session_isolation() -> CompartmentIsolationKey {
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        }
    }

    /// Fetches and strictly validates a Jupiter Swap API V2 order over a fresh ephemeral Tor
    /// circuit (`GET /swap/v2/order`), with bounded read-only retry + circuit rotation on
    /// transient `403`/`429`/`5xx` or Tor stream errors.
    ///
    /// **Zero LATET fee:** NEVER sends `referralAccount`, `referralFee`, `feeAccount`, or
    /// `platformFeeBps`.
    pub async fn get_order(
        &self,
        req: &JupiterOrderRequest,
        optional_api_key: Option<&str>,
    ) -> Result<JupiterOrderResponse, NetPrivacyError> {
        let session_iso = Self::new_ephemeral_session_isolation();
        self.get_order_with_isolation(session_iso, req, optional_api_key)
            .await
    }

    /// Fetches and strictly validates a Jupiter Swap API V2 order using the caller-provided
    /// `CompartmentIsolationKey` (must be `EphemeralOperation` or an isolated compartment;
    /// `PublicSyncStream` is strictly rejected).
    pub async fn get_order_with_isolation(
        &self,
        isolation: CompartmentIsolationKey,
        req: &JupiterOrderRequest,
        optional_api_key: Option<&str>,
    ) -> Result<JupiterOrderResponse, NetPrivacyError> {
        if isolation == CompartmentIsolationKey::PublicSyncStream {
            return Err(NetPrivacyError::PlanePolicyViolation(
                "Jupiter Swap V2 requests are forbidden on PublicSyncStream; use EphemeralOperation"
                    .to_string(),
            ));
        }
        validate_order_request(req)?;

        let mut url = Url::parse(&format!("{}/order", self.base_url))
            .map_err(|e| NetPrivacyError::InvalidUrl(e.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("inputMint", req.input_mint.trim())
                .append_pair("outputMint", req.output_mint.trim())
                .append_pair("amount", &req.amount.to_string());
            if let Some(ref taker) = req.taker {
                pairs.append_pair("taker", taker.trim());
            }
            if let Some(bps) = req.slippage_bps {
                pairs.append_pair("slippageBps", &bps.to_string());
            }
        }

        // Defense-in-depth self-check: guarantee zero fee/referral parameters ever leave this client.
        for (k, _) in url.query_pairs() {
            let kl = k.to_ascii_lowercase();
            if kl.contains("referral") || kl.contains("fee") {
                return Err(NetPrivacyError::PlanePolicyViolation(format!(
                    "forbidden fee/referral parameter '{k}' blocked on 0%-fee Jupiter Swap V2 client"
                )));
            }
        }

        let auth = optional_api_key
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(|k| TorAuthHeader::XApiKey(Zeroizing::new(k.to_string())));

        let mut last_err: Option<NetPrivacyError> = None;
        for attempt in 0..MAX_JUPITER_ORDER_READ_ATTEMPTS {
            let attempt_iso = if attempt == 0 {
                isolation
            } else {
                self.tor_http.rotate_tor_circuit(isolation);
                Self::new_ephemeral_session_isolation()
            };

            let resp = match self
                .tor_http
                .send_authenticated_tor_request(
                    attempt_iso,
                    TorApiMethod::Get,
                    url.as_str(),
                    None,
                    Vec::new(),
                    auth.as_ref(),
                    &BTreeMap::new(),
                )
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    let retryable = matches!(err, NetPrivacyError::TorFailed(_));
                    last_err = Some(err);
                    if retryable && attempt + 1 < MAX_JUPITER_ORDER_READ_ATTEMPTS {
                        if !cfg!(test) {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                        continue;
                    }
                    break;
                }
            };

            if is_retryable_read_status(resp.status) {
                let err = format_http_error("Jupiter /swap/v2/order", resp.status, &resp.body);
                last_err = Some(err);
                if attempt + 1 < MAX_JUPITER_ORDER_READ_ATTEMPTS {
                    if !cfg!(test) {
                        let wait_ms = resp
                            .retry_after_secs
                            .map(|s| s.min(3).saturating_mul(1_000))
                            .unwrap_or(300);
                        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    }
                    continue;
                }
                break;
            }

            if !(200..300).contains(&resp.status) {
                return Err(format_http_error(
                    "Jupiter /swap/v2/order",
                    resp.status,
                    &resp.body,
                ));
            }

            return parse_and_validate_order_response(req, &resp.body);
        }

        Err(last_err.unwrap_or_else(|| {
            NetPrivacyError::RequestFailed("Jupiter /swap/v2/order failed".to_string())
        }))
    }

    /// Submits a locally inspected and Ghost-signed swap transaction to Jupiter Swap API V2
    /// (`POST /swap/v2/execute`) over an ephemeral Tor circuit with **STRICTLY ZERO AUTO-RETRIES**.
    pub async fn execute_order(
        &self,
        signed_tx_b64: &str,
        request_id: &str,
        last_valid_block_height: Option<u64>,
        optional_api_key: Option<&str>,
    ) -> Result<JupiterExecuteResponse, NetPrivacyError> {
        let session_iso = Self::new_ephemeral_session_isolation();
        self.execute_order_with_isolation(
            session_iso,
            signed_tx_b64,
            request_id,
            last_valid_block_height,
            optional_api_key,
        )
        .await
    }

    /// Submits a locally inspected and Ghost-signed swap transaction to Jupiter Swap API V2
    /// (`POST /swap/v2/execute`) over the provided isolated Tor context with **STRICTLY ZERO AUTO-RETRIES**.
    pub async fn execute_order_with_isolation(
        &self,
        isolation: CompartmentIsolationKey,
        signed_tx_b64: &str,
        request_id: &str,
        last_valid_block_height: Option<u64>,
        optional_api_key: Option<&str>,
    ) -> Result<JupiterExecuteResponse, NetPrivacyError> {
        if isolation == CompartmentIsolationKey::PublicSyncStream {
            return Err(NetPrivacyError::PlanePolicyViolation(
                "Jupiter /swap/v2/execute is forbidden on PublicSyncStream; use EphemeralOperation"
                    .to_string(),
            ));
        }
        let trimmed_tx = signed_tx_b64.trim();
        let trimmed_req_id = request_id.trim();
        if trimmed_tx.is_empty() {
            return Err(NetPrivacyError::InvalidConfig(
                "signed_tx_b64 must not be empty".to_string(),
            ));
        }
        let decoded = BASE64.decode(trimmed_tx).map_err(|_| {
            NetPrivacyError::InvalidConfig("signed_tx_b64 is not valid base64".to_string())
        })?;
        if decoded.is_empty() || decoded.len() > MAX_JUPITER_WIRE_TX_BYTES {
            return Err(NetPrivacyError::InvalidConfig(format!(
                "signed transaction wire size ({} B) exceeds Solana Legacy/v0 limit ({MAX_JUPITER_WIRE_TX_BYTES} B)",
                decoded.len()
            )));
        }
        if trimmed_req_id.is_empty() || trimmed_req_id.len() > 128 {
            return Err(NetPrivacyError::InvalidConfig(
                "Jupiter request_id must be a non-empty string (<= 128 chars)".to_string(),
            ));
        }

        let mut payload = serde_json::Map::new();
        payload.insert(
            "signedTransaction".to_string(),
            serde_json::Value::String(trimmed_tx.to_string()),
        );
        payload.insert(
            "requestId".to_string(),
            serde_json::Value::String(trimmed_req_id.to_string()),
        );
        if let Some(lvbh) = last_valid_block_height {
            payload.insert(
                "lastValidBlockHeight".to_string(),
                serde_json::Value::String(lvbh.to_string()),
            );
        }
        let body = serde_json::to_vec(&serde_json::Value::Object(payload))
            .map_err(|e| NetPrivacyError::RequestFailed(e.to_string()))?;

        let auth = optional_api_key
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(|k| TorAuthHeader::XApiKey(Zeroizing::new(k.to_string())));

        let url = format!("{}/execute", self.base_url);
        // STRICTLY ZERO RETRIES on state-mutating `POST /swap/v2/execute`.
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                isolation,
                TorApiMethod::Post,
                &url,
                Some("application/json"),
                body,
                auth.as_ref(),
                &BTreeMap::new(),
            )
            .await?;

        parse_execute_response(resp.status, &resp.body)
    }
}

fn is_retryable_read_status(status: u16) -> bool {
    status == 403 || status == 429 || (500..600).contains(&status)
}

fn validate_solana_base58_pubkey(raw: &str, label: &str) -> Result<(), NetPrivacyError> {
    let trimmed = raw.trim();
    if trimmed.len() < 32 || trimmed.len() > 44 {
        return Err(NetPrivacyError::InvalidConfig(format!(
            "invalid {label} Solana pubkey length"
        )));
    }
    let decoded = bs58::decode(trimmed)
        .into_vec()
        .map_err(|_| NetPrivacyError::InvalidConfig(format!("invalid base58 {label} pubkey")))?;
    if decoded.len() != 32 || decoded.iter().all(|&b| b == 0) {
        return Err(NetPrivacyError::InvalidConfig(format!(
            "{label} must decode to a non-zero 32-byte Solana pubkey"
        )));
    }
    Ok(())
}

fn validate_order_request(req: &JupiterOrderRequest) -> Result<(), NetPrivacyError> {
    validate_solana_base58_pubkey(&req.input_mint, "input_mint")?;
    validate_solana_base58_pubkey(&req.output_mint, "output_mint")?;
    if req.input_mint.trim() == req.output_mint.trim() {
        return Err(NetPrivacyError::InvalidConfig(
            "input_mint and output_mint must be distinct for a Jupiter swap".to_string(),
        ));
    }
    if req.amount == 0 {
        return Err(NetPrivacyError::InvalidConfig(
            "Jupiter swap amount must be strictly greater than zero".to_string(),
        ));
    }
    if let Some(ref taker) = req.taker {
        validate_solana_base58_pubkey(taker, "taker")?;
    }
    if let Some(bps) = req.slippage_bps {
        if bps == 0 || bps > MAX_JUPITER_SLIPPAGE_BPS {
            return Err(NetPrivacyError::InvalidConfig(format!(
                "slippage_bps ({bps}) must be within 1..={MAX_JUPITER_SLIPPAGE_BPS}"
            )));
        }
    }
    Ok(())
}

fn sanitize_short_error_text(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_ERROR_DETAIL_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn extract_json_error_detail(body: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let msg = val
        .get("errorMessage")
        .or_else(|| val.get("error"))
        .or_else(|| val.get("message"))
        .and_then(|v| v.as_str())?;
    let clean = sanitize_short_error_text(msg);
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn format_http_error(op: &str, status: u16, body: &[u8]) -> NetPrivacyError {
    if let Some(detail) = extract_json_error_detail(body) {
        NetPrivacyError::RequestFailed(format!("{op} rejected (HTTP {status}): {detail}"))
    } else {
        NetPrivacyError::HttpStatus { status }
    }
}

fn parse_u64_json_field(val: &serde_json::Value, field: &str) -> Result<u64, NetPrivacyError> {
    match val {
        serde_json::Value::String(s) => s.trim().parse::<u64>().map_err(|_| {
            NetPrivacyError::RequestFailed(format!(
                "Jupiter response field '{field}' is not a valid u64"
            ))
        }),
        serde_json::Value::Number(n) => n.as_u64().ok_or_else(|| {
            NetPrivacyError::RequestFailed(format!(
                "Jupiter response field '{field}' is not an unsigned integer"
            ))
        }),
        _ => Err(NetPrivacyError::RequestFailed(format!(
            "Jupiter response missing or invalid integer field '{field}'"
        ))),
    }
}

fn parse_optional_u64_json_field(val: Option<&serde_json::Value>) -> Option<u64> {
    match val? {
        serde_json::Value::String(s) => s.trim().parse::<u64>().ok(),
        serde_json::Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

fn parse_optional_f64_json_field(val: Option<&serde_json::Value>) -> Option<f64> {
    let parsed = match val? {
        serde_json::Value::Number(n) => n.as_f64()?,
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if parsed.is_finite() {
        Some(parsed)
    } else {
        None
    }
}

#[derive(Deserialize)]
struct RawRouteSwapInfo {
    #[serde(rename = "ammKey", default)]
    amm_key: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(rename = "inputMint", default)]
    input_mint: Option<String>,
    #[serde(rename = "outputMint", default)]
    output_mint: Option<String>,
    #[serde(rename = "inAmount", default)]
    in_amount: Option<String>,
    #[serde(rename = "outAmount", default)]
    out_amount: Option<String>,
}

#[derive(Deserialize)]
struct RawRouteLeg {
    #[serde(default)]
    percent: Option<u8>,
    #[serde(default)]
    bps: Option<u16>,
    #[serde(rename = "swapInfo", default)]
    swap_info: Option<RawRouteSwapInfo>,
}

#[derive(Deserialize)]
struct RawJupiterOrderResponse {
    #[serde(rename = "inputMint", default)]
    input_mint: String,
    #[serde(rename = "outputMint", default)]
    output_mint: String,
    #[serde(rename = "inAmount", default)]
    in_amount: serde_json::Value,
    #[serde(rename = "outAmount", default)]
    out_amount: serde_json::Value,
    #[serde(rename = "otherAmountThreshold", default)]
    other_amount_threshold: serde_json::Value,
    #[serde(rename = "swapMode", default)]
    swap_mode: Option<String>,
    #[serde(rename = "slippageBps", default)]
    slippage_bps: Option<u64>,
    /// Newer Jupiter V2 field: already in percentage points (e.g. `-0.1` = `-0.1%`).
    #[serde(rename = "priceImpact", default)]
    price_impact: Option<serde_json::Value>,
    /// Legacy Jupiter field: decimal ratio (e.g. `"-0.001"` = `-0.1%`, `"-0.15"` = `-15%`).
    #[serde(rename = "priceImpactPct", default)]
    price_impact_pct: Option<serde_json::Value>,
    #[serde(rename = "routePlan", default)]
    route_plan: Vec<RawRouteLeg>,
    #[serde(default)]
    transaction: Option<String>,
    #[serde(rename = "requestId", default)]
    request_id: Option<String>,
    #[serde(rename = "lastValidBlockHeight", default)]
    last_valid_block_height: Option<serde_json::Value>,
    #[serde(rename = "swapType", default)]
    swap_type: Option<String>,
    #[serde(default)]
    router: Option<String>,
    #[serde(default)]
    gasless: Option<bool>,
    #[serde(rename = "signatureFeeLamports", default)]
    signature_fee_lamports: Option<serde_json::Value>,
    #[serde(rename = "prioritizationFeeLamports", default)]
    prioritization_fee_lamports: Option<serde_json::Value>,
    #[serde(rename = "rentFeeLamports", default)]
    rent_fee_lamports: Option<serde_json::Value>,
    #[serde(rename = "feeBps", default)]
    fee_bps: Option<u64>,
    #[serde(rename = "inUsdValue", default)]
    in_usd_value: Option<serde_json::Value>,
    #[serde(rename = "outUsdValue", default)]
    out_usd_value: Option<serde_json::Value>,
    #[serde(rename = "errorCode", default)]
    error_code: Option<i64>,
    #[serde(rename = "errorMessage", default)]
    error_message: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn parse_and_validate_order_response(
    req: &JupiterOrderRequest,
    body: &[u8],
) -> Result<JupiterOrderResponse, NetPrivacyError> {
    let raw: RawJupiterOrderResponse = serde_json::from_slice(body).map_err(|e| {
        NetPrivacyError::RequestFailed(format!("invalid Jupiter /swap/v2/order JSON: {e}"))
    })?;

    if let Some(err_msg) = raw.error_message.or(raw.error) {
        let clean = sanitize_short_error_text(&err_msg);
        if !clean.is_empty() {
            let code_suffix = raw
                .error_code
                .map(|c| format!(" (code {c})"))
                .unwrap_or_default();
            return Err(NetPrivacyError::RequestFailed(format!(
                "Jupiter /swap/v2/order error{code_suffix}: {clean}"
            )));
        }
    }

    if raw.input_mint.trim() != req.input_mint.trim() {
        return Err(NetPrivacyError::PlanePolicyViolation(format!(
            "Jupiter order inputMint mismatch (expected {}, got {})",
            req.input_mint.trim(),
            raw.input_mint.trim()
        )));
    }
    if raw.output_mint.trim() != req.output_mint.trim() {
        return Err(NetPrivacyError::PlanePolicyViolation(format!(
            "Jupiter order outputMint mismatch (expected {}, got {})",
            req.output_mint.trim(),
            raw.output_mint.trim()
        )));
    }

    if let Some(ref mode) = raw.swap_mode {
        if !mode.trim().eq_ignore_ascii_case("ExactIn") {
            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                "Jupiter order returned unsupported swapMode '{}' (only ExactIn allowed)",
                sanitize_short_error_text(mode)
            )));
        }
    }

    let in_amount = parse_u64_json_field(&raw.in_amount, "inAmount")?;
    if in_amount != req.amount {
        return Err(NetPrivacyError::PlanePolicyViolation(format!(
            "Jupiter order inAmount mismatch (expected {}, got {in_amount})",
            req.amount
        )));
    }
    let out_amount = parse_u64_json_field(&raw.out_amount, "outAmount")?;
    if out_amount == 0 {
        return Err(NetPrivacyError::RequestFailed(
            "Jupiter order returned zero outAmount".to_string(),
        ));
    }
    let other_amount_threshold =
        parse_u64_json_field(&raw.other_amount_threshold, "otherAmountThreshold")?;
    if other_amount_threshold == 0 || other_amount_threshold > out_amount {
        return Err(NetPrivacyError::PlanePolicyViolation(format!(
            "Jupiter order returned invalid otherAmountThreshold ({other_amount_threshold}) for outAmount ({out_amount})"
        )));
    }

    let slippage_u64 = raw.slippage_bps.ok_or_else(|| {
        NetPrivacyError::RequestFailed("Jupiter order missing slippageBps".to_string())
    })?;
    let slippage_bps = u16::try_from(slippage_u64).map_err(|_| {
        NetPrivacyError::PlanePolicyViolation(format!(
            "Jupiter order slippageBps ({slippage_u64}) exceeds u16"
        ))
    })?;
    if slippage_bps > MAX_JUPITER_SLIPPAGE_BPS {
        return Err(NetPrivacyError::PlanePolicyViolation(format!(
            "Jupiter order slippageBps ({slippage_bps}) exceeds hard safety ceiling ({MAX_JUPITER_SLIPPAGE_BPS} bps)"
        )));
    }
    if let Some(requested_bps) = req.slippage_bps {
        if slippage_bps > requested_bps {
            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                "Jupiter order widened slippageBps ({slippage_bps}) beyond requested cap ({requested_bps})"
            )));
        }
    }

    let clean_tx = raw
        .transaction
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let clean_request_id = raw
        .request_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(ref tx_b64) = clean_tx {
        let decoded = BASE64.decode(tx_b64).map_err(|_| {
            NetPrivacyError::RequestFailed(
                "Jupiter order transaction is not valid base64".to_string(),
            )
        })?;
        if decoded.is_empty() || decoded.len() > MAX_JUPITER_WIRE_TX_BYTES {
            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                "Jupiter order transaction size ({} B) outside safe Solana v0 limit (1..={MAX_JUPITER_WIRE_TX_BYTES} B)",
                decoded.len()
            )));
        }
    }

    if req.taker.is_some() {
        if clean_tx.is_none() {
            return Err(NetPrivacyError::RequestFailed(
                "Jupiter order with taker did not include a signable transaction".to_string(),
            ));
        }
        if clean_request_id.is_none() {
            return Err(NetPrivacyError::RequestFailed(
                "Jupiter order with taker did not include a requestId".to_string(),
            ));
        }
    }

    let mut route_labels: Vec<String> = Vec::new();
    let mut route_plan = Vec::with_capacity(raw.route_plan.len());
    for leg in raw.route_plan {
        let swap_info = leg.swap_info.map(|si| {
            if let Some(ref lbl) = si.label {
                let clean = sanitize_short_error_text(lbl);
                if !clean.is_empty() && !route_labels.contains(&clean) {
                    route_labels.push(clean);
                }
            }
            JupiterRouteSwapInfo {
                amm_key: si.amm_key,
                label: si.label,
                input_mint: si.input_mint,
                output_mint: si.output_mint,
                in_amount: si.in_amount,
                out_amount: si.out_amount,
            }
        });
        route_plan.push(JupiterRouteLeg {
            percent: leg.percent,
            bps: leg.bps,
            swap_info,
        });
    }

    let router_fee_bps = raw
        .fee_bps
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(0);

    // Normalize price impact strictly into percentage points (e.g. `-0.15` => `-0.15%`, `-15.0` => `-15.0%`):
    // - `priceImpact` (newer Jupiter field) is already in percentage points.
    // - `priceImpactPct` (deprecated string field) is a decimal ratio (`"-0.15"` = `-15.0%`), so multiply by 100.
    let normalized_price_impact_pct = parse_optional_f64_json_field(raw.price_impact.as_ref())
        .or_else(|| {
            parse_optional_f64_json_field(raw.price_impact_pct.as_ref()).map(|ratio| ratio * 100.0)
        })
        .filter(|v| v.is_finite());

    Ok(JupiterOrderResponse {
        input_mint: raw.input_mint.trim().to_string(),
        output_mint: raw.output_mint.trim().to_string(),
        in_amount,
        out_amount,
        other_amount_threshold,
        swap_mode: raw.swap_mode,
        slippage_bps,
        price_impact_pct: normalized_price_impact_pct,
        route_plan,
        route_labels,
        transaction: clean_tx,
        request_id: clean_request_id,
        last_valid_block_height: parse_optional_u64_json_field(
            raw.last_valid_block_height.as_ref(),
        ),
        swap_type: raw.swap_type,
        router: raw.router,
        gasless: raw.gasless.unwrap_or(false),
        signature_fee_lamports: parse_optional_u64_json_field(raw.signature_fee_lamports.as_ref())
            .unwrap_or(0),
        prioritization_fee_lamports: parse_optional_u64_json_field(
            raw.prioritization_fee_lamports.as_ref(),
        )
        .unwrap_or(0),
        rent_fee_lamports: parse_optional_u64_json_field(raw.rent_fee_lamports.as_ref())
            .unwrap_or(0),
        router_fee_bps,
        in_usd_value: parse_optional_f64_json_field(raw.in_usd_value.as_ref()),
        out_usd_value: parse_optional_f64_json_field(raw.out_usd_value.as_ref()),
    })
}

#[derive(Deserialize)]
struct RawJupiterExecuteResponse {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(rename = "inputAmountResult", default)]
    input_amount_result: Option<serde_json::Value>,
    #[serde(rename = "outputAmountResult", default)]
    output_amount_result: Option<serde_json::Value>,
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    error: Option<String>,
    #[serde(rename = "errorMessage", default)]
    error_message: Option<String>,
}

fn parse_execute_response(
    http_status: u16,
    body: &[u8],
) -> Result<JupiterExecuteResponse, NetPrivacyError> {
    let parsed: Result<RawJupiterExecuteResponse, _> = serde_json::from_slice(body);
    match parsed {
        Ok(raw) => {
            let status_str = raw
                .status
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(if (200..300).contains(&http_status) {
                    "Unknown"
                } else {
                    "Failed"
                })
                .to_string();
            let err_clean = raw
                .error_message
                .or(raw.error)
                .map(|s| sanitize_short_error_text(&s))
                .filter(|s| !s.is_empty());
            let sig_clean = raw
                .signature
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let is_success =
                (200..300).contains(&http_status) && status_str.eq_ignore_ascii_case("Success");
            if !(200..300).contains(&http_status) && err_clean.is_none() && sig_clean.is_none() {
                return Err(NetPrivacyError::HttpStatus {
                    status: http_status,
                });
            }
            Ok(JupiterExecuteResponse {
                status: status_str,
                is_success,
                signature: sig_clean,
                input_amount_result: parse_optional_u64_json_field(
                    raw.input_amount_result.as_ref(),
                ),
                output_amount_result: parse_optional_u64_json_field(
                    raw.output_amount_result.as_ref(),
                ),
                code: raw.code,
                error: err_clean,
            })
        }
        Err(e) => {
            if !(200..300).contains(&http_status) {
                Err(NetPrivacyError::HttpStatus {
                    status: http_status,
                })
            } else {
                Err(NetPrivacyError::RequestFailed(format!(
                    "invalid Jupiter /swap/v2/execute JSON: {e}"
                )))
            }
        }
    }
}
