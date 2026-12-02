//! Plan A Split-Plane & Hybrid Network Privacy transport layer
//! (`docs/ARCHITECTURE.md` §4 & §7, `VERIFICATION_LOG.md` Step 3, Milestones 1.4 & 2.2).
//!
//! Defends against passive ISP/network observers achieving >95% RPC/IP timing deanonymization
//! (*"Time Tells All"*, Wang et al.) without breaking on Cloudflare-fronted Solana RPCs:
//! - **Default Plan A Split-Plane Mode (`TransportMode::PlanASplitPlane`):**
//!   - **Plane 1 (Global Public Reads ONLY — 0 user addresses, 0 tx sigs):** Independent RFC 9458
//!     **OHTTP** Relay -> Stateless Gateway with RFC 9292 fixed-size BHTTP padding (`4 KiB`/`8 KiB`)
//!     + CSPRNG jittered decoy polling.
//!   - **Plane 2 (EVERY Address-Touching Read & Write):** Pre-warmed embedded **`arti-client`
//!     (6-hop Tor `.onion`) -> Stateless `.onion` Gateway** (or user's self-hosted `.onion` RPC)
//!     with strict per-compartment **`IsolationToken`**, RFC 9292 fixed-size BHTTP padding, and
//!     optional cancellable CSPRNG write/broadcast jitter (`2–15s`).
//! - **Maximum Privacy Mode (`TransportMode::EmbeddedArtiTor`):** Routes ALL traffic over embedded
//!   `arti-client` (Rust Tor) with strict per-compartment **`IsolationToken`** and remote-only DNS.
//! - **Legacy Single-Plane Mode (`TransportMode::HybridOhttpDefault`):** Kept for backward
//!   compatibility when single-plane OHTTP is explicitly requested.
//! - **Strict Fail-Closed & Zero-Downgrade Guarantee:** NEVER falls back to direct clearnet IP
//!   requests and NEVER downgrades a Plane 2 request onto Plane 1 OHTTP when Tor / `.onion`
//!   Gateway is unavailable or unconfigured.

pub mod arti_transport;
pub mod decoy;
pub mod jupiter;
pub mod mullvad;
pub mod ohttp_transport;
pub mod split_plane;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

pub use arti_transport::{
    is_local_or_private_ip, ArtiClientDialer, ArtiTorConfig, ArtiTorTransport,
    CompartmentIsolationRegistry, TorApiMethod, TorAuthHeader, TorAuthenticatedHttp,
    TorReadinessStatus, TorStreamDialer, MAX_TOR_REQUEST_BYTES, MAX_TOR_RESPONSE_BYTES,
};
pub use mullvad::{
    build_mullvad_tor_runtime, compute_clean_round_funding_units, inspect_wintun_availability,
    parse_mullvad_ipv4, validate_monero_mainnet_address, validate_wintun_dll_path,
    CreatedMullvadAccount, MoneroAddressKind, MullvadAccountInfo, MullvadApiClient,
    MullvadConnectionState, MullvadDaitaMetrics, MullvadDaitaShaper, MullvadDeviceInfo,
    MullvadHttpTransport, MullvadNetStreamProvider, MullvadRelayDirectory, MullvadRelayEndpoint,
    MullvadRelayRecord, MullvadTcpStream, MullvadTorRuntime, MullvadTunnelConfig,
    MullvadTunnelSlot, MullvadTunnelStatus, MullvadUserspaceTunnel, MullvadVoucherRedeemResult,
    PrivateTopUpQuote, PrivateTopUpQuoteRequest, PrivateTopUpStatus, PrivateTopUpSwapClient,
    PrivateTopUpTrade, PrivateTopUpTradeRequest, SwapProviderKind, TopUpSourceAsset,
    WintunAvailabilityStatus, WintunSystemWideAdapter, DEFAULT_WIREGUARD_MTU,
    DEFAULT_WIREGUARD_PORT, EXOLIX_API_BASE_URL, MULLVAD_API_BASE_URL, MULLVAD_INTERNAL_DNS_IP,
    MULLVAD_OFFICIAL_ONION_URL, TROCADOR_API_BASE_URL,
};
pub use decoy::{
    DecoyPollerHandle, DecoyPollerStats, DecoyRequestTemplate, MAX_DECOY_PAYLOAD_BYTES,
    MIN_DECOY_INTERVAL_MS,
};
pub use jupiter::{
    JupiterExecuteResponse, JupiterOrderRequest, JupiterOrderResponse, JupiterRouteLeg,
    JupiterRouteSwapInfo, JupiterSwapClient, JUPITER_SWAP_V2_BASE_URL, JUPITER_WRAPPED_SOL_MINT,
    MAX_JUPITER_ORDER_READ_ATTEMPTS, MAX_JUPITER_SLIPPAGE_BPS, MAX_JUPITER_WIRE_TX_BYTES,
};
pub use ohttp_transport::{
    encode_sanitized_bhttp_request, encode_sanitized_bhttp_request_padded,
    encode_sanitized_bhttp_request_with_options, handle_http_gateway_request,
    pad_bhttp_to_fixed_bucket, parse_and_validate_key_configs, validate_bhttp_padding_bucket,
    verify_trailing_bhttp_padding_zero, DuplexGatewayRelaySender, GatewayForwarder,
    GatewayInnerResponse, HttpOhttpRelaySender, OhttpClientConfig, OhttpGatewayServer,
    OhttpKeyConfigStore, OhttpRelaySender, OhttpTransport, BHTTP_PADDING_BUCKET_4K,
    BHTTP_PADDING_BUCKET_8K, DEFAULT_BHTTP_PADDING_BUCKET_BYTES, MAX_KEY_CONFIG_BYTES,
    MAX_OHTTP_REQUEST_BYTES, MAX_OHTTP_RESPONSE_BYTES, MEDIA_TYPE_OHTTP_KEYS, MEDIA_TYPE_OHTTP_REQ,
    MEDIA_TYPE_OHTTP_RES, OHTTP_BHTTP_PADDING_OVERHEAD_BYTES, OHTTP_WIRE_OVERHEAD_BYTES,
    PROBLEM_TYPE_OHTTP_KEY,
};
pub use split_plane::{
    apply_broadcast_jitter, classify_and_guard_request, classify_and_guard_request_with_pool_sigs,
    default_public_global_accounts, is_broadcast_write_request, is_solana_json_rpc_request,
    parse_strict_json_value, sample_broadcast_jitter, BroadcastJitterConfig,
    SplitPlanePrivacyTransport, TrafficPlane, DEFAULT_BROADCAST_JITTER_MAX_MS,
    DEFAULT_BROADCAST_JITTER_MIN_MS, DEFAULT_PUBLIC_GLOBAL_ACCOUNTS, MAX_BROADCAST_JITTER_MS,
};

/// Active network anonymization mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// Plan A Split-Plane default: Plane 1 global public reads over fast independent OHTTP;
    /// Plane 2 EVERY address-touching read & write over pre-warmed Arti Tor -> `.onion` Gateway.
    PlanASplitPlane,
    /// Legacy single-plane everyday OHTTP mode (Relay -> Stateless Gateway) + decoy polling.
    HybridOhttpDefault,
    /// Full-Tor Maximum Privacy Mode: ALL traffic over embedded `arti` Tor with per-compartment isolation.
    EmbeddedArtiTor,
    /// Zero-VPS All-Tor Personal Mode: ALL traffic (Plane 1 + Plane 2) routes strictly through
    /// userspace `Mullvad (+DAITA) -> Embedded Arti Tor` with per-compartment `IsolationToken`
    /// (zero VPS, zero OHTTP Relay/Gateway required, fail-closed kill-switch).
    ZeroVpsMullvadTor,
    /// Zero-VPS Split-Plane Personal Mode: Plane 1 (strictly 0-address global public reads) routes
    /// through userspace `Mullvad (+DAITA + Multihop)` directly for fast sync immune to Tor-exit
    /// `429`/`403`; Plane 2 (EVERY address-touching read & write) routes strictly through
    /// `Mullvad (+DAITA) -> Embedded Arti Tor` (zero VPS, zero Plane 2 downgrade!).
    ZeroVpsSplitPlane,
}

/// Compartment scope ensuring RPC/relayer circuits are never shared across unrelated identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum CompartmentIsolationKey {
    /// Public sequential Merkle/nullifier background sync stream.
    PublicSyncStream,
    /// Specific isolated Ghost Compartment (maps 1:1 to a dedicated Tor `IsolationToken`).
    GhostCompartment { ghost_id: Uuid },
    /// Specific one-time Stealth Receive address check/auto-shield.
    StealthReceive { index: u64 },
    /// Specific Ledger Cold-Storage re-shield check.
    LedgerCold { account_id: Uuid },
    /// Fresh single-operation isolated circuit (e.g. external withdrawal, shielded transfer,
    /// or relayer quote) so unrelated external recipients NEVER share a Tor circuit.
    EphemeralOperation { op_id: Uuid },
}

/// Randomized decoy polling schedule mitigating TCP burst timing analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyPollingConfig {
    pub enabled: bool,
    pub min_interval_ms: u64,
    pub max_interval_ms: u64,
}

impl Default for DecoyPollingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_interval_ms: 4_000,
            max_interval_ms: 18_000,
        }
    }
}

const fn default_padding_bucket_bytes() -> usize {
    DEFAULT_BHTTP_PADDING_BUCKET_BYTES
}

/// Complete Plan A Split-Plane & hybrid transport settings surfaced to the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPrivacyConfig {
    pub mode: TransportMode,
    /// Plane 1 independent OHTTP Relay URL (`https://...` on clearnet Plane 1).
    pub ohttp_relay_url: Option<String>,
    /// Plane 1 stateless OHTTP Gateway URL (used to enforce Relay != Gateway non-collusion).
    pub ohttp_gateway_url: Option<String>,
    /// URL returning `application/ohttp-keys` (MUST be served via Relay/CDN or Tor — never direct
    /// clearnet requests to `ohttp_gateway_url`'s host when distinct Relay/Gateway URLs are set).
    #[serde(default)]
    pub ohttp_key_config_url: Option<String>,
    /// Optional explicit Solana JSON-RPC target URL routed strictly through the privacy transport.
    #[serde(default)]
    pub rpc_url: Option<String>,
    /// Plane 2 stateless `.onion` OHTTP Gateway endpoint (`http(s)://*.onion/ohttp-relay`),
    /// dialed strictly over embedded `ArtiTorTransport` with per-compartment `IsolationToken`.
    #[serde(default)]
    pub onion_gateway_url: Option<String>,
    /// Plane 2 `.onion` `application/ohttp-keys` endpoint (`http(s)://*.onion/ohttp-keys`),
    /// fetched strictly over embedded `ArtiTorTransport`.
    #[serde(default)]
    pub onion_gateway_key_config_url: Option<String>,
    /// Power-user escape hatch: self-hosted `.onion` Solana JSON-RPC endpoint (`http(s)://*.onion`).
    /// Routes Plane 2 JSON-RPC directly over `ArtiTorTransport` + `IsolationToken`, bypassing
    /// hosted gateways completely.
    #[serde(default)]
    pub custom_onion_rpc_url: Option<String>,
    /// RFC 9292 fixed-size BHTTP padding bucket (`4_096` or `8_192` bytes; default `4_096`).
    #[serde(default = "default_padding_bucket_bytes")]
    pub padding_bucket_bytes: usize,
    /// Optional CSPRNG randomized delay applied strictly to write/broadcast paths (never reads).
    #[serde(default)]
    pub broadcast_jitter: BroadcastJitterConfig,
    pub decoy_polling: DecoyPollingConfig,
}

impl Default for NetworkPrivacyConfig {
    fn default() -> Self {
        Self {
            mode: TransportMode::PlanASplitPlane,
            ohttp_relay_url: None,
            ohttp_gateway_url: None,
            ohttp_key_config_url: None,
            rpc_url: None,
            onion_gateway_url: None,
            onion_gateway_key_config_url: None,
            custom_onion_rpc_url: None,
            padding_bucket_bytes: DEFAULT_BHTTP_PADDING_BUCKET_BYTES,
            broadcast_jitter: BroadcastJitterConfig::default(),
            decoy_polling: DecoyPollingConfig::default(),
        }
    }
}

/// HTTP methods supported across OHTTP and embedded Arti Tor transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyHttpMethod {
    Get,
    Post,
}

impl PrivacyHttpMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Privacy-hardened HTTP request passed into `PrivacyTransport`.
///
/// `Debug` intentionally redacts `body` so transaction payloads, signatures, or shielded proofs
/// are never written into diagnostic logs.
#[derive(Clone)]
pub struct PrivacyHttpRequest {
    pub method: PrivacyHttpMethod,
    pub url: String,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// Optional caller-supplied extra headers (strictly filtered through the anti-leak denylist
    /// before transmission; identifying headers like `Cookie` or `User-Agent` are always stripped).
    pub extra_headers: BTreeMap<String, String>,
}

impl fmt::Debug for PrivacyHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivacyHttpRequest")
            .field("method", &self.method)
            .field("url_host", &redacted_url_host(&self.url))
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Maximum `Retry-After` delay accepted from an upstream server (30 seconds) so a hostile or
/// misconfigured RPC/relayer cannot stall wallet operations indefinitely.
pub const MAX_RETRY_AFTER_SECS: u64 = 30;

/// Parses an RFC 9110 `Retry-After` delay-seconds header into a bounded `u64` duration (in seconds).
pub fn parse_retry_after_secs(raw: Option<&str>) -> Option<u64> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let secs = trimmed.parse::<u64>().ok()?;
    Some(secs.min(MAX_RETRY_AFTER_SECS))
}

/// Privacy-hardened HTTP response returned by `PrivacyTransport`.
///
/// `Debug` intentionally redacts `body` bytes.
#[derive(Clone)]
pub struct PrivacyHttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    /// Optional `Content-Range` response header (used to verify HTTP `206 Partial Content` byte bounds).
    pub content_range: Option<String>,
    /// Optional bounded `Retry-After` delay in seconds (RFC 9110 §10.2.3, capped at `MAX_RETRY_AFTER_SECS`).
    pub retry_after_secs: Option<u64>,
    pub body: Vec<u8>,
}

impl fmt::Debug for PrivacyHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivacyHttpResponse")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("content_range", &self.content_range)
            .field("retry_after_secs", &self.retry_after_secs)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Errors emitted by privacy-preserving HTTP/RPC transports.
///
/// Security rule: No error variant may ever include raw request/response bodies or secret keys.
#[derive(Debug, Error)]
pub enum NetPrivacyError {
    #[error("invalid decoy polling interval: min ({min_ms}ms) > max ({max_ms}ms)")]
    InvalidDecoyInterval { min_ms: u64, max_ms: u64 },

    #[error("decoy polling min interval ({min_ms}ms) below safe floor ({floor_ms}ms)")]
    DecoyIntervalTooSmall { min_ms: u64, floor_ms: u64 },

    #[error("fail-closed: transport mode {mode:?} is not configured or unavailable ({reason}); clearnet fallback is forbidden")]
    FailClosedUnavailable { mode: TransportMode, reason: String },

    #[error("invalid network privacy configuration: {0}")]
    InvalidConfig(String),

    #[error("split-plane privacy policy violation blocked: {0}")]
    PlanePolicyViolation(String),

    #[error("invalid target or relay URL: {0}")]
    InvalidUrl(String),

    #[error("invalid or malformed OHTTP KeyConfig: {0}")]
    InvalidKeyConfig(String),

    #[error("OHTTP encapsulation/decapsulation failed: {0}")]
    OhttpCryptoFailed(String),

    #[error("OHTTP relay/gateway rejected request (HTTP {status}): {reason}")]
    OhttpRelayError { status: u16, reason: String },

    #[error("BHTTP encoding/decoding failed: {0}")]
    BhttpError(String),

    #[error("payload size ({actual} bytes) exceeds strict cap ({limit} bytes)")]
    PayloadTooLarge { actual: usize, limit: usize },

    #[error("Tor transport failed closed: {0}")]
    TorFailed(String),

    #[error("target HTTP status {status}")]
    HttpStatus { status: u16 },

    #[error("transport request failed: {0}")]
    RequestFailed(String),
}

pub fn canonical_url_host(url: &Url) -> String {
    let raw = url
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return v4.to_string();
                }
                return v6.to_string();
            }
            std::net::IpAddr::V4(v4) => return v4.to_string(),
        }
    }
    raw
}

/// Validates that `raw` is strictly a Tor hidden-service `.onion` URL (`http://*.onion` or
/// `https://*.onion`), unconditionally rejecting clearnet hosts, IP literals, trailing dots,
/// credentials, and unsupported schemes.
pub fn validate_strict_onion_url(raw: &str) -> Result<Url, NetPrivacyError> {
    let parsed = validate_privacy_url(raw, false, true)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| NetPrivacyError::InvalidUrl("URL missing host".to_string()))?;
    let lower = host.to_ascii_lowercase();
    if !lower.ends_with(".onion") || lower == ".onion" {
        return Err(NetPrivacyError::InvalidUrl(
            "Plane 2 .onion gateway / custom .onion RPC URL MUST use a strict *.onion hidden-service host (clearnet rejected)"
                .to_string(),
        ));
    }
    Ok(parsed)
}

impl NetworkPrivacyConfig {
    pub fn validate(&self) -> Result<(), NetPrivacyError> {
        validate_bhttp_padding_bucket(self.padding_bucket_bytes)?;
        self.broadcast_jitter.validate()?;

        if self.decoy_polling.min_interval_ms > self.decoy_polling.max_interval_ms {
            return Err(NetPrivacyError::InvalidDecoyInterval {
                min_ms: self.decoy_polling.min_interval_ms,
                max_ms: self.decoy_polling.max_interval_ms,
            });
        }
        if self.decoy_polling.enabled
            && self.decoy_polling.min_interval_ms < MIN_DECOY_INTERVAL_MS
        {
            return Err(NetPrivacyError::DecoyIntervalTooSmall {
                min_ms: self.decoy_polling.min_interval_ms,
                floor_ms: MIN_DECOY_INTERVAL_MS,
            });
        }

        // Plane 1 clearnet OHTTP & RPC URLs NEVER permit `.onion` in `PlanASplitPlane`,
        // `HybridOhttpDefault`, or `ZeroVpsSplitPlane` (preventing clearnet/Mullvad DNS leaks of `.onion` hostnames).
        let allow_onion_on_primary_fields = matches!(
            self.mode,
            TransportMode::EmbeddedArtiTor | TransportMode::ZeroVpsMullvadTor
        );
        let relay_parsed = match self.ohttp_relay_url {
            Some(ref relay) => Some(validate_privacy_url(
                relay,
                false,
                allow_onion_on_primary_fields,
            )?),
            None => None,
        };
        let gw_parsed = match self.ohttp_gateway_url {
            Some(ref gw) => Some(validate_privacy_url(
                gw,
                false,
                allow_onion_on_primary_fields,
            )?),
            None => None,
        };
        let key_cfg_parsed = match self.ohttp_key_config_url {
            Some(ref key_cfg) => Some(validate_privacy_url(
                key_cfg,
                false,
                allow_onion_on_primary_fields,
            )?),
            None => None,
        };
        if let Some(ref rpc) = self.rpc_url {
            validate_privacy_url(rpc, false, allow_onion_on_primary_fields)?;
        }

        // Plane 2 `.onion` Gateway & self-hosted `.onion` RPC URLs MUST ALWAYS be strict `*.onion`
        // (NEVER clearnet, NEVER loopback, NEVER trailing dot).
        if let Some(ref onion_gw) = self.onion_gateway_url {
            validate_strict_onion_url(onion_gw)?;
        }
        if let Some(ref onion_keys) = self.onion_gateway_key_config_url {
            validate_strict_onion_url(onion_keys)?;
        }
        if self.onion_gateway_url.is_some() != self.onion_gateway_key_config_url.is_some() {
            return Err(NetPrivacyError::InvalidConfig(
                "Plane 2 .onion gateway requires BOTH onion_gateway_url and onion_gateway_key_config_url"
                    .to_string(),
            ));
        }
        if let Some(ref custom_onion_rpc) = self.custom_onion_rpc_url {
            validate_strict_onion_url(custom_onion_rpc)?;
        }

        // Non-collusion guardrail: OHTTP Relay and OHTTP Gateway MUST NOT share the same host,
        // otherwise a single operator sees both client IP and inner RPC/relayer target.
        if let (Some(ref r), Some(ref g)) = (&relay_parsed, &gw_parsed) {
            let r_host = canonical_url_host(r);
            let g_host = canonical_url_host(g);
            if !r_host.is_empty() && r_host == g_host {
                return Err(NetPrivacyError::InvalidUrl(
                    "OHTTP relay and gateway MUST be hosted by independent operators (identical host rejected)"
                        .to_string(),
                ));
            }
        }

        // Non-gateway KeyConfig hygiene: on clearnet Plane 1 (`PlanASplitPlane` &
        // `HybridOhttpDefault`), `ohttp_key_config_url` MUST NOT dial the OHTTP Gateway host
        // directly (doing so exposes the client IP to the Gateway during bootstrap & key rotation).
        if matches!(
            self.mode,
            TransportMode::HybridOhttpDefault | TransportMode::PlanASplitPlane
        ) {
            if let (Some(ref g), Some(ref k)) = (&gw_parsed, &key_cfg_parsed) {
                let g_host = canonical_url_host(g);
                let k_host = canonical_url_host(k);
                if !g_host.is_empty() && k_host == g_host {
                    return Err(NetPrivacyError::InvalidUrl(
                        "clearnet OHTTP key_config_url MUST NOT dial the OHTTP gateway host directly; fetch key configs via the OHTTP relay/CDN or over Tor"
                            .to_string(),
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Identifying/tracking/hop-by-hop headers that MUST NEVER be emitted inside BHTTP or Tor HTTP requests.
const FORBIDDEN_HEADER_NAMES: &[&str] = &[
    "cookie",
    "set-cookie",
    "user-agent",
    "x-forwarded-for",
    "x-real-ip",
    "client-ip",
    "true-client-ip",
    "x-cluster-client-ip",
    "x-original-forwarded-for",
    "forwarded",
    "via",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "referer",
    "origin",
    "dnt",
    "etag",
    "if-none-match",
    "if-modified-since",
    "accept-language",
    "accept-encoding",
    "x-request-id",
    "x-correlation-id",
    "traceparent",
    "tracestate",
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "host",
    "content-length",
];

/// Returns `true` if `header_name` is stripped to prevent client fingerprinting or IP/cookie leaks.
pub fn is_forbidden_identifying_header(header_name: &str) -> bool {
    let lower = header_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if FORBIDDEN_HEADER_NAMES.contains(&lower.as_str()) {
        return true;
    }
    lower.starts_with("sec-ch-")
        || lower.starts_with("sec-fetch-")
        || lower.starts_with("x-client-")
        || lower.starts_with("x-forwarded-")
        || lower.starts_with("x-b3-")
        || lower.starts_with("x-amzn-")
        || lower.starts_with("cf-")
}

/// Strict allowlist of non-identifying inner HTTP headers permitted across BHTTP & Tor HTTP/1.1.
const ALLOWED_PRIVACY_INNER_HEADERS: &[&str] = &["accept", "content-type", "range"];

/// Filters caller-supplied headers using a strict non-identifying allowlist (`accept`,
/// `content-type`, `range`), rejecting all tracking/identifying/custom/control-char-injectable
/// headers and deduplicating case-distinct names deterministically.
pub fn sanitize_privacy_headers(
    headers: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let mut dedup: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers {
        let trimmed_name = name.trim();
        let trimmed_val = value.trim();
        if is_forbidden_identifying_header(trimmed_name) {
            continue;
        }
        let lower_name = trimmed_name.to_ascii_lowercase();
        if !ALLOWED_PRIVACY_INNER_HEADERS.contains(&lower_name.as_str()) {
            continue;
        }
        if trimmed_name
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b':' || !(0x21..=0x7e).contains(&b))
        {
            continue;
        }
        if trimmed_val.is_empty() || trimmed_val.bytes().any(|b| b < 0x20 || b == 0x7f) {
            continue;
        }
        dedup.insert(lower_name, trimmed_val.to_string());
    }
    dedup.into_iter().collect()
}

pub fn is_local_or_private_host(trimmed_lower_host: &str) -> bool {
    if trimmed_lower_host == "localhost"
        || trimmed_lower_host.ends_with(".localhost")
        || trimmed_lower_host.ends_with(".local")
        || trimmed_lower_host.ends_with(".internal")
        || trimmed_lower_host.ends_with(".home.arpa")
        || trimmed_lower_host.ends_with(".lan")
    {
        return true;
    }
    let unbracketed = trimmed_lower_host
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        return is_local_or_private_ip(ip);
    }
    false
}

/// Exact case-insensitive RFC 9110 media-type match (ignores optional `; param=...` suffix,
/// rejects prefix collisions such as `message/ohttp-response` vs `message/ohttp-res`).
pub(crate) fn media_type_matches(content_type: Option<&str>, expected: &str) -> bool {
    content_type
        .and_then(|ct| ct.split(';').next())
        .map(str::trim)
        .is_some_and(|mt| mt.eq_ignore_ascii_case(expected))
}

/// Validates a URL string, enforcing HTTPS for clearnet endpoints (rejecting `.onion` on both
/// `http://` and `https://` to prevent clearnet OS DNS leaks, and permitting loopback `http://`
/// ONLY when `allow_loopback_http == true`).
pub fn validate_https_or_local_url(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<Url, NetPrivacyError> {
    validate_privacy_url(raw, allow_loopback_http, false)
}

/// Validates a URL string with explicit control over `.onion` routing and loopback `http://`.
///
/// Security guarantee:
/// - `.onion` hostnames (including trailing-dot `*.onion.`) are rejected on **BOTH** `http://`
///   and `https://` whenever `allow_onion_http == false`, preventing clearnet HTTP clients from
///   ever leaking `.onion` queries to local OS DNS resolvers.
pub fn validate_privacy_url(
    raw: &str,
    allow_loopback_http: bool,
    allow_onion_http: bool,
) -> Result<Url, NetPrivacyError> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| NetPrivacyError::InvalidUrl(format!("malformed URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NetPrivacyError::InvalidUrl(
            "URL credentials (userinfo) are forbidden".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| NetPrivacyError::InvalidUrl("URL missing host".to_string()))?;
    let lower_host = host.to_ascii_lowercase();
    let trimmed_host = lower_host.trim_end_matches('.');
    let is_onion_domain = trimmed_host == "onion" || trimmed_host.ends_with(".onion");

    if is_onion_domain {
        if !allow_onion_http {
            return Err(NetPrivacyError::InvalidUrl(
                ".onion hostnames require EmbeddedArtiTor transport (clearnet DNS resolution is forbidden)"
                    .to_string(),
            ));
        }
        if lower_host.ends_with('.') {
            return Err(NetPrivacyError::InvalidUrl(
                "trailing dot on .onion hostname is forbidden".to_string(),
            ));
        }
        let prefix = trimmed_host.strip_suffix(".onion").unwrap_or_default();
        if prefix.is_empty() || prefix.ends_with('.') {
            return Err(NetPrivacyError::InvalidUrl(
                "invalid .onion hostname".to_string(),
            ));
        }
    }

    match parsed.scheme() {
        "https" => {
            if !allow_loopback_http && is_local_or_private_host(trimmed_host) {
                return Err(NetPrivacyError::InvalidUrl(
                    "loopback, private, or link-local HTTPS hosts are forbidden".to_string(),
                ));
            }
            Ok(parsed)
        }
        "http" => {
            let is_loopback =
                lower_host == "127.0.0.1" || lower_host == "[::1]" || lower_host == "::1";
            if (allow_loopback_http && is_loopback) || (allow_onion_http && is_onion_domain) {
                Ok(parsed)
            } else {
                Err(NetPrivacyError::InvalidUrl(
                    "plaintext http:// is rejected; HTTPS is required".to_string(),
                ))
            }
        }
        other => Err(NetPrivacyError::InvalidUrl(format!(
            "unsupported URL scheme: {other}"
        ))),
    }
}

pub(crate) fn redacted_url_host(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_else(|| "<invalid-url>".to_string())
}

/// Trait implemented by RFC 9458 OHTTP, embedded Arti Tor, and the fail-closed hybrid router.
#[async_trait]
pub trait PrivacyTransport: Send + Sync {
    fn mode(&self) -> TransportMode;

    /// Executes a sanitized HTTP request strictly over the active privacy transport.
    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError>;

    /// Rotates the underlying Tor circuit / `IsolationToken` for `isolation` when a **read-only
    /// idempotent** call fails on a blocked or stalled exit (e.g., HTTP `403`/`429`/`503` or Tor
    /// timeout). Callers MUST NEVER retry or rotate on non-idempotent broadcast writes.
    fn rotate_circuit(&self, _isolation: CompartmentIsolationKey) {}

    /// Sends a JSON `POST` request and returns the raw response body bytes (requiring 2xx status).
    async fn post_json(
        &self,
        isolation: CompartmentIsolationKey,
        url: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, NetPrivacyError> {
        let resp = self
            .send_request(
                isolation,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Post,
                    url: url.to_string(),
                    content_type: Some("application/json".to_string()),
                    body: body.to_vec(),
                    extra_headers: BTreeMap::new(),
                },
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }
        Ok(resp.body)
    }

    /// Sends a `GET` request expecting JSON/bytes and returns raw response body (requiring 2xx status).
    async fn get_bytes(
        &self,
        isolation: CompartmentIsolationKey,
        url: &str,
    ) -> Result<Vec<u8>, NetPrivacyError> {
        let resp = self
            .send_request(
                isolation,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Get,
                    url: url.to_string(),
                    content_type: None,
                    body: Vec::new(),
                    extra_headers: BTreeMap::new(),
                },
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }
        Ok(resp.body)
    }
}

/// Fail-closed hybrid router dispatching strictly to the active privacy transport
/// (`PlanASplitPlane`, `HybridOhttpDefault`, or `EmbeddedArtiTor`).
///
/// Security guarantee:
/// - If the active mode's transport is missing or returns an error, `HybridPrivacyTransport`
///   ALWAYS fails closed with an error — it contains ZERO direct clearnet fallback code.
pub struct HybridPrivacyTransport {
    mode: TransportMode,
    split_plane: Option<Arc<SplitPlanePrivacyTransport>>,
    ohttp: Option<Arc<dyn PrivacyTransport>>,
    arti_tor: Option<Arc<dyn PrivacyTransport>>,
}

impl HybridPrivacyTransport {
    pub fn new(
        mode: TransportMode,
        ohttp: Option<Arc<dyn PrivacyTransport>>,
        arti_tor: Option<Arc<dyn PrivacyTransport>>,
    ) -> Self {
        Self {
            mode,
            split_plane: None,
            ohttp,
            arti_tor,
        }
    }

    pub fn new_split_plane(split_plane: Arc<SplitPlanePrivacyTransport>) -> Self {
        Self {
            mode: split_plane.mode(),
            split_plane: Some(split_plane),
            ohttp: None,
            arti_tor: None,
        }
    }

    pub fn new_zero_vps_mullvad_tor(mullvad_tor: Arc<dyn PrivacyTransport>) -> Self {
        Self {
            mode: TransportMode::ZeroVpsMullvadTor,
            split_plane: None,
            ohttp: None,
            arti_tor: Some(mullvad_tor),
        }
    }

    pub fn fail_closed_unconfigured(mode: TransportMode) -> Self {
        Self {
            mode,
            split_plane: None,
            ohttp: None,
            arti_tor: None,
        }
    }
}

#[async_trait]
impl PrivacyTransport for HybridPrivacyTransport {
    fn mode(&self) -> TransportMode {
        self.mode
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        match self.mode {
            TransportMode::PlanASplitPlane | TransportMode::ZeroVpsSplitPlane => {
                match &self.split_plane {
                    Some(sp) => sp.send_request(isolation, request).await,
                    None => Err(NetPrivacyError::FailClosedUnavailable {
                        mode: self.mode,
                        reason: "Split-Plane privacy transport is not configured".to_string(),
                    }),
                }
            }
            TransportMode::HybridOhttpDefault => match &self.ohttp {
                Some(t) => t.send_request(isolation, request).await,
                None => Err(NetPrivacyError::FailClosedUnavailable {
                    mode: TransportMode::HybridOhttpDefault,
                    reason: "OHTTP relay & KeyConfig are not configured".to_string(),
                }),
            },
            TransportMode::EmbeddedArtiTor | TransportMode::ZeroVpsMullvadTor => {
                match &self.arti_tor {
                    Some(t) => t.send_request(isolation, request).await,
                    None => Err(NetPrivacyError::FailClosedUnavailable {
                        mode: self.mode,
                        reason: "Embedded Arti Tor client is not initialized".to_string(),
                    }),
                }
            }
        }
    }

    fn rotate_circuit(&self, isolation: CompartmentIsolationKey) {
        match self.mode {
            TransportMode::PlanASplitPlane | TransportMode::ZeroVpsSplitPlane => {
                if let Some(sp) = &self.split_plane {
                    sp.rotate_circuit(isolation);
                }
            }
            TransportMode::HybridOhttpDefault => {
                if let Some(t) = &self.ohttp {
                    t.rotate_circuit(isolation);
                }
            }
            TransportMode::EmbeddedArtiTor | TransportMode::ZeroVpsMullvadTor => {
                if let Some(t) = &self.arti_tor {
                    t.rotate_circuit(isolation);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_network_privacy_uses_plan_a_split_plane_with_4k_padding_and_valid_decoys() {
        let cfg = NetworkPrivacyConfig::default();
        assert_eq!(cfg.mode, TransportMode::PlanASplitPlane);
        assert_eq!(cfg.padding_bucket_bytes, BHTTP_PADDING_BUCKET_4K);
        assert!(!cfg.broadcast_jitter.enabled);
        assert!(cfg.decoy_polling.enabled);
        assert!(cfg.validate().is_ok());

        // Backward-compatible deserialization of pre-Milestone-2.2 JSON without new fields.
        let legacy_json = r#"{
            "mode": "hybrid_ohttp_default",
            "ohttp_relay_url": null,
            "ohttp_gateway_url": null,
            "decoy_polling": { "enabled": true, "min_interval_ms": 4000, "max_interval_ms": 18000 }
        }"#;
        let parsed: NetworkPrivacyConfig =
            serde_json::from_str(legacy_json).expect("legacy JSON must deserialize cleanly");
        assert_eq!(parsed.mode, TransportMode::HybridOhttpDefault);
        assert_eq!(parsed.padding_bucket_bytes, BHTTP_PADDING_BUCKET_4K);
        assert!(parsed.onion_gateway_url.is_none());
        assert!(parsed.custom_onion_rpc_url.is_none());
        assert!(!parsed.broadcast_jitter.enabled);
        assert!(parsed.validate().is_ok());

        let invalid = NetworkPrivacyConfig {
            decoy_polling: DecoyPollingConfig {
                enabled: true,
                min_interval_ms: 20_000,
                max_interval_ms: 5_000,
            },
            ..Default::default()
        };
        assert!(matches!(
            invalid.validate(),
            Err(NetPrivacyError::InvalidDecoyInterval { .. })
        ));
    }

    #[test]
    fn header_sanitizer_strips_identifying_and_injection_headers() {
        let mut raw = BTreeMap::new();
        raw.insert("Cookie".to_string(), "session=secret".to_string());
        raw.insert("User-Agent".to_string(), "Mozilla/5.0".to_string());
        raw.insert("X-Forwarded-For".to_string(), "1.2.3.4".to_string());
        raw.insert("Authorization".to_string(), "Bearer tok".to_string());
        raw.insert("Sec-CH-UA".to_string(), "\"Chrome\"".to_string());
        raw.insert("CF-Connecting-IP".to_string(), "5.6.7.8".to_string());
        raw.insert("X-Injected".to_string(), "ok\r\nCookie: evil=1".to_string());
        raw.insert("X-Custom-Fingerprint".to_string(), "should-be-stripped".to_string());
        raw.insert("Range".to_string(), "bytes=0-1023".to_string());
        raw.insert("Accept".to_string(), "application/octet-stream".to_string());

        let clean = sanitize_privacy_headers(&raw);
        assert_eq!(
            clean,
            vec![
                ("accept".to_string(), "application/octet-stream".to_string()),
                ("range".to_string(), "bytes=0-1023".to_string()),
            ]
        );

        // Control characters & expanded tracking headers must also be stripped (L2).
        let mut extra = BTreeMap::new();
        extra.insert("X-Api-Key".to_string(), "secret-key".to_string());
        extra.insert("True-Client-IP".to_string(), "1.2.3.4".to_string());
        extra.insert("X-B3-TraceId".to_string(), "abc123".to_string());
        extra.insert("X-Ctrl".to_string(), "bad\x1b[31mval".to_string());
        assert!(sanitize_privacy_headers(&extra).is_empty());
    }

    #[test]
    fn url_and_config_validation_blocks_clearnet_onion_dns_leak_and_same_host_relay_gateway() {
        // M2: https://*.onion and https://*.onion. MUST be rejected when allow_onion_http == false!
        assert!(validate_privacy_url("https://gateway.onion/ohttp-relay", false, false).is_err());
        assert!(validate_privacy_url("https://gateway.onion./ohttp-relay", false, false).is_err());
        assert!(validate_privacy_url("http://gateway.onion/ohttp-relay", false, false).is_err());
        // Permitted only when allow_onion_http == true (Arti Tor), and never with trailing dot.
        assert!(validate_privacy_url("https://gateway.onion/ohttp-relay", false, true).is_ok());
        assert!(validate_privacy_url("http://gateway.onion/ohttp-relay", false, true).is_ok());
        assert!(validate_privacy_url("https://gateway.onion./ohttp-relay", false, true).is_err());

        // M2: Identical relay & gateway hosts MUST fail validation.
        let same_host = NetworkPrivacyConfig {
            mode: TransportMode::HybridOhttpDefault,
            ohttp_relay_url: Some("https://single-operator.example/relay".to_string()),
            ohttp_gateway_url: Some("https://SINGLE-OPERATOR.EXAMPLE./gateway".to_string()),
            ..Default::default()
        };
        assert!(same_host.validate().is_err());

        // Part A2: Clearnet OHTTP key_config_url dialing the Gateway host directly MUST fail!
        let direct_gw_keys = NetworkPrivacyConfig {
            mode: TransportMode::HybridOhttpDefault,
            ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
            ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-gateway".to_string()),
            ohttp_key_config_url: Some(
                "https://GATEWAY.OPERATOR-B.EXAMPLE.:8443/ohttp-keys".to_string(),
            ),
            ..Default::default()
        };
        assert!(direct_gw_keys.validate().is_err());

        // Clearnet OHTTP key_config_url served via the independent Relay or CDN MUST succeed.
        let independent = NetworkPrivacyConfig {
            mode: TransportMode::HybridOhttpDefault,
            ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
            ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-gateway".to_string()),
            ohttp_key_config_url: Some("https://relay.operator-a.example/ohttp-keys".to_string()),
            rpc_url: Some("https://api.devnet.solana.com".to_string()),
            ..Default::default()
        };
        assert!(independent.validate().is_ok());

        // M2: IPv4-mapped IPv6 literals MUST canonicalize to the same IPv4 host!
        let ipv4_mapped_same_host = NetworkPrivacyConfig {
            mode: TransportMode::HybridOhttpDefault,
            ohttp_relay_url: Some("https://203.0.113.10/ohttp-relay".to_string()),
            ohttp_gateway_url: Some("https://[::ffff:203.0.113.10]/ohttp-gateway".to_string()),
            ..Default::default()
        };
        assert!(ipv4_mapped_same_host.validate().is_err());

        let ipv4_mapped_gw_keys = NetworkPrivacyConfig {
            mode: TransportMode::HybridOhttpDefault,
            ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
            ohttp_gateway_url: Some("https://203.0.113.20/ohttp-gateway".to_string()),
            ohttp_key_config_url: Some("https://[::ffff:203.0.113.20]/ohttp-keys".to_string()),
            ..Default::default()
        };
        assert!(ipv4_mapped_gw_keys.validate().is_err());

        // Over EmbeddedArtiTor, fetching key configs from the Gateway host over Tor preserves IP
        // separation and MUST be permitted.
        let tor_gw_keys = NetworkPrivacyConfig {
            mode: TransportMode::EmbeddedArtiTor,
            ohttp_relay_url: Some("http://relay7777777777777777.onion/ohttp-relay".to_string()),
            ohttp_gateway_url: Some("http://gateway88888888888888.onion/ohttp-gateway".to_string()),
            ohttp_key_config_url: Some("http://gateway88888888888888.onion/ohttp-keys".to_string()),
            rpc_url: Some("https://api.devnet.solana.com".to_string()),
            ..Default::default()
        };
        assert!(tor_gw_keys.validate().is_ok());

        // Milestone 2.2 Plan A Split-Plane strict validation:
        // 1. Valid complete Plan A config passes cleanly.
        let valid_plan_a = NetworkPrivacyConfig {
            mode: TransportMode::PlanASplitPlane,
            ohttp_relay_url: Some("https://relay.operator-a.example/ohttp-relay".to_string()),
            ohttp_gateway_url: Some("https://gateway.operator-b.example/ohttp-relay".to_string()),
            ohttp_key_config_url: Some("https://relay.operator-a.example/ohttp-keys".to_string()),
            rpc_url: Some("https://api.devnet.solana.com".to_string()),
            onion_gateway_url: Some("http://gateway88888888888888.onion/ohttp-relay".to_string()),
            onion_gateway_key_config_url: Some(
                "http://gateway88888888888888.onion/ohttp-keys".to_string(),
            ),
            custom_onion_rpc_url: Some("http://myvalidator7777777777.onion:8899/".to_string()),
            padding_bucket_bytes: BHTTP_PADDING_BUCKET_8K,
            broadcast_jitter: BroadcastJitterConfig {
                enabled: true,
                min_delay_ms: 2_000,
                max_delay_ms: 15_000,
            },
            decoy_polling: DecoyPollingConfig::default(),
        };
        assert!(valid_plan_a.validate().is_ok());

        // 2. Non-.onion `onion_gateway_url` or `custom_onion_rpc_url` MUST be rejected!
        let mut bad_onion_gw = valid_plan_a.clone();
        bad_onion_gw.onion_gateway_url =
            Some("https://clearnet-gateway.example/ohttp-relay".to_string());
        assert!(bad_onion_gw.validate().is_err());

        let mut bad_custom_rpc = valid_plan_a.clone();
        bad_custom_rpc.custom_onion_rpc_url = Some("https://api.mainnet-beta.solana.com".to_string());
        assert!(bad_custom_rpc.validate().is_err());

        // 3. Partial Plane 2 `.onion` gateway config MUST be rejected.
        let mut partial_onion = valid_plan_a.clone();
        partial_onion.onion_gateway_key_config_url = None;
        assert!(partial_onion.validate().is_err());

        // 4. `.onion` on Plane 1 clearnet `ohttp_relay_url` MUST be rejected in Plan A.
        let mut onion_on_plane1 = valid_plan_a.clone();
        onion_on_plane1.ohttp_relay_url =
            Some("http://relay7777777777777777.onion/ohttp-relay".to_string());
        assert!(onion_on_plane1.validate().is_err());

        // 5. Clearnet `ohttp_key_config_url` dialing Gateway host MUST be rejected in Plan A.
        let mut plan_a_gw_keys = valid_plan_a.clone();
        plan_a_gw_keys.ohttp_key_config_url =
            Some("https://gateway.operator-b.example/ohttp-keys".to_string());
        assert!(plan_a_gw_keys.validate().is_err());

        // 6. Invalid padding bucket & invalid jitter bounds MUST be rejected.
        let mut bad_pad = valid_plan_a.clone();
        bad_pad.padding_bucket_bytes = 2_048;
        assert!(bad_pad.validate().is_err());

        let mut bad_jitter = valid_plan_a.clone();
        bad_jitter.broadcast_jitter = BroadcastJitterConfig {
            enabled: true,
            min_delay_ms: 10_000,
            max_delay_ms: 2_000,
        };
        assert!(bad_jitter.validate().is_err());

        let mut huge_jitter = valid_plan_a.clone();
        huge_jitter.broadcast_jitter = BroadcastJitterConfig {
            enabled: true,
            min_delay_ms: 2_000,
            max_delay_ms: MAX_BROADCAST_JITTER_MS + 1,
        };
        assert!(huge_jitter.validate().is_err());
    }

    #[test]
    fn media_type_matching_requires_exact_type_ignoring_parameters() {
        assert!(media_type_matches(Some("message/ohttp-res"), MEDIA_TYPE_OHTTP_RES));
        assert!(media_type_matches(
            Some("Message/OHTTP-Res ; charset=binary"),
            MEDIA_TYPE_OHTTP_RES
        ));
        assert!(!media_type_matches(
            Some("message/ohttp-response"),
            MEDIA_TYPE_OHTTP_RES
        ));
        assert!(!media_type_matches(None, MEDIA_TYPE_OHTTP_RES));
    }

    #[tokio::test]
    async fn hybrid_transport_fails_closed_when_unconfigured() {
        for mode in [
            TransportMode::PlanASplitPlane,
            TransportMode::HybridOhttpDefault,
            TransportMode::EmbeddedArtiTor,
        ] {
            let unconf = HybridPrivacyTransport::fail_closed_unconfigured(mode);
            let err = unconf
                .post_json(
                    CompartmentIsolationKey::PublicSyncStream,
                    "https://api.devnet.solana.com",
                    b"{}",
                )
                .await
                .expect_err("must fail closed");
            assert!(matches!(err, NetPrivacyError::FailClosedUnavailable { .. }));
        }
    }
}
