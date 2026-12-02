//! Deployable stateless RFC 9458 OHTTP / Tor v3 `.onion` Privacy Gateway (`zk-privacy-gateway`).
//!
//! Designed to run:
//! - Behind a Tor v3 Onion Service (`HiddenServicePort 80 127.0.0.1:8080`) as the Plan A **Plane 2**
//!   stateless `.onion` Gateway, and/or
//! - Behind an HTTPS reverse proxy as a **Plane 1** stateless OHTTP Gateway paired with an
//!   independent operator's `zk-ohttp-relay`.
//!
//! Security & OPSEC invariants:
//! - **Zero PII Logging:** Never logs peer IP, client socket address, inner URLs, bodies, Solana
//!   addresses, or transaction signatures.
//! - **Strict Upstream Allowlist + Anti-SSRF:** `AllowlistedHttpForwarder` ONLY forwards to
//!   explicitly configured upstream Solana RPC / Privacy Cash relayer hosts, blocks private/loopback/
//!   link-local/metadata IPs both syntactically AND at DNS-resolution time (`NoPrivateIpDnsResolver`),
//!   disables HTTP redirects/cookies/proxies, and forwards ONLY allowlisted non-identifying headers.
//! - **RFC 9292 Fixed-Size BHTTP Response Padding:** Pads every decapsulated response to `4 KiB` or
//!   `8 KiB` buckets before HPKE encapsulation.
//! - **Automatic Periodic X25519 Key Rotation:** Rotates gateway keys on a bounded schedule while
//!   retaining at most the last 2 keys for smooth zero-downtime rollover.

use async_trait::async_trait;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::Request;
use hyper_util::rt::{TokioIo, TokioTimer};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use url::Url;
use zk_net_privacy::ohttp_transport::{
    DecapsulatedInnerRequest, GatewayForwarder, GatewayInnerResponse, OhttpGatewayServer,
};
use zk_net_privacy::{
    canonical_url_host, handle_http_gateway_request, is_local_or_private_host,
    is_local_or_private_ip, parse_strict_json_value, validate_bhttp_padding_bucket,
    NetPrivacyError, DEFAULT_BHTTP_PADDING_BUCKET_BYTES, MAX_OHTTP_REQUEST_BYTES,
    MAX_OHTTP_RESPONSE_BYTES,
};

/// Default maximum concurrent HTTP/1.1 connections served by `zk-privacy-gateway`.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Default automatic X25519 gateway key rotation period (24 hours).
pub const DEFAULT_KEY_ROTATION_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Maximum number of active X25519 keys retained across periodic rotation (current + 1 grace key).
pub const DEFAULT_MAX_RETAINED_KEYS: usize = 2;

/// Forbidden Privacy Cash SDK leaky paths blocked even inside the gateway forwarder.
const FORBIDDEN_LEAKY_PATHS: &[&str] = &["/utxos/indices", "/merkle/proofv2", "/utxos/check"];

#[derive(Debug, Error)]
pub enum GatewayServiceError {
    #[error("invalid gateway configuration: {0}")]
    InvalidConfig(String),

    #[error("gateway network privacy error: {0}")]
    NetPrivacy(#[from] NetPrivacyError),

    #[error("gateway I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Custom DNS resolver rejecting ANY resolved loopback, RFC 1918 private, link-local (including
/// cloud metadata `169.254.169.254`), CGNAT, ULA, NAT64, or IPv4-embedded-private IP address.
///
/// Closes DNS-rebinding SSRF attacks directly at the `reqwest` connection layer.
struct NoPrivateIpDnsResolver;

impl Resolve for NoPrivateIpDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();

            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "upstream hostname resolved to zero addresses",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            // Fail closed if ANY returned record points to a local, private, or link-local IP.
            if addrs.iter().any(|sa| is_local_or_private_ip(sa.ip())) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "SSRF guard blocked private, loopback, or link-local DNS resolution",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Hardened upstream HTTP forwarder implementing `GatewayForwarder` with strict host allowlisting,
/// DNS-rebinding anti-SSRF protection, zero redirects/cookies, and zero identifying header leaks.
pub struct AllowlistedHttpForwarder {
    http: reqwest::Client,
    allowed_hosts: BTreeSet<String>,
    /// Allowed `(canonical_host, port)` pairs (bare hostnames default strictly to HTTPS port 443;
    /// explicit `host:port` entries opt into that specific port only).
    allowed_endpoints: BTreeSet<(String, u16)>,
    allow_loopback_for_tests: bool,
    max_response_bytes: usize,
}

impl AllowlistedHttpForwarder {
    /// Constructs a production forwarder enforcing HTTPS-only (default port 443 unless an
    /// explicit `host:port` is allowlisted), strict upstream host allowlist, `.onion` clearnet
    /// DNS-leak blocking, and DNS-rebinding private-IP rejection (zero loopback or private targets).
    pub fn new<I, S>(
        allowed_hosts: I,
        upstream_timeout: Duration,
    ) -> Result<Self, GatewayServiceError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::with_options(
            allowed_hosts,
            upstream_timeout,
            MAX_OHTTP_RESPONSE_BYTES,
            false,
        )
    }

    /// Constructs a forwarder with explicit test loopback toggle and response byte cap.
    /// Production callers MUST keep `allow_loopback_for_tests = false`.
    pub fn with_options<I, S>(
        allowed_hosts: I,
        upstream_timeout: Duration,
        max_response_bytes: usize,
        allow_loopback_for_tests: bool,
    ) -> Result<Self, GatewayServiceError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if max_response_bytes == 0 || max_response_bytes > MAX_OHTTP_RESPONSE_BYTES {
            return Err(GatewayServiceError::InvalidConfig(format!(
                "max_response_bytes must be within 1..={MAX_OHTTP_RESPONSE_BYTES}"
            )));
        }

        let mut normalized_hosts = BTreeSet::new();
        let mut normalized_endpoints = BTreeSet::new();
        for raw in allowed_hosts {
            let entry = raw.into().trim().to_ascii_lowercase();
            if entry.is_empty() {
                continue;
            }
            if entry.contains('/')
                || entry.contains('@')
                || entry.contains('\\')
                || entry.contains(char::is_whitespace)
            {
                return Err(GatewayServiceError::InvalidConfig(format!(
                    "invalid upstream allowlist host '{entry}'"
                )));
            }

            // Parse optional explicit `:port` (supporting bracketed IPv6 `[::1]:8443` or `host:8443`).
            let (raw_host, port) = if entry.starts_with('[') {
                if let Some((bracketed, rest)) = entry.split_once(']') {
                    let h = bracketed.trim_start_matches('[');
                    if rest.is_empty() {
                        (h, 443u16)
                    } else if let Some(p_str) = rest.strip_prefix(':') {
                        let p = p_str.parse::<u16>().map_err(|_| {
                            GatewayServiceError::InvalidConfig(format!(
                                "invalid port in upstream allowlist entry '{entry}'"
                            ))
                        })?;
                        if p == 0 {
                            return Err(GatewayServiceError::InvalidConfig(format!(
                                "port 0 forbidden in upstream allowlist entry '{entry}'"
                            )));
                        }
                        (h, p)
                    } else {
                        return Err(GatewayServiceError::InvalidConfig(format!(
                            "malformed IPv6 allowlist entry '{entry}'"
                        )));
                    }
                } else {
                    return Err(GatewayServiceError::InvalidConfig(format!(
                        "unclosed bracket in upstream allowlist entry '{entry}'"
                    )));
                }
            } else if entry.matches(':').count() == 1 {
                let (h, p_str) = entry.split_once(':').expect("checked count == 1");
                let p = p_str.parse::<u16>().map_err(|_| {
                    GatewayServiceError::InvalidConfig(format!(
                        "invalid port in upstream allowlist entry '{entry}'"
                    ))
                })?;
                if p == 0 {
                    return Err(GatewayServiceError::InvalidConfig(format!(
                        "port 0 forbidden in upstream allowlist entry '{entry}'"
                    )));
                }
                (h, p)
            } else {
                (entry.as_str(), 443u16)
            };

            let trimmed = raw_host.trim_end_matches('.');
            if trimmed.is_empty() {
                return Err(GatewayServiceError::InvalidConfig(format!(
                    "empty host in upstream allowlist entry '{entry}'"
                )));
            }
            // Reject `.onion` targets explicitly so an operator typo can NEVER leak `.onion`
            // queries to the gateway server's OS DNS resolver!
            if trimmed == "onion" || trimmed.ends_with(".onion") {
                return Err(GatewayServiceError::InvalidConfig(format!(
                    ".onion host '{trimmed}' cannot be added to clearnet gateway upstream allowlist (would leak to OS DNS)"
                )));
            }
            if !allow_loopback_for_tests && is_local_or_private_host(trimmed) {
                return Err(GatewayServiceError::InvalidConfig(format!(
                    "private/loopback host '{trimmed}' cannot be added to production gateway allowlist"
                )));
            }
            let canonical = if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                match ip {
                    std::net::IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .map(|v4| v4.to_string())
                        .unwrap_or_else(|| v6.to_string()),
                    std::net::IpAddr::V4(v4) => v4.to_string(),
                }
            } else {
                trimmed.to_string()
            };
            normalized_hosts.insert(canonical.clone());
            normalized_endpoints.insert((canonical, port));
        }

        if normalized_hosts.is_empty() {
            return Err(GatewayServiceError::InvalidConfig(
                "gateway upstream allowlist must contain at least one explicit host".to_string(),
            ));
        }

        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .https_only(!allow_loopback_for_tests)
            .timeout(upstream_timeout)
            .no_proxy();

        if !allow_loopback_for_tests {
            builder = builder.dns_resolver(Arc::new(NoPrivateIpDnsResolver));
        }

        let http = builder.build().map_err(|e| {
            GatewayServiceError::InvalidConfig(format!(
                "failed building rustls upstream forwarder: {}",
                e.without_url()
            ))
        })?;

        Ok(Self {
            http,
            allowed_hosts: normalized_hosts,
            allowed_endpoints: normalized_endpoints,
            allow_loopback_for_tests,
            max_response_bytes,
        })
    }

    pub fn allowed_hosts(&self) -> &BTreeSet<String> {
        &self.allowed_hosts
    }

    fn json_error_response(status: u16, code: &str) -> GatewayInnerResponse {
        GatewayInnerResponse {
            status,
            content_type: Some("application/json".to_string()),
            content_range: None,
            retry_after_secs: None,
            body: serde_json::json!({ "error": code }).to_string().into_bytes(),
        }
    }

/// Exact pinned `raw.githubusercontent.com` paths permitted by the default Gateway allowlist
/// (Red-Team MEDIUM-4: prevents `zk-privacy-gateway` from acting as an open anonymous GitHub proxy).
pub const OFFICIAL_CIRCUIT_RAW_GITHUB_PATHS: [&str; 2] = [
    "/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.wasm",
    "/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.zkey",
];

    pub fn validate_inner_request(
        &self,
        req: &DecapsulatedInnerRequest,
    ) -> Result<Url, GatewayInnerResponse> {
        let target_url = self.validate_and_build_target(req)?;
        if req.method != "GET" && req.method != "POST" {
            return Err(Self::json_error_response(405, "method_not_allowed"));
        }
        if target_url
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("raw.githubusercontent.com"))
        {
            if req.method != "GET" {
                return Err(Self::json_error_response(
                    405,
                    "raw_github_method_not_allowed",
                ));
            }
            if !req.body.is_empty() {
                return Err(Self::json_error_response(
                    400,
                    "raw_github_body_forbidden",
                ));
            }
            if target_url.query().is_some() {
                return Err(Self::json_error_response(
                    403,
                    "raw_github_query_forbidden",
                ));
            }
            if !Self::OFFICIAL_CIRCUIT_RAW_GITHUB_PATHS.contains(&target_url.path()) {
                return Err(Self::json_error_response(
                    403,
                    "raw_github_path_forbidden",
                ));
            }
        }
        if req.method == "POST" && !req.body.is_empty() {
            // Strict JSON parse rejecting UTF-8 BOMs and duplicate JSON keys (H3.3) BEFORE
            // inspecting `method`, preventing `{"method":"getMultipleAccounts","method":"getSlot"}`
            // or BOM-prefixed JSON smuggling.
            let parsed = parse_strict_json_value(&req.body)
                .map_err(|_| Self::json_error_response(400, "malformed_or_duplicate_json"))?;
            if Self::json_contains_banned_get_multiple_accounts(&parsed) {
                return Err(Self::json_error_response(
                    403,
                    "getMultipleAccounts_forbidden",
                ));
            }
        }
        Ok(target_url)
    }

    fn normalize_path_for_guard(path: &str) -> String {
        let mut decoded = Vec::with_capacity(path.len());
        let bytes = path.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    decoded.push(((hi << 4) | lo) as u8);
                    i += 3;
                    continue;
                }
            }
            decoded.push(bytes[i]);
            i += 1;
        }
        let s = String::from_utf8_lossy(&decoded).to_ascii_lowercase();
        let mut collapsed = String::with_capacity(s.len());
        let mut prev_slash = false;
        for ch in s.chars() {
            if ch == '/' {
                if !prev_slash {
                    collapsed.push('/');
                    prev_slash = true;
                }
            } else {
                prev_slash = false;
                collapsed.push(ch);
            }
        }
        collapsed
    }

    fn check_path_against_guards(raw_or_parsed_path: &str) -> Result<(), GatewayInnerResponse> {
        let lower_raw = raw_or_parsed_path.to_ascii_lowercase();
        if lower_raw.contains("%25")
            || lower_raw.contains(';')
            || lower_raw.contains('\\')
            || lower_raw.contains("%3b")
            || lower_raw.contains("%5c")
            || lower_raw.contains("%00")
        {
            return Err(Self::json_error_response(400, "obfuscated_path_forbidden"));
        }
        let normalized = Self::normalize_path_for_guard(raw_or_parsed_path);
        if normalized.contains('\\') || normalized.contains('\0') || normalized.contains(';') {
            return Err(Self::json_error_response(400, "path_traversal_forbidden"));
        }
        let path_only = normalized.split('?').next().unwrap_or(&normalized);
        if path_only.split('/').any(|seg| seg == "." || seg == "..") {
            return Err(Self::json_error_response(400, "path_traversal_forbidden"));
        }
        for leaky in FORBIDDEN_LEAKY_PATHS {
            if path_only.contains(leaky) {
                return Err(Self::json_error_response(403, "forbidden_leaky_endpoint"));
            }
        }
        Ok(())
    }

    fn validate_and_build_target(
        &self,
        req: &DecapsulatedInnerRequest,
    ) -> Result<Url, GatewayInnerResponse> {
        let scheme = req.scheme.trim().to_ascii_lowercase();
        if scheme != "https" && !(self.allow_loopback_for_tests && scheme == "http") {
            return Err(Self::json_error_response(403, "unsupported_upstream_scheme"));
        }

        let authority = req.authority.trim();
        if authority.is_empty()
            || authority.contains('@')
            || authority.contains('/')
            || authority.contains('\\')
            || authority.contains('?')
            || authority.contains('#')
            || authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(Self::json_error_response(400, "malformed_upstream_authority"));
        }

        let path = req.path.trim();
        if !path.starts_with('/')
            || path.contains('\\')
            || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(Self::json_error_response(400, "malformed_upstream_path"));
        }

        // Reject dot-segments, double-encoding, and leaky paths BEFORE Url::parse...
        Self::check_path_against_guards(path)?;

        let full = format!("{scheme}://{authority}{path}");
        let parsed = Url::parse(&full)
            .map_err(|_| Self::json_error_response(400, "invalid_upstream_url"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(Self::json_error_response(400, "url_userinfo_forbidden"));
        }

        // ...AND re-verify the WHATWG-normalized `parsed.path()` AFTER Url::parse so dot-segment
        // collapse (`/utxos/./indices`, `/utxos/%2e/indices`) can NEVER rewrite into a leaky endpoint!
        Self::check_path_against_guards(parsed.path())?;

        let canonical_host = canonical_url_host(&parsed);
        if canonical_host.is_empty() {
            return Err(Self::json_error_response(400, "missing_upstream_host"));
        }

        if canonical_host == "onion" || canonical_host.ends_with(".onion") {
            return Err(Self::json_error_response(403, "onion_upstream_forbidden"));
        }

        if !self.allow_loopback_for_tests && is_local_or_private_host(&canonical_host) {
            return Err(Self::json_error_response(403, "private_upstream_forbidden"));
        }

        if !self.allowed_hosts.contains(&canonical_host) {
            return Err(Self::json_error_response(403, "upstream_host_not_allowed"));
        }

        // In production (`!allow_loopback_for_tests`), strictly enforce allowlisted HTTPS port
        // (default 443 for bare hostnames, or explicit `host:port` allowlist match only).
        if !self.allow_loopback_for_tests {
            let effective_port = parsed.port_or_known_default().unwrap_or(443);
            if !self
                .allowed_endpoints
                .contains(&(canonical_host.clone(), effective_port))
            {
                return Err(Self::json_error_response(403, "upstream_port_not_allowed"));
            }
        }

        // In test loopback mode, only allow `http://` to actual loopback hosts (still HTTPS elsewhere).
        if scheme == "http" {
            let is_loopback = canonical_host == "127.0.0.1" || canonical_host == "::1";
            if !(self.allow_loopback_for_tests && is_loopback) {
                return Err(Self::json_error_response(403, "plaintext_http_forbidden"));
            }
        }

        Ok(parsed)
    }

    fn json_contains_banned_get_multiple_accounts(val: &Value) -> bool {
        match val {
            Value::Object(map) => map.get("method").and_then(Value::as_str).is_some_and(|m| {
                m.eq_ignore_ascii_case("getMultipleAccounts")
                    || m.eq_ignore_ascii_case("getMultipleAccountsInfo")
            }),
            Value::Array(items) => items.iter().any(|item| {
                item.get("method").and_then(Value::as_str).is_some_and(|m| {
                    m.eq_ignore_ascii_case("getMultipleAccounts")
                        || m.eq_ignore_ascii_case("getMultipleAccountsInfo")
                })
            }),
            _ => false,
        }
    }
}

#[async_trait]
impl GatewayForwarder for AllowlistedHttpForwarder {
    async fn handle(
        &self,
        req: DecapsulatedInnerRequest,
    ) -> Result<GatewayInnerResponse, NetPrivacyError> {
        let target_url = match self.validate_inner_request(&req) {
            Ok(u) => u,
            Err(rejected) => return Ok(rejected),
        };

        let method = match req.method.as_str() {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            _ => return Ok(Self::json_error_response(405, "method_not_allowed")),
        };

        let mut builder = self.http.request(method, target_url);

        // Forward ONLY strictly allowlisted non-identifying inner headers (`content-type`, `accept`, `range`).
        for allowed_hdr in ["content-type", "accept", "range"] {
            if let Some(val) = req.headers.get(allowed_hdr) {
                let trimmed = val.trim();
                if !trimmed.is_empty() && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    builder = builder.header(allowed_hdr, trimmed);
                }
            }
        }
        if !req.body.is_empty() {
            builder = builder.body(req.body);
        }

        let mut resp = match builder.send().await {
            Ok(r) => r,
            Err(_) => return Ok(Self::json_error_response(502, "upstream_request_failed")),
        };

        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let content_range = resp
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let retry_after_secs = zk_net_privacy::parse_retry_after_secs(
            resp.headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
        );

        if let Some(cl) = resp.content_length() {
            if cl as usize > self.max_response_bytes {
                return Ok(Self::json_error_response(
                    502,
                    "upstream_response_too_large",
                ));
            }
        }

        let mut body = Vec::new();
        while let Some(chunk) = match resp.chunk().await {
            Ok(c) => c,
            Err(_) => return Ok(Self::json_error_response(502, "upstream_read_failed")),
        } {
            let next_len = body.len().saturating_add(chunk.len());
            if next_len > self.max_response_bytes {
                return Ok(Self::json_error_response(
                    502,
                    "upstream_response_too_large",
                ));
            }
            body.extend_from_slice(&chunk);
        }

        Ok(GatewayInnerResponse {
            status,
            content_type,
            content_range,
            retry_after_secs,
            body,
        })
    }
}

/// Configuration for the deployable stateless `zk-privacy-gateway` HTTP/1.1 server.
#[derive(Debug, Clone)]
pub struct PrivacyGatewayConfig {
    pub bind_addr: SocketAddr,
    pub allowed_upstream_hosts: Vec<String>,
    pub padding_bucket_bytes: usize,
    pub max_request_bytes: usize,
    pub upstream_timeout: Duration,
    pub key_rotation_interval: Duration,
    pub max_retained_keys: usize,
    pub max_concurrent_connections: usize,
    /// Must stay `false` in production (only `true` in loopback integration tests).
    pub allow_loopback_for_tests: bool,
}

impl Default for PrivacyGatewayConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080".parse().expect("valid default socket addr"),
            allowed_upstream_hosts: vec![
                "api.mainnet-beta.solana.com".to_string(),
                "api.devnet.solana.com".to_string(),
                "api3.privacycash.org".to_string(),
                "raw.githubusercontent.com".to_string(),
            ],
            padding_bucket_bytes: DEFAULT_BHTTP_PADDING_BUCKET_BYTES,
            max_request_bytes: MAX_OHTTP_REQUEST_BYTES,
            upstream_timeout: Duration::from_secs(30),
            key_rotation_interval: DEFAULT_KEY_ROTATION_INTERVAL,
            max_retained_keys: DEFAULT_MAX_RETAINED_KEYS,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            allow_loopback_for_tests: false,
        }
    }
}

/// Running stateless `zk-privacy-gateway` handle with graceful shutdown and automatic key rotation.
pub struct RunningPrivacyGateway {
    local_addr: SocketAddr,
    gateway: Arc<OhttpGatewayServer>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    rotation_task: Option<JoinHandle<()>>,
}

impl RunningPrivacyGateway {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn gateway(&self) -> &Arc<OhttpGatewayServer> {
        &self.gateway
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
        if let Some(rot) = self.rotation_task {
            rot.abort();
        }
    }
}

/// Starts the stateless `zk-privacy-gateway` HTTP/1.1 server with strict upstream allowlisting,
/// fixed-size BHTTP response padding, bounded concurrency, and automatic X25519 key rotation.
pub async fn spawn_privacy_gateway(
    config: PrivacyGatewayConfig,
) -> Result<RunningPrivacyGateway, GatewayServiceError> {
    validate_bhttp_padding_bucket(config.padding_bucket_bytes)?;
    let forwarder = Arc::new(AllowlistedHttpForwarder::with_options(
        config.allowed_upstream_hosts,
        config.upstream_timeout,
        MAX_OHTTP_RESPONSE_BYTES,
        config.allow_loopback_for_tests,
    )?);

    spawn_privacy_gateway_with_forwarder(
        config.bind_addr,
        forwarder,
        config.padding_bucket_bytes,
        config.max_request_bytes,
        config.key_rotation_interval,
        config.max_retained_keys,
        config.max_concurrent_connections,
    )
    .await
}

/// Starts the stateless gateway with an explicit `GatewayForwarder` (useful for both production
/// `AllowlistedHttpForwarder` and deterministic integration tests).
pub async fn spawn_privacy_gateway_with_forwarder(
    bind_addr: SocketAddr,
    forwarder: Arc<dyn GatewayForwarder>,
    padding_bucket_bytes: usize,
    max_request_bytes: usize,
    key_rotation_interval: Duration,
    max_retained_keys: usize,
    max_concurrent_connections: usize,
) -> Result<RunningPrivacyGateway, GatewayServiceError> {
    let gw = Arc::new(
        OhttpGatewayServer::generate_new(1, forwarder)?
            .with_padding_bucket_bytes(padding_bucket_bytes)?
            .with_max_request_bytes(max_request_bytes)?,
    );

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let sem = Arc::new(Semaphore::new(max_concurrent_connections.max(1)));

    let rotation_task = if !key_rotation_interval.is_zero() {
        let gw_rot = Arc::clone(&gw);
        let mut rot_shutdown = shutdown_tx.subscribe();
        let next_key_id = Arc::new(AtomicU8::new(2));
        let keep = max_retained_keys.max(1);
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(key_rotation_interval);
            ticker.tick().await; // skip immediate initial tick
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let id = next_key_id.fetch_add(1, Ordering::SeqCst);
                        let _ = gw_rot.rotate_key_keeping_last(id, keep);
                    }
                    changed = rot_shutdown.changed() => {
                        if changed.is_err() || *rot_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    let gw_accept = Arc::clone(&gw);
    let accept_task = tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                res = listener.accept() => res,
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
            };

            let Ok((stream, _peer_addr_never_logged)) = accept_res else {
                continue;
            };
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let gw_conn = Arc::clone(&gw_accept);
            tokio::spawn(async move {
                let _permit = permit;
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let gw_req = Arc::clone(&gw_conn);
                    async move { handle_http_gateway_request(gw_req, req).await }
                });
                let _ = tokio::time::timeout(
                    Duration::from_secs(60),
                    http1::Builder::new()
                        .timer(TokioTimer::new())
                        .keep_alive(false)
                        .header_read_timeout(Duration::from_secs(15))
                        .serve_connection(io, svc),
                )
                .await;
            });
        }
    });

    Ok(RunningPrivacyGateway {
        local_addr,
        gateway: gw,
        shutdown_tx,
        accept_task,
        rotation_task,
    })
}

/// Parses a comma-separated list of upstream hostnames (used by `zk-privacy-gateway` CLI/env).
pub fn parse_allowed_hosts_csv(csv: &str) -> Vec<String> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}
