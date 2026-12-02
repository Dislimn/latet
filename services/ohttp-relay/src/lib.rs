//! Minimal independent stateless RFC 9458 OHTTP Relay (`zk-ohttp-relay`).
//!
//! Designed to be operated by an **independent operator** separate from the stateless OHTTP
//! Gateway (Plane 1 non-collusion model):
//! - Accepts `POST /ohttp-relay` (`Content-Type: message/ohttp-req`) from wallets and forwards
//!   ONLY the opaque HPKE ciphertext body to the configured upstream Gateway URL.
//! - **Strips 100% of client-identifying and proxy headers** (`X-Forwarded-For`, `Forwarded`,
//!   `User-Agent`, `Cookie`, `Via`, `CF-Connecting-IP`, `True-Client-IP`, `Authorization`,
//!   `Referer`, `Origin`, etc.) — constructs a brand-new minimal upstream request containing
//!   ONLY `Content-Type: message/ohttp-req` and `Accept: message/ohttp-res`.
//! - Caches and serves `GET /ohttp-keys` (`application/ohttp-keys`, validated via
//!   `parse_and_validate_key_configs` before caching) so clients NEVER dial the Gateway directly
//!   on clearnet for key discovery or key rotation.
//! - Enforces strict streaming size caps (`MAX_OHTTP_REQUEST_BYTES` / `MAX_OHTTP_RESPONSE_BYTES`).
//! - **Zero PII Logging:** Never logs client IPs, peer socket addresses, headers, or metadata.

use async_trait::async_trait;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex, RwLock, Semaphore};
use tokio::task::JoinHandle;
use zk_net_privacy::{
    parse_and_validate_key_configs, validate_privacy_url, NetPrivacyError, MAX_KEY_CONFIG_BYTES,
    MAX_OHTTP_REQUEST_BYTES, MAX_OHTTP_RESPONSE_BYTES, MEDIA_TYPE_OHTTP_KEYS, MEDIA_TYPE_OHTTP_REQ,
    MEDIA_TYPE_OHTTP_RES, OHTTP_WIRE_OVERHEAD_BYTES,
};

/// Default TTL for cached validated `application/ohttp-keys` fetched from the upstream Gateway.
pub const DEFAULT_KEY_CACHE_TTL: Duration = Duration::from_secs(300);

/// Default minimum cooldown before an upstream `ohttp-key` problem response can invalidate a
/// freshly cached `/ohttp-keys` blob (defends against unauthenticated `[0xFF]` cache-busting DoS).
pub const DEFAULT_KEY_INVALIDATION_COOLDOWN: Duration = Duration::from_secs(5);

/// Default maximum concurrent HTTP/1.1 connections served by `zk-ohttp-relay`.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 256;

#[derive(Debug, Error)]
pub enum RelayServiceError {
    #[error("invalid OHTTP relay configuration: {0}")]
    InvalidConfig(String),

    #[error("OHTTP relay network privacy error: {0}")]
    NetPrivacy(#[from] NetPrivacyError),

    #[error("OHTTP relay I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration for the deployable independent `zk-ohttp-relay` binary.
#[derive(Debug, Clone)]
pub struct OhttpRelayConfig {
    pub bind_addr: SocketAddr,
    /// Upstream OHTTP Gateway `/ohttp-relay` endpoint URL (HTTPS in production).
    pub upstream_gateway_url: String,
    /// Upstream OHTTP Gateway `/ohttp-keys` endpoint URL (HTTPS in production).
    pub upstream_key_config_url: String,
    /// Cache TTL for validated `application/ohttp-keys` bytes.
    pub key_cache_ttl: Duration,
    /// Minimum cooldown after a fresh key fetch before an `ohttp-key` error may bust the cache.
    pub key_invalidation_cooldown: Duration,
    /// Per-request timeout when forwarding to the upstream Gateway.
    pub upstream_timeout: Duration,
    /// Maximum inner request size forwarded (plus `OHTTP_WIRE_OVERHEAD_BYTES`).
    pub max_request_bytes: usize,
    /// Maximum outer response size accepted from Gateway (plus `OHTTP_WIRE_OVERHEAD_BYTES`).
    pub max_response_bytes: usize,
    pub max_concurrent_connections: usize,
    /// Must stay `false` in production (only `true` in loopback integration tests).
    pub allow_loopback_http: bool,
}

impl OhttpRelayConfig {
    pub fn validate(&self) -> Result<(), RelayServiceError> {
        validate_privacy_url(&self.upstream_gateway_url, self.allow_loopback_http, false)?;
        validate_privacy_url(
            &self.upstream_key_config_url,
            self.allow_loopback_http,
            false,
        )?;
        if self.max_request_bytes == 0 || self.max_request_bytes > MAX_OHTTP_REQUEST_BYTES {
            return Err(RelayServiceError::InvalidConfig(format!(
                "max_request_bytes must be within 1..={MAX_OHTTP_REQUEST_BYTES}"
            )));
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > MAX_OHTTP_RESPONSE_BYTES {
            return Err(RelayServiceError::InvalidConfig(format!(
                "max_response_bytes must be within 1..={MAX_OHTTP_RESPONSE_BYTES}"
            )));
        }
        Ok(())
    }
}

struct CachedKeys {
    bytes: Vec<u8>,
    fetched_at: Instant,
}

/// Minimal upstream gateway HTTP transport used by `OhttpRelayState`.
///
/// Notice the trait surface intentionally accepts NO client headers or client IP — making it
/// structurally impossible for client-identifying headers to cross the Relay -> Gateway boundary!
#[async_trait]
pub trait RelayUpstreamTransport: Send + Sync {
    async fn fetch_upstream_keys(
        &self,
        key_config_url: &str,
        max_bytes: usize,
    ) -> Result<(u16, Option<String>, Vec<u8>), u16>;

    async fn post_upstream_ohttp(
        &self,
        gateway_url: &str,
        encapsulated_body: Bytes,
        max_response_bytes: usize,
    ) -> Result<(u16, Option<String>, Vec<u8>), u16>;
}

/// Production pure-Rust (`reqwest` + `rustls-tls`, zero OpenSSL, zero cookies, zero redirects)
/// upstream transport for `zk-ohttp-relay`.
pub struct HttpRelayUpstreamTransport {
    http: reqwest::Client,
}

impl HttpRelayUpstreamTransport {
    pub fn new(timeout: Duration, allow_loopback_http: bool) -> Result<Self, RelayServiceError> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .https_only(!allow_loopback_http)
            .timeout(timeout)
            .no_proxy()
            .build()
            .map_err(|e| {
                RelayServiceError::InvalidConfig(format!(
                    "failed building rustls relay client: {}",
                    e.without_url()
                ))
            })?;
        Ok(Self { http })
    }

    async fn read_bounded(
        mut resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<(u16, Option<String>, Vec<u8>), u16> {
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        if let Some(cl) = resp.content_length() {
            if cl as usize > max_bytes {
                return Err(502);
            }
        }

        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| 502u16)? {
            let next_len = buf.len().saturating_add(chunk.len());
            if next_len > max_bytes {
                return Err(502);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok((status, content_type, buf))
    }
}

#[async_trait]
impl RelayUpstreamTransport for HttpRelayUpstreamTransport {
    async fn fetch_upstream_keys(
        &self,
        key_config_url: &str,
        max_bytes: usize,
    ) -> Result<(u16, Option<String>, Vec<u8>), u16> {
        let resp = self
            .http
            .get(key_config_url)
            .header(reqwest::header::ACCEPT, MEDIA_TYPE_OHTTP_KEYS)
            .send()
            .await
            .map_err(|_| 502u16)?;
        Self::read_bounded(resp, max_bytes).await
    }

    async fn post_upstream_ohttp(
        &self,
        gateway_url: &str,
        encapsulated_body: Bytes,
        max_response_bytes: usize,
    ) -> Result<(u16, Option<String>, Vec<u8>), u16> {
        let resp = self
            .http
            .post(gateway_url)
            .header(reqwest::header::CONTENT_TYPE, MEDIA_TYPE_OHTTP_REQ)
            .header(reqwest::header::ACCEPT, MEDIA_TYPE_OHTTP_RES)
            .body(encapsulated_body)
            .send()
            .await
            .map_err(|_| 502u16)?;
        Self::read_bounded(resp, max_response_bytes).await
    }
}

/// Stateless RFC 9458 Relay state (zero client session state, zero IP logging).
pub struct OhttpRelayState {
    upstream: Arc<dyn RelayUpstreamTransport>,
    upstream_gateway_url: String,
    upstream_key_config_url: String,
    key_cache_ttl: Duration,
    key_invalidation_cooldown: Duration,
    max_outer_request_bytes: usize,
    max_outer_response_bytes: usize,
    key_cache: RwLock<Option<CachedKeys>>,
    /// Single-flight mutex coalescing concurrent `/ohttp-keys` refreshes so expiry or rotation
    /// cannot trigger a thundering-herd stampede against the upstream Gateway.
    key_refresh_lock: Mutex<()>,
}

impl OhttpRelayState {
    pub fn new(config: &OhttpRelayConfig) -> Result<Self, RelayServiceError> {
        config.validate()?;
        let upstream = Arc::new(HttpRelayUpstreamTransport::new(
            config.upstream_timeout,
            config.allow_loopback_http,
        )?);
        Self::with_upstream(config, upstream)
    }

    pub fn with_upstream(
        config: &OhttpRelayConfig,
        upstream: Arc<dyn RelayUpstreamTransport>,
    ) -> Result<Self, RelayServiceError> {
        config.validate()?;
        Ok(Self {
            upstream,
            upstream_gateway_url: config.upstream_gateway_url.clone(),
            upstream_key_config_url: config.upstream_key_config_url.clone(),
            key_cache_ttl: config.key_cache_ttl,
            key_invalidation_cooldown: config.key_invalidation_cooldown,
            max_outer_request_bytes: config
                .max_request_bytes
                .saturating_add(OHTTP_WIRE_OVERHEAD_BYTES),
            max_outer_response_bytes: config
                .max_response_bytes
                .saturating_add(OHTTP_WIRE_OVERHEAD_BYTES),
            key_cache: RwLock::new(None),
            key_refresh_lock: Mutex::new(()),
        })
    }

    async fn invalidate_key_cache(&self) {
        let mut guard = self.key_cache.write().await;
        if let Some(ref cached) = *guard {
            if !self.key_invalidation_cooldown.is_zero()
                && cached.fetched_at.elapsed() < self.key_invalidation_cooldown
            {
                // Ignore rapid unauthenticated cache-busting probes during cooldown window.
                return;
            }
        }
        *guard = None;
    }

    async fn get_or_refresh_keys(&self) -> Result<Vec<u8>, u16> {
        if !self.key_cache_ttl.is_zero() {
            let guard = self.key_cache.read().await;
            if let Some(ref cached) = *guard {
                if cached.fetched_at.elapsed() < self.key_cache_ttl {
                    return Ok(cached.bytes.clone());
                }
            }
        }

        // Single-flight coalescing + double-checked cache lookup prevents stampede DoS.
        let _refresh_guard = self.key_refresh_lock.lock().await;
        if !self.key_cache_ttl.is_zero() {
            let guard = self.key_cache.read().await;
            if let Some(ref cached) = *guard {
                if cached.fetched_at.elapsed() < self.key_cache_ttl {
                    return Ok(cached.bytes.clone());
                }
            }
        }

        // Fetch fresh keys upstream with ZERO client-supplied headers!
        let (status, ct, body) = self
            .upstream
            .fetch_upstream_keys(&self.upstream_key_config_url, MAX_KEY_CONFIG_BYTES)
            .await?;
        if !(200..300).contains(&status) {
            return Err(502);
        }
        if !media_type_matches(ct.as_deref(), MEDIA_TYPE_OHTTP_KEYS) {
            return Err(502);
        }
        // Strictly validate RFC 9458 KeyConfig wire encoding before caching/serving.
        parse_and_validate_key_configs(&body).map_err(|_| 502u16)?;

        if !self.key_cache_ttl.is_zero() {
            let mut guard = self.key_cache.write().await;
            *guard = Some(CachedKeys {
                bytes: body.clone(),
                fetched_at: Instant::now(),
            });
        }
        Ok(body)
    }

    async fn forward_encapsulated_request(
        &self,
        encapsulated_body: Bytes,
    ) -> Result<(u16, Option<String>, Vec<u8>), u16> {
        // Forward ONLY the opaque HPKE ciphertext via `RelayUpstreamTransport` — ZERO client
        // headers ever cross the relay boundary!
        let (status, ct, body) = self
            .upstream
            .post_upstream_ohttp(
                &self.upstream_gateway_url,
                encapsulated_body,
                self.max_outer_response_bytes,
            )
            .await?;

        // If gateway signals RFC 9458 `ohttp-key` rotation mismatch, immediately drop cached keys
        // so the client's bounded rotation fetch retrieves the new key config right away.
        if (status == 400 || status == 422)
            && media_type_matches(ct.as_deref(), "application/problem+json")
            && std::str::from_utf8(&body).is_ok_and(|s| s.contains("ohttp-key"))
        {
            self.invalidate_key_cache().await;
        }

        Ok((status, ct, body))
    }
}

fn media_type_matches(content_type: Option<&str>, expected: &str) -> bool {
    content_type
        .and_then(|ct| ct.split(';').next())
        .map(str::trim)
        .is_some_and(|mt| mt.eq_ignore_ascii_case(expected))
}

/// Handles a single incoming HTTP/1.1 request to `zk-ohttp-relay` (`GET /healthz`,
/// `GET /ohttp-keys`, `POST /ohttp-relay`), dropping 100% of client-identifying headers.
pub async fn handle_relay_http_request(
    relay: Arc<OhttpRelayState>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if method == Method::GET && path == "/healthz" {
        return Ok(Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .header("cache-control", "no-store")
            .body(Full::new(Bytes::from_static(br#"{"status":"ok"}"#)))
            .expect("static response"));
    }

    if method == Method::GET && path == "/ohttp-keys" {
        return match relay.get_or_refresh_keys().await {
            Ok(bytes) => Ok(Response::builder()
                .status(200)
                .header("content-type", MEDIA_TYPE_OHTTP_KEYS)
                .header("cache-control", "public, max-age=300")
                .body(Full::new(Bytes::from(bytes)))
                .expect("static response")),
            Err(status) => Ok(Response::builder()
                .status(status)
                .header("content-type", "application/problem+json")
                .body(Full::new(Bytes::from_static(
                    br#"{"title":"failed fetching upstream OHTTP KeyConfig"}"#,
                )))
                .expect("static response")),
        };
    }

    if method == Method::POST && path == "/ohttp-relay" {
        let ct_ok = media_type_matches(
            req.headers()
                .get(hyper::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            MEDIA_TYPE_OHTTP_REQ,
        );
        if !ct_ok {
            return Ok(Response::builder()
                .status(415)
                .header("content-type", "application/problem+json")
                .body(Full::new(Bytes::from_static(
                    br#"{"title":"expected Content-Type: message/ohttp-req"}"#,
                )))
                .expect("static response"));
        }

        let body_limit = relay.max_outer_request_bytes;
        if let Some(cl) = req
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        {
            if cl > body_limit {
                return Ok(Response::builder()
                    .status(413)
                    .header("content-type", "application/problem+json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"title":"OHTTP request exceeds relay cap","status":413}"#,
                    )))
                    .expect("static response"));
            }
        }

        // Discard all incoming client headers completely; read ONLY the bounded opaque body with timeout.
        let body_bytes = match tokio::time::timeout(
            Duration::from_secs(15),
            Limited::new(req.into_body(), body_limit).collect(),
        )
        .await
        {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(err)) => {
                if err.downcast_ref::<LengthLimitError>().is_some() {
                    return Ok(Response::builder()
                        .status(413)
                        .header("content-type", "application/problem+json")
                        .body(Full::new(Bytes::from_static(
                            br#"{"title":"OHTTP request exceeds relay cap","status":413}"#,
                        )))
                        .expect("static response"));
                }
                return Ok(Response::builder()
                    .status(400)
                    .header("content-type", "application/problem+json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"title":"failed reading OHTTP request body"}"#,
                    )))
                    .expect("static response"));
            }
            Err(_) => {
                return Ok(Response::builder()
                    .status(408)
                    .header("content-type", "application/problem+json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"title":"OHTTP request body read timed out","status":408}"#,
                    )))
                    .expect("static response"));
            }
        };

        return match relay.forward_encapsulated_request(body_bytes).await {
            Ok((status, ct, resp_body)) => {
                let mut builder = Response::builder().status(status);
                if let Some(ct_val) = ct {
                    let trimmed = ct_val.trim();
                    if !trimmed.is_empty() && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        builder = builder.header("content-type", trimmed);
                    }
                }
                Ok(builder
                    .body(Full::new(Bytes::from(resp_body)))
                    .expect("valid relay response"))
            }
            Err(status) => Ok(Response::builder()
                .status(status)
                .header("content-type", "application/problem+json")
                .body(Full::new(Bytes::from_static(
                    br#"{"title":"upstream OHTTP gateway unavailable"}"#,
                )))
                .expect("static response")),
        };
    }

    Ok(Response::builder()
        .status(404)
        .body(Full::new(Bytes::from_static(b"not found")))
        .expect("static response"))
}

/// Running stateless `zk-ohttp-relay` handle with graceful shutdown.
pub struct RunningOhttpRelay {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl RunningOhttpRelay {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
    }
}

/// Starts the independent stateless `zk-ohttp-relay` HTTP/1.1 server.
pub async fn spawn_ohttp_relay(
    config: OhttpRelayConfig,
) -> Result<RunningOhttpRelay, RelayServiceError> {
    let relay = Arc::new(OhttpRelayState::new(&config)?);
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let sem = Arc::new(Semaphore::new(config.max_concurrent_connections.max(1)));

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
            let relay_conn = Arc::clone(&relay);
            tokio::spawn(async move {
                let _permit = permit;
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let relay_req = Arc::clone(&relay_conn);
                    async move { handle_relay_http_request(relay_req, req).await }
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

    Ok(RunningOhttpRelay {
        local_addr,
        shutdown_tx,
        accept_task,
    })
}
