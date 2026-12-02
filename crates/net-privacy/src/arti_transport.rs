//! Embedded `arti-client` (Rust Tor) transport with strict per-compartment `IsolationToken`
//! circuit isolation, remote-only DNS resolution, `.onion` support, and fail-closed guarantees.
//!
//! Zero-OpenSSL architecture:
//! - Uses `arti-client` (`tokio` + `rustls` + `static-sqlite` + `onion-service-client`).
//! - Uses `tokio-rustls` + `rustls` (`ring` crypto provider) + `webpki-roots` for end-to-end TLS
//!   over Tor `DataStream`s targeting HTTPS endpoints.
//! - Uses `hyper` HTTP/1.1 client directly over the Tor stream (with identifying headers stripped).
//! - **Zero local OS DNS resolution:** Passes the raw hostname string `(host, port)` straight into
//!   `TorClient::connect_with_prefs` so DNS is performed exclusively inside Tor (`RELAY_BEGIN`).
//! - **Strict per-compartment isolation:** Every `CompartmentIsolationKey` (`GhostCompartment`,
//!   `StealthReceive`, `LedgerCold`, `PublicSyncStream`) maps 1:1 to a distinct `arti_client::IsolationToken`
//!   so two compartments NEVER share a Tor circuit.
//! - **Fail-closed:** Never falls back to direct clearnet connections when Tor fails or is unbootstrapped.

use crate::ohttp_transport::{
    OhttpRelaySender, OuterRelayResponse, MEDIA_TYPE_OHTTP_KEYS, MEDIA_TYPE_OHTTP_REQ,
    MEDIA_TYPE_OHTTP_RES,
};
use crate::{
    redacted_url_host, sanitize_privacy_headers, CompartmentIsolationKey, NetPrivacyError,
    PrivacyHttpMethod, PrivacyHttpRequest, PrivacyHttpResponse, PrivacyTransport, TransportMode,
};
use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
use arti_client::{BootstrapBehavior, IsolationToken, StreamPrefs, TorClient};
use async_trait::async_trait;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tor_rtcompat::{PreferredRuntime, Runtime as TorRuntime};
use url::Url;
use zeroize::Zeroizing;

static RUSTLS_RING_PROVIDER_INIT: Once = Once::new();

pub(crate) fn ensure_rustls_ring_provider() {
    RUSTLS_RING_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// HTTP methods allowed exclusively on Tor-authenticated Mullvad / Private Top-Up API requests
/// (never permitted on general Solana RPC / OHTTP / Split-Plane paths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorApiMethod {
    Get,
    Post,
    Put,
    Delete,
}

/// Explicitly typed authentication header allowed ONLY on Tor-isolated Mullvad / Private Top-Up
/// / Jupiter API requests (redacted in `Debug`, zeroized on drop).
pub enum TorAuthHeader {
    Bearer(Zeroizing<String>),
    ApiKey(Zeroizing<String>),
    XApiKey(Zeroizing<String>),
}

impl fmt::Debug for TorAuthHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("TorAuthHeader::Bearer([REDACTED])"),
            Self::ApiKey(_) => f.write_str("TorAuthHeader::ApiKey([REDACTED])"),
            Self::XApiKey(_) => f.write_str("TorAuthHeader::XApiKey([REDACTED])"),
        }
    }
}

/// Tor-only authenticated HTTP client trait implemented by `ArtiTorTransport` (and deterministic
/// test mocks). Structurally prevents Mullvad / swap API calls from ever accepting a clearnet
/// transport.
#[async_trait]
pub trait TorAuthenticatedHttp: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    async fn send_authenticated_tor_request(
        &self,
        isolation: CompartmentIsolationKey,
        method: TorApiMethod,
        url: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        auth: Option<&TorAuthHeader>,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError>;

    /// Rotates the underlying Tor circuit for `isolation` strictly before retrying an idempotent
    /// read-only call (NEVER used for state-mutating writes).
    fn rotate_tor_circuit(&self, _isolation: CompartmentIsolationKey) {}
}

/// Strict upper bound on request body bytes sent over embedded Tor (2 MiB).
pub const MAX_TOR_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// Strict upper bound on response body bytes read over embedded Tor (8 MiB).
pub const MAX_TOR_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Type-erased async byte stream returned by `TorStreamDialer` (`arti_client::DataStream` in prod).
pub trait AsyncTorStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncTorStream for T {}

pub type BoxedTorStream = Pin<Box<dyn AsyncTorStream>>;

/// Configuration for the embedded `arti-client` Tor transport.
#[derive(Debug, Clone)]
pub struct ArtiTorConfig {
    /// Directory for Arti persistent state (guards, keystore).
    pub state_dir: PathBuf,
    /// Directory for Arti consensus/directory cache (plain SQLite; contains zero wallet secrets).
    pub cache_dir: PathBuf,
    /// Controls whether Arti bootstraps automatically on first connection (`OnDemand`) or requires
    /// explicit `bootstrap()` (`Manual`).
    pub bootstrap_behavior: BootstrapBehavior,
    /// Per-request timeout across Tor connect + TLS + HTTP roundtrip.
    pub timeout: Duration,
    /// Maximum request body size in bytes.
    pub max_request_bytes: usize,
    /// Maximum response body size in bytes.
    pub max_response_bytes: usize,
}

impl ArtiTorConfig {
    pub fn in_data_dir(base_dir: impl Into<PathBuf>) -> Self {
        let base = base_dir.into();
        Self {
            state_dir: base.join("arti_state"),
            cache_dir: base.join("arti_cache"),
            bootstrap_behavior: BootstrapBehavior::OnDemand,
            timeout: Duration::from_secs(90),
            max_request_bytes: MAX_TOR_REQUEST_BYTES,
            max_response_bytes: MAX_TOR_RESPONSE_BYTES,
        }
    }
}

/// Thread-safe per-compartment registry mapping each `CompartmentIsolationKey` to a distinct
/// `arti_client::IsolationToken` so compartments NEVER share Tor circuits.
#[derive(Default)]
pub struct CompartmentIsolationRegistry {
    tokens: Mutex<HashMap<CompartmentIsolationKey, IsolationToken>>,
}

impl fmt::Debug for CompartmentIsolationRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.tokens.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("CompartmentIsolationRegistry")
            .field("tracked_compartments", &count)
            .finish()
    }
}

impl CompartmentIsolationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the dedicated `IsolationToken` for `key`, allocating a fresh unique token on first use.
    ///
    /// For `CompartmentIsolationKey::EphemeralOperation`, always returns a fresh one-shot
    /// `IsolationToken` without caching it in the map (guaranteeing zero circuit reuse across
    /// unrelated external payments and zero unbounded memory growth).
    pub fn token_for(&self, key: CompartmentIsolationKey) -> Result<IsolationToken, NetPrivacyError> {
        if matches!(key, CompartmentIsolationKey::EphemeralOperation { .. }) {
            return Ok(IsolationToken::new());
        }
        let mut guard = self.tokens.lock().map_err(|_| {
            NetPrivacyError::TorFailed("compartment isolation registry lock poisoned".to_string())
        })?;
        Ok(*guard.entry(key).or_insert_with(IsolationToken::new))
    }

    /// Replaces `key`'s `IsolationToken` with a brand-new token, forcing Arti to build a fresh
    /// circuit on the next stream (e.g., on Ghost rotation or retirement).
    ///
    /// For `EphemeralOperation`, returns a fresh one-shot token without inserting into `tokens`.
    pub fn rotate_compartment(
        &self,
        key: CompartmentIsolationKey,
    ) -> Result<IsolationToken, NetPrivacyError> {
        if matches!(key, CompartmentIsolationKey::EphemeralOperation { .. }) {
            return Ok(IsolationToken::new());
        }
        let mut guard = self.tokens.lock().map_err(|_| {
            NetPrivacyError::TorFailed("compartment isolation registry lock poisoned".to_string())
        })?;
        let fresh = IsolationToken::new();
        guard.insert(key, fresh);
        Ok(fresh)
    }

    /// Evicts a single compartment's `IsolationToken` (e.g. on Ghost or Stealth retirement) so
    /// retired compartments never accumulate in RAM and any future reuse would get a fresh circuit.
    pub fn remove_compartment(&self, key: CompartmentIsolationKey) -> Result<(), NetPrivacyError> {
        let mut guard = self.tokens.lock().map_err(|_| {
            NetPrivacyError::TorFailed("compartment isolation registry lock poisoned".to_string())
        })?;
        guard.remove(&key);
        Ok(())
    }

    /// Evicts ALL cached compartment `IsolationToken`s (e.g., across vault lock or vault switch),
    /// ensuring zero Tor circuit reuse across sessions or across different vaults in the same process.
    pub fn clear_all(&self) -> Result<(), NetPrivacyError> {
        let mut guard = self.tokens.lock().map_err(|_| {
            NetPrivacyError::TorFailed("compartment isolation registry lock poisoned".to_string())
        })?;
        guard.clear();
        Ok(())
    }

    /// Builds hardened `arti_client::StreamPrefs` bound strictly to `key`'s unique `IsolationToken`:
    /// - Distinct per-compartment circuit isolation
    /// - `.onion` hidden services enabled
    /// - Local/private addresses & local DNS resolution answers strictly blocked
    pub fn stream_prefs_for(
        &self,
        key: CompartmentIsolationKey,
    ) -> Result<(StreamPrefs, IsolationToken), NetPrivacyError> {
        let token = self.token_for(key)?;
        let mut prefs = StreamPrefs::new();
        prefs.set_isolation(token);
        prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        prefs.connect_to_local_addrs(BoolOrAuto::Explicit(false));
        prefs.resolve_local_addrs(BoolOrAuto::Explicit(false));
        Ok((prefs, token))
    }

    /// Number of distinct isolated compartments currently tracked.
    pub fn compartment_count(&self) -> usize {
        self.tokens.lock().map(|g| g.len()).unwrap_or(0)
    }
}

/// Validated remote-only Tor target parsed strictly from URL string (ZERO OS DNS lookup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorTarget {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub is_onion: bool,
    pub path_and_query: String,
    pub host_header: String,
}

/// Parses and validates a target URL for Tor routing without performing any local OS DNS lookup.
///
/// Security rules:
/// - Rejects credentials in URL (`user:pass@host`).
/// - Rejects loopback, private RFC 1918, link-local, unspecified, and `localhost` targets.
/// - Requires `https://` for ALL non-`.onion` targets (blocking exit-node MITM on plaintext HTTP).
/// - Permits `http://` ONLY for `.onion` hidden services (Tor v3 onion routing already provides
///   end-to-end authenticated encryption to the onion service's Ed25519 identity key).
pub fn parse_tor_target(raw_url: &str) -> Result<TorTarget, NetPrivacyError> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| NetPrivacyError::InvalidUrl(format!("malformed Tor target URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NetPrivacyError::InvalidUrl(
            "URL credentials are forbidden".to_string(),
        ));
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| NetPrivacyError::InvalidUrl("Tor target URL missing host".to_string()))?;
    // Strip IPv6 brackets if present for IP classification.
    let host_unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    let lower_host = host_unbracketed.to_ascii_lowercase();
    let trimmed_host = lower_host.trim_end_matches('.');

    if trimmed_host.is_empty()
        || trimmed_host == "localhost"
        || trimmed_host.ends_with(".localhost")
        || trimmed_host.ends_with(".local")
        || trimmed_host.ends_with(".internal")
        || trimmed_host.ends_with(".home.arpa")
        || trimmed_host.ends_with(".lan")
        || trimmed_host == "onion"
        || trimmed_host == ".onion"
    {
        return Err(NetPrivacyError::InvalidUrl(
            "local or malformed hostname is forbidden over Tor".to_string(),
        ));
    }

    if let Ok(ip) = host_unbracketed
        .parse::<IpAddr>()
        .or_else(|_| trimmed_host.parse::<IpAddr>())
    {
        if is_local_or_private_ip(ip) {
            return Err(NetPrivacyError::InvalidUrl(
                "loopback/private/link-local IP addresses are forbidden over Tor".to_string(),
            ));
        }
    }

    let is_onion = trimmed_host.ends_with(".onion");
    if is_onion {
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

    let (use_tls, default_port) = match parsed.scheme() {
        "https" => (true, 443u16),
        "http" if is_onion => (false, 80u16),
        "http" => {
            return Err(NetPrivacyError::InvalidUrl(
                "plaintext http:// over Tor exit nodes is forbidden (use https:// or .onion)"
                    .to_string(),
            ));
        }
        other => {
            return Err(NetPrivacyError::InvalidUrl(format!(
                "unsupported Tor target scheme: {other}"
            )));
        }
    };

    let port = parsed.port().unwrap_or(default_port);
    let mut path_and_query = parsed.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let host_header = if parsed.port().is_some() {
        format!("{raw_host}:{port}")
    } else {
        raw_host.to_string()
    };

    Ok(TorTarget {
        host: host_unbracketed.to_string(),
        port,
        use_tls,
        is_onion,
        path_and_query,
        host_header,
    })
}

/// Live non-blocking bootstrap & readiness telemetry for embedded Arti Tor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TorReadinessStatus {
    /// Arti client is initialized (or not yet started) and has not begun bootstrapping.
    Idle,
    /// Arti is bootstrapping directory consensus and guard circuits in the background.
    Bootstrapping { progress_pct: u8 },
    /// Arti is bootstrapped and ready to carry isolated Plane 2 `.onion` traffic.
    Ready,
    /// Background bootstrap encountered an error (caller may retry; never falls back to clearnet).
    Failed { reason: String },
}

/// Comprehensive IPv4/IPv6 classifier blocking loopback, RFC 1918 private, link-local (including
/// cloud metadata `169.254.0.0/16`), CGNAT, multicast, unspecified, ULA, site-local, NAT64,
/// IPv4-compatible, IPv4-mapped, and IPv4-translated addresses.
pub fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _d] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // "This network" 0.0.0.0/8
                || a == 0
                // Carrier-grade NAT 100.64.0.0/10
                || (a == 100 && (b & 0b1100_0000) == 64)
                // IETF Protocol Assignments 192.0.0.0/24
                || (a == 192 && b == 0 && c == 0)
                // Benchmarking 198.18.0.0/15
                || (a == 198 && (b == 18 || b == 19))
                // Reserved 240.0.0.0/4
                || a >= 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // Extract IPv4 tail for IPv4-translated (::ffff:0:0:0/96) and well-known NAT64 (64:ff9b::/96)
            let embedded_v4_tail = || {
                let bytes = v6.octets();
                Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15])
            };
            let is_ipv4_translated =
                segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0xffff && segs[5] == 0;
            let is_nat64_well_known =
                segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            let is_discard_only =
                segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            // Deprecated transition prefixes that can tunnel/embed arbitrary IPv4 private addresses:
            // 6to4 (`2002::/16`, RFC 7526) and Teredo (`2001:0000::/32`, RFC 4380).
            let is_6to4 = segs[0] == 0x2002;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;

            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local fc00::/7, link-local fe80::/10, deprecated site-local fec0::/10
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xffc0) == 0xfec0
                || is_nat64_local
                || is_discard_only
                || is_6to4
                || is_teredo
                || v6.to_ipv4_mapped().is_some_and(|v4| is_local_or_private_ip(IpAddr::V4(v4)))
                || v6.to_ipv4().is_some_and(|v4| is_local_or_private_ip(IpAddr::V4(v4)))
                || (is_ipv4_translated && is_local_or_private_ip(IpAddr::V4(embedded_v4_tail())))
                || (is_nat64_well_known && is_local_or_private_ip(IpAddr::V4(embedded_v4_tail())))
        }
    }
}

/// Low-level Tor stream dialer abstraction.
///
/// Production uses `ArtiClientDialer` backed directly by `arti_client::TorClient`.
#[async_trait]
pub trait TorStreamDialer: Send + Sync {
    async fn dial_isolated(
        &self,
        host: &str,
        port: u16,
        isolation: CompartmentIsolationKey,
        token: IsolationToken,
        prefs: &StreamPrefs,
    ) -> Result<BoxedTorStream, NetPrivacyError>;

    /// Initiates idempotent non-blocking background Tor pre-warming / bootstrap.
    fn start_background_bootstrap(&self) {}

    /// Returns current non-blocking Tor readiness telemetry.
    fn readiness_status(&self) -> TorReadinessStatus {
        TorReadinessStatus::Ready
    }
}

/// Production Tor dialer backed directly by embedded `arti_client::TorClient<R>`
/// (defaults to `PreferredRuntime`, or `MullvadTorRuntime` via `CompoundRuntime` when composed
/// inside userspace Mullvad WireGuard + DAITA), with idempotent non-blocking background bootstrap
/// pre-warming & readiness telemetry.
pub struct ArtiClientDialer<R: TorRuntime = PreferredRuntime> {
    client: Arc<TorClient<R>>,
    rt_handle: tokio::runtime::Handle,
    readiness_tx: Arc<watch::Sender<TorReadinessStatus>>,
    _readiness_rx: watch::Receiver<TorReadinessStatus>,
    bootstrap_in_progress: Arc<AtomicBool>,
    bootstrap_task: Mutex<Option<JoinHandle<()>>>,
}

impl ArtiClientDialer<PreferredRuntime> {
    /// Creates an unbootstrapped embedded Arti Tor client configured with isolated state/cache dirs.
    ///
    /// Fails closed if Arti directory configuration fails; does not open clearnet fallbacks.
    pub fn create_unbootstrapped(config: &ArtiTorConfig) -> Result<Self, NetPrivacyError> {
        let runtime = PreferredRuntime::current().map_err(|e| {
            NetPrivacyError::TorFailed(format!("failed acquiring Tokio runtime for Arti: {e}"))
        })?;
        Self::create_unbootstrapped_with_runtime(config, runtime)
    }
}

impl<R: TorRuntime> ArtiClientDialer<R> {
    /// Creates an unbootstrapped embedded Arti Tor client backed by a custom `tor_rtcompat::Runtime`
    /// (such as `MullvadTorRuntime` routing all Tor Guard dials strictly inside userspace `gotatun` + `smoltcp`).
    pub fn create_unbootstrapped_with_runtime(
        config: &ArtiTorConfig,
        runtime: R,
    ) -> Result<Self, NetPrivacyError> {
        ensure_rustls_ring_provider();
        std::fs::create_dir_all(&config.state_dir).map_err(|e| {
            NetPrivacyError::TorFailed(format!("failed creating Arti state dir: {e}"))
        })?;
        std::fs::create_dir_all(&config.cache_dir).map_err(|e| {
            NetPrivacyError::TorFailed(format!("failed creating Arti cache dir: {e}"))
        })?;

        let tor_cfg = TorClientConfigBuilder::from_directories(&config.state_dir, &config.cache_dir)
            .build()
            .map_err(|e| NetPrivacyError::TorFailed(format!("invalid Arti Tor config: {e}")))?;

        let rt_handle = tokio::runtime::Handle::try_current().map_err(|e| {
            NetPrivacyError::TorFailed(format!("failed acquiring Tokio runtime handle for Arti: {e}"))
        })?;

        let client = TorClient::with_runtime(runtime)
            .config(tor_cfg)
            .bootstrap_behavior(config.bootstrap_behavior)
            .create_unbootstrapped()
            .map_err(|e| NetPrivacyError::TorFailed(format!("Arti TorClient init failed: {e}")))?;

        let (readiness_tx, readiness_rx) = watch::channel(TorReadinessStatus::Idle);
        Ok(Self {
            client,
            rt_handle,
            readiness_tx: Arc::new(readiness_tx),
            _readiness_rx: readiness_rx,
            bootstrap_in_progress: Arc::new(AtomicBool::new(false)),
            bootstrap_task: Mutex::new(None),
        })
    }

    /// Explicitly bootstraps the embedded Tor client (required when `BootstrapBehavior::Manual`).
    pub async fn bootstrap(&self) -> Result<(), NetPrivacyError> {
        self.readiness_tx
            .send_replace(TorReadinessStatus::Bootstrapping { progress_pct: 0 });
        match self.client.bootstrap().await {
            Ok(()) => {
                self.readiness_tx.send_replace(TorReadinessStatus::Ready);
                Ok(())
            }
            Err(e) => {
                let reason = format!("Arti Tor bootstrap failed: {e}");
                self.readiness_tx.send_replace(TorReadinessStatus::Failed {
                    reason: reason.clone(),
                });
                Err(NetPrivacyError::TorFailed(reason))
            }
        }
    }

    /// Starts non-blocking background Tor pre-warming (`client.bootstrap()`) idempotently.
    ///
    /// Safe to call repeatedly (on app unlock, mode switch, or UI trigger):
    /// - If already `Ready` or currently `Bootstrapping`, does nothing.
    /// - If `Idle` or previously `Failed`, launches a single background task updating live
    ///   `TorReadinessStatus` progress percentages from `TorClient::bootstrap_status()`.
    pub fn start_background_bootstrap(&self) {
        if self.client.bootstrap_status().ready_for_traffic() {
            self.readiness_tx.send_replace(TorReadinessStatus::Ready);
            return;
        }
        if self
            .bootstrap_in_progress
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        let initial_pct = bootstrap_fraction_to_pct(self.client.bootstrap_status().as_frac());
        self.readiness_tx
            .send_replace(TorReadinessStatus::Bootstrapping {
                progress_pct: initial_pct,
            });

        let client = Arc::clone(&self.client);
        let tx = Arc::clone(&self.readiness_tx);
        let in_progress = Arc::clone(&self.bootstrap_in_progress);

        let handle = self.rt_handle.spawn(async move {
            // RAII guard ensures `bootstrap_in_progress` is ALWAYS cleared even if this task
            // panics or is aborted before reaching completion.
            struct ResetBootstrapFlagOnDrop(Arc<AtomicBool>);
            impl Drop for ResetBootstrapFlagOnDrop {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::SeqCst);
                }
            }
            let _reset_guard = ResetBootstrapFlagOnDrop(in_progress);

            let boot_fut = client.bootstrap();
            tokio::pin!(boot_fut);
            let mut ticker = tokio::time::interval(Duration::from_millis(200));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let res = loop {
                tokio::select! {
                    r = &mut boot_fut => break r,
                    _ = ticker.tick() => {
                        let st = client.bootstrap_status();
                        if st.ready_for_traffic() {
                            tx.send_replace(TorReadinessStatus::Ready);
                        } else {
                            let pct = bootstrap_fraction_to_pct(st.as_frac());
                            tx.send_replace(TorReadinessStatus::Bootstrapping { progress_pct: pct });
                        }
                    }
                }
            };

            match res {
                Ok(()) => {
                    tx.send_replace(TorReadinessStatus::Ready);
                }
                Err(e) => {
                    tx.send_replace(TorReadinessStatus::Failed {
                        reason: format!("Arti Tor background bootstrap failed: {e}"),
                    });
                }
            }
        });

        if let Ok(mut guard) = self.bootstrap_task.lock() {
            if let Some(prev) = guard.replace(handle) {
                prev.abort();
            }
        }
    }

    /// Returns the current non-blocking Tor readiness telemetry snapshot.
    pub fn readiness_status(&self) -> TorReadinessStatus {
        let live = self.client.bootstrap_status();
        if live.ready_for_traffic() {
            self.readiness_tx.send_replace(TorReadinessStatus::Ready);
            return TorReadinessStatus::Ready;
        }
        let pct = bootstrap_fraction_to_pct(live.as_frac());
        let current = self.readiness_tx.borrow().clone();
        match current {
            TorReadinessStatus::Ready => {
                // Never stay falsely `Ready` if Arti loses guards/consensus later!
                let downgraded = if let Some(blockage) = live.blocked() {
                    TorReadinessStatus::Failed {
                        reason: format!("Arti Tor connectivity lost: {blockage}"),
                    }
                } else {
                    TorReadinessStatus::Bootstrapping { progress_pct: pct }
                };
                self.readiness_tx.send_replace(downgraded.clone());
                downgraded
            }
            TorReadinessStatus::Bootstrapping { .. } => {
                TorReadinessStatus::Bootstrapping { progress_pct: pct }
            }
            other => other,
        }
    }

    pub fn inner_client(&self) -> &Arc<TorClient<R>> {
        &self.client
    }
}

impl<R: TorRuntime> Drop for ArtiClientDialer<R> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.bootstrap_task.lock() {
            if let Some(task) = guard.take() {
                task.abort();
            }
        }
        self.bootstrap_in_progress.store(false, Ordering::SeqCst);
    }
}

fn bootstrap_fraction_to_pct(frac: f32) -> u8 {
    if !frac.is_finite() {
        return 0;
    }
    (frac.clamp(0.0, 1.0) * 100.0).round() as u8
}

#[async_trait]
impl<R: TorRuntime> TorStreamDialer for ArtiClientDialer<R> {
    async fn dial_isolated(
        &self,
        host: &str,
        port: u16,
        _isolation: CompartmentIsolationKey,
        _token: IsolationToken,
        prefs: &StreamPrefs,
    ) -> Result<BoxedTorStream, NetPrivacyError> {
        // Passes raw `(host, port)` string directly to Arti -> remote Tor DNS resolution ONLY!
        let stream = self
            .client
            .connect_with_prefs((host, port), prefs)
            .await
            .map_err(|e| {
                NetPrivacyError::TorFailed(format!(
                    "Arti circuit/stream to {}:{port} failed: {e}",
                    host
                ))
            })?;
        Ok(Box::pin(stream))
    }

    fn start_background_bootstrap(&self) {
        ArtiClientDialer::start_background_bootstrap(self);
    }

    fn readiness_status(&self) -> TorReadinessStatus {
        ArtiClientDialer::readiness_status(self)
    }
}

/// Builds a pure-Rust (`ring` + `webpki-roots`, zero OpenSSL) `tokio_rustls::TlsConnector`.
fn build_rustls_ring_connector() -> Result<TlsConnector, NetPrivacyError> {
    ensure_rustls_ring_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| NetPrivacyError::TorFailed(format!("rustls protocol versions init failed: {e}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(tls_cfg)))
}

/// Embedded Arti Tor `PrivacyTransport` enforcing per-compartment `IsolationToken` circuits,
/// remote-only DNS, pure-Rust `rustls` (`ring`) TLS, sanitized headers, and strict fail-closed semantics.
pub struct ArtiTorTransport {
    dialer: Arc<dyn TorStreamDialer>,
    isolation_registry: Arc<CompartmentIsolationRegistry>,
    tls_connector: TlsConnector,
    timeout: Duration,
    max_request_bytes: usize,
    max_response_bytes: usize,
}

impl ArtiTorTransport {
    /// Creates a production embedded Arti Tor transport backed by `ArtiClientDialer`.
    pub fn new(config: &ArtiTorConfig) -> Result<Self, NetPrivacyError> {
        let dialer = Arc::new(ArtiClientDialer::create_unbootstrapped(config)?);
        Self::with_dialer(
            dialer,
            Arc::new(CompartmentIsolationRegistry::new()),
            config.timeout,
            config.max_request_bytes,
            config.max_response_bytes,
        )
    }

    /// Creates an embedded Arti Tor transport backed by a custom `tor_rtcompat::Runtime`
    /// (such as `MullvadTorRuntime` dialing all Tor Guards inside userspace `gotatun` + `smoltcp`).
    pub fn new_with_runtime<R: TorRuntime>(
        config: &ArtiTorConfig,
        runtime: R,
    ) -> Result<Self, NetPrivacyError> {
        let dialer = Arc::new(ArtiClientDialer::create_unbootstrapped_with_runtime(
            config, runtime,
        )?);
        Self::with_dialer(
            dialer,
            Arc::new(CompartmentIsolationRegistry::new()),
            config.timeout,
            config.max_request_bytes,
            config.max_response_bytes,
        )
    }

    /// Creates an embedded Arti Tor transport whose Tor Guard connections route strictly INSIDE
    /// `slot`'s userspace Mullvad WireGuard (+DAITA) tunnel via `tor_rtcompat::CompoundRuntime`.
    pub fn new_over_mullvad(
        config: &ArtiTorConfig,
        slot: Arc<crate::mullvad::MullvadTunnelSlot>,
    ) -> Result<Self, NetPrivacyError> {
        let runtime = crate::mullvad::build_mullvad_tor_runtime(slot)?;
        Self::new_with_runtime(config, runtime)
    }

    /// Creates an `ArtiTorTransport` with an explicit `TorStreamDialer` and `CompartmentIsolationRegistry`.
    pub fn with_dialer(
        dialer: Arc<dyn TorStreamDialer>,
        isolation_registry: Arc<CompartmentIsolationRegistry>,
        timeout: Duration,
        max_request_bytes: usize,
        max_response_bytes: usize,
    ) -> Result<Self, NetPrivacyError> {
        if max_request_bytes == 0 || max_request_bytes > MAX_TOR_REQUEST_BYTES {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: max_request_bytes,
                limit: MAX_TOR_REQUEST_BYTES,
            });
        }
        if max_response_bytes == 0 || max_response_bytes > MAX_TOR_RESPONSE_BYTES {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: max_response_bytes,
                limit: MAX_TOR_RESPONSE_BYTES,
            });
        }
        let tls_connector = build_rustls_ring_connector()?;
        Ok(Self {
            dialer,
            isolation_registry,
            tls_connector,
            timeout,
            max_request_bytes,
            max_response_bytes,
        })
    }

    pub fn isolation_registry(&self) -> &Arc<CompartmentIsolationRegistry> {
        &self.isolation_registry
    }

    /// Rotates the Tor `IsolationToken` for `key` (e.g., across vault lock/unlock boundaries so
    /// pre-lock and post-unlock sync streams never reuse the same Tor circuit).
    pub fn rotate_compartment(
        &self,
        key: CompartmentIsolationKey,
    ) -> Result<IsolationToken, NetPrivacyError> {
        self.isolation_registry.rotate_compartment(key)
    }

    /// Evicts a single compartment's `IsolationToken` (e.g., on Ghost or Stealth retirement).
    pub fn evict_compartment(&self, key: CompartmentIsolationKey) -> Result<(), NetPrivacyError> {
        self.isolation_registry.remove_compartment(key)
    }

    /// Rotates/evicts ALL compartment `IsolationToken`s (e.g., on vault lock or vault switch)
    /// so zero Tor circuits are ever reused across vault lock boundaries or distinct vaults.
    pub fn rotate_all_compartments(&self) -> Result<(), NetPrivacyError> {
        self.isolation_registry.clear_all()
    }

    /// Triggers idempotent non-blocking background Arti Tor pre-warming (`client.bootstrap()`).
    pub fn start_background_bootstrap(&self) {
        self.dialer.start_background_bootstrap();
    }

    /// Returns the live non-blocking Tor readiness telemetry (`Idle`, `Bootstrapping`, `Ready`, `Failed`).
    pub fn readiness_status(&self) -> TorReadinessStatus {
        self.dialer.readiness_status()
    }

    async fn execute_http1_over_stream<S>(
        stream: S,
        target: &TorTarget,
        request: &PrivacyHttpRequest,
        max_response_bytes: usize,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io).await.map_err(|e| {
            NetPrivacyError::TorFailed(format!("HTTP/1.1 handshake over Tor failed: {e}"))
        })?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        let method = match request.method {
            PrivacyHttpMethod::Get => hyper::Method::GET,
            PrivacyHttpMethod::Post => hyper::Method::POST,
        };

        let mut builder = Request::builder()
            .method(method)
            .uri(&target.path_and_query)
            .header(hyper::header::HOST, &target.host_header)
            .header(hyper::header::CONNECTION, "close");

        // Apply sanitized non-identifying headers only (User-Agent, Cookie, X-Forwarded-For stripped).
        let sanitized_extra = sanitize_privacy_headers(&request.extra_headers);
        let has_accept = sanitized_extra.iter().any(|(name, _)| name == "accept");
        if !has_accept {
            builder = builder.header(hyper::header::ACCEPT, "application/json");
        }

        if let Some(ref ct) = request.content_type {
            let trimmed = ct.trim();
            if !trimmed.is_empty() && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                builder = builder.header(hyper::header::CONTENT_TYPE, trimmed);
            }
        }
        if !request.body.is_empty() {
            builder = builder.header(hyper::header::CONTENT_LENGTH, request.body.len());
        }

        for (name, value) in sanitized_extra {
            if name == "content-type" {
                continue;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }

        let hyper_req = builder
            .body(Full::new(Bytes::from(request.body.clone())))
            .map_err(|e| {
                NetPrivacyError::RequestFailed(format!("failed building HTTP request for Tor: {e}"))
            })?;

        let resp = sender.send_request(hyper_req).await.map_err(|e| {
            NetPrivacyError::TorFailed(format!(
                "HTTP request over Tor to {} failed: {e}",
                redacted_url_host(&request.url)
            ))
        })?;

        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let content_range = resp
            .headers()
            .get(hyper::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let retry_after_secs = crate::parse_retry_after_secs(
            resp.headers()
                .get(hyper::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
        );

        if let Some(cl) = resp
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        {
            if cl > max_response_bytes {
                return Err(NetPrivacyError::PayloadTooLarge {
                    actual: cl,
                    limit: max_response_bytes,
                });
            }
        }

        let mut body_stream = resp.into_body();
        let mut collected = Vec::new();
        while let Some(frame_res) = body_stream.frame().await {
            let frame = frame_res.map_err(|e| {
                NetPrivacyError::TorFailed(format!("failed reading Tor HTTP response body: {e}"))
            })?;
            if let Some(data) = frame.data_ref() {
                let next_len = collected.len().saturating_add(data.len());
                if next_len > max_response_bytes {
                    return Err(NetPrivacyError::PayloadTooLarge {
                        actual: next_len,
                        limit: max_response_bytes,
                    });
                }
                collected.extend_from_slice(data);
            }
        }

        Ok(PrivacyHttpResponse {
            status,
            content_type,
            content_range,
            retry_after_secs,
            body: collected,
        })
    }

    async fn send_request_with_limit(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
        response_limit: usize,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        if request.body.len() > self.max_request_bytes {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: request.body.len(),
                limit: self.max_request_bytes,
            });
        }
        let effective_limit = response_limit.min(self.max_response_bytes);
        let target = parse_tor_target(&request.url)?;
        let (prefs, token) = self.isolation_registry.stream_prefs_for(isolation)?;

        let fut = async {
            let raw_stream = self
                .dialer
                .dial_isolated(&target.host, target.port, isolation, token, &prefs)
                .await?;

            if target.use_tls {
                let server_name = ServerName::try_from(target.host.clone()).map_err(|_| {
                    NetPrivacyError::InvalidUrl(format!(
                        "invalid TLS SNI server name: {}",
                        target.host
                    ))
                })?;
                let tls_stream = self
                    .tls_connector
                    .connect(server_name, raw_stream)
                    .await
                    .map_err(|e| {
                        NetPrivacyError::TorFailed(format!(
                            "rustls TLS handshake over Tor to {} failed: {e}",
                            target.host
                        ))
                    })?;
                Self::execute_http1_over_stream(tls_stream, &target, &request, effective_limit)
                    .await
            } else {
                // Only `.onion` targets ever reach this branch (verified by `parse_tor_target`).
                debug_assert!(target.is_onion);
                Self::execute_http1_over_stream(raw_stream, &target, &request, effective_limit)
                    .await
            }
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| NetPrivacyError::TorFailed("Tor request timed out (fail-closed)".to_string()))?
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_authenticated_http1_over_stream<S>(
        stream: S,
        target: &TorTarget,
        method: TorApiMethod,
        content_type: Option<&str>,
        body: Vec<u8>,
        auth: Option<&TorAuthHeader>,
        extra_headers: &BTreeMap<String, String>,
        max_response_bytes: usize,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io).await.map_err(|e| {
            NetPrivacyError::TorFailed(format!("HTTP/1.1 handshake over Tor failed: {e}"))
        })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let hyper_method = match method {
            TorApiMethod::Get => hyper::Method::GET,
            TorApiMethod::Post => hyper::Method::POST,
            TorApiMethod::Put => hyper::Method::PUT,
            TorApiMethod::Delete => hyper::Method::DELETE,
        };
        let mut builder = Request::builder()
            .method(hyper_method)
            .uri(&target.path_and_query)
            .header(hyper::header::HOST, &target.host_header)
            .header(hyper::header::CONNECTION, "close");

        let sanitized_extra = sanitize_privacy_headers(extra_headers);
        if !sanitized_extra.iter().any(|(n, _)| n == "accept") {
            builder = builder.header(hyper::header::ACCEPT, "application/json");
        }
        if let Some(ct) = content_type {
            let trimmed = ct.trim();
            if !trimmed.is_empty() && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                builder = builder.header(hyper::header::CONTENT_TYPE, trimmed);
            }
        }
        if !body.is_empty() {
            builder = builder.header(hyper::header::CONTENT_LENGTH, body.len());
        }
        for (name, value) in sanitized_extra {
            if name == "content-type" {
                continue;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        if let Some(auth_hdr) = auth {
            match auth_hdr {
                TorAuthHeader::Bearer(tok) => {
                    let val = tok.trim();
                    if val.is_empty() || val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(NetPrivacyError::RequestFailed(
                            "invalid Bearer token header characters".to_string(),
                        ));
                    }
                    let bearer_val = Zeroizing::new(format!("Bearer {val}"));
                    builder = builder.header(hyper::header::AUTHORIZATION, bearer_val.as_str());
                }
                TorAuthHeader::ApiKey(key) => {
                    let val = key.trim();
                    if val.is_empty() || val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(NetPrivacyError::RequestFailed(
                            "invalid API-Key header characters".to_string(),
                        ));
                    }
                    builder = builder.header("API-Key", val);
                }
                TorAuthHeader::XApiKey(key) => {
                    let val = key.trim();
                    if val.is_empty() || val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(NetPrivacyError::RequestFailed(
                            "invalid x-api-key header characters".to_string(),
                        ));
                    }
                    builder = builder.header("x-api-key", val);
                }
            }
        }

        let hyper_bytes = Bytes::copy_from_slice(&body);
        let mut body_wipe = body;
        zeroize::Zeroize::zeroize(&mut body_wipe);
        let hyper_req = builder
            .body(Full::new(hyper_bytes))
            .map_err(|e| {
                NetPrivacyError::RequestFailed(format!("failed building authenticated Tor HTTP request: {e}"))
            })?;

        let resp = sender.send_request(hyper_req).await.map_err(|e| {
            NetPrivacyError::TorFailed(format!(
                "authenticated HTTP request over Tor to {} failed: {e}",
                target.host
            ))
        })?;

        let status = resp.status().as_u16();
        let resp_ct = resp
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let content_range = resp
            .headers()
            .get(hyper::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let retry_after_secs = crate::parse_retry_after_secs(
            resp.headers()
                .get(hyper::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
        );

        if let Some(cl) = resp
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        {
            if cl > max_response_bytes {
                return Err(NetPrivacyError::PayloadTooLarge {
                    actual: cl,
                    limit: max_response_bytes,
                });
            }
        }

        let mut body_stream = resp.into_body();
        let mut collected = Vec::new();
        while let Some(frame_res) = body_stream.frame().await {
            let frame = frame_res.map_err(|e| {
                NetPrivacyError::TorFailed(format!("failed reading Tor HTTP response body: {e}"))
            })?;
            if let Some(data) = frame.data_ref() {
                let next_len = collected.len().saturating_add(data.len());
                if next_len > max_response_bytes {
                    return Err(NetPrivacyError::PayloadTooLarge {
                        actual: next_len,
                        limit: max_response_bytes,
                    });
                }
                collected.extend_from_slice(data);
            }
        }

        Ok(PrivacyHttpResponse {
            status,
            content_type: resp_ct,
            content_range,
            retry_after_secs,
            body: collected,
        })
    }
}

#[async_trait]
impl TorAuthenticatedHttp for ArtiTorTransport {
    async fn send_authenticated_tor_request(
        &self,
        isolation: CompartmentIsolationKey,
        method: TorApiMethod,
        url: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        auth: Option<&TorAuthHeader>,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        if body.len() > self.max_request_bytes {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: body.len(),
                limit: self.max_request_bytes,
            });
        }
        let target = parse_tor_target(url)?;
        if !target.use_tls {
            return Err(NetPrivacyError::InvalidUrl(
                "authenticated Tor API requests strictly require HTTPS".to_string(),
            ));
        }
        let (prefs, token) = self.isolation_registry.stream_prefs_for(isolation)?;
        let max_resp = self.max_response_bytes;

        let fut = async {
            let raw_stream = self
                .dialer
                .dial_isolated(&target.host, target.port, isolation, token, &prefs)
                .await?;
            let server_name = ServerName::try_from(target.host.clone()).map_err(|_| {
                NetPrivacyError::InvalidUrl(format!("invalid TLS SNI server name: {}", target.host))
            })?;
            let tls_stream = self
                .tls_connector
                .connect(server_name, raw_stream)
                .await
                .map_err(|e| {
                    NetPrivacyError::TorFailed(format!(
                        "rustls TLS handshake over Tor to {} failed: {e}",
                        target.host
                    ))
                })?;
            Self::execute_authenticated_http1_over_stream(
                tls_stream,
                &target,
                method,
                content_type,
                body,
                auth,
                extra_headers,
                max_resp,
            )
            .await
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| {
                NetPrivacyError::TorFailed(
                    "authenticated Tor API request timed out (fail-closed)".to_string(),
                )
            })?
    }

    fn rotate_tor_circuit(&self, isolation: CompartmentIsolationKey) {
        let _ = self.rotate_compartment(isolation);
    }
}

#[async_trait]
impl PrivacyTransport for ArtiTorTransport {
    fn mode(&self) -> TransportMode {
        TransportMode::EmbeddedArtiTor
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        self.send_request_with_limit(isolation, request, self.max_response_bytes)
            .await
    }

    fn rotate_circuit(&self, isolation: CompartmentIsolationKey) {
        let _ = self.rotate_compartment(isolation);
    }
}

/// Allows running RFC 9458 OHTTP directly over embedded Arti Tor to a `.onion` OHTTP Gateway
/// (eliminating Relay + Gateway IP collusion in Maximum Privacy Mode).
#[async_trait]
impl OhttpRelaySender for ArtiTorTransport {
    async fn post_ohttp_request(
        &self,
        isolation: CompartmentIsolationKey,
        relay_url: &str,
        encapsulated_request: &[u8],
        max_response_bytes: usize,
    ) -> Result<OuterRelayResponse, NetPrivacyError> {
        let mut extra = BTreeMap::new();
        extra.insert("accept".to_string(), MEDIA_TYPE_OHTTP_RES.to_string());
        let resp = self
            .send_request_with_limit(
                isolation,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Post,
                    url: relay_url.to_string(),
                    content_type: Some(MEDIA_TYPE_OHTTP_REQ.to_string()),
                    body: encapsulated_request.to_vec(),
                    extra_headers: extra,
                },
                max_response_bytes,
            )
            .await?;
        Ok(OuterRelayResponse {
            status: resp.status,
            content_type: resp.content_type,
            body: resp.body,
        })
    }

    async fn fetch_key_configs(
        &self,
        isolation: CompartmentIsolationKey,
        key_config_url: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, NetPrivacyError> {
        let mut extra = BTreeMap::new();
        extra.insert("accept".to_string(), MEDIA_TYPE_OHTTP_KEYS.to_string());
        let resp = self
            .send_request_with_limit(
                isolation,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Get,
                    url: key_config_url.to_string(),
                    content_type: None,
                    body: Vec::new(),
                    extra_headers: extra,
                },
                max_bytes,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::OhttpRelayError {
                status: resp.status,
                reason: "Tor KeyConfig endpoint returned non-2xx status".to_string(),
            });
        }
        if !crate::media_type_matches(resp.content_type.as_deref(), MEDIA_TYPE_OHTTP_KEYS) {
            return Err(NetPrivacyError::OhttpRelayError {
                status: resp.status,
                reason: format!(
                    "expected Content-Type '{MEDIA_TYPE_OHTTP_KEYS}' from Tor OHTTP KeyConfig endpoint"
                ),
            });
        }
        Ok(resp.body)
    }

    fn rotate_circuit(&self, isolation: CompartmentIsolationKey) {
        let _ = self.rotate_compartment(isolation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::Incoming;
    use hyper::server::conn::http1 as server_http1;
    use hyper::service::service_fn;
    use hyper::Response;
    use tempfile::tempdir;
    use uuid::Uuid;

    #[test]
    fn compartment_isolation_assigns_distinct_tokens_and_supports_rotation() {
        let reg = CompartmentIsolationRegistry::new();
        let g1 = CompartmentIsolationKey::GhostCompartment {
            ghost_id: Uuid::new_v4(),
        };
        let g2 = CompartmentIsolationKey::GhostCompartment {
            ghost_id: Uuid::new_v4(),
        };
        let s0 = CompartmentIsolationKey::StealthReceive { index: 0 };
        let s1 = CompartmentIsolationKey::StealthReceive { index: 1 };
        let pub_sync = CompartmentIsolationKey::PublicSyncStream;
        let ledger = CompartmentIsolationKey::LedgerCold {
            account_id: Uuid::new_v4(),
        };

        let t_g1 = reg.token_for(g1).expect("g1");
        let t_g1_again = reg.token_for(g1).expect("g1 repeat");
        let t_g2 = reg.token_for(g2).expect("g2");
        let t_s0 = reg.token_for(s0).expect("s0");
        let t_s1 = reg.token_for(s1).expect("s1");
        let t_pub = reg.token_for(pub_sync).expect("pub");
        let t_led = reg.token_for(ledger).expect("led");

        assert_eq!(t_g1, t_g1_again, "same compartment reuses its dedicated token");
        assert_ne!(t_g1, t_g2, "two Ghosts MUST NEVER share a Tor IsolationToken");
        assert_ne!(t_g1, t_s0);
        assert_ne!(t_s0, t_s1);
        assert_ne!(t_g1, t_pub);
        assert_ne!(t_g1, t_led);
        assert_ne!(t_s0, t_pub);

        let rotated = reg.rotate_compartment(g1).expect("rotate");
        assert_ne!(rotated, t_g1, "rotated compartment must get fresh circuit token");
    }

    #[test]
    fn parse_tor_target_enforces_remote_dns_onion_and_no_exit_plaintext_http() {
        // Valid HTTPS clearnet host (passed as string, zero local DNS).
        let t = parse_tor_target("https://api.devnet.solana.com/v1?x=1").expect("https ok");
        assert_eq!(t.host, "api.devnet.solana.com");
        assert_eq!(t.port, 443);
        assert!(t.use_tls);
        assert!(!t.is_onion);

        // Valid v3 .onion over http:// (authenticated end-to-end by Tor onion routing).
        let onion = parse_tor_target(
            "http://zkwalletprivacydemo222222222222222222222222222222222222ad.onion/ohttp-relay",
        )
        .expect(".onion http ok");
        assert!(onion.is_onion);
        assert!(!onion.use_tls);
        assert_eq!(onion.port, 80);

        // Clearnet plaintext http:// MUST be rejected (prevents malicious exit node MITM).
        assert!(parse_tor_target("http://api.devnet.solana.com/").is_err());

        // Local/private/loopback/trailing-dot/NAT64/IPv4-embedded IPv6 targets MUST be rejected (M3).
        assert!(parse_tor_target("https://127.0.0.1:8899/").is_err());
        assert!(parse_tor_target("https://localhost:8899/").is_err());
        assert!(parse_tor_target("https://localhost.:8899/").is_err());
        assert!(parse_tor_target("https://printer.local./").is_err());
        assert!(parse_tor_target("https://corp.internal/").is_err());
        assert!(parse_tor_target("https://router.home.arpa/").is_err());
        assert!(parse_tor_target("http://foo.onion./").is_err());
        assert!(parse_tor_target("https://192.168.1.1/").is_err());
        assert!(parse_tor_target("https://10.0.0.1/").is_err());
        assert!(parse_tor_target("https://0.1.2.3/").is_err());
        assert!(parse_tor_target("https://198.18.0.1/").is_err());
        assert!(parse_tor_target("https://240.0.0.1/").is_err());
        assert!(parse_tor_target("https://[::1]:8899/").is_err());
        assert!(parse_tor_target("https://[::127.0.0.1]/").is_err());
        assert!(parse_tor_target("https://[::ffff:127.0.0.1]/").is_err());
        assert!(parse_tor_target("https://[64:ff9b::127.0.0.1]/").is_err());
        assert!(parse_tor_target("https://[fec0::1]/").is_err());
        assert!(parse_tor_target("https://user:pass@api.devnet.solana.com/").is_err());
    }

    #[tokio::test]
    async fn real_embedded_arti_client_fails_closed_when_unbootstrapped_manual() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = ArtiTorConfig::in_data_dir(dir.path());
        cfg.bootstrap_behavior = BootstrapBehavior::Manual;
        let tor = ArtiTorTransport::new(&cfg).expect("real embedded ArtiTorTransport constructs");

        let ghost = CompartmentIsolationKey::GhostCompartment {
            ghost_id: Uuid::new_v4(),
        };
        let err = tor
            .post_json(
                ghost,
                "https://api.devnet.solana.com/",
                br#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#,
            )
            .await
            .expect_err("unbootstrapped Manual Arti client must fail closed");
        assert!(
            matches!(err, NetPrivacyError::TorFailed(_)),
            "expected fail-closed TorFailed error, got {err:?}"
        );
    }

    struct InMemoryOnionDialer {
        seen_calls: Mutex<Vec<(String, u16, CompartmentIsolationKey, IsolationToken)>>,
        seen_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
        response_body: Vec<u8>,
    }

    #[async_trait]
    impl TorStreamDialer for InMemoryOnionDialer {
        async fn dial_isolated(
            &self,
            host: &str,
            port: u16,
            isolation: CompartmentIsolationKey,
            token: IsolationToken,
            _prefs: &StreamPrefs,
        ) -> Result<BoxedTorStream, NetPrivacyError> {
            self.seen_calls
                .lock()
                .expect("lock")
                .push((host.to_string(), port, isolation, token));

            let (client_end, server_end) = tokio::io::duplex(64 * 1024);
            let hdr_log = Arc::clone(&self.seen_headers);
            let body = self.response_body.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(server_end);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hdr_log = Arc::clone(&hdr_log);
                    let body = body.clone();
                    async move {
                        let mut map = BTreeMap::new();
                        for (k, v) in req.headers() {
                            map.insert(
                                k.as_str().to_ascii_lowercase(),
                                v.to_str().unwrap_or_default().to_string(),
                            );
                        }
                        hdr_log.lock().expect("lock").push(map);
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .expect("resp"),
                        )
                    }
                });
                let _ = server_http1::Builder::new().serve_connection(io, svc).await;
            });

            Ok(Box::pin(client_end))
        }
    }

    #[tokio::test]
    async fn arti_transport_routes_distinct_isolation_tokens_and_strips_identifying_headers() {
        let seen_headers = Arc::new(Mutex::new(Vec::new()));
        let dialer = Arc::new(InMemoryOnionDialer {
            seen_calls: Mutex::new(Vec::new()),
            seen_headers: Arc::clone(&seen_headers),
            response_body: br#"{"jsonrpc":"2.0","result":99,"id":1}"#.to_vec(),
        });
        let registry = Arc::new(CompartmentIsolationRegistry::new());
        let transport = ArtiTorTransport::with_dialer(
            Arc::clone(&dialer) as _,
            registry,
            Duration::from_secs(10),
            MAX_TOR_REQUEST_BYTES,
            1024, // 1 KiB cap
        )
        .expect("transport");

        let g1 = CompartmentIsolationKey::GhostCompartment {
            ghost_id: Uuid::new_v4(),
        };
        let g2 = CompartmentIsolationKey::GhostCompartment {
            ghost_id: Uuid::new_v4(),
        };
        let onion_url =
            "http://zkwalletprivacydemo222222222222222222222222222222222222ad.onion/rpc";

        let mut hostile_headers = BTreeMap::new();
        hostile_headers.insert("Cookie".to_string(), "track=1".to_string());
        hostile_headers.insert("User-Agent".to_string(), "LeakUA/1.0".to_string());
        hostile_headers.insert("X-Forwarded-For".to_string(), "198.51.100.4".to_string());

        let r1 = transport
            .send_request(
                g1,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Post,
                    url: onion_url.to_string(),
                    content_type: Some("application/json".to_string()),
                    body: br#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#.to_vec(),
                    extra_headers: hostile_headers,
                },
            )
            .await
            .expect("g1 ok");
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, br#"{"jsonrpc":"2.0","result":99,"id":1}"#);

        let _r2 = transport
            .post_json(g2, onion_url, b"{}")
            .await
            .expect("g2 ok");

        {
            let calls = dialer.seen_calls.lock().expect("lock");
            assert_eq!(calls.len(), 2);
            assert_eq!(
                calls[0].0,
                "zkwalletprivacydemo222222222222222222222222222222222222ad.onion"
            );
            assert_ne!(
                calls[0].3, calls[1].3,
                "Ghost 1 and Ghost 2 MUST receive distinct Tor IsolationTokens"
            );

            let hdrs = seen_headers.lock().expect("lock");
            assert!(!hdrs[0].contains_key("cookie"));
            assert!(!hdrs[0].contains_key("user-agent"));
            assert!(!hdrs[0].contains_key("x-forwarded-for"));
        }

        // L4: `fetch_key_configs` over Tor MUST reject responses without `application/ohttp-keys`
        // Content-Type (the test dialer serves `application/json`).
        let key_ct_err = transport
            .fetch_key_configs(
                CompartmentIsolationKey::PublicSyncStream,
                onion_url,
                crate::MAX_KEY_CONFIG_BYTES,
            )
            .await
            .expect_err("non-ohttp-keys content-type must be rejected");
        assert!(matches!(
            key_ct_err,
            NetPrivacyError::OhttpRelayError { status: 200, .. }
        ));

        // L4: `rotate_compartment` assigns a fresh distinct Tor IsolationToken.
        let before_tok = transport
            .isolation_registry()
            .token_for(CompartmentIsolationKey::PublicSyncStream)
            .expect("before");
        let after_tok = transport
            .rotate_compartment(CompartmentIsolationKey::PublicSyncStream)
            .expect("rotate");
        assert_ne!(before_tok, after_tok);
    }
}
