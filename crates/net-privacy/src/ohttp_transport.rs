//! RFC 9458 Oblivious HTTP (OHTTP) + RFC 9292 Binary HTTP (BHTTP) client & stateless gateway.
//!
//! Uses pure-Rust `ohttp` (`rust-hpke`) + `bhttp` with **zero OpenSSL / zero NSS**.
//!
//! Security & anti-leak guarantees:
//! - Exact RFC 9458 IANA media types: `message/ohttp-req`, `message/ohttp-res`, `application/ohttp-keys`.
//! - Strips ALL identifying headers (`Cookie`, `User-Agent`, `X-Forwarded-For`, `Authorization`,
//!   `Referer`, `Origin`, `Sec-CH-*`, `Sec-Fetch-*`, etc.) inside the inner BHTTP message, and
//!   disables cookies, redirects, and identifying `User-Agent` on the outer relay request.
//! - Strictly validates incoming `KeyConfig` blobs BEFORE calling `ohttp::ClientRequest::from_config`
//!   (blocking malformed, truncated, oversized, or unsupported-suite configs from panicking or downgrading).
//! - Supports atomic key rotation (including single bounded refresh-and-retry on RFC 9458 `ohttp-key`
//!   key-mismatch responses) and strictly caps request, key-config, and response sizes.
//! - **Fail-closed:** Never falls back to direct clearnet RPC/relayer calls on any error.

use crate::{
    canonical_url_host, media_type_matches, redacted_url_host, sanitize_privacy_headers,
    validate_privacy_url, CompartmentIsolationKey, NetPrivacyError,
    PrivacyHttpRequest, PrivacyHttpResponse, PrivacyTransport, TransportMode,
};
use async_trait::async_trait;
use bhttp::{ControlData, Message, Mode, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{ClientRequest, KeyConfig, Server, SymmetricSuite};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use url::Url;

/// Exact RFC 9458 Section 9.2 media type for encapsulated OHTTP requests.
pub const MEDIA_TYPE_OHTTP_REQ: &str = "message/ohttp-req";

/// Exact RFC 9458 Section 9.3 media type for encapsulated OHTTP responses.
pub const MEDIA_TYPE_OHTTP_RES: &str = "message/ohttp-res";

/// Exact RFC 9458 Section 9.1 media type for serialized OHTTP key configuration lists.
pub const MEDIA_TYPE_OHTTP_KEYS: &str = "application/ohttp-keys";

/// RFC 9458 Section 5.2 / IANA HTTP Problem Type indicating stale/unknown OHTTP KeyConfig.
pub const PROBLEM_TYPE_OHTTP_KEY: &str = "https://iana.org/assignments/http-problem-types#ohttp-key";

/// Strict upper bound on `application/ohttp-keys` payload size (16 KiB).
pub const MAX_KEY_CONFIG_BYTES: usize = 16 * 1024;

/// Strict upper bound on inner BHTTP / OHTTP request body size (2 MiB).
pub const MAX_OHTTP_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// Strict upper bound on encapsulated/decapsulated OHTTP response size (8 MiB).
pub const MAX_OHTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Supported RFC 9292 Section 3.8 fixed-size BHTTP padding bucket: 4 KiB.
pub const BHTTP_PADDING_BUCKET_4K: usize = 4_096;

/// Supported RFC 9292 Section 3.8 fixed-size BHTTP padding bucket: 8 KiB.
pub const BHTTP_PADDING_BUCKET_8K: usize = 8_192;

/// Default RFC 9292 fixed-size BHTTP padding bucket (4 KiB).
pub const DEFAULT_BHTTP_PADDING_BUCKET_BYTES: usize = BHTTP_PADDING_BUCKET_4K;

/// Maximum BHTTP framing + fixed-bucket padding overhead beyond raw HTTP body size (12 KiB).
pub const OHTTP_BHTTP_PADDING_OVERHEAD_BYTES: usize = 12 * 1024;

/// Maximum HPKE + BHTTP + fixed-bucket padding overhead added to an encapsulated request/response (16 KiB).
pub const OHTTP_WIRE_OVERHEAD_BYTES: usize = 16 * 1024;

/// Validates that `bucket_bytes` is one of the strictly allowed RFC 9292 fixed-size padding
/// buckets (`4_096` or `8_192` bytes).
pub fn validate_bhttp_padding_bucket(bucket_bytes: usize) -> Result<usize, NetPrivacyError> {
    match bucket_bytes {
        BHTTP_PADDING_BUCKET_4K | BHTTP_PADDING_BUCKET_8K => Ok(bucket_bytes),
        other => Err(NetPrivacyError::InvalidConfig(format!(
            "unsupported BHTTP padding bucket size {other} bytes; allowed sizes are {BHTTP_PADDING_BUCKET_4K} or {BHTTP_PADDING_BUCKET_8K}"
        ))),
    }
}

/// Pads an RFC 9292 Known-Length BHTTP message with trailing `0x00` bytes (RFC 9292 §3.8)
/// to an exact multiple of `bucket_bytes` (`4 KiB` or `8 KiB`) so outer HPKE ciphertexts
/// reveal zero fine-grained payload length distinction.
pub fn pad_bhttp_to_fixed_bucket(
    wire: &mut Vec<u8>,
    bucket_bytes: usize,
    max_padded_bytes: usize,
) -> Result<(), NetPrivacyError> {
    let bucket = validate_bhttp_padding_bucket(bucket_bytes)?;
    let target_len = if wire.is_empty() {
        bucket
    } else {
        wire.len()
            .div_ceil(bucket)
            .checked_mul(bucket)
            .ok_or(NetPrivacyError::PayloadTooLarge {
                actual: usize::MAX,
                limit: max_padded_bytes,
            })?
    };
    if target_len > max_padded_bytes {
        return Err(NetPrivacyError::PayloadTooLarge {
            actual: target_len,
            limit: max_padded_bytes,
        });
    }
    wire.resize(target_len, 0u8);
    Ok(())
}

/// Verifies per RFC 9292 §3.8 that all trailing bytes after a decoded Known-Length BHTTP
/// message are strictly `0x00` padding bytes (rejecting non-zero trailing smuggling/garbage).
pub fn verify_trailing_bhttp_padding_zero(
    bhttp_bytes: &[u8],
    consumed: usize,
) -> Result<(), NetPrivacyError> {
    if consumed > bhttp_bytes.len() {
        return Err(NetPrivacyError::BhttpError(
            "BHTTP decoder cursor exceeded buffer length".to_string(),
        ));
    }
    if bhttp_bytes[consumed..].iter().any(|&b| b != 0u8) {
        return Err(NetPrivacyError::BhttpError(
            "non-zero trailing bytes after RFC 9292 BHTTP message (padding MUST be 0x00)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Explicit allowlist of strong RFC 9180 HPKE symmetric suites accepted as the primary suite
/// (`symmetric[0]`) selected by `ohttp::ClientRequest::from_config`.
const ALLOWED_SYMMETRIC_SUITE_SPECS: &[(u16, u16, SymmetricSuite)] = &[
    (0x0001, 0x0001, SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm)),
    (
        0x0001,
        0x0003,
        SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
    ),
    (0x0001, 0x0002, SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes256Gcm)),
    (0x0002, 0x0002, SymmetricSuite::new(Kdf::HkdfSha384, Aead::Aes256Gcm)),
    (0x0003, 0x0002, SymmetricSuite::new(Kdf::HkdfSha512, Aead::Aes256Gcm)),
];

fn kem_public_key_len(kem_id: u16) -> Option<usize> {
    match kem_id {
        0x0010 => Some(65),  // DHKEM(P-256, HKDF-SHA256)
        0x0011 => Some(97),  // DHKEM(P-384, HKDF-SHA384)
        0x0012 => Some(133), // DHKEM(P-521, HKDF-SHA512)
        0x0020 => Some(32),  // DHKEM(X25519, HKDF-SHA256)
        0x0021 => Some(56),  // DHKEM(X448, HKDF-SHA512)
        _ => None,
    }
}

/// Extracts `(kdf_id, aead_id)` of `symmetric[0]` from an RFC 9458 encoded `KeyConfig`.
fn parse_primary_symmetric_suite_ids(wire: &[u8]) -> Result<(u16, u16), NetPrivacyError> {
    if wire.len() < 3 {
        return Err(NetPrivacyError::InvalidKeyConfig(
            "KeyConfig wire encoding truncated before KEM ID".to_string(),
        ));
    }
    let kem_id = u16::from_be_bytes([wire[1], wire[2]]);
    let pk_len = kem_public_key_len(kem_id).ok_or_else(|| {
        NetPrivacyError::InvalidKeyConfig(format!("unsupported HPKE KEM ID: 0x{kem_id:04x}"))
    })?;
    let sym_len_offset = 3usize
        .checked_add(pk_len)
        .ok_or_else(|| NetPrivacyError::InvalidKeyConfig("KeyConfig length overflow".to_string()))?;
    if wire.len() < sym_len_offset + 2 {
        return Err(NetPrivacyError::InvalidKeyConfig(
            "KeyConfig wire encoding truncated before symmetric suites".to_string(),
        ));
    }
    let sym_len = u16::from_be_bytes([wire[sym_len_offset], wire[sym_len_offset + 1]]) as usize;
    if sym_len < 4 || !sym_len.is_multiple_of(4) || wire.len() != sym_len_offset + 2 + sym_len {
        return Err(NetPrivacyError::InvalidKeyConfig(
            "KeyConfig symmetric suite list length is invalid".to_string(),
        ));
    }
    let first_offset = sym_len_offset + 2;
    let kdf_id = u16::from_be_bytes([wire[first_offset], wire[first_offset + 1]]);
    let aead_id = u16::from_be_bytes([wire[first_offset + 2], wire[first_offset + 3]]);
    Ok((kdf_id, aead_id))
}

/// Recommended default symmetric suites for `OhttpGatewayServer`.
pub fn default_gateway_suites() -> Vec<SymmetricSuite> {
    vec![
        SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm),
        SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
    ]
}

/// Validates and decodes an RFC 9458 `application/ohttp-keys` payload (2-byte BE length-prefixed
/// list of `KeyConfig` entries) OR a single `KeyConfig`, rejecting malformed, truncated, oversized,
/// or unsupported-suite configurations without panicking.
pub fn parse_and_validate_key_configs(raw: &[u8]) -> Result<Vec<KeyConfig>, NetPrivacyError> {
    if raw.is_empty() {
        return Err(NetPrivacyError::InvalidKeyConfig(
            "OHTTP KeyConfig payload is empty".to_string(),
        ));
    }
    if raw.len() > MAX_KEY_CONFIG_BYTES {
        return Err(NetPrivacyError::PayloadTooLarge {
            actual: raw.len(),
            limit: MAX_KEY_CONFIG_BYTES,
        });
    }

    // Try standard RFC 9458 `application/ohttp-keys` list format first, then fallback to single KeyConfig.
    let decoded = match KeyConfig::decode_list(raw) {
        Ok(list) if !list.is_empty() => list,
        list_res => match KeyConfig::decode(raw) {
            Ok(single) => vec![single],
            Err(single_err) => {
                let list_msg = match list_res {
                    Ok(_) => "empty supported key list".to_string(),
                    Err(e) => format!("{e}"),
                };
                return Err(NetPrivacyError::InvalidKeyConfig(format!(
                    "failed to decode OHTTP KeyConfig (list: {list_msg}; single: {single_err})"
                )));
            }
        },
    };

    // Guard against `ohttp::ClientRequest::from_config` panicking if a KeyConfig has zero
    // remaining supported suites after `strip_unsupported`, AND verify that `symmetric[0]`
    // (the exact primary suite `ClientRequest::from_config` selects) is in our strong allowlist.
    let mut validated = Vec::with_capacity(decoded.len());
    for cfg in decoded {
        let wire = cfg.encode().map_err(|e| {
            NetPrivacyError::InvalidKeyConfig(format!("KeyConfig re-encode failed: {e}"))
        })?;
        let (first_kdf, first_aead) = parse_primary_symmetric_suite_ids(&wire)?;
        let primary_allowed = ALLOWED_SYMMETRIC_SUITE_SPECS
            .iter()
            .find(|(kdf, aead, _)| *kdf == first_kdf && *aead == first_aead)
            .is_some_and(|(_, _, suite)| cfg.select(*suite).is_ok());
        if primary_allowed {
            validated.push(cfg);
        }
    }

    if validated.is_empty() {
        return Err(NetPrivacyError::InvalidKeyConfig(
            "no OHTTP KeyConfig entry offers an allowlisted primary HPKE symmetric suite"
                .to_string(),
        ));
    }

    Ok(validated)
}

/// Thread-safe store of validated OHTTP `KeyConfig`s supporting atomic rotation.
pub struct OhttpKeyConfigStore {
    configs: RwLock<Vec<KeyConfig>>,
    generation: AtomicU64,
}

impl fmt::Debug for OhttpKeyConfigStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.configs.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("OhttpKeyConfigStore")
            .field("active_configs", &count)
            .field("generation", &self.generation.load(Ordering::SeqCst))
            .finish()
    }
}

impl OhttpKeyConfigStore {
    /// Creates a store initialized from validated `application/ohttp-keys` bytes.
    pub fn from_encoded_keys(encoded: &[u8]) -> Result<Self, NetPrivacyError> {
        let configs = parse_and_validate_key_configs(encoded)?;
        Ok(Self {
            configs: RwLock::new(configs),
            generation: AtomicU64::new(1),
        })
    }

    /// Creates an initially empty store (requests will fetch keys from `key_config_url` or fail closed).
    pub fn empty() -> Self {
        Self {
            configs: RwLock::new(Vec::new()),
            generation: AtomicU64::new(0),
        }
    }

    /// Atomically validates and replaces active `KeyConfig`s (e.g. after gateway key rotation).
    pub fn rotate_from_encoded_keys(&self, encoded: &[u8]) -> Result<u64, NetPrivacyError> {
        let next = parse_and_validate_key_configs(encoded)?;
        let mut guard = self
            .configs
            .write()
            .map_err(|_| NetPrivacyError::RequestFailed("KeyConfig lock poisoned".to_string()))?;
        *guard = next;
        let gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(gen)
    }

    /// Current rotation generation counter (`0` if empty).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Returns the number of currently active validated KeyConfigs.
    pub fn len(&self) -> usize {
        self.configs.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Constructs a single-use RFC 9458 `ClientRequest` from the primary validated `KeyConfig`.
    pub fn new_client_request(&self) -> Result<ClientRequest, NetPrivacyError> {
        let mut cfg = {
            let guard = self.configs.read().map_err(|_| {
                NetPrivacyError::RequestFailed("KeyConfig lock poisoned".to_string())
            })?;
            guard.first().cloned().ok_or_else(|| {
                NetPrivacyError::InvalidKeyConfig(
                    "no active OHTTP KeyConfig available".to_string(),
                )
            })?
        };
        ClientRequest::from_config(&mut cfg)
            .map_err(|e| NetPrivacyError::OhttpCryptoFailed(format!("ClientRequest init: {e}")))
    }
}

/// Configuration for the RFC 9458 OHTTP client transport.
#[derive(Clone)]
pub struct OhttpClientConfig {
    /// Independent OHTTP Relay endpoint URL (e.g. `https://relay.example.org/ohttp-relay`).
    pub relay_url: String,
    /// Optional URL returning `application/ohttp-keys` for initial bootstrap and automatic key rotation.
    ///
    /// Security rule (clearnet OHTTP): when a distinct `gateway_url` is configured, `key_config_url`
    /// MUST NOT dial the OHTTP Gateway host directly — fetch key configs via the Relay/CDN or over Tor.
    pub key_config_url: Option<String>,
    /// Optional configured OHTTP Gateway URL used to enforce non-collusion (`relay_host != gateway_host`)
    /// and non-gateway `key_config_url` hygiene (`key_config_host != gateway_host` on clearnet).
    pub gateway_url: Option<String>,
    /// Per-request network timeout.
    pub timeout: Duration,
    /// Maximum allowed inner request body size in bytes.
    pub max_request_bytes: usize,
    /// Maximum allowed encapsulated/decapsulated response body size in bytes.
    pub max_response_bytes: usize,
    /// RFC 9292 fixed-size BHTTP padding bucket (`4_096` or `8_192` bytes; default `4_096`).
    pub padding_bucket_bytes: usize,
    /// Explicitly permits `http://127.0.0.1` / `http://[::1]` for local integration tests only.
    /// Production MUST keep this `false` (HTTPS only).
    pub allow_loopback_http: bool,
    /// Explicitly permits `http://*.onion` relay/gateway URLs ONLY when paired with
    /// `ArtiTorTransport` (Tor v3 onion routing provides end-to-end encryption).
    pub allow_onion_http: bool,
}

impl fmt::Debug for OhttpClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OhttpClientConfig")
            .field("relay_host", &redacted_url_host(&self.relay_url))
            .field(
                "key_config_host",
                &self.key_config_url.as_deref().map(redacted_url_host),
            )
            .field(
                "gateway_host",
                &self.gateway_url.as_deref().map(redacted_url_host),
            )
            .field("timeout", &self.timeout)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("padding_bucket_bytes", &self.padding_bucket_bytes)
            .field("allow_loopback_http", &self.allow_loopback_http)
            .field("allow_onion_http", &self.allow_onion_http)
            .finish()
    }
}

impl OhttpClientConfig {
    pub fn new(relay_url: impl Into<String>, key_config_url: Option<String>) -> Self {
        Self {
            relay_url: relay_url.into(),
            key_config_url,
            gateway_url: None,
            timeout: Duration::from_secs(45),
            max_request_bytes: MAX_OHTTP_REQUEST_BYTES,
            max_response_bytes: MAX_OHTTP_RESPONSE_BYTES,
            padding_bucket_bytes: DEFAULT_BHTTP_PADDING_BUCKET_BYTES,
            allow_loopback_http: false,
            allow_onion_http: false,
        }
    }

    /// Associates the configured OHTTP Gateway URL so `validate()` enforces non-collusion and
    /// prevents clearnet `key_config_url` fetches from dialing the Gateway host directly.
    pub fn with_gateway_url(mut self, gateway_url: impl Into<String>) -> Self {
        self.gateway_url = Some(gateway_url.into());
        self
    }

    /// Configures the RFC 9292 fixed-size BHTTP padding bucket (`4_096` or `8_192` bytes).
    pub fn with_padding_bucket_bytes(mut self, bucket_bytes: usize) -> Self {
        self.padding_bucket_bytes = bucket_bytes;
        self
    }

    /// Validates this OHTTP client config under default clearnet hygiene rules (or Tor rules when
    /// `allow_onion_http == true`).
    pub fn validate(&self) -> Result<(), NetPrivacyError> {
        let mode = if self.allow_onion_http {
            TransportMode::EmbeddedArtiTor
        } else {
            TransportMode::HybridOhttpDefault
        };
        self.validate_for_mode(mode)
    }

    /// Validates URLs, size caps, padding bucket, relay/gateway non-collusion, and clearnet
    /// non-gateway `key_config_url` hygiene for the given `TransportMode`.
    pub fn validate_for_mode(&self, mode: TransportMode) -> Result<(), NetPrivacyError> {
        validate_bhttp_padding_bucket(self.padding_bucket_bytes)?;

        let is_clearnet_ohttp = matches!(
            mode,
            TransportMode::HybridOhttpDefault | TransportMode::PlanASplitPlane
        );
        if is_clearnet_ohttp && self.allow_onion_http {
            return Err(NetPrivacyError::InvalidUrl(
                "allow_onion_http requires TransportMode::EmbeddedArtiTor (clearnet OHTTP forbids .onion)"
                    .to_string(),
            ));
        }

        let relay_parsed = validate_privacy_url(
            &self.relay_url,
            self.allow_loopback_http,
            self.allow_onion_http,
        )?;
        let key_parsed = match self.key_config_url {
            Some(ref kurl) => Some(validate_privacy_url(
                kurl,
                self.allow_loopback_http,
                self.allow_onion_http,
            )?),
            None => None,
        };
        let gw_parsed = match self.gateway_url {
            Some(ref gurl) => Some(validate_privacy_url(
                gurl,
                self.allow_loopback_http,
                self.allow_onion_http,
            )?),
            None => None,
        };

        if let Some(ref gw) = gw_parsed {
            let relay_host = canonical_url_host(&relay_parsed);
            let gw_host = canonical_url_host(gw);
            if !self.allow_loopback_http && !relay_host.is_empty() && relay_host == gw_host {
                return Err(NetPrivacyError::InvalidUrl(
                    "OHTTP relay and gateway MUST be hosted by independent operators (identical host rejected)"
                        .to_string(),
                ));
            }
            // Clearnet non-gateway KeyConfig hygiene: when distinct Relay/Gateway URLs are
            // configured on clearnet, NEVER dial the Gateway host directly for `key_config_url`
            // (doing so leaks the user's clearnet IP to the Gateway during key rotation).
            if is_clearnet_ohttp
                && !self.allow_onion_http
                && !gw_host.is_empty()
                && relay_host != gw_host
            {
                if let Some(ref key_url) = key_parsed {
                    if canonical_url_host(key_url) == gw_host {
                        return Err(NetPrivacyError::InvalidUrl(
                            "clearnet OHTTP key_config_url MUST NOT dial the OHTTP gateway host directly; fetch key configs via the OHTTP relay/CDN or over Tor"
                                .to_string(),
                        ));
                    }
                }
            }
        }

        if self.max_request_bytes == 0 || self.max_request_bytes > MAX_OHTTP_REQUEST_BYTES {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: self.max_request_bytes,
                limit: MAX_OHTTP_REQUEST_BYTES,
            });
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > MAX_OHTTP_RESPONSE_BYTES {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: self.max_response_bytes,
                limit: MAX_OHTTP_RESPONSE_BYTES,
            });
        }
        Ok(())
    }
}

/// Raw outer HTTP response returned by an OHTTP Relay.
#[derive(Clone)]
pub struct OuterRelayResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Abstraction for sending encapsulated OHTTP bytes to an independent OHTTP Relay
/// (and fetching `application/ohttp-keys`).
///
/// Implemented by:
/// - `HttpOhttpRelaySender` (Default Everyday Mode: `reqwest` + `rustls-tls`, zero cookies, zero redirects),
/// - `ArtiTorTransport` (Maximum Privacy Mode: OHTTP over Tor to a `.onion` OHTTP Gateway!).
#[async_trait]
pub trait OhttpRelaySender: Send + Sync {
    async fn post_ohttp_request(
        &self,
        isolation: CompartmentIsolationKey,
        relay_url: &str,
        encapsulated_request: &[u8],
        max_response_bytes: usize,
    ) -> Result<OuterRelayResponse, NetPrivacyError>;

    async fn fetch_key_configs(
        &self,
        isolation: CompartmentIsolationKey,
        key_config_url: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, NetPrivacyError>;

    /// Rotates any underlying Tor circuit for `isolation` on retryable read-only failures.
    fn rotate_circuit(&self, _isolation: CompartmentIsolationKey) {}
}

/// Pure-Rust zero-OpenSSL (`reqwest` + `rustls-tls`) outer OHTTP relay sender.
///
/// Hardened against outer metadata leaks:
/// - No cookies (`cookie_store` disabled)
/// - No automatic HTTP redirects (`Policy::none()` — prevents relay redirecting to clearnet)
/// - No `Referer` header (`.referer(false)`)
/// - No `User-Agent` header omitted cleanly (avoiding both identifying UAs and empty-UA fingerprints)
/// - Strict HTTPS-only enforcement in production (`.https_only(!allow_loopback_http)`) + `.onion` blocked
/// - Streaming bounded response reader preventing OOM DoS on oversized responses.
pub struct HttpOhttpRelaySender {
    http: reqwest::Client,
    allow_loopback_http: bool,
}

impl HttpOhttpRelaySender {
    pub fn new(timeout: Duration) -> Result<Self, NetPrivacyError> {
        Self::with_loopback_http(timeout, false)
    }

    pub fn with_loopback_http(
        timeout: Duration,
        allow_loopback_http: bool,
    ) -> Result<Self, NetPrivacyError> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .https_only(!allow_loopback_http)
            .timeout(timeout)
            .no_proxy()
            .build()
            .map_err(|e| {
                NetPrivacyError::RequestFailed(format!(
                    "failed to build OHTTP rustls client: {}",
                    e.without_url()
                ))
            })?;
        Ok(Self {
            http,
            allow_loopback_http,
        })
    }

    async fn read_bounded_body(
        mut resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<(u16, Option<String>, Vec<u8>), NetPrivacyError> {
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        if let Some(cl) = resp.content_length() {
            if cl as usize > max_bytes {
                return Err(NetPrivacyError::PayloadTooLarge {
                    actual: cl as usize,
                    limit: max_bytes,
                });
            }
        }

        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            NetPrivacyError::RequestFailed(format!(
                "failed reading OHTTP response chunk: {}",
                e.without_url()
            ))
        })? {
            let next_len = buf.len().saturating_add(chunk.len());
            if next_len > max_bytes {
                return Err(NetPrivacyError::PayloadTooLarge {
                    actual: next_len,
                    limit: max_bytes,
                });
            }
            buf.extend_from_slice(&chunk);
        }

        Ok((status, content_type, buf))
    }
}

#[async_trait]
impl OhttpRelaySender for HttpOhttpRelaySender {
    async fn post_ohttp_request(
        &self,
        _isolation: CompartmentIsolationKey,
        relay_url: &str,
        encapsulated_request: &[u8],
        max_response_bytes: usize,
    ) -> Result<OuterRelayResponse, NetPrivacyError> {
        // Re-validate URL at dial time: never permit .onion (clearnet DNS leak) or non-HTTPS.
        validate_privacy_url(relay_url, self.allow_loopback_http, false)?;
        let resp = self
            .http
            .post(relay_url)
            .header(reqwest::header::CONTENT_TYPE, MEDIA_TYPE_OHTTP_REQ)
            .header(reqwest::header::ACCEPT, MEDIA_TYPE_OHTTP_RES)
            .body(encapsulated_request.to_vec())
            .send()
            .await
            .map_err(|e| {
                NetPrivacyError::RequestFailed(format!(
                    "OHTTP relay POST to {} failed: {}",
                    redacted_url_host(relay_url),
                    e.without_url()
                ))
            })?;

        let (status, content_type, body) =
            Self::read_bounded_body(resp, max_response_bytes).await?;
        Ok(OuterRelayResponse {
            status,
            content_type,
            body,
        })
    }

    async fn fetch_key_configs(
        &self,
        _isolation: CompartmentIsolationKey,
        key_config_url: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, NetPrivacyError> {
        validate_privacy_url(key_config_url, self.allow_loopback_http, false)?;
        let resp = self
            .http
            .get(key_config_url)
            .header(reqwest::header::ACCEPT, MEDIA_TYPE_OHTTP_KEYS)
            .send()
            .await
            .map_err(|e| {
                NetPrivacyError::RequestFailed(format!(
                    "OHTTP KeyConfig fetch from {} failed: {}",
                    redacted_url_host(key_config_url),
                    e.without_url()
                ))
            })?;

        let (status, ct, body) = Self::read_bounded_body(resp, max_bytes).await?;
        if !(200..300).contains(&status) {
            return Err(NetPrivacyError::OhttpRelayError {
                status,
                reason: "KeyConfig endpoint returned non-2xx status".to_string(),
            });
        }
        if !media_type_matches(ct.as_deref(), MEDIA_TYPE_OHTTP_KEYS) {
            return Err(NetPrivacyError::OhttpRelayError {
                status,
                reason: format!(
                    "expected Content-Type '{MEDIA_TYPE_OHTTP_KEYS}' from OHTTP KeyConfig endpoint"
                ),
            });
        }
        Ok(body)
    }
}

/// Encodes a `PrivacyHttpRequest` into a sanitized RFC 9292 Known-Length BHTTP message
/// padded to the default fixed 4 KiB bucket (`DEFAULT_BHTTP_PADDING_BUCKET_BYTES`).
///
/// Strips ALL identifying headers (`Cookie`, `User-Agent`, `X-Forwarded-For`, etc.) so neither
/// the OHTTP Gateway nor the upstream Solana RPC/relayer sees client fingerprints.
pub fn encode_sanitized_bhttp_request(
    req: &PrivacyHttpRequest,
    allow_loopback_http: bool,
    max_body_bytes: usize,
) -> Result<Vec<u8>, NetPrivacyError> {
    encode_sanitized_bhttp_request_with_options(req, allow_loopback_http, false, max_body_bytes)
}

/// Encodes a `PrivacyHttpRequest` into a sanitized RFC 9292 Known-Length BHTTP message padded to
/// `DEFAULT_BHTTP_PADDING_BUCKET_BYTES` (`4 KiB`), permitting `.onion` inner target URLs ONLY when
/// `allow_onion_http == true` (OHTTP-over-Tor).
pub fn encode_sanitized_bhttp_request_with_options(
    req: &PrivacyHttpRequest,
    allow_loopback_http: bool,
    allow_onion_http: bool,
    max_body_bytes: usize,
) -> Result<Vec<u8>, NetPrivacyError> {
    encode_sanitized_bhttp_request_padded(
        req,
        allow_loopback_http,
        allow_onion_http,
        max_body_bytes,
        DEFAULT_BHTTP_PADDING_BUCKET_BYTES,
    )
}

/// Encodes a `PrivacyHttpRequest` into a sanitized RFC 9292 Known-Length BHTTP message padded
/// with trailing `0x00` bytes (RFC 9292 §3.8) to an exact multiple of `padding_bucket_bytes`
/// (`4_096` or `8_192`).
pub fn encode_sanitized_bhttp_request_padded(
    req: &PrivacyHttpRequest,
    allow_loopback_http: bool,
    allow_onion_http: bool,
    max_body_bytes: usize,
    padding_bucket_bytes: usize,
) -> Result<Vec<u8>, NetPrivacyError> {
    validate_bhttp_padding_bucket(padding_bucket_bytes)?;
    if req.body.len() > max_body_bytes {
        return Err(NetPrivacyError::PayloadTooLarge {
            actual: req.body.len(),
            limit: max_body_bytes,
        });
    }

    let parsed = validate_privacy_url(&req.url, allow_loopback_http, allow_onion_http)?;
    let authority = format_url_authority(&parsed)?;
    let mut path_and_query = parsed.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let mut msg = Message::request(
        req.method.as_str().as_bytes().to_vec(),
        parsed.scheme().as_bytes().to_vec(),
        authority.into_bytes(),
        path_and_query.into_bytes(),
    );

    // Deterministic minimal headers — zero User-Agent, zero Cookie, zero Accept-Language.
    let sanitized_extra = sanitize_privacy_headers(&req.extra_headers);
    let has_accept = sanitized_extra.iter().any(|(name, _)| name == "accept");
    if !has_accept {
        msg.put_header(b"accept".to_vec(), b"application/json".to_vec());
    }
    if let Some(ref ct) = req.content_type {
        let trimmed = ct.trim();
        if !trimmed.is_empty() && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
            msg.put_header(b"content-type".to_vec(), trimmed.as_bytes().to_vec());
        }
    }

    for (name, value) in sanitized_extra {
        if name == "content-type" {
            continue;
        }
        msg.put_header(name.into_bytes(), value.into_bytes());
    }

    if !req.body.is_empty() {
        msg.write_content(&req.body);
    }

    let mut wire = Vec::with_capacity(req.body.len().max(padding_bucket_bytes) + 128);
    msg.write_bhttp(Mode::KnownLength, &mut wire)
        .map_err(|e| NetPrivacyError::BhttpError(format!("encode BHTTP request: {e}")))?;

    let max_padded = max_body_bytes.saturating_add(OHTTP_BHTTP_PADDING_OVERHEAD_BYTES);
    pad_bhttp_to_fixed_bucket(&mut wire, padding_bucket_bytes, max_padded)?;
    Ok(wire)
}

/// Decodes an RFC 9292 BHTTP response back into `PrivacyHttpResponse`, enforcing strict zero
/// trailing padding (RFC 9292 §3.8) and response size cap.
pub fn decode_bhttp_response(
    bhttp_bytes: &[u8],
    max_response_bytes: usize,
) -> Result<PrivacyHttpResponse, NetPrivacyError> {
    if bhttp_bytes.len() > max_response_bytes.saturating_add(OHTTP_WIRE_OVERHEAD_BYTES) {
        return Err(NetPrivacyError::PayloadTooLarge {
            actual: bhttp_bytes.len(),
            limit: max_response_bytes,
        });
    }
    let mut cursor = Cursor::new(bhttp_bytes);
    let msg = Message::read_bhttp(&mut cursor)
        .map_err(|e| NetPrivacyError::BhttpError(format!("decode BHTTP response: {e}")))?;
    verify_trailing_bhttp_padding_zero(bhttp_bytes, cursor.position() as usize)?;

    let status = msg
        .control()
        .status()
        .ok_or_else(|| NetPrivacyError::BhttpError("BHTTP payload is not a response".to_string()))?
        .code();

    if msg.content().len() > max_response_bytes {
        return Err(NetPrivacyError::PayloadTooLarge {
            actual: msg.content().len(),
            limit: max_response_bytes,
        });
    }

    let content_type = msg
        .header()
        .get(b"content-type")
        .and_then(|v| std::str::from_utf8(v).ok())
        .map(ToString::to_string);
    let content_range = msg
        .header()
        .get(b"content-range")
        .and_then(|v| std::str::from_utf8(v).ok())
        .map(ToString::to_string);
    let retry_after_secs = crate::parse_retry_after_secs(
        msg.header()
            .get(b"retry-after")
            .and_then(|v| std::str::from_utf8(v).ok()),
    );

    Ok(PrivacyHttpResponse {
        status,
        content_type,
        content_range,
        retry_after_secs,
        body: msg.content().to_vec(),
    })
}

fn format_url_authority(url: &Url) -> Result<String, NetPrivacyError> {
    let host = url
        .host_str()
        .ok_or_else(|| NetPrivacyError::InvalidUrl("missing URL host".to_string()))?;
    Ok(match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    })
}

fn is_key_rotation_problem(resp: &OuterRelayResponse) -> bool {
    if resp.status != 400 && resp.status != 422 {
        return false;
    }
    let is_problem_json =
        media_type_matches(resp.content_type.as_deref(), "application/problem+json");
    if is_problem_json {
        if let Ok(text) = std::str::from_utf8(&resp.body) {
            if text.contains("ohttp-key") {
                return true;
            }
        }
    }
    false
}

/// Real RFC 9458 OHTTP client transport implementing `PrivacyTransport`.
///
/// Supports:
/// - HPKE encapsulation (`ohttp` + `rust-hpke`) of sanitized BHTTP messages (`bhttp`),
/// - KeyConfig validation and single bounded automatic refresh on gateway key rotation,
/// - Composable outer `OhttpRelaySender` (direct `rustls` HTTPS relay OR Arti Tor `.onion` gateway),
/// - Strict fail-closed behavior (zero fallback to direct clearnet target requests).
pub struct OhttpTransport {
    config: OhttpClientConfig,
    keys: Arc<OhttpKeyConfigStore>,
    /// When `true` (default for `.onion` Gateway Plane 2 transports with dynamic `key_config_url`),
    /// partitions `OhttpKeyConfigStore` strictly per `CompartmentIsolationKey` (and one-shot uncached
    /// for `EphemeralOperation`), defeating RFC 9458 §8.1 cross-compartment key-tagging attacks.
    compartment_isolated_keys: bool,
    compartment_keys: Mutex<HashMap<CompartmentIsolationKey, Arc<OhttpKeyConfigStore>>>,
    cancel_check: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    sender: Arc<dyn OhttpRelaySender>,
    mode: TransportMode,
}

impl OhttpTransport {
    /// Creates a standard everyday OHTTP transport using pure-Rust `rustls` outer HTTP.
    pub fn new(
        config: OhttpClientConfig,
        keys: Arc<OhttpKeyConfigStore>,
    ) -> Result<Self, NetPrivacyError> {
        if config.allow_onion_http {
            return Err(NetPrivacyError::InvalidUrl(
                "allow_onion_http requires EmbeddedArtiTor sender (cannot dial .onion over clearnet HTTP)"
                    .to_string(),
            ));
        }
        config.validate_for_mode(TransportMode::HybridOhttpDefault)?;
        let sender = Arc::new(HttpOhttpRelaySender::with_loopback_http(
            config.timeout,
            config.allow_loopback_http,
        )?);
        Ok(Self {
            config,
            keys,
            compartment_isolated_keys: false,
            compartment_keys: Mutex::new(HashMap::new()),
            cancel_check: None,
            sender,
            mode: TransportMode::HybridOhttpDefault,
        })
    }

    /// Creates an OHTTP transport with a custom outer `OhttpRelaySender` (e.g., Arti Tor `.onion`
    /// gateway sender or deterministic test relay).
    ///
    /// Automatically enables strict per-compartment key-store isolation whenever
    /// `config.allow_onion_http && config.key_config_url.is_some()` to defeat RFC 9458 §8.1
    /// cross-compartment key-tagging by a malicious `.onion` Gateway.
    pub fn with_sender(
        config: OhttpClientConfig,
        keys: Arc<OhttpKeyConfigStore>,
        sender: Arc<dyn OhttpRelaySender>,
        mode: TransportMode,
    ) -> Result<Self, NetPrivacyError> {
        config.validate_for_mode(mode)?;
        let auto_isolate = config.allow_onion_http && config.key_config_url.is_some();
        Ok(Self {
            config,
            keys,
            compartment_isolated_keys: auto_isolate,
            compartment_keys: Mutex::new(HashMap::new()),
            cancel_check: None,
            sender,
            mode,
        })
    }

    /// Explicitly enables or disables per-compartment `OhttpKeyConfigStore` partitioning
    /// (defeating RFC 9458 §8.1 cross-compartment key-tagging attacks).
    pub fn with_compartment_isolated_keys(mut self, enabled: bool) -> Self {
        self.compartment_isolated_keys = enabled;
        self
    }

    /// Attaches a session cancellation predicate (e.g., vault lock epoch check) checked BEFORE
    /// both initial execution AND any bounded RFC 9458 key-rotation refresh + retry.
    pub fn with_cancel_check(
        mut self,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        self.cancel_check = Some(cancel_check);
        self
    }

    pub fn key_store(&self) -> &Arc<OhttpKeyConfigStore> {
        &self.keys
    }

    pub fn is_compartment_key_isolated(&self) -> bool {
        self.compartment_isolated_keys
    }

    /// Evicts a single compartment's cached OHTTP key store (e.g., on Ghost or Stealth retirement).
    pub fn evict_compartment_key(&self, key: CompartmentIsolationKey) {
        if let Ok(mut guard) = self.compartment_keys.lock() {
            guard.remove(&key);
        }
    }

    /// Clears ALL per-compartment cached OHTTP key stores (e.g., on vault lock or vault switch).
    pub fn clear_compartment_keys(&self) {
        if let Ok(mut guard) = self.compartment_keys.lock() {
            guard.clear();
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_check.as_ref().is_some_and(|f| f())
    }

    fn resolve_key_store_for(
        &self,
        isolation: CompartmentIsolationKey,
    ) -> Result<Arc<OhttpKeyConfigStore>, NetPrivacyError> {
        if !self.compartment_isolated_keys {
            return Ok(Arc::clone(&self.keys));
        }
        // Ephemeral operations NEVER share or cache a key store across calls!
        if matches!(isolation, CompartmentIsolationKey::EphemeralOperation { .. }) {
            return Ok(Arc::new(OhttpKeyConfigStore::empty()));
        }
        let mut guard = self.compartment_keys.lock().map_err(|_| {
            NetPrivacyError::OhttpCryptoFailed("compartment key store mutex poisoned".to_string())
        })?;
        let store = guard
            .entry(isolation)
            .or_insert_with(|| Arc::new(OhttpKeyConfigStore::empty()));
        Ok(Arc::clone(store))
    }

    /// Fetches and validates fresh `application/ohttp-keys` from `key_config_url`, rotating the
    /// active store for `isolation`.
    pub async fn refresh_key_configs(
        &self,
        isolation: CompartmentIsolationKey,
    ) -> Result<u64, NetPrivacyError> {
        let store = self.resolve_key_store_for(isolation)?;
        self.refresh_store_key_configs(isolation, &store).await
    }

    async fn refresh_store_key_configs(
        &self,
        isolation: CompartmentIsolationKey,
        store: &OhttpKeyConfigStore,
    ) -> Result<u64, NetPrivacyError> {
        if self.is_cancelled() {
            return Err(NetPrivacyError::FailClosedUnavailable {
                mode: self.mode,
                reason: "session cancelled / vault locked before refreshing OHTTP KeyConfig"
                    .to_string(),
            });
        }
        let Some(ref url) = self.config.key_config_url else {
            return Err(NetPrivacyError::InvalidKeyConfig(
                "cannot refresh OHTTP KeyConfig: key_config_url is not configured".to_string(),
            ));
        };
        let raw = self
            .sender
            .fetch_key_configs(isolation, url, MAX_KEY_CONFIG_BYTES)
            .await?;
        store.rotate_from_encoded_keys(&raw)
    }

    async fn execute_once(
        &self,
        isolation: CompartmentIsolationKey,
        store: &OhttpKeyConfigStore,
        bhttp_request: &[u8],
    ) -> Result<OuterResult, NetPrivacyError> {
        if self.is_cancelled() {
            return Err(NetPrivacyError::FailClosedUnavailable {
                mode: self.mode,
                reason: "session cancelled / vault locked before sending OHTTP request".to_string(),
            });
        }
        let client_req = store.new_client_request()?;
        let (enc_request, client_resp_ctx) = client_req.encapsulate(bhttp_request).map_err(|e| {
            NetPrivacyError::OhttpCryptoFailed(format!("OHTTP request encapsulation failed: {e}"))
        })?;

        let max_outer = self
            .config
            .max_response_bytes
            .saturating_add(OHTTP_WIRE_OVERHEAD_BYTES);
        let outer = self
            .sender
            .post_ohttp_request(isolation, &self.config.relay_url, &enc_request, max_outer)
            .await?;

        if is_key_rotation_problem(&outer) {
            return Ok(OuterResult::KeyRotationRequired);
        }

        if outer.status != 200 {
            return Err(NetPrivacyError::OhttpRelayError {
                status: outer.status,
                reason: "relay/gateway returned non-200 outer HTTP status".to_string(),
            });
        }

        let ct_valid = media_type_matches(outer.content_type.as_deref(), MEDIA_TYPE_OHTTP_RES);
        if !ct_valid {
            return Err(NetPrivacyError::OhttpRelayError {
                status: outer.status,
                reason: format!("expected Content-Type '{MEDIA_TYPE_OHTTP_RES}' from OHTTP relay"),
            });
        }

        let bhttp_resp = client_resp_ctx.decapsulate(&outer.body).map_err(|e| {
            NetPrivacyError::OhttpCryptoFailed(format!("OHTTP response decapsulation failed: {e}"))
        })?;
        let decoded = decode_bhttp_response(&bhttp_resp, self.config.max_response_bytes)?;
        Ok(OuterResult::Decoded(decoded))
    }
}

enum OuterResult {
    Decoded(PrivacyHttpResponse),
    KeyRotationRequired,
}

#[async_trait]
impl PrivacyTransport for OhttpTransport {
    fn mode(&self) -> TransportMode {
        self.mode
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        let allow_onion_inner =
            self.config.allow_onion_http && matches!(self.mode, TransportMode::EmbeddedArtiTor);
        let bhttp_request = encode_sanitized_bhttp_request_padded(
            &request,
            self.config.allow_loopback_http,
            allow_onion_inner,
            self.config.max_request_bytes,
            self.config.padding_bucket_bytes,
        )?;

        if self.is_cancelled() {
            return Err(NetPrivacyError::FailClosedUnavailable {
                mode: self.mode,
                reason: "session cancelled / vault locked before sending OHTTP request".to_string(),
            });
        }

        let store = self.resolve_key_store_for(isolation)?;
        if store.is_empty() {
            if self.config.key_config_url.is_some() {
                self.refresh_store_key_configs(isolation, &store).await?;
            } else {
                return Err(NetPrivacyError::FailClosedUnavailable {
                    mode: self.mode,
                    reason: "OHTTP KeyConfig store is empty and no key_config_url configured"
                        .to_string(),
                });
            }
        }

        match self.execute_once(isolation, &store, &bhttp_request).await? {
            OuterResult::Decoded(resp) => Ok(resp),
            OuterResult::KeyRotationRequired => {
                if self.is_cancelled() {
                    return Err(NetPrivacyError::FailClosedUnavailable {
                        mode: self.mode,
                        reason: "session cancelled / vault locked before OHTTP key-rotation retry"
                            .to_string(),
                    });
                }
                // Bounded single rotation retry: fetch rotated keys once, re-encapsulate, never loop.
                if self.config.key_config_url.is_none() {
                    return Err(NetPrivacyError::OhttpRelayError {
                        status: 400,
                        reason: "gateway reported stale OHTTP KeyConfig and no key_config_url is configured".to_string(),
                    });
                }
                self.refresh_store_key_configs(isolation, &store).await?;
                match self.execute_once(isolation, &store, &bhttp_request).await? {
                    OuterResult::Decoded(resp) => Ok(resp),
                    OuterResult::KeyRotationRequired => Err(NetPrivacyError::OhttpRelayError {
                        status: 400,
                        reason: "gateway rejected OHTTP KeyConfig even after refresh".to_string(),
                    }),
                }
            }
        }
    }

    fn rotate_circuit(&self, isolation: CompartmentIsolationKey) {
        self.sender.rotate_circuit(isolation);
    }
}

/// Decapsulated inner HTTP request handed to a `GatewayForwarder` inside `OhttpGatewayServer`.
#[derive(Debug, Clone)]
pub struct DecapsulatedInnerRequest {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Decapsulated inner HTTP response returned by a `GatewayForwarder` to be encapsulated via OHTTP.
#[derive(Debug, Clone)]
pub struct GatewayInnerResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub content_range: Option<String>,
    pub retry_after_secs: Option<u64>,
    pub body: Vec<u8>,
}

/// Async handler invoked by `OhttpGatewayServer` after decapsulating an OHTTP request.
#[async_trait]
pub trait GatewayForwarder: Send + Sync {
    async fn handle(
        &self,
        req: DecapsulatedInnerRequest,
    ) -> Result<GatewayInnerResponse, NetPrivacyError>;
}

/// Stateless RFC 9458 OHTTP Gateway server supporting multi-key decapsulation, live key rotation,
/// and RFC 9292 fixed-size BHTTP response padding (`4 KiB` / `8 KiB`).
///
/// Decapsulates `message/ohttp-req` requests, decodes RFC 9292 BHTTP (enforcing strict `0x00`
/// trailing padding), invokes `GatewayForwarder`, encodes & pads the BHTTP response to a fixed
/// bucket multiple, and encapsulates `message/ohttp-res`.
#[derive(Clone)]
pub struct OhttpGatewayServer {
    servers: Arc<RwLock<Vec<(u8, Server)>>>,
    forwarder: Arc<dyn GatewayForwarder>,
    max_request_bytes: usize,
    padding_bucket_bytes: usize,
}

impl OhttpGatewayServer {
    /// Creates a new stateless OHTTP gateway with a freshly generated X25519-HKDF-SHA256 keypair
    /// and default 4 KiB RFC 9292 BHTTP response padding.
    pub fn generate_new(
        key_id: u8,
        forwarder: Arc<dyn GatewayForwarder>,
    ) -> Result<Self, NetPrivacyError> {
        let cfg = KeyConfig::new(key_id, Kem::X25519Sha256, default_gateway_suites())
            .map_err(|e| NetPrivacyError::OhttpCryptoFailed(format!("KeyConfig::new: {e}")))?;
        let server = Server::new(cfg)
            .map_err(|e| NetPrivacyError::OhttpCryptoFailed(format!("Server::new: {e}")))?;
        Ok(Self {
            servers: Arc::new(RwLock::new(vec![(key_id, server)])),
            forwarder,
            max_request_bytes: MAX_OHTTP_REQUEST_BYTES,
            padding_bucket_bytes: DEFAULT_BHTTP_PADDING_BUCKET_BYTES,
        })
    }

    /// Configures the gateway's fixed-size BHTTP response padding bucket (`4_096` or `8_192` bytes).
    pub fn with_padding_bucket_bytes(mut self, bucket_bytes: usize) -> Result<Self, NetPrivacyError> {
        self.padding_bucket_bytes = validate_bhttp_padding_bucket(bucket_bytes)?;
        Ok(self)
    }

    /// Configures the gateway's maximum accepted inner request body size.
    pub fn with_max_request_bytes(mut self, max_request_bytes: usize) -> Result<Self, NetPrivacyError> {
        if max_request_bytes == 0 || max_request_bytes > MAX_OHTTP_REQUEST_BYTES {
            return Err(NetPrivacyError::PayloadTooLarge {
                actual: max_request_bytes,
                limit: MAX_OHTTP_REQUEST_BYTES,
            });
        }
        self.max_request_bytes = max_request_bytes;
        Ok(self)
    }

    pub fn padding_bucket_bytes(&self) -> usize {
        self.padding_bucket_bytes
    }

    pub fn max_request_bytes(&self) -> usize {
        self.max_request_bytes
    }

    /// Returns the RFC 9458 `application/ohttp-keys` encoded list of active public key configs.
    pub fn encoded_key_config_list(&self) -> Result<Vec<u8>, NetPrivacyError> {
        let guard = self
            .servers
            .read()
            .map_err(|_| NetPrivacyError::RequestFailed("gateway key lock poisoned".to_string()))?;
        let configs: Vec<KeyConfig> = guard.iter().map(|(_, s)| s.config().clone()).collect();
        KeyConfig::encode_list(&configs)
            .map_err(|e| NetPrivacyError::OhttpCryptoFailed(format!("KeyConfig::encode_list: {e}")))
    }

    /// Rotates the gateway to a fresh X25519 keypair with `new_key_id`.
    ///
    /// When `retain_previous` is `false`, old key IDs are immediately rejected with RFC 9458
    /// `ohttp-key` problem responses (triggering client key rotation).
    pub fn rotate_key(
        &self,
        new_key_id: u8,
        retain_previous: bool,
    ) -> Result<Vec<u8>, NetPrivacyError> {
        let max_retained = if retain_previous { usize::MAX } else { 1 };
        self.rotate_key_keeping_last(new_key_id, max_retained)
    }

    /// Rotates the gateway to a fresh X25519 keypair with `new_key_id`, keeping at most
    /// `max_retained` newest active keys (at least 1) so periodic rotations never grow unboundedly.
    pub fn rotate_key_keeping_last(
        &self,
        new_key_id: u8,
        max_retained: usize,
    ) -> Result<Vec<u8>, NetPrivacyError> {
        let keep = max_retained.max(1);
        let cfg = KeyConfig::new(new_key_id, Kem::X25519Sha256, default_gateway_suites())
            .map_err(|e| NetPrivacyError::OhttpCryptoFailed(format!("KeyConfig::new: {e}")))?;
        let server = Server::new(cfg)
            .map_err(|e| NetPrivacyError::OhttpCryptoFailed(format!("Server::new: {e}")))?;
        let mut guard = self
            .servers
            .write()
            .map_err(|_| NetPrivacyError::RequestFailed("gateway key lock poisoned".to_string()))?;
        guard.retain(|(id, _)| *id != new_key_id);
        guard.insert(0, (new_key_id, server));
        if guard.len() > keep {
            guard.truncate(keep);
        }
        let configs: Vec<KeyConfig> = guard.iter().map(|(_, s)| s.config().clone()).collect();
        KeyConfig::encode_list(&configs)
            .map_err(|e| NetPrivacyError::OhttpCryptoFailed(format!("KeyConfig::encode_list: {e}")))
    }

    /// Processes a raw encapsulated `message/ohttp-req` payload and returns an `OuterRelayResponse`.
    pub async fn handle_encapsulated(&self, enc_request: &[u8]) -> OuterRelayResponse {
        if enc_request.is_empty() {
            return problem_response(400, "empty OHTTP request", false);
        }
        if enc_request.len() > self.max_request_bytes.saturating_add(OHTTP_WIRE_OVERHEAD_BYTES) {
            return problem_response(413, "OHTTP request exceeds cap", false);
        }

        let key_id = enc_request[0];
        let matched_server = {
            let Ok(guard) = self.servers.read() else {
                return problem_response(500, "gateway key store unavailable", false);
            };
            guard
                .iter()
                .find(|(id, _)| *id == key_id)
                .map(|(_, s)| s.clone())
        };

        let Some(server) = matched_server else {
            return problem_response(400, "unknown or rotated OHTTP key_id", true);
        };

        let (plaintext_bhttp, server_resp_ctx) = match server.decapsulate(enc_request) {
            Ok(pair) => pair,
            Err(_) => {
                return problem_response(400, "OHTTP decapsulation failed", true);
            }
        };

        let mut cursor = Cursor::new(plaintext_bhttp.as_slice());
        let msg = match Message::read_bhttp(&mut cursor) {
            Ok(m) => m,
            Err(_) => return problem_response(400, "malformed inner BHTTP request", false),
        };
        if verify_trailing_bhttp_padding_zero(&plaintext_bhttp, cursor.position() as usize).is_err()
        {
            return problem_response(400, "invalid non-zero BHTTP trailing padding", false);
        }

        let (method, scheme, authority, path) = match msg.control() {
            ControlData::Request {
                method,
                scheme,
                authority,
                path,
            } => (
                String::from_utf8_lossy(method).to_string(),
                String::from_utf8_lossy(scheme).to_string(),
                String::from_utf8_lossy(authority).to_string(),
                String::from_utf8_lossy(path).to_string(),
            ),
            ControlData::Response(_) => {
                return problem_response(400, "inner BHTTP message is not a request", false);
            }
        };

        let mut headers = BTreeMap::new();
        for f in msg.header().fields() {
            headers.insert(
                String::from_utf8_lossy(f.name()).to_ascii_lowercase(),
                String::from_utf8_lossy(f.value()).to_string(),
            );
        }

        let inner_req = DecapsulatedInnerRequest {
            method,
            scheme,
            authority,
            path,
            headers,
            body: msg.content().to_vec(),
        };

        let inner_resp = match self.forwarder.handle(inner_req).await {
            Ok(r) if r.body.len() <= MAX_OHTTP_RESPONSE_BYTES => r,
            Ok(_) => GatewayInnerResponse {
                status: 502,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: br#"{"error":"upstream_response_too_large"}"#.to_vec(),
            },
            Err(_) => GatewayInnerResponse {
                status: 502,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: br#"{"error":"upstream_gateway_error"}"#.to_vec(),
            },
        };

        let status_code = StatusCode::try_from(inner_resp.status)
            .unwrap_or_else(|_| StatusCode::try_from(502u16).expect("502 is a valid status code"));
        let mut resp_msg = Message::response(status_code);
        if let Some(ct) = inner_resp.content_type {
            let trimmed = ct.trim();
            if !trimmed.is_empty() && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                resp_msg.put_header(b"content-type".to_vec(), trimmed.as_bytes().to_vec());
            }
        }
        if let Some(cr) = inner_resp.content_range {
            let trimmed = cr.trim();
            if !trimmed.is_empty() && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                resp_msg.put_header(b"content-range".to_vec(), trimmed.as_bytes().to_vec());
            }
        }
        if let Some(ra) = inner_resp.retry_after_secs {
            let bounded = ra.min(crate::MAX_RETRY_AFTER_SECS);
            resp_msg.put_header(b"retry-after".to_vec(), bounded.to_string().into_bytes());
        }
        if !inner_resp.body.is_empty() {
            resp_msg.write_content(&inner_resp.body);
        }
        let mut bhttp_resp_wire =
            Vec::with_capacity(inner_resp.body.len().max(self.padding_bucket_bytes) + 64);
        if resp_msg
            .write_bhttp(Mode::KnownLength, &mut bhttp_resp_wire)
            .is_err()
        {
            return problem_response(500, "failed encoding inner BHTTP response", false);
        }

        let max_padded_resp =
            MAX_OHTTP_RESPONSE_BYTES.saturating_add(OHTTP_BHTTP_PADDING_OVERHEAD_BYTES);
        if pad_bhttp_to_fixed_bucket(
            &mut bhttp_resp_wire,
            self.padding_bucket_bytes,
            max_padded_resp,
        )
        .is_err()
        {
            return problem_response(502, "padded BHTTP response exceeds cap", false);
        }

        match server_resp_ctx.encapsulate(&bhttp_resp_wire) {
            Ok(enc_resp) => OuterRelayResponse {
                status: 200,
                content_type: Some(MEDIA_TYPE_OHTTP_RES.to_string()),
                body: enc_resp,
            },
            Err(_) => problem_response(500, "OHTTP response encapsulation failed", false),
        }
    }

    /// Spawns a local HTTP/1.1 `hyper` test server exposing:
    /// - `GET /ohttp-keys` (`application/ohttp-keys`)
    /// - `POST /ohttp-relay` (`message/ohttp-req` -> `message/ohttp-res`)
    ///
    /// Strictly binds `127.0.0.1:0` (ephemeral loopback port for integration tests).
    pub async fn spawn_local_test_server(
        self,
    ) -> Result<(SocketAddr, JoinHandle<()>), NetPrivacyError> {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            NetPrivacyError::RequestFailed(format!("failed binding local OHTTP test server: {e}"))
        })?;
        let addr = listener.local_addr().map_err(|e| {
            NetPrivacyError::RequestFailed(format!("failed reading local addr: {e}"))
        })?;
        let gw = Arc::new(self);

        let handle = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let gw_conn = Arc::clone(&gw);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let gw_req = Arc::clone(&gw_conn);
                        async move { handle_http_gateway_request(gw_req, req).await }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Ok((addr, handle))
    }
}

/// Reusable stateless HTTP/1.1 RFC 9458 Gateway request handler (`GET /ohttp-keys`,
/// `POST /ohttp-relay`, `GET /healthz`) enforcing strict media types and streaming body caps.
///
/// Zero PII logging: never inspects or logs client IP, headers, or decapsulated payloads.
pub async fn handle_http_gateway_request(
    gw: Arc<OhttpGatewayServer>,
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
        return match gw.encoded_key_config_list() {
            Ok(bytes) => Ok(Response::builder()
                .status(200)
                .header("content-type", MEDIA_TYPE_OHTTP_KEYS)
                .header("cache-control", "public, max-age=300")
                .body(Full::new(Bytes::from(bytes)))
                .expect("static response")),
            Err(_) => Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from_static(b"key config error")))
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

        let body_limit = gw
            .max_request_bytes
            .saturating_add(OHTTP_WIRE_OVERHEAD_BYTES);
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
                        br#"{"title":"OHTTP request exceeds cap","status":413}"#,
                    )))
                    .expect("static response"));
            }
        }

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
                            br#"{"title":"OHTTP request exceeds cap","status":413}"#,
                        )))
                        .expect("static response"));
                }
                return Ok(Response::builder()
                    .status(400)
                    .body(Full::new(Bytes::from_static(b"failed reading body")))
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

        let out = gw.handle_encapsulated(&body_bytes).await;
        let mut builder = Response::builder().status(out.status);
        if let Some(ct) = out.content_type {
            builder = builder.header("content-type", ct);
        }
        return Ok(builder
            .body(Full::new(Bytes::from(out.body)))
            .expect("valid response"));
    }

    Ok(Response::builder()
        .status(404)
        .body(Full::new(Bytes::from_static(b"not found")))
        .expect("static response"))
}

fn problem_response(status: u16, title: &str, key_mismatch: bool) -> OuterRelayResponse {
    let body = if key_mismatch {
        serde_json::json!({
            "type": PROBLEM_TYPE_OHTTP_KEY,
            "title": title,
            "status": status,
        })
        .to_string()
        .into_bytes()
    } else {
        serde_json::json!({
            "title": title,
            "status": status,
        })
        .to_string()
        .into_bytes()
    };
    OuterRelayResponse {
        status,
        content_type: Some("application/problem+json".to_string()),
        body,
    }
}

/// In-memory HTTP/1.1 `hyper` client -> `OhttpGatewayServer` sender over `tokio::io::duplex`.
///
/// Exercises the full RFC 9458 HTTP/1.1 wire protocol (`POST /ohttp-relay`, `GET /ohttp-keys`,
/// `message/ohttp-req`, `message/ohttp-res`, `application/ohttp-keys`, `application/problem+json`,
/// streaming body size caps) without opening any OS TCP sockets (works identically in restricted
/// Windows AppContainer sandboxes and CI).
pub struct DuplexGatewayRelaySender {
    gateway: Arc<OhttpGatewayServer>,
    offline: std::sync::atomic::AtomicBool,
}

impl DuplexGatewayRelaySender {
    pub fn new(gateway: OhttpGatewayServer) -> Self {
        Self {
            gateway: Arc::new(gateway),
            offline: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::SeqCst);
    }

    async fn dispatch_http1(
        &self,
        req: Request<Full<Bytes>>,
        max_response_bytes: usize,
    ) -> Result<OuterRelayResponse, NetPrivacyError> {
        if self.offline.load(Ordering::SeqCst) {
            return Err(NetPrivacyError::RequestFailed(
                "OHTTP relay offline (fail-closed)".to_string(),
            ));
        }
        let (client_end, server_end) = tokio::io::duplex(256 * 1024);
        let gw = Arc::clone(&self.gateway);
        tokio::spawn(async move {
            let io = TokioIo::new(server_end);
            let svc = service_fn(move |r: Request<Incoming>| {
                let gw_req = Arc::clone(&gw);
                async move { handle_http_gateway_request(gw_req, r).await }
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_end))
            .await
            .map_err(|e| NetPrivacyError::RequestFailed(format!("duplex HTTP/1.1 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| NetPrivacyError::RequestFailed(format!("duplex HTTP/1.1 send: {e}")))?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        let mut body_stream = resp.into_body();
        let mut collected = Vec::new();
        while let Some(frame_res) = body_stream.frame().await {
            let frame = frame_res.map_err(|e| {
                NetPrivacyError::RequestFailed(format!("duplex HTTP/1.1 body read: {e}"))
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
        Ok(OuterRelayResponse {
            status,
            content_type,
            body: collected,
        })
    }
}

#[async_trait]
impl OhttpRelaySender for DuplexGatewayRelaySender {
    async fn post_ohttp_request(
        &self,
        _isolation: CompartmentIsolationKey,
        relay_url: &str,
        encapsulated_request: &[u8],
        max_response_bytes: usize,
    ) -> Result<OuterRelayResponse, NetPrivacyError> {
        let parsed = Url::parse(relay_url)
            .map_err(|e| NetPrivacyError::InvalidUrl(format!("invalid relay url: {e}")))?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(parsed.path())
            .header(hyper::header::HOST, parsed.host_str().unwrap_or("relay"))
            .header(hyper::header::CONTENT_TYPE, MEDIA_TYPE_OHTTP_REQ)
            .header(hyper::header::ACCEPT, MEDIA_TYPE_OHTTP_RES)
            .body(Full::new(Bytes::from(encapsulated_request.to_vec())))
            .map_err(|e| NetPrivacyError::RequestFailed(format!("build OHTTP req: {e}")))?;
        self.dispatch_http1(req, max_response_bytes).await
    }

    async fn fetch_key_configs(
        &self,
        _isolation: CompartmentIsolationKey,
        key_config_url: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, NetPrivacyError> {
        let parsed = Url::parse(key_config_url)
            .map_err(|e| NetPrivacyError::InvalidUrl(format!("invalid key_config url: {e}")))?;
        let req = Request::builder()
            .method(Method::GET)
            .uri(parsed.path())
            .header(hyper::header::HOST, parsed.host_str().unwrap_or("relay"))
            .header(hyper::header::ACCEPT, MEDIA_TYPE_OHTTP_KEYS)
            .body(Full::new(Bytes::new()))
            .map_err(|e| NetPrivacyError::RequestFailed(format!("build keys req: {e}")))?;
        let resp = self.dispatch_http1(req, max_bytes).await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::OhttpRelayError {
                status: resp.status,
                reason: "KeyConfig endpoint returned non-2xx status".to_string(),
            });
        }
        Ok(resp.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PrivacyHttpMethod;
    use std::sync::Mutex;

    struct RecordingForwarder {
        captured_headers: Mutex<Vec<BTreeMap<String, String>>>,
        captured_urls: Mutex<Vec<String>>,
        fixed_response_body: Vec<u8>,
    }

    impl RecordingForwarder {
        fn new(body: Vec<u8>) -> Self {
            Self {
                captured_headers: Mutex::new(Vec::new()),
                captured_urls: Mutex::new(Vec::new()),
                fixed_response_body: body,
            }
        }
    }

    #[async_trait]
    impl GatewayForwarder for RecordingForwarder {
        async fn handle(
            &self,
            req: DecapsulatedInnerRequest,
        ) -> Result<GatewayInnerResponse, NetPrivacyError> {
            self.captured_headers
                .lock()
                .expect("lock")
                .push(req.headers);
            self.captured_urls
                .lock()
                .expect("lock")
                .push(format!("{}://{}{}", req.scheme, req.authority, req.path));
            Ok(GatewayInnerResponse {
                status: 200,
                content_type: Some("application/json".to_string()),
                content_range: None,
                retry_after_secs: None,
                body: self.fixed_response_body.clone(),
            })
        }
    }

    #[tokio::test]
    async fn ohttp_full_roundtrip_strips_identifying_headers_and_handles_key_rotation() {
        let forwarder = Arc::new(RecordingForwarder::new(
            br#"{"jsonrpc":"2.0","result":42,"id":1}"#.to_vec(),
        ));
        let gateway = OhttpGatewayServer::generate_new(7, Arc::clone(&forwarder) as _)
            .expect("generate gateway");
        let initial_keys = gateway.encoded_key_config_list().expect("encode keys");

        let sender = Arc::new(DuplexGatewayRelaySender::new(gateway.clone()));
        let cfg = OhttpClientConfig::new(
            "https://relay.zkwallet.example/ohttp-relay",
            Some("https://relay.zkwallet.example/ohttp-keys".to_string()),
        );
        let key_store =
            Arc::new(OhttpKeyConfigStore::from_encoded_keys(&initial_keys).expect("load keys"));
        let client = OhttpTransport::with_sender(
            cfg,
            Arc::clone(&key_store),
            sender,
            TransportMode::HybridOhttpDefault,
        )
        .expect("ohttp client");

        // Send request attempting to inject identifying headers — they MUST be stripped inside BHTTP!
        let mut hostile_headers = BTreeMap::new();
        hostile_headers.insert("Cookie".to_string(), "session=leak".to_string());
        hostile_headers.insert("User-Agent".to_string(), "LeakBrowser/9.9".to_string());
        hostile_headers.insert("X-Forwarded-For".to_string(), "203.0.113.7".to_string());
        hostile_headers.insert("Referer".to_string(), "https://evil.test".to_string());

        let resp = client
            .send_request(
                CompartmentIsolationKey::PublicSyncStream,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Post,
                    url: "https://api.devnet.solana.com/".to_string(),
                    content_type: Some("application/json".to_string()),
                    body: br#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#.to_vec(),
                    extra_headers: hostile_headers,
                },
            )
            .await
            .expect("OHTTP request must succeed");

        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, br#"{"jsonrpc":"2.0","result":42,"id":1}"#);

        // Verify upstream gateway saw ZERO identifying headers.
        {
            let hdrs = forwarder.captured_headers.lock().expect("lock");
            assert_eq!(hdrs.len(), 1);
            assert!(!hdrs[0].contains_key("cookie"));
            assert!(!hdrs[0].contains_key("user-agent"));
            assert!(!hdrs[0].contains_key("x-forwarded-for"));
            assert!(!hdrs[0].contains_key("referer"));
            assert_eq!(
                hdrs[0].get("content-type").map(String::as_str),
                Some("application/json")
            );
        }

        // Rotate gateway key to key_id=42 WITHOUT retaining old key_id=7.
        // Client holds stale key_id=7, receives RFC 9458 ohttp-key problem, auto-fetches /ohttp-keys,
        // rotates store generation 1 -> 2, and succeeds on the single bounded retry!
        let _rotated_keys = gateway.rotate_key(42, false).expect("rotate gateway key");
        assert_eq!(key_store.generation(), 1);

        let resp2 = client
            .post_json(
                CompartmentIsolationKey::PublicSyncStream,
                "https://api.devnet.solana.com/",
                br#"{"jsonrpc":"2.0","id":1,"method":"getHealth"}"#,
            )
            .await
            .expect("OHTTP auto-rotation retry must succeed");
        assert_eq!(resp2, br#"{"jsonrpc":"2.0","result":42,"id":1}"#);
        assert_eq!(key_store.generation(), 2);
    }

    #[test]
    fn key_config_validator_rejects_malformed_truncated_oversized_and_bad_suites() {
        assert!(parse_and_validate_key_configs(&[]).is_err());
        assert!(parse_and_validate_key_configs(&[0u8; MAX_KEY_CONFIG_BYTES + 1]).is_err());
        assert!(parse_and_validate_key_configs(&[0x00, 0x20, 0x01, 0x02]).is_err());
        // Crafted invalid KEM/cipher-suite bytes
        assert!(parse_and_validate_key_configs(&[
            1, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0xFF, 0xFF, 0xFF, 0xFF
        ])
        .is_err());
        // Valid X25519 KEM (0x0020) with 32B pubkey and invalid 0-length symmetric suites
        let mut empty_suites = vec![1u8, 0x00, 0x20];
        empty_suites.extend_from_slice(&[7u8; 32]);
        empty_suites.extend_from_slice(&[0x00, 0x00]);
        assert!(parse_and_validate_key_configs(&empty_suites).is_err());
    }

    #[tokio::test]
    async fn ohttp_enforces_response_size_cap_and_fails_closed_without_clearnet_fallback() {
        let oversized_body = vec![b'A'; 64 * 1024];
        let forwarder = Arc::new(RecordingForwarder::new(oversized_body));
        let gateway = OhttpGatewayServer::generate_new(1, forwarder).expect("gw");
        let keys = gateway.encoded_key_config_list().expect("keys");
        let sender = Arc::new(DuplexGatewayRelaySender::new(gateway));

        let mut cfg = OhttpClientConfig::new("https://relay.zkwallet.example/ohttp-relay", None);
        cfg.max_response_bytes = 1024; // 1 KiB strict cap
        let store = Arc::new(OhttpKeyConfigStore::from_encoded_keys(&keys).expect("store"));
        let client = OhttpTransport::with_sender(
            cfg,
            store,
            Arc::clone(&sender) as _,
            TransportMode::HybridOhttpDefault,
        )
        .expect("client");

        let err = client
            .post_json(
                CompartmentIsolationKey::PublicSyncStream,
                "https://api.devnet.solana.com/",
                b"{}",
            )
            .await
            .expect_err("oversized OHTTP response must fail closed");
        assert!(matches!(err, NetPrivacyError::PayloadTooLarge { .. }));

        // Take relay offline and confirm request fails closed (never falls back to direct clearnet target).
        sender.set_offline(true);
        let err_closed = client
            .post_json(
                CompartmentIsolationKey::PublicSyncStream,
                "https://api.devnet.solana.com/",
                b"{}",
            )
            .await
            .expect_err("offline relay must fail closed");
        assert!(matches!(err_closed, NetPrivacyError::RequestFailed(_)));
    }

    #[tokio::test]
    async fn gateway_enforces_streaming_body_cap_and_never_turns_invalid_status_into_200() {
        struct BadStatusForwarder;
        #[async_trait]
        impl GatewayForwarder for BadStatusForwarder {
            async fn handle(
                &self,
                _req: DecapsulatedInnerRequest,
            ) -> Result<GatewayInnerResponse, NetPrivacyError> {
                Ok(GatewayInnerResponse {
                    status: 9999, // invalid HTTP status code
                    content_type: Some("application/json".to_string()),
                    content_range: None,
                    retry_after_secs: None,
                    body: br#"{"bad":true}"#.to_vec(),
                })
            }
        }

        let mut gateway = OhttpGatewayServer::generate_new(9, Arc::new(BadStatusForwarder))
            .expect("generate gateway");
        gateway.max_request_bytes = 256; // tiny cap for testing 413
        let keys = gateway.encoded_key_config_list().expect("keys");
        let sender = Arc::new(DuplexGatewayRelaySender::new(gateway));

        // 1. Invalid upstream status (9999) MUST map to 502 (NEVER 200 OK).
        let cfg = OhttpClientConfig::new("https://relay.zkwallet.example/ohttp-relay", None);
        let store = Arc::new(OhttpKeyConfigStore::from_encoded_keys(&keys).expect("store"));
        let client = OhttpTransport::with_sender(
            cfg,
            store,
            Arc::clone(&sender) as _,
            TransportMode::HybridOhttpDefault,
        )
        .expect("client");

        let resp = client
            .send_request(
                CompartmentIsolationKey::PublicSyncStream,
                PrivacyHttpRequest {
                    method: PrivacyHttpMethod::Post,
                    url: "https://api.devnet.solana.com/".to_string(),
                    content_type: Some("application/json".to_string()),
                    body: b"{}".to_vec(),
                    extra_headers: BTreeMap::new(),
                },
            )
            .await
            .expect("decapsulated response");
        assert_eq!(resp.status, 502, "invalid upstream status MUST map to 502, never 200");

        // 2. Oversized outer request MUST be rejected with HTTP 413 at the HTTP layer.
        let huge = vec![0x42u8; 256 + OHTTP_WIRE_OVERHEAD_BYTES + 128];
        let outer = sender
            .post_ohttp_request(
                CompartmentIsolationKey::PublicSyncStream,
                "https://relay.zkwallet.example/ohttp-relay",
                &huge,
                64 * 1024,
            )
            .await
            .expect("HTTP 413 response");
        assert_eq!(outer.status, 413);

        // 3. Clearnet OhttpTransport::new MUST reject https://*.onion relay URLs (M2).
        let onion_cfg = OhttpClientConfig::new("https://gateway.onion/ohttp-relay", None);
        assert!(OhttpTransport::new(onion_cfg, Arc::new(OhttpKeyConfigStore::empty())).is_err());

        // 4. Part A2: Clearnet OhttpClientConfig MUST reject key_config_url dialing the OHTTP
        //    Gateway host directly when distinct Relay/Gateway URLs are configured!
        let leaking_key_cfg = OhttpClientConfig::new(
            "https://relay.operator-a.example/ohttp-relay",
            Some("https://GATEWAY.OPERATOR-B.EXAMPLE./ohttp-keys".to_string()),
        )
        .with_gateway_url("https://gateway.operator-b.example/ohttp-gateway");
        assert!(
            leaking_key_cfg.validate().is_err(),
            "clearnet key_config_url matching distinct gateway host must be rejected"
        );
        assert!(
            OhttpTransport::new(
                leaking_key_cfg.clone(),
                Arc::new(OhttpKeyConfigStore::empty())
            )
            .is_err(),
            "OhttpTransport::new must reject clearnet gateway key_config_url"
        );

        // Relay-hosted or CDN-hosted key_config_url passes clearnet validation.
        let relay_key_cfg = OhttpClientConfig::new(
            "https://relay.operator-a.example/ohttp-relay",
            Some("https://relay.operator-a.example/ohttp-keys".to_string()),
        )
        .with_gateway_url("https://gateway.operator-b.example/ohttp-gateway");
        assert!(relay_key_cfg.validate().is_ok());

        let cdn_key_cfg = OhttpClientConfig::new(
            "https://relay.operator-a.example/ohttp-relay",
            Some("https://keys-cdn.operator-c.example/ohttp-keys".to_string()),
        )
        .with_gateway_url("https://gateway.operator-b.example/ohttp-gateway");
        assert!(cdn_key_cfg.validate().is_ok());

        // Over Tor (`EmbeddedArtiTor`), fetching key_config_url from the Gateway host over Tor
        // preserves client IP separation and is permitted.
        assert!(leaking_key_cfg
            .validate_for_mode(TransportMode::EmbeddedArtiTor)
            .is_ok());

        // M2: `allow_onion_http = true` MUST NEVER bypass HybridOhttpDefault validation (even via `with_sender`).
        let mut forged_hybrid_onion = leaking_key_cfg.clone();
        forged_hybrid_onion.allow_onion_http = true;
        assert!(
            OhttpTransport::with_sender(
                forged_hybrid_onion,
                Arc::new(OhttpKeyConfigStore::empty()),
                Arc::clone(&sender) as _,
                TransportMode::HybridOhttpDefault,
            )
            .is_err(),
            "allow_onion_http=true in HybridOhttpDefault must fail closed"
        );

        // M3: OHTTP-over-Tor (`EmbeddedArtiTor` + `allow_onion_http=true`) MUST permit `.onion`
        // inner RPC URLs inside BHTTP, while clearnet `HybridOhttpDefault` MUST reject `.onion`!
        let onion_rpc_req = PrivacyHttpRequest {
            method: PrivacyHttpMethod::Post,
            url: "http://rpc7777777777777777.onion/rpc".to_string(),
            content_type: Some("application/json".to_string()),
            body: b"{}".to_vec(),
            extra_headers: BTreeMap::new(),
        };
        assert!(
            encode_sanitized_bhttp_request(&onion_rpc_req, false, 4096).is_err(),
            "clearnet BHTTP must reject .onion inner URLs"
        );
        assert!(
            encode_sanitized_bhttp_request_with_options(&onion_rpc_req, false, true, 4096).is_ok(),
            "OHTTP-over-Tor BHTTP must permit .onion inner URLs"
        );
    }

    #[tokio::test]
    async fn rfc9292_fixed_size_bhttp_padding_equalizes_outer_ciphertext_lengths_and_rejects_nonzero_padding() {
        struct EchoSizedForwarder;
        #[async_trait]
        impl GatewayForwarder for EchoSizedForwarder {
            async fn handle(
                &self,
                req: DecapsulatedInnerRequest,
            ) -> Result<GatewayInnerResponse, NetPrivacyError> {
                // Return wildly different response sizes (12B vs 280B vs 1900B) matching request size.
                let resp_len = if req.body.len() < 100 {
                    12
                } else if req.body.len() < 500 {
                    280
                } else {
                    1_900
                };
                Ok(GatewayInnerResponse {
                    status: 206,
                    content_type: Some("application/octet-stream".to_string()),
                    content_range: Some(format!("bytes 0-{}/{resp_len}", resp_len - 1)),
                    retry_after_secs: None,
                    body: vec![0xABu8; resp_len],
                })
            }
        }

        struct CapturingSender {
            inner: DuplexGatewayRelaySender,
            req_ciphertext_lens: Mutex<Vec<usize>>,
            resp_ciphertext_lens: Mutex<Vec<usize>>,
        }

        #[async_trait]
        impl OhttpRelaySender for CapturingSender {
            async fn post_ohttp_request(
                &self,
                isolation: CompartmentIsolationKey,
                relay_url: &str,
                encapsulated_request: &[u8],
                max_response_bytes: usize,
            ) -> Result<OuterRelayResponse, NetPrivacyError> {
                self.req_ciphertext_lens
                    .lock()
                    .expect("lock")
                    .push(encapsulated_request.len());
                let resp = self
                    .inner
                    .post_ohttp_request(isolation, relay_url, encapsulated_request, max_response_bytes)
                    .await?;
                self.resp_ciphertext_lens
                    .lock()
                    .expect("lock")
                    .push(resp.body.len());
                Ok(resp)
            }

            async fn fetch_key_configs(
                &self,
                isolation: CompartmentIsolationKey,
                key_config_url: &str,
                max_bytes: usize,
            ) -> Result<Vec<u8>, NetPrivacyError> {
                self.inner
                    .fetch_key_configs(isolation, key_config_url, max_bytes)
                    .await
            }
        }

        for bucket in [BHTTP_PADDING_BUCKET_4K, BHTTP_PADDING_BUCKET_8K] {
            let gw = OhttpGatewayServer::generate_new(5, Arc::new(EchoSizedForwarder))
                .expect("gw")
                .with_padding_bucket_bytes(bucket)
                .expect("bucket");
            let keys = gw.encoded_key_config_list().expect("keys");
            let sender = Arc::new(CapturingSender {
                inner: DuplexGatewayRelaySender::new(gw),
                req_ciphertext_lens: Mutex::new(Vec::new()),
                resp_ciphertext_lens: Mutex::new(Vec::new()),
            });

            let cfg = OhttpClientConfig::new("https://relay.zkwallet.example/ohttp-relay", None)
                .with_padding_bucket_bytes(bucket);
            let store = Arc::new(OhttpKeyConfigStore::from_encoded_keys(&keys).expect("store"));
            let client = OhttpTransport::with_sender(
                cfg,
                store,
                Arc::clone(&sender) as _,
                TransportMode::HybridOhttpDefault,
            )
            .expect("client");

            for (req_len, expected_resp_len) in [(50usize, 12usize), (300, 280), (2_000, 1_900)] {
                let resp = client
                    .send_request(
                        CompartmentIsolationKey::PublicSyncStream,
                        PrivacyHttpRequest {
                            method: PrivacyHttpMethod::Post,
                            url: "https://api.devnet.solana.com/".to_string(),
                            content_type: Some("application/json".to_string()),
                            body: vec![b'x'; req_len],
                            extra_headers: BTreeMap::new(),
                        },
                    )
                    .await
                    .expect("padded OHTTP roundtrip must succeed");
                assert_eq!(resp.status, 206);
                assert_eq!(resp.body.len(), expected_resp_len);
                assert_eq!(
                    resp.content_range.as_deref(),
                    Some(format!("bytes 0-{}/{expected_resp_len}", expected_resp_len - 1).as_str())
                );
            }

            let req_lens = sender.req_ciphertext_lens.lock().expect("lock").clone();
            let resp_lens = sender.resp_ciphertext_lens.lock().expect("lock").clone();
            assert_eq!(req_lens.len(), 3);
            assert_eq!(resp_lens.len(), 3);
            assert!(
                req_lens.iter().all(|&l| l == req_lens[0]),
                "50B, 300B, and 2,000B inner requests MUST yield identical outer ciphertext lengths for bucket {bucket}: {req_lens:?}"
            );
            assert!(
                resp_lens.iter().all(|&l| l == resp_lens[0]),
                "12B, 280B, and 1,900B inner responses MUST yield identical outer ciphertext lengths for bucket {bucket}: {resp_lens:?}"
            );
            assert!(
                req_lens[0] > bucket,
                "outer HPKE ciphertext must enclose full {bucket}-byte padded BHTTP plaintext"
            );
        }

        // Strict bucket validation rejects invalid buckets (0, 1024, 16384).
        assert!(validate_bhttp_padding_bucket(0).is_err());
        assert!(validate_bhttp_padding_bucket(1024).is_err());
        assert!(validate_bhttp_padding_bucket(16_384).is_err());

        // RFC 9292 §3.8: non-zero trailing padding byte MUST be rejected on decode.
        let mut resp_msg = Message::response(StatusCode::OK);
        resp_msg.write_content(b"ok");
        let mut padded = Vec::new();
        resp_msg
            .write_bhttp(Mode::KnownLength, &mut padded)
            .expect("write");
        pad_bhttp_to_fixed_bucket(&mut padded, BHTTP_PADDING_BUCKET_4K, 16_384).expect("pad");
        assert_eq!(padded.len(), BHTTP_PADDING_BUCKET_4K);
        assert!(decode_bhttp_response(&padded, 1024).is_ok());

        let last = padded.len() - 1;
        padded[last] = 0x01; // corrupt trailing padding byte
        assert!(
            decode_bhttp_response(&padded, 1024).is_err(),
            "non-zero trailing BHTTP padding byte MUST fail closed"
        );
    }
}
