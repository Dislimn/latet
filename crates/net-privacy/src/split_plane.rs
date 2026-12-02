//! Plan A Split-Plane Privacy Network router, strict Plane 1 vs Plane 2 payload enforcement,
//! and CSPRNG write/broadcast jitter (`docs/ARCHITECTURE.md` §7 & Milestone 2.2).
//!
//! Enforces strict two-plane network separation:
//! - **Plane 1 (`TrafficPlane::Plane1PublicGlobalRead`):** Strictly identical-for-everyone global
//!   public reads ONLY (`getSlot`, `getHealth`, `getBlockHeight`, `getEpochInfo`,
//!   `getLatestBlockhash`, shared pool `getSignaturesForAddress`/`getTransaction`/`getAccountInfo`
//!   targeting verified public global tree/config/ALT accounts, and static `GET` circuit artifact
//!   downloads). Routed strictly via independent RFC 9458 OHTTP Relay -> Stateless Gateway.
//! - **Plane 2 (`TrafficPlane::Plane2PrivateCompartment`):** EVERY address-touching read & write
//!   (`GhostCompartment`, `StealthReceive`, `LedgerCold`, `EphemeralOperation`, Chrome Bridge
//!   broadcasts, personal balance/ATA reads, tx status checks, and all Privacy Cash relayer
//!   quotes/writes). Routed strictly via pre-warmed `Arti Tor (6-hop .onion) -> Stateless .onion
//!   Gateway` (or user's self-hosted `.onion` Solana RPC) with per-compartment `IsolationToken`.
//!
//! Non-negotiable fail-closed guarantees:
//! - **Zero Plane Downgrade:** Plane 2 requests NEVER fall back to Plane 1 OHTTP or clearnet.
//! - **Defense-in-Depth Payload Guard:** Even if a caller mistakenly passes `PublicSyncStream`,
//!   sensitive RPC methods (`sendTransaction`, `simulateTransaction`, `getBalance`,
//!   `getTokenAccountsByOwner`, `getSignatureStatuses`, `getMultipleAccounts`, arbitrary-address
//!   `getAccountInfo`/`getSignaturesForAddress`) and relayer paths (`/withdraw`, `/deposit`,
//!   `/flash-sponsor`, `/config`) are unconditionally rejected before touching Plane 1 OHTTP.
//! - **Global `getMultipleAccounts` Ban:** Rejected across BOTH planes.

use crate::arti_transport::ArtiTorTransport;
use crate::{
    validate_strict_onion_url, CompartmentIsolationKey, NetPrivacyError, PrivacyHttpMethod,
    PrivacyHttpRequest, PrivacyHttpResponse, PrivacyTransport, TransportMode,
};
use async_trait::async_trait;
use rand::rngs::OsRng;
use rand::Rng;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

/// Default lower bound for optional randomized broadcast jitter (2 seconds).
pub const DEFAULT_BROADCAST_JITTER_MIN_MS: u64 = 2_000;

/// Default upper bound for optional randomized broadcast jitter (15 seconds).
pub const DEFAULT_BROADCAST_JITTER_MAX_MS: u64 = 15_000;

/// Hard safety ceiling for randomized broadcast jitter (25 seconds — leaves >= 95s headroom under
/// Chrome Bridge `DEFAULT_BROADCAST_TIMEOUT = 120s` so 90s Arti Tor dial + broadcast never
/// deterministically time out).
pub const MAX_BROADCAST_JITTER_MS: u64 = 25_000;

/// Maximum number of public pool signatures retained from Plane 1 `getSignaturesForAddress`
/// responses to gate subsequent Plane 1 `getTransaction` sync fetches.
const MAX_OBSERVED_PUBLIC_POOL_SIGS: usize = 16_384;

/// Poll interval while sleeping in `apply_broadcast_jitter` so vault-lock cancellation aborts
/// promptly (`<= 20ms`) instead of hanging for up to 15 seconds.
const JITTER_CANCEL_POLL_MS: u64 = 20;

/// Traffic classification plane under Plan A Split-Plane Privacy Networking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficPlane {
    /// Global public reads ONLY (zero user addresses, zero tx signatures, zero ZK proofs).
    Plane1PublicGlobalRead,
    /// EVERY address-touching read & write (Arti Tor 6-hop `.onion` + per-compartment `IsolationToken`).
    Plane2PrivateCompartment,
}

/// Optional CSPRNG randomized delay applied strictly to write/broadcast paths (`sendTransaction`
/// and Privacy Cash relayer mutation endpoints) to thwart passive timing correlation.
///
/// Read-only balance refreshes and global sync streams NEVER sleep for broadcast jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastJitterConfig {
    pub enabled: bool,
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for BroadcastJitterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_delay_ms: DEFAULT_BROADCAST_JITTER_MIN_MS,
            max_delay_ms: DEFAULT_BROADCAST_JITTER_MAX_MS,
        }
    }
}

impl BroadcastJitterConfig {
    pub fn validate(&self) -> Result<(), NetPrivacyError> {
        if self.min_delay_ms > self.max_delay_ms {
            return Err(NetPrivacyError::InvalidConfig(format!(
                "invalid broadcast jitter: min_delay_ms ({}) > max_delay_ms ({})",
                self.min_delay_ms, self.max_delay_ms
            )));
        }
        if self.max_delay_ms > MAX_BROADCAST_JITTER_MS {
            return Err(NetPrivacyError::InvalidConfig(format!(
                "broadcast jitter max_delay_ms ({}) exceeds safe cap ({MAX_BROADCAST_JITTER_MS}ms)",
                self.max_delay_ms
            )));
        }
        Ok(())
    }
}

/// Samples a uniform CSPRNG broadcast delay in `[cfg.min_delay_ms, cfg.max_delay_ms]`.
pub fn sample_broadcast_jitter(cfg: BroadcastJitterConfig) -> Result<Duration, NetPrivacyError> {
    cfg.validate()?;
    if !cfg.enabled || cfg.max_delay_ms == 0 {
        return Ok(Duration::ZERO);
    }
    let ms = if cfg.min_delay_ms == cfg.max_delay_ms {
        cfg.min_delay_ms
    } else {
        OsRng.gen_range(cfg.min_delay_ms..=cfg.max_delay_ms)
    };
    Ok(Duration::from_millis(ms))
}

/// Applies optional CSPRNG broadcast jitter while continuously checking `cancel_check()`.
///
/// If `cancel_check()` returns `true` (e.g., vault locked / session epoch incremented), returns
/// `Err(NetPrivacyError::FailClosedUnavailable)` immediately (`<= 20ms`) instead of completing
/// the sleep and broadcasting after lock.
pub async fn apply_broadcast_jitter<F>(
    cfg: BroadcastJitterConfig,
    cancel_check: F,
) -> Result<Duration, NetPrivacyError>
where
    F: Fn() -> bool,
{
    cfg.validate()?;
    if cancel_check() {
        return Err(NetPrivacyError::FailClosedUnavailable {
            mode: TransportMode::PlanASplitPlane,
            reason: "broadcast aborted before jitter delay (session cancelled / vault locked)"
                .to_string(),
        });
    }
    let delay = sample_broadcast_jitter(cfg)?;
    if delay.is_zero() {
        return Ok(Duration::ZERO);
    }

    let deadline = Instant::now() + delay;
    loop {
        if cancel_check() {
            return Err(NetPrivacyError::FailClosedUnavailable {
                mode: TransportMode::PlanASplitPlane,
                reason: "broadcast aborted during jitter delay (session cancelled / vault locked)"
                    .to_string(),
            });
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(Duration::from_millis(JITTER_CANCEL_POLL_MS));
        tokio::time::sleep(step).await;
    }

    if cancel_check() {
        return Err(NetPrivacyError::FailClosedUnavailable {
            mode: TransportMode::PlanASplitPlane,
            reason: "broadcast aborted after jitter delay (session cancelled / vault locked)"
                .to_string(),
        });
    }
    Ok(delay)
}

/// Known verified public global Solana accounts (Privacy Cash Mainnet & Devnet `merkle_tree` PDAs,
/// `global_config` PDAs, `tree_token` PDAs, and Mainnet Address Lookup Table) that are 100%
/// identical for every pool user and safe for Plane 1 global public reads.
///
/// Cross-verified against live PDA derivation in `zk-privacy-rails` (`split_plane_default_public_global_accounts_matches_all_derived_privacy_cash_pdas`).
pub const DEFAULT_PUBLIC_GLOBAL_ACCOUNTS: &[&str] = &[
    // Mainnet Privacy Cash (`9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD`)
    "6VVKJ44WTJGCksTGJHjf1kJWZaMf9Nswgj6w7Dtrw55D", // Mainnet SOL merkle_tree PDA
    "4AV2Qzp3N4c9RfzyEbNZs2wqWfW4EwKnnxFAZCndvfGh", // Mainnet SOL tree_token PDA
    "2vV7xhCMWRrcLiwGoTaTRgvx98ku98TRJKPXhsS8jvBV", // Mainnet global_config PDA
    "EWLATxsYVfC9asoDqUPvsFTkvKyFtHKFWfJ7WGigHaxp", // Mainnet USDC merkle_tree PDA
    "G27iu2M2hpczYT2ynvHj6Dx56xkKgQBNVbLocKFPwXwk", // Mainnet USDT merkle_tree PDA
    "9B1MYAmqVR8D8nikHJZDbfL6ZXeJ2LG9xmn6C6KdgBvT", // Mainnet jlWSOL merkle_tree PDA
    "7rXYehs46ByhUM3YE1RHeZAkpjgZN3cfqncWkfNEAKWo", // Mainnet jlUSDC merkle_tree PDA
    "9uobqPVgQQ96wiJAjYVcGiofzH9iWveXowBtzVeLzJFW", // Mainnet ORE merkle_tree PDA
    "CkKXMayuheLNPFzWtEEpgSBSBrzbSqtCbtca6zZupanx", // Mainnet stORE merkle_tree PDA
    "ArsZACc9NrDqRwUtA1G5eBY7YVTfgXg5MBxPAu9ja7tN", // Mainnet stORE-legacy merkle_tree PDA
    "79Ui9XLHP8xaoYmVKt3jomsz6PPLNnvow83PjVPrj7dh", // Mainnet ZEC merkle_tree PDA
    // Devnet Privacy Cash (`ATZj4jZ4FFzkvAcvk27DW9GRkgSbFnHo49fKKPQXU7VS`)
    "44TbLQTVgskGPCJRM7YhP4mAZRv17jbrEYGV2d3vDk3G", // Devnet SOL merkle_tree PDA
    "2vh8hWQN6GgvXM2nzguevGtjuHYoYR2MYnMKG59c1yUw", // Devnet SOL tree_token PDA
    "7961oMPmSAizEmiLYKDEyJLcCnfiwjMJY6P5jJHbweeG", // Devnet global_config PDA
    "7Fzx1CoewWBfQzNicPeHtMQZvPs1rekScSzCtFtN6Xcs", // Devnet USDC merkle_tree PDA
    "3yJCTyFxTtN4XBSyZFuNCJPqSnbgaEGB7uFvqrbcrqxU", // Devnet USDT merkle_tree PDA
    "FKcmYsQBDiJ7jSu4d3HXvrz5waqVDMSvXDQUABdSsbHy", // Devnet jlWSOL merkle_tree PDA
    "g6aCCGuHDMuyBbH6D4V9zUu5GEF7co8MajUBCcDRt3u",  // Devnet jlUSDC merkle_tree PDA
    "CZtkdLmhYGqazpsK884ZW4FASjwHegSqQup5VcMHEwiv", // Devnet ORE merkle_tree PDA
    "CDCM2Z1nnZqoYZWQJcwRwKFD5ru7Bg3HKsZuw6WZqjyK", // Devnet stORE merkle_tree PDA
    "CWFFEh8cdYavorL5ETnn6KbpqwcY5pxrRM37XAuEcp7a", // Devnet stORE-legacy merkle_tree PDA
    "CCvSfHXYg8H9SzZDCVKH89jBz4pi34nZPLNNiQyT2Ch4", // Devnet ZEC merkle_tree PDA
    // Verified Mainnet Privacy Cash ALT (`VERIFICATION_LOG.md` Step 7C / Step 10E)
    "HEN49U2ySJ85Vc78qprSW9y6mFDhs1NczRxyppNHjofe",
];

/// Returns the default allowlist of verified public global pool/config/ALT accounts permitted for
/// `getAccountInfo` and `getSignaturesForAddress` on Plane 1.
pub fn default_public_global_accounts() -> BTreeSet<String> {
    DEFAULT_PUBLIC_GLOBAL_ACCOUNTS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Global leaky SDK paths forbidden across ALL planes.
const FORBIDDEN_LEAKY_PATHS: &[&str] = &["/utxos/indices", "/merkle/proofv2", "/utxos/check"];

/// Relayer mutation paths (ALWAYS Plane 2 + eligible for broadcast jitter).
const RELAYER_MUTATION_PATH_PREFIXES: &[&str] = &[
    "/withdraw",
    "/deposit",
    "/flash-sponsor",
];

/// Additional relayer paths blocked on Plane 1 (quote/config endpoints MUST NOT traverse Plane 1).
const PLANE1_BLOCKED_PATH_PREFIXES: &[&str] = &[
    "/withdraw",
    "/deposit",
    "/flash-sponsor",
    "/config",
    "/utxos",
    "/merkle",
];

/// Zero-address global Solana JSON-RPC read methods allowed on Plane 1.
const PLANE1_GLOBAL_NO_ADDRESS_RPC_METHODS: &[&str] = &[
    "getSlot",
    "getHealth",
    "getBlockHeight",
    "getEpochInfo",
    "getLatestBlockhash",
    "getMinimumBalanceForRentExemption",
];

/// Solana runtime hard maximum account data size (10 MiB = `10_485_760` bytes) accepted on Plane 1
/// `getMinimumBalanceForRentExemption([data_len])` calls.
const MAX_SOLANA_ACCOUNT_DATA_LEN_BYTES: u64 = 10_485_760;

/// Strict allowlist of static global artifact filenames permitted on Plane 1 `GET` requests.
/// Arbitrary `GET` URLs (e.g. `GET /account/<USER_PUBKEY>` or `GET /tx/<USER_SIG>`) are rejected.
const PLANE1_ALLOWED_STATIC_GET_FILENAMES: &[&str] = &["transaction2.wasm", "transaction2.zkey"];

/// Strict JSON parser that rejects leading UTF-8 BOMs (`\xEF\xBB\xBF`) and duplicate object keys
/// at ANY nesting depth (preventing JSON-RPC smuggling between first-key-wins and last-key-wins
/// parsers such as `{"method":"getMultipleAccounts","method":"getSlot"}`).
pub fn parse_strict_json_value(bytes: &[u8]) -> Result<Value, String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("leading UTF-8 BOM is forbidden in JSON-RPC payloads".to_string());
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let unique = UniqueKeyValue::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| format!("trailing data after JSON value: {e}"))?;
    Ok(unique.0)
}

struct UniqueKeyValue(Value);

impl<'de> Deserialize<'de> for UniqueKeyValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueKeyValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Number(Number::from(v))))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Number(Number::from(v))))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Number::from_f64(v)
                    .map(|n| UniqueKeyValue(Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::String(v.to_string())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<UniqueKeyValue>()? {
                    vec.push(elem.0);
                }
                Ok(UniqueKeyValue(Value::Array(vec)))
            }

            fn visit_map<A>(self, mut map_access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut map = Map::new();
                while let Some(key) = map_access.next_key::<String>()? {
                    if map.contains_key(&key) {
                        return Err(de::Error::custom(format!(
                            "duplicate JSON object key '{key}' is forbidden"
                        )));
                    }
                    let val = map_access.next_value_seed(UniqueSeed)?;
                    map.insert(key, val.0);
                }
                Ok(UniqueKeyValue(Value::Object(map)))
            }
        }

        struct UniqueSeed;
        impl<'de> DeserializeSeed<'de> for UniqueSeed {
            type Value = UniqueKeyValue;
            fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                UniqueKeyValue::deserialize(deserializer)
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

fn raw_url_path_slice(raw_url: &str) -> Option<&str> {
    let after_scheme = raw_url.split_once("://")?.1;
    let after_authority = after_scheme.find('/')?;
    let tail = &after_scheme[after_authority..];
    let end = tail.find(['?', '#']).unwrap_or(tail.len());
    Some(&tail[..end])
}

fn normalize_url_path_for_guard(raw_url: &str) -> Result<(String, bool), NetPrivacyError> {
    let trimmed = raw_url.trim();
    if let Some(raw_path) = raw_url_path_slice(trimmed) {
        let lower_raw = raw_path.to_ascii_lowercase();
        if lower_raw.contains("%25")
            || lower_raw.contains(';')
            || lower_raw.contains('\\')
            || lower_raw.contains("%3b")
            || lower_raw.contains("%5c")
            || lower_raw.contains("%00")
        {
            return Err(NetPrivacyError::PlanePolicyViolation(
                "obfuscated URL path characters (double-encoding, ';', '\\', or NUL) are forbidden"
                    .to_string(),
            ));
        }
        let decoded_raw = percent_decode_ascii(raw_path).to_ascii_lowercase();
        if decoded_raw
            .split('/')
            .any(|seg| seg == "." || seg == "..")
        {
            return Err(NetPrivacyError::PlanePolicyViolation(
                "dot-segment path traversal ('.' or '..') is forbidden across all privacy planes"
                    .to_string(),
            ));
        }
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| NetPrivacyError::InvalidUrl(format!("invalid request URL: {e}")))?;
    // Decode percent-encoded bytes on WHATWG-normalized path too.
    let decoded = percent_decode_ascii(parsed.path());
    if decoded.contains(';') || decoded.contains('\\') || decoded.contains('\0') {
        return Err(NetPrivacyError::PlanePolicyViolation(
            "forbidden path delimiter (';', '\\', or NUL) in request URL".to_string(),
        ));
    }
    let mut collapsed = String::with_capacity(decoded.len());
    let mut prev_slash = false;
    for ch in decoded.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch.to_ascii_lowercase());
            prev_slash = false;
        }
    }
    let has_query = parsed.query().is_some();
    Ok((collapsed, has_query))
}

fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn path_matches_prefix(normalized_path: &str, prefix: &str) -> bool {
    if normalized_path == prefix {
        return true;
    }
    if let Some(rest) = normalized_path.strip_prefix(prefix) {
        return rest.starts_with('/') || rest.starts_with(';');
    }
    // Also detect prefix embedded as a sub-path (e.g. `/v1/withdraw` or `/api/config`).
    let needle = format!("{prefix}/");
    normalized_path.ends_with(prefix) || normalized_path.contains(&needle)
}

fn is_globally_banned_rpc_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("getMultipleAccounts")
        || method.eq_ignore_ascii_case("getMultipleAccountsInfo")
}

fn is_json_rpc_object(val: &Value) -> bool {
    match val {
        Value::Object(map) => {
            map.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
                && map.get("method").and_then(Value::as_str).is_some()
        }
        _ => false,
    }
}

/// Checks if `request` carries a valid Solana JSON-RPC 2.0 POST body (either single object OR
/// non-empty JSON-RPC batch array) so batch requests NEVER bypass `custom_onion_rpc_url`.
pub fn is_solana_json_rpc_request(request: &PrivacyHttpRequest) -> bool {
    if request.method != PrivacyHttpMethod::Post {
        return false;
    }
    match parse_strict_json_value(&request.body) {
        Ok(val @ Value::Object(_)) => is_json_rpc_object(&val),
        Ok(Value::Array(items)) => !items.is_empty() && items.iter().all(is_json_rpc_object),
        _ => false,
    }
}

fn rpc_object_is_broadcast_write(val: &Value) -> bool {
    val.get("method").and_then(Value::as_str).is_some_and(|m| {
        m.eq_ignore_ascii_case("sendTransaction") || m.eq_ignore_ascii_case("sendRawTransaction")
    })
}

/// Returns `true` strictly for state-mutating write/broadcast requests eligible for optional
/// CSPRNG broadcast jitter (`sendTransaction` — including inside JSON-RPC batch arrays — and
/// Privacy Cash relayer mutation endpoints).
///
/// Read-only balance refreshes, global sync, quotes, and static downloads ALWAYS return `false`.
pub fn is_broadcast_write_request(request: &PrivacyHttpRequest) -> bool {
    if request.method != PrivacyHttpMethod::Post {
        return false;
    }
    if let Ok((norm_path, _)) = normalize_url_path_for_guard(&request.url) {
        if RELAYER_MUTATION_PATH_PREFIXES
            .iter()
            .any(|prefix| path_matches_prefix(&norm_path, prefix))
        {
            return true;
        }
    }
    match parse_strict_json_value(&request.body) {
        Ok(val @ Value::Object(_)) => rpc_object_is_broadcast_write(&val),
        Ok(Value::Array(items)) => items.iter().any(rpc_object_is_broadcast_write),
        _ => false,
    }
}

fn is_valid_base58_signature(sig: &str) -> bool {
    (64..=96).contains(&sig.len())
        && sig.bytes().all(|b| {
            matches!(
                b,
                b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
            )
        })
}

fn validate_allowed_rpc_options_object(
    method: &str,
    obj: &Map<String, Value>,
    allowed_keys: &[&str],
) -> Result<(), NetPrivacyError> {
    for (k, v) in obj {
        if !allowed_keys.contains(&k.as_str()) {
            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                "Plane 1 rejected non-allowlisted option key '{k}' on RPC '{method}'"
            )));
        }
        match k.as_str() {
            "commitment" => {
                let Some(s) = v.as_str() else {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' option 'commitment' must be a string"
                    )));
                };
                if !matches!(s, "processed" | "confirmed" | "finalized") {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' rejected invalid commitment '{s}'"
                    )));
                }
            }
            "encoding" => {
                let Some(s) = v.as_str() else {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' option 'encoding' must be a string"
                    )));
                };
                if !matches!(s, "base64" | "base64+zstd" | "json" | "jsonParsed" | "base58") {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' rejected invalid encoding '{s}'"
                    )));
                }
            }
            "limit" | "minContextSlot" | "maxSupportedTransactionVersion" => {
                if !v.is_u64() {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' option '{k}' must be an unsigned integer"
                    )));
                }
            }
            "before" | "until" => {
                let Some(sig) = v.as_str() else {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' option '{k}' must be a base58 signature string"
                    )));
                };
                if !is_valid_base58_signature(sig) {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' option '{k}' is not a valid base58 signature"
                    )));
                }
            }
            "dataSlice" => {
                let Some(ds) = v.as_object() else {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' option 'dataSlice' must be an object"
                    )));
                };
                for (dk, dv) in ds {
                    if !matches!(dk.as_str(), "offset" | "length") || !dv.is_u64() {
                        return Err(NetPrivacyError::PlanePolicyViolation(format!(
                            "Plane 1 '{method}' rejected invalid dataSlice field '{dk}'"
                        )));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Classifies a request into `Plane1PublicGlobalRead` or `Plane2PrivateCompartment` while
/// enforcing global bans (`getMultipleAccounts`, leaky SDK paths, duplicate JSON keys, BOMs)
/// and the strict Plane 1 payload allowlist (without any observed pool-sync signatures).
pub fn classify_and_guard_request(
    isolation: CompartmentIsolationKey,
    request: &PrivacyHttpRequest,
    public_global_accounts: &BTreeSet<String>,
) -> Result<TrafficPlane, NetPrivacyError> {
    classify_and_guard_request_with_pool_sigs(
        isolation,
        request,
        public_global_accounts,
        &HashSet::new(),
    )
}

/// Classifies and guards a request with an explicit set of verified public pool signatures
/// observed from prior Plane 1 `getSignaturesForAddress(<allowlisted_tree_pda>)` responses.
pub fn classify_and_guard_request_with_pool_sigs(
    isolation: CompartmentIsolationKey,
    request: &PrivacyHttpRequest,
    public_global_accounts: &BTreeSet<String>,
    observed_public_pool_sigs: &HashSet<String>,
) -> Result<TrafficPlane, NetPrivacyError> {
    let (norm_path, has_query) = normalize_url_path_for_guard(&request.url)?;

    // 1. Global hard block on leaky Privacy Cash SDK paths across ALL planes.
    if norm_path.contains("..") {
        return Err(NetPrivacyError::PlanePolicyViolation(
            "path traversal ('..') is forbidden across all privacy planes".to_string(),
        ));
    }
    for leaky in FORBIDDEN_LEAKY_PATHS {
        if path_matches_prefix(&norm_path, leaky) {
            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                "blocked forbidden leaky Privacy Cash SDK path '{leaky}'"
            )));
        }
    }

    // 2. Global strict JSON parse + hard block on `getMultipleAccounts` (including inside
    //    JSON-RPC batch arrays, duplicate keys, and UTF-8 BOM smuggling) across BOTH planes!
    let parsed_post_json = if request.method == PrivacyHttpMethod::Post && !request.body.is_empty() {
        let val = parse_strict_json_value(&request.body).map_err(|reason| {
            NetPrivacyError::PlanePolicyViolation(format!(
                "rejected malformed, BOM-prefixed, or duplicate-key JSON POST payload: {reason}"
            ))
        })?;
        match &val {
            Value::Object(map) => {
                if let Some(m) = map.get("method").and_then(Value::as_str) {
                    if is_globally_banned_rpc_method(m) {
                        return Err(NetPrivacyError::PlanePolicyViolation(
                            "getMultipleAccounts is globally forbidden across all privacy planes (prevents nullifier RPC clustering)"
                                .to_string(),
                        ));
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    if let Some(m) = item.get("method").and_then(Value::as_str) {
                        if is_globally_banned_rpc_method(m) {
                            return Err(NetPrivacyError::PlanePolicyViolation(
                                "getMultipleAccounts inside JSON-RPC batch is globally forbidden"
                                    .to_string(),
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
        Some(val)
    } else {
        None
    };

    // 3. Any non-PublicSyncStream compartment ALWAYS routes strictly to Plane 2!
    if isolation != CompartmentIsolationKey::PublicSyncStream {
        return Ok(TrafficPlane::Plane2PrivateCompartment);
    }

    // 4. Strict Plane 1 Payload Guard for `PublicSyncStream` (defense-in-depth):
    //    Block EVERY relayer mutation/quote path BEFORE reaching Plane 1 clearnet OHTTP.
    for blocked in PLANE1_BLOCKED_PATH_PREFIXES {
        if path_matches_prefix(&norm_path, blocked) {
            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                "Plane 1 blocked relayer/private path '{blocked}' under PublicSyncStream; must execute on Plane 2 with compartment isolation"
            )));
        }
    }

    match request.method {
        PrivacyHttpMethod::Get => {
            if has_query {
                return Err(NetPrivacyError::PlanePolicyViolation(
                    "Plane 1 GET requests with query parameters are blocked (only static global downloads allowed)"
                        .to_string(),
                ));
            }
            if !request.body.is_empty() {
                return Err(NetPrivacyError::PlanePolicyViolation(
                    "Plane 1 GET requests must have an empty body".to_string(),
                ));
            }
            // Strict filename allowlist: ONLY known static circuit artifacts may traverse Plane 1 GET
            // (blocks arbitrary GET leaks such as `GET /account/<USER_PUBKEY>` or `GET /tx/<SIG>`).
            let filename = norm_path.rsplit('/').next().unwrap_or_default();
            if !PLANE1_ALLOWED_STATIC_GET_FILENAMES.contains(&filename) {
                return Err(NetPrivacyError::PlanePolicyViolation(format!(
                    "Plane 1 GET blocked non-allowlisted path '{norm_path}'; only static circuit artifacts (transaction2.wasm / transaction2.zkey) are allowed on Plane 1"
                )));
            }
            Ok(TrafficPlane::Plane1PublicGlobalRead)
        }
        PrivacyHttpMethod::Post => {
            let Some(val) = parsed_post_json else {
                return Err(NetPrivacyError::PlanePolicyViolation(
                    "Plane 1 rejected empty POST payload under PublicSyncStream".to_string(),
                ));
            };
            let Value::Object(map) = val else {
                return Err(NetPrivacyError::PlanePolicyViolation(
                    "Plane 1 rejected JSON-RPC batch array or non-object POST payload under PublicSyncStream"
                        .to_string(),
                ));
            };
            // Strict Plane 1 top-level JSON-RPC 2.0 envelope hygiene (Red-Team LOW-2):
            // forbid arbitrary extra keys or string `id` smuggling (e.g. `"id": "<USER_PUBKEY>"`).
            for k in map.keys() {
                if !matches!(k.as_str(), "jsonrpc" | "id" | "method" | "params") {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 rejected unexpected top-level JSON-RPC key '{k}' under PublicSyncStream"
                    )));
                }
            }
            if map.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Err(NetPrivacyError::PlanePolicyViolation(
                    "Plane 1 requires JSON-RPC version \"2.0\" under PublicSyncStream".to_string(),
                ));
            }
            if let Some(id_val) = map.get("id") {
                if !(id_val.is_u64() || id_val.is_null()) {
                    return Err(NetPrivacyError::PlanePolicyViolation(
                        "Plane 1 requires numeric (u64) or null JSON-RPC 'id' under PublicSyncStream"
                            .to_string(),
                    ));
                }
            }
            let method = map.get("method").and_then(Value::as_str).ok_or_else(|| {
                NetPrivacyError::PlanePolicyViolation(
                    "Plane 1 rejected POST payload missing JSON-RPC 'method' under PublicSyncStream"
                        .to_string(),
                )
            })?;

            // Global no-address chain reads (`getSlot`, `getHealth`, `getBlockHeight`,
            // `getEpochInfo`, `getLatestBlockhash`, `getMinimumBalanceForRentExemption`).
            if PLANE1_GLOBAL_NO_ADDRESS_RPC_METHODS.contains(&method) {
                if method == "getMinimumBalanceForRentExemption" {
                    let arr = map
                        .get("params")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            NetPrivacyError::PlanePolicyViolation(
                                "Plane 1 'getMinimumBalanceForRentExemption' requires params array [<non-negative integer>]"
                                    .to_string(),
                            )
                        })?;
                    if arr.len() != 1 {
                        return Err(NetPrivacyError::PlanePolicyViolation(
                            "Plane 1 'getMinimumBalanceForRentExemption' requires exactly 1 integer parameter"
                                .to_string(),
                        ));
                    }
                    let Some(data_len) = arr[0].as_u64() else {
                        return Err(NetPrivacyError::PlanePolicyViolation(
                            "Plane 1 'getMinimumBalanceForRentExemption' param[0] must be a non-negative integer (zero addresses allowed)"
                                .to_string(),
                        ));
                    };
                    if data_len > MAX_SOLANA_ACCOUNT_DATA_LEN_BYTES {
                        return Err(NetPrivacyError::PlanePolicyViolation(format!(
                            "Plane 1 'getMinimumBalanceForRentExemption' data_len ({data_len}) exceeds Solana 10 MiB limit ({MAX_SOLANA_ACCOUNT_DATA_LEN_BYTES})"
                        )));
                    }
                    return Ok(TrafficPlane::Plane1PublicGlobalRead);
                }

                if let Some(params) = map.get("params") {
                    match params {
                        Value::Null => {}
                        Value::Array(arr) => {
                            if arr.len() > 1 {
                                return Err(NetPrivacyError::PlanePolicyViolation(format!(
                                    "Plane 1 rejected excess parameters on global RPC '{method}'"
                                )));
                            }
                            if let Some(first) = arr.first() {
                                let Some(obj) = first.as_object() else {
                                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                                        "Plane 1 rejected non-object option parameter on global RPC '{method}'"
                                    )));
                                };
                                validate_allowed_rpc_options_object(
                                    method,
                                    obj,
                                    &["commitment", "minContextSlot"],
                                )?;
                            }
                        }
                        _ => {
                            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                                "Plane 1 rejected non-array params on global RPC '{method}'"
                            )));
                        }
                    }
                }
                return Ok(TrafficPlane::Plane1PublicGlobalRead);
            }

            // Shared pool account reads (`getAccountInfo`, `getSignaturesForAddress`):
            // ONLY permitted on Plane 1 when `params[0]` is a verified public global pool/config/ALT account
            // and optional `params[1]` contains ONLY allowlisted RPC option keys!
            if method == "getAccountInfo" || method == "getSignaturesForAddress" {
                let arr = map
                    .get("params")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        NetPrivacyError::PlanePolicyViolation(format!(
                            "Plane 1 '{method}' missing params array"
                        ))
                    })?;
                if arr.is_empty() || arr.len() > 2 {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' params must have 1 or 2 elements"
                    )));
                }
                let target_addr = arr[0].as_str().ok_or_else(|| {
                    NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 '{method}' missing target pubkey string"
                    ))
                })?;
                if !public_global_accounts.contains(target_addr) {
                    return Err(NetPrivacyError::PlanePolicyViolation(format!(
                        "Plane 1 blocked '{method}' targeting non-global/user address under PublicSyncStream; address-touching reads MUST route over Plane 2 (Arti Tor)"
                    )));
                }
                if let Some(opts_val) = arr.get(1) {
                    let Some(opts_obj) = opts_val.as_object() else {
                        return Err(NetPrivacyError::PlanePolicyViolation(format!(
                            "Plane 1 '{method}' second param must be an options object"
                        )));
                    };
                    let allowed_keys: &[&str] = if method == "getAccountInfo" {
                        &["commitment", "encoding", "dataSlice", "minContextSlot"]
                    } else {
                        &["commitment", "limit", "before", "until", "minContextSlot"]
                    };
                    validate_allowed_rpc_options_object(method, opts_obj, allowed_keys)?;
                }
                return Ok(TrafficPlane::Plane1PublicGlobalRead);
            }

            // Shared pool public transaction fetch (`getTransaction`):
            // ONLY permitted on Plane 1 when `params[0]` is a valid base58 signature that was
            // ACTUALLY observed from a prior Plane 1 `getSignaturesForAddress(<allowlisted_pda>)`
            // response (preventing personal Ghost/Ledger/withdrawal tx signatures from ever
            // traversing Plane 1 clearnet OHTTP!).
            if method == "getTransaction" {
                let arr = map
                    .get("params")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        NetPrivacyError::PlanePolicyViolation(
                            "Plane 1 'getTransaction' missing params array".to_string(),
                        )
                    })?;
                if arr.is_empty() || arr.len() > 2 {
                    return Err(NetPrivacyError::PlanePolicyViolation(
                        "Plane 1 'getTransaction' params must have 1 or 2 elements".to_string(),
                    ));
                }
                let sig = arr[0].as_str().ok_or_else(|| {
                    NetPrivacyError::PlanePolicyViolation(
                        "Plane 1 'getTransaction' missing signature string".to_string(),
                    )
                })?;
                if !is_valid_base58_signature(sig) {
                    return Err(NetPrivacyError::PlanePolicyViolation(
                        "Plane 1 'getTransaction' signature is not valid base58".to_string(),
                    ));
                }
                if !observed_public_pool_sigs.contains(sig) {
                    return Err(NetPrivacyError::PlanePolicyViolation(
                        "Plane 1 blocked 'getTransaction' for unverified signature not observed in public pool tree sync; personal tx lookups MUST route over Plane 2 (Arti Tor)"
                            .to_string(),
                    ));
                }
                if let Some(opts_val) = arr.get(1) {
                    let Some(opts_obj) = opts_val.as_object() else {
                        return Err(NetPrivacyError::PlanePolicyViolation(
                            "Plane 1 'getTransaction' second param must be an options object"
                                .to_string(),
                        ));
                    };
                    validate_allowed_rpc_options_object(
                        method,
                        opts_obj,
                        &["commitment", "encoding", "maxSupportedTransactionVersion"],
                    )?;
                }
                return Ok(TrafficPlane::Plane1PublicGlobalRead);
            }

            // Everything else (sendTransaction, simulateTransaction, getBalance,
            // getTokenAccountsByOwner, getSignatureStatuses, getProgramAccounts, etc.) is REJECTED!
            Err(NetPrivacyError::PlanePolicyViolation(format!(
                "Plane 1 blocked sensitive/private RPC method '{method}' under PublicSyncStream; MUST route over Plane 2 (Arti Tor) with compartment isolation"
            )))
        }
    }
}

#[derive(Default)]
struct ObservedPoolSigRing {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl ObservedPoolSigRing {
    fn insert(&mut self, sig: String) {
        if self.set.contains(&sig) {
            return;
        }
        if self.order.len() >= MAX_OBSERVED_PUBLIC_POOL_SIGS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        self.set.insert(sig.clone());
        self.order.push_back(sig);
    }
}

fn is_get_signatures_for_address_request(request: &PrivacyHttpRequest) -> bool {
    if request.method != PrivacyHttpMethod::Post {
        return false;
    }
    parse_strict_json_value(&request.body).is_ok_and(|val| {
        val.get("method")
            .and_then(Value::as_str)
            .is_some_and(|m| m == "getSignaturesForAddress")
    })
}

/// Plan A & Zero-VPS Split-Plane `PrivacyTransport` enforcing strict Plane 1 (global public reads
/// ONLY) vs Plane 2 (Arti Tor with per-compartment `IsolationToken`), zero plane downgrade, and
/// optional cancellable CSPRNG broadcast jitter.
#[derive(Clone)]
pub struct SplitPlanePrivacyTransport {
    mode: TransportMode,
    plane1_ohttp: Option<Arc<dyn PrivacyTransport>>,
    plane2_onion_gateway: Option<Arc<dyn PrivacyTransport>>,
    plane2_arti_direct: Option<Arc<ArtiTorTransport>>,
    custom_onion_rpc_url: Option<String>,
    broadcast_jitter: BroadcastJitterConfig,
    cancel_check: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    public_global_accounts: BTreeSet<String>,
    observed_public_pool_sigs: Arc<Mutex<ObservedPoolSigRing>>,
}

impl SplitPlanePrivacyTransport {
    /// Creates a new Plan A Split-Plane transport router.
    ///
    /// Security invariants enforced at construction:
    /// - `broadcast_jitter` is validated (`min_delay_ms <= max_delay_ms <= 25_000`).
    /// - `custom_onion_rpc_url`, if provided, MUST be a strict `.onion` URL AND requires
    ///   `plane2_arti_direct` (`ArtiTorTransport`) to be present (zero clearnet RPC override!).
    pub fn new(
        plane1_ohttp: Option<Arc<dyn PrivacyTransport>>,
        plane2_onion_gateway: Option<Arc<dyn PrivacyTransport>>,
        plane2_arti_direct: Option<Arc<ArtiTorTransport>>,
        custom_onion_rpc_url: Option<String>,
        broadcast_jitter: BroadcastJitterConfig,
    ) -> Result<Self, NetPrivacyError> {
        Self::new_with_mode(
            TransportMode::PlanASplitPlane,
            plane1_ohttp,
            plane2_onion_gateway,
            plane2_arti_direct,
            custom_onion_rpc_url,
            broadcast_jitter,
        )
    }

    /// Creates a Zero-VPS Split-Plane transport router (`TransportMode::ZeroVpsSplitPlane`):
    /// - **Plane 1 (strictly 0-address global public reads, guarded by the exact same payload firewall):**
    ///   Routes via `Mullvad (+DAITA + Multihop)` directly (`plane1_mullvad`).
    /// - **Plane 2 (EVERY address-touching read & write):**
    ///   Routes strictly via `Mullvad (+DAITA) -> Embedded Arti Tor` (`plane2_mullvad_tor`)
    ///   with per-compartment `IsolationToken` (zero VPS, zero downgrade!).
    pub fn new_zero_vps(
        plane1_mullvad: Option<Arc<dyn PrivacyTransport>>,
        plane2_mullvad_tor: Option<Arc<dyn PrivacyTransport>>,
        plane2_arti_direct: Option<Arc<ArtiTorTransport>>,
        custom_onion_rpc_url: Option<String>,
        broadcast_jitter: BroadcastJitterConfig,
    ) -> Result<Self, NetPrivacyError> {
        Self::new_with_mode(
            TransportMode::ZeroVpsSplitPlane,
            plane1_mullvad,
            plane2_mullvad_tor,
            plane2_arti_direct,
            custom_onion_rpc_url,
            broadcast_jitter,
        )
    }

    fn new_with_mode(
        mode: TransportMode,
        plane1_ohttp: Option<Arc<dyn PrivacyTransport>>,
        plane2_onion_gateway: Option<Arc<dyn PrivacyTransport>>,
        plane2_arti_direct: Option<Arc<ArtiTorTransport>>,
        custom_onion_rpc_url: Option<String>,
        broadcast_jitter: BroadcastJitterConfig,
    ) -> Result<Self, NetPrivacyError> {
        broadcast_jitter.validate()?;
        if let Some(ref custom_url) = custom_onion_rpc_url {
            validate_strict_onion_url(custom_url)?;
            if plane2_arti_direct.is_none() {
                return Err(NetPrivacyError::FailClosedUnavailable {
                    mode,
                    reason: "custom_onion_rpc_url requires embedded ArtiTorTransport on Plane 2"
                        .to_string(),
                });
            }
        }
        Ok(Self {
            mode,
            plane1_ohttp,
            plane2_onion_gateway,
            plane2_arti_direct,
            custom_onion_rpc_url,
            broadcast_jitter,
            cancel_check: None,
            public_global_accounts: default_public_global_accounts(),
            observed_public_pool_sigs: Arc::new(Mutex::new(ObservedPoolSigRing::default())),
        })
    }

    fn record_observed_sigs_from_response(&self, resp: &PrivacyHttpResponse) {
        if !(200..300).contains(&resp.status) {
            return;
        }
        let Ok(val) = serde_json::from_slice::<Value>(&resp.body) else {
            return;
        };
        let Some(entries) = val.get("result").and_then(Value::as_array) else {
            return;
        };
        let Ok(mut ring) = self.observed_public_pool_sigs.lock() else {
            return;
        };
        for entry in entries {
            if let Some(sig) = entry.get("signature").and_then(Value::as_str) {
                if is_valid_base58_signature(sig) {
                    ring.insert(sig.to_string());
                }
            }
        }
    }

    /// Registers additional known public global pool/ALT accounts (e.g. custom relayer ALTs)
    /// permitted for Plane 1 `getAccountInfo` / `getSignaturesForAddress` reads.
    pub fn with_extra_public_global_accounts<I, S>(mut self, accounts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for acct in accounts {
            let trimmed = acct.into().trim().to_string();
            if !trimmed.is_empty() {
                self.public_global_accounts.insert(trimmed);
            }
        }
        self
    }

    /// Attaches a session cancellation predicate (e.g., vault lock epoch check) consulted
    /// continuously during optional broadcast jitter delays so locking aborts promptly.
    pub fn with_cancel_check(
        mut self,
        cancel_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        self.cancel_check = Some(cancel_check);
        self
    }

    pub fn has_plane1(&self) -> bool {
        self.plane1_ohttp.is_some()
    }

    pub fn has_plane2(&self) -> bool {
        self.plane2_onion_gateway.is_some() || self.custom_onion_rpc_url.is_some()
    }

    pub fn custom_onion_rpc_active(&self) -> bool {
        self.custom_onion_rpc_url.is_some() && self.plane2_arti_direct.is_some()
    }

    pub fn broadcast_jitter(&self) -> BroadcastJitterConfig {
        self.broadcast_jitter
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_check.as_ref().is_some_and(|f| f())
    }
}

#[async_trait]
impl PrivacyTransport for SplitPlanePrivacyTransport {
    fn mode(&self) -> TransportMode {
        self.mode
    }

    async fn send_request(
        &self,
        isolation: CompartmentIsolationKey,
        request: PrivacyHttpRequest,
    ) -> Result<PrivacyHttpResponse, NetPrivacyError> {
        if self.is_cancelled() {
            return Err(NetPrivacyError::FailClosedUnavailable {
                mode: self.mode,
                reason: "session cancelled / vault locked before dispatching request".to_string(),
            });
        }

        let plane = {
            let observed = self
                .observed_public_pool_sigs
                .lock()
                .map_err(|_| {
                    NetPrivacyError::RequestFailed(
                        "observed public pool signature cache lock poisoned".to_string(),
                    )
                })?;
            classify_and_guard_request_with_pool_sigs(
                isolation,
                &request,
                &self.public_global_accounts,
                &observed.set,
            )?
        };

        match plane {
            TrafficPlane::Plane1PublicGlobalRead => {
                let Some(ref plane1) = self.plane1_ohttp else {
                    return Err(NetPrivacyError::FailClosedUnavailable {
                        mode: self.mode,
                        reason: "Plane 1 privacy transport is not configured; clearnet fallback is forbidden"
                            .to_string(),
                    });
                };
                let record_sigs = is_get_signatures_for_address_request(&request);
                // Never stall read-only Plane 1 global reads with broadcast jitter.
                let resp = plane1.send_request(isolation, request).await?;
                if record_sigs {
                    self.record_observed_sigs_from_response(&resp);
                }
                Ok(resp)
            }
            TrafficPlane::Plane2PrivateCompartment => {
                // Power-user escape hatch: route Plane 2 Solana JSON-RPC directly to user's
                // self-hosted `.onion` RPC over `ArtiTorTransport` + `IsolationToken`, bypassing
                // any hosted `.onion` gateway!
                if let Some(ref custom_onion_rpc) = self.custom_onion_rpc_url {
                    if is_solana_json_rpc_request(&request) {
                        let Some(ref arti) = self.plane2_arti_direct else {
                            return Err(NetPrivacyError::FailClosedUnavailable {
                                mode: TransportMode::PlanASplitPlane,
                                reason: "Plane 2 ArtiTorTransport missing for custom_onion_rpc_url; downgrade to Plane 1 is forbidden"
                                    .to_string(),
                            });
                        };
                        let mut rewritten = request;
                        rewritten.url = custom_onion_rpc.clone();
                        if is_broadcast_write_request(&rewritten) {
                            apply_broadcast_jitter(self.broadcast_jitter, || self.is_cancelled())
                                .await?;
                        }
                        return arti.send_request(isolation, rewritten).await;
                    }
                }

                // Direct `.onion` private endpoint (e.g., user's self-hosted `.onion` relayer):
                // route over `ArtiTorTransport` + `IsolationToken` when available.
                if validate_strict_onion_url(&request.url).is_ok() {
                    if let Some(ref arti) = self.plane2_arti_direct {
                        if is_broadcast_write_request(&request) {
                            apply_broadcast_jitter(self.broadcast_jitter, || self.is_cancelled())
                                .await?;
                        }
                        return arti.send_request(isolation, request).await;
                    }
                }

                // Default Plan A Plane 2: pre-warmed Arti Tor (6-hop .onion) -> Stateless .onion Gateway.
                // ZERO DOWNGRADE: if Plane 2 gateway is absent, ALWAYS fail closed!
                let Some(ref plane2_gw) = self.plane2_onion_gateway else {
                    return Err(NetPrivacyError::FailClosedUnavailable {
                        mode: self.mode,
                        reason: "Plane 2 Arti Tor transport is not configured or unavailable; downgrading to Plane 1 or clearnet is strictly forbidden"
                            .to_string(),
                    });
                };

                if is_broadcast_write_request(&request) {
                    apply_broadcast_jitter(self.broadcast_jitter, || self.is_cancelled()).await?;
                }
                plane2_gw.send_request(isolation, request).await
            }
        }
    }

    fn rotate_circuit(&self, isolation: CompartmentIsolationKey) {
        if let Some(ref arti) = self.plane2_arti_direct {
            let _ = arti.rotate_compartment(isolation);
        }
        if let Some(ref plane2_gw) = self.plane2_onion_gateway {
            plane2_gw.rotate_circuit(isolation);
        }
        if let Some(ref plane1) = self.plane1_ohttp {
            plane1.rotate_circuit(isolation);
        }
    }
}
