//! Stateless 1-Click Private Top-Up swap client (`SOL` / `USDC (Solana)` -> `XMR` Mullvad invoice).
//!
//! Strictly 100% Solana L1 architecture:
//! - ZERO Monero wallet, ZERO XMR seed derivation, ZERO Monero node sync.
//! - Validates Mullvad's one-time XMR invoice address using exact Monero Base58 block decoding
//!   and Keccak-256 4-byte checksum verification (accepts ONLY Mainnet standard `4...` [0x12]
//!   and Mainnet subaddress `8...` [0x2A]).
//! - Supports **Exolix v2** (`https://exolix.com/api/v2`, keyless or optional API key,
//!   `rateType: "fixed"`, `withdrawalAmount` exact-output) AND **Trocador**
//!   (`https://api.trocador.app/api`, `min_kycrating=A`, strict `"A"`-rating assertion rejecting
//!   B/C/D providers, fixed exact-output `amount_to`).
//! - Routes 100% of swap API requests strictly over ephemeral one-shot `ArtiTorTransport`
//!   circuits (`CompartmentIsolationKey::EphemeralOperation`).
//! - Enforces refund address pinning strictly to the disposable `Mullvad Pay` burner Ghost
//!   (NEVER Master Vault or Ledger) and rejects expired quotes fail-closed.

use crate::arti_transport::{TorApiMethod, TorAuthHeader, TorAuthenticatedHttp};
use crate::{CompartmentIsolationKey, NetPrivacyError};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::sync::Arc;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Monero Base58 alphabet (identical to Bitcoin Base58, used in Monero block-encoded format).
const MONERO_B58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Monero mainnet standard address network byte (`0x12` = 18 -> starts with `'4'`).
const MONERO_MAINNET_STANDARD_PREFIX: u8 = 18;

/// Monero mainnet subaddress network byte (`0x2A` = 42 -> starts with `'8'`).
const MONERO_MAINNET_SUBADDRESS_PREFIX: u8 = 42;

/// Official Exolix v2 REST base URL.
pub const EXOLIX_API_BASE_URL: &str = "https://exolix.com/api/v2";

/// Official Trocador REST base URL.
pub const TROCADOR_API_BASE_URL: &str = "https://api.trocador.app/api";

/// Validated Monero mainnet address type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoneroAddressKind {
    MainnetStandard,
    MainnetSubaddress,
}

/// Validates a Monero (`XMR`) mainnet address using exact Monero Base58 block decoding
/// (8 full 11-char blocks -> 8 bytes each, plus 1 final 7-char block -> 5 bytes = 69 bytes total)
/// AND verifies the 4-byte Keccak-256 checksum over bytes `0..65`.
///
/// Rejects malformed addresses, non-XMR addresses, wrong checksums, integrated addresses, and
/// testnet/stagenet addresses.
pub fn validate_monero_mainnet_address(raw: &str) -> Result<MoneroAddressKind, NetPrivacyError> {
    let s = raw.trim();
    if s.len() != 95 {
        return Err(NetPrivacyError::InvalidConfig(format!(
            "invalid Monero XMR invoice address length ({} chars; expected 95-char mainnet standard/subaddress)",
            s.len()
        )));
    }
    let bytes = decode_monero_base58_69(s).ok_or_else(|| {
        NetPrivacyError::InvalidConfig(
            "invalid Monero Base58 encoding in XMR invoice address".to_string(),
        )
    })?;

    let prefix = bytes[0];
    let kind = match prefix {
        MONERO_MAINNET_STANDARD_PREFIX => MoneroAddressKind::MainnetStandard,
        MONERO_MAINNET_SUBADDRESS_PREFIX => MoneroAddressKind::MainnetSubaddress,
        other => {
            return Err(NetPrivacyError::InvalidConfig(format!(
                "unsupported Monero address prefix byte 0x{other:02x} (only mainnet standard 4... or subaddress 8... allowed)"
            )));
        }
    };

    let mut hasher = Keccak256::new();
    hasher.update(&bytes[..65]);
    let hash = hasher.finalize();
    if bytes[65..69] != hash[..4] {
        return Err(NetPrivacyError::InvalidConfig(
            "Monero XMR address failed Keccak-256 checksum verification".to_string(),
        ));
    }

    Ok(kind)
}

fn decode_monero_b58_block(chunk: &[u8], out_len: usize) -> Option<[u8; 8]> {
    let mut acc: u64 = 0;
    for &ch in chunk {
        let digit = MONERO_B58_ALPHABET.iter().position(|&b| b == ch)? as u64;
        acc = acc.checked_mul(58)?.checked_add(digit)?;
    }
    if out_len < 8 {
        let max_val = 1u64 << (out_len * 8);
        if acc >= max_val {
            return None;
        }
    }
    Some(acc.to_be_bytes())
}

fn decode_monero_base58_69(s: &str) -> Option<[u8; 69]> {
    let raw = s.as_bytes();
    if raw.len() != 95 {
        return None;
    }
    let mut out = [0u8; 69];
    // 8 full blocks: 11 base58 chars -> 8 bytes each (64 bytes).
    for i in 0..8 {
        let block = decode_monero_b58_block(&raw[i * 11..(i + 1) * 11], 8)?;
        out[i * 8..(i + 1) * 8].copy_from_slice(&block);
    }
    // Final block: 7 base58 chars -> 5 bytes (bytes 64..69).
    let tail = decode_monero_b58_block(&raw[88..95], 5)?;
    out[64..69].copy_from_slice(&tail[3..8]);
    Some(out)
}

/// Encodes a 69-byte Monero payload into 95-char Monero Base58 (useful for deterministic test vectors).
#[cfg(test)]
pub(crate) fn encode_monero_base58_69(bytes: &[u8; 69]) -> String {
    fn enc_block(val: u64, chars: usize) -> Vec<u8> {
        let mut v = val;
        let mut buf = vec![MONERO_B58_ALPHABET[0]; chars];
        for i in (0..chars).rev() {
            buf[i] = MONERO_B58_ALPHABET[(v % 58) as usize];
            v /= 58;
        }
        buf
    }
    let mut out = Vec::with_capacity(95);
    for i in 0..8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        out.extend_from_slice(&enc_block(u64::from_be_bytes(arr), 11));
    }
    let mut tail = [0u8; 8];
    tail[3..8].copy_from_slice(&bytes[64..69]);
    out.extend_from_slice(&enc_block(u64::from_be_bytes(tail), 7));
    String::from_utf8(out).expect("ASCII base58")
}

/// Strictly 100% Solana L1 funding assets for Mullvad Private Top-Up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopUpSourceAsset {
    Sol,
    UsdcSolana,
}

impl TopUpSourceAsset {
    pub const fn decimals(self) -> u32 {
        match self {
            Self::Sol => 9,
            Self::UsdcSolana => 6,
        }
    }

    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Sol => "SOL",
            Self::UsdcSolana => "USDC",
        }
    }

    pub const fn exolix_coin_and_network(self) -> (&'static str, &'static str) {
        match self {
            Self::Sol => ("SOL", "SOL"),
            Self::UsdcSolana => ("USDC", "SOL"),
        }
    }

    pub const fn trocador_ticker_and_network(self) -> (&'static str, &'static str) {
        match self {
            Self::Sol => ("sol", "Mainnet"),
            Self::UsdcSolana => ("usdc", "SOL"),
        }
    }
}

/// Supported non-custodial no-KYC exact-output swap providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapProviderKind {
    /// Exolix v2 fixed-rate exact-output swap (`rateType: "fixed"`, `withdrawalAmount`).
    Exolix,
    /// Trocador aggregator strictly enforcing `kycrating == "A"` only.
    Trocador,
}

/// Computes the exact clean round Solana denomination to withdraw from Shielded Vault into the
/// disposable `Mullvad Pay` burner Ghost so there is ZERO odd-amount fingerprint on Solscan.
///
/// Surplus remains on the burner Ghost and is cleanly swept back into Shielded Vault upon
/// Clean Sweep & Retire.
pub fn compute_clean_round_funding_units(asset: TopUpSourceAsset, deposit_units: u64) -> u64 {
    match asset {
        TopUpSourceAsset::Sol => {
            // Reserve 0.0025 SOL buffer for burner Ghost transfer tx fee + clean-sweep nullifier rent.
            let needed = deposit_units.saturating_add(2_500_000);
            let step: u64 = if needed <= 1_000_000_000 {
                100_000_000 // 0.1 SOL clean chunks
            } else if needed <= 5_000_000_000 {
                500_000_000 // 0.5 SOL clean chunks
            } else {
                1_000_000_000 // 1.0 SOL clean chunks
            };
            needed.div_ceil(step).saturating_mul(step)
        }
        TopUpSourceAsset::UsdcSolana => {
            // Clean 5 USDC round chunks (minimum 5 USDC).
            let step: u64 = 5_000_000;
            deposit_units.max(1).div_ceil(step).saturating_mul(step)
        }
    }
}

/// Converts a positive decimal amount string (including scientific notation such as `"1e-5"` or
/// `"2.5E-6"`, e.g. from `serde_json::Number`) into atomic base units (rounding UP so fixed-rate
/// exact-output swaps never underpay by 1 lamport/micro-USDC; Red-Team MED-2 hardened).
pub fn parse_decimal_units_ceil(raw: &str, decimals: u32) -> Result<u64, NetPrivacyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
        return Err(NetPrivacyError::RequestFailed(
            "swap amount must be a positive decimal".to_string(),
        ));
    }
    let (mantissa, exp_i32): (&str, i32) = match trimmed.find(['e', 'E']) {
        Some(idx) => {
            let (m, exp_part) = trimmed.split_at(idx);
            let exp_str = &exp_part[1..];
            let exp_val: i32 = exp_str.parse().map_err(|_| {
                NetPrivacyError::RequestFailed(format!(
                    "invalid scientific exponent in swap amount: '{trimmed}'"
                ))
            })?;
            if !(-30..=30).contains(&exp_val) {
                return Err(NetPrivacyError::RequestFailed(
                    "swap scientific exponent out of safe range".to_string(),
                ));
            }
            (m, exp_val)
        }
        None => (trimmed, 0),
    };

    let (whole_s, frac_s) = match mantissa.split_once('.') {
        Some((w, f)) => (w, f),
        None => (mantissa, ""),
    };
    if (whole_s.is_empty() && frac_s.is_empty())
        || !whole_s.bytes().all(|b| b.is_ascii_digit())
        || !frac_s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(NetPrivacyError::RequestFailed(format!(
            "invalid decimal amount from swap provider: '{trimmed}'"
        )));
    }

    // Shift all digits cleanly into exact integer + fractional digits at `decimals` scale.
    // Value = int(digits) * 10^(exp_i32 - frac_s.len() + decimals) atomic units.
    let mut digits = String::with_capacity(whole_s.len() + frac_s.len());
    digits.push_str(whole_s);
    digits.push_str(frac_s);
    let trimmed_digits = digits.trim_start_matches('0');
    if trimmed_digits.is_empty() {
        return Ok(0);
    }

    let shift: i32 = exp_i32 - (frac_s.len() as i32) + (decimals as i32);
    let total: u128 = if shift >= 0 {
        let base: u128 = trimmed_digits
            .parse()
            .map_err(|_| NetPrivacyError::RequestFailed("swap atomic amount overflow".to_string()))?;
        let pow = 10u128
            .checked_pow(shift as u32)
            .ok_or_else(|| NetPrivacyError::RequestFailed("swap scale overflow".to_string()))?;
        base.checked_mul(pow)
            .ok_or_else(|| NetPrivacyError::RequestFailed("swap atomic amount overflow".to_string()))?
    } else {
        let drop_count = (-shift) as usize;
        if drop_count >= trimmed_digits.len() {
            // Strictly positive value < 1 atomic unit -> ceil to 1 atomic unit.
            1u128
        } else {
            let split_at = trimmed_digits.len() - drop_count;
            let (kept, dropped) = trimmed_digits.split_at(split_at);
            let mut base: u128 = kept.parse().map_err(|_| {
                NetPrivacyError::RequestFailed("swap atomic amount overflow".to_string())
            })?;
            if dropped.bytes().any(|b| b != b'0') {
                base = base.checked_add(1).ok_or_else(|| {
                    NetPrivacyError::RequestFailed("swap atomic amount overflow".to_string())
                })?;
            }
            base
        }
    };
    u64::try_from(total)
        .map_err(|_| NetPrivacyError::RequestFailed("swap atomic amount exceeds u64".to_string()))
}

/// Validates a Solana base58 pubkey string using exact `bs58` decoding (strictly 32 decoded bytes,
/// preserving leading `'1'` zero-byte counts; Red-Team MED-2 hardened).
fn validate_solana_base58_address(addr: &str) -> Result<(), NetPrivacyError> {
    let trimmed = addr.trim();
    if trimmed.len() < 32 || trimmed.len() > 44 {
        return Err(NetPrivacyError::RequestFailed(
            "invalid Solana base58 address length".to_string(),
        ));
    }
    let decoded = bs58::decode(trimmed)
        .into_vec()
        .map_err(|_| NetPrivacyError::RequestFailed("invalid base58 Solana address".to_string()))?;
    if decoded.len() != 32 {
        return Err(NetPrivacyError::RequestFailed(format!(
            "Solana address must decode to exact 32 bytes (got {})",
            decoded.len()
        )));
    }
    if decoded.iter().all(|&b| b == 0) {
        return Err(NetPrivacyError::RequestFailed(
            "Solana address must not be all-zero".to_string(),
        ));
    }
    Ok(())
}

/// Request for a fixed-rate exact-output Private Top-Up quote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateTopUpQuoteRequest {
    pub provider: SwapProviderKind,
    pub source_asset: TopUpSourceAsset,
    /// Exact XMR amount requested by Mullvad's invoice (e.g. `"0.032500000000"`).
    pub exact_xmr_amount: String,
    /// Mullvad's one-time XMR invoice address (strictly validated before quoting!).
    pub mullvad_xmr_address: String,
}

/// Validated fixed-rate exact-output quote returned to the user before committing funds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateTopUpQuote {
    pub quote_id: String,
    pub provider: SwapProviderKind,
    pub underlying_provider_name: String,
    pub kyc_rating: String,
    pub source_asset: TopUpSourceAsset,
    pub exact_xmr_amount: String,
    pub mullvad_xmr_address: String,
    pub required_deposit_display: String,
    pub required_deposit_units: u64,
    pub recommended_clean_round_funding_units: u64,
    pub expires_at_unix: i64,
}

/// Request to create an exact-output swap order pinned strictly to a disposable burner Ghost.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateTopUpTradeRequest {
    pub quote: PrivateTopUpQuote,
    /// Refund address submitted to the swap API — MUST equal `expected_burner_ghost_pubkey`!
    pub refund_address: String,
    /// Authoritative disposable `Mullvad Pay` burner Ghost pubkey (enforces anti-hijacking invariant).
    pub expected_burner_ghost_pubkey: String,
}

/// Created exact-output swap order with Solana deposit address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateTopUpTrade {
    pub trade_id: String,
    pub provider: SwapProviderKind,
    pub underlying_provider_name: String,
    pub kyc_rating: String,
    pub source_asset: TopUpSourceAsset,
    pub deposit_address: String,
    pub exact_deposit_display: String,
    pub exact_deposit_units: u64,
    pub exact_xmr_amount: String,
    pub mullvad_xmr_address: String,
    pub refund_address: String,
    pub status: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

/// Live swap order status polled strictly over ephemeral Tor circuits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateTopUpStatus {
    pub trade_id: String,
    pub provider: SwapProviderKind,
    pub status: String,
    pub is_terminal_success: bool,
    pub is_terminal_failed_or_refunded: bool,
    pub payout_tx_hash: Option<String>,
}

/// Tor-only stateless swap client for Mullvad Private Top-Up (`Exolix v2` & `Trocador` A-rated).
pub struct PrivateTopUpSwapClient {
    tor_http: Arc<dyn TorAuthenticatedHttp>,
    exolix_base_url: String,
    trocador_base_url: String,
    exolix_api_key: Option<Zeroizing<String>>,
    trocador_api_key: Option<Zeroizing<String>>,
}

impl PrivateTopUpSwapClient {
    pub fn new(
        tor_http: Arc<dyn TorAuthenticatedHttp>,
        exolix_api_key: Option<Zeroizing<String>>,
        trocador_api_key: Option<Zeroizing<String>>,
    ) -> Self {
        Self {
            tor_http,
            exolix_base_url: EXOLIX_API_BASE_URL.to_string(),
            trocador_base_url: TROCADOR_API_BASE_URL.to_string(),
            exolix_api_key,
            trocador_api_key,
        }
    }

    pub fn with_base_urls(
        tor_http: Arc<dyn TorAuthenticatedHttp>,
        exolix_base_url: impl Into<String>,
        trocador_base_url: impl Into<String>,
        exolix_api_key: Option<Zeroizing<String>>,
        trocador_api_key: Option<Zeroizing<String>>,
    ) -> Result<Self, NetPrivacyError> {
        let ex = exolix_base_url.into().trim().trim_end_matches('/').to_string();
        let tr = trocador_base_url
            .into()
            .trim()
            .trim_end_matches('/')
            .to_string();
        let ex_t = crate::arti_transport::parse_tor_target(&ex)?;
        let tr_t = crate::arti_transport::parse_tor_target(&tr)?;
        if !ex_t.use_tls || !tr_t.use_tls {
            return Err(NetPrivacyError::InvalidUrl(
                "PrivateTopUpSwapClient requires HTTPS swap API endpoints".to_string(),
            ));
        }
        Ok(Self {
            tor_http,
            exolix_base_url: ex,
            trocador_base_url: tr,
            exolix_api_key,
            trocador_api_key,
        })
    }

    fn ephemeral_isolation() -> CompartmentIsolationKey {
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        }
    }

    /// Fetches a fixed-rate exact-output quote strictly over a fresh ephemeral Tor circuit.
    pub async fn fetch_quote(
        &self,
        req: &PrivateTopUpQuoteRequest,
    ) -> Result<PrivateTopUpQuote, NetPrivacyError> {
        validate_monero_mainnet_address(&req.mullvad_xmr_address)?;
        let xmr_trimmed = validate_positive_xmr_amount(&req.exact_xmr_amount)?;

        match req.provider {
            SwapProviderKind::Exolix => self.quote_exolix(req, &xmr_trimmed).await,
            SwapProviderKind::Trocador => self.quote_trocador(req, &xmr_trimmed).await,
        }
    }

    async fn quote_exolix(
        &self,
        req: &PrivateTopUpQuoteRequest,
        xmr_amount: &str,
    ) -> Result<PrivateTopUpQuote, NetPrivacyError> {
        let (coin_from, net_from) = req.source_asset.exolix_coin_and_network();
        let mut url = Url::parse(&format!("{}/rate", self.exolix_base_url))
            .map_err(|e| NetPrivacyError::InvalidUrl(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("coinFrom", coin_from)
            .append_pair("networkFrom", net_from)
            .append_pair("coinTo", "XMR")
            .append_pair("networkTo", "XMR")
            .append_pair("withdrawalAmount", xmr_amount)
            .append_pair("rateType", "fixed");

        let auth = self
            .exolix_api_key
            .as_ref()
            .map(|k| TorAuthHeader::Bearer(k.clone()));
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Get,
                url.as_str(),
                None,
                Vec::new(),
                auth.as_ref(),
                &BTreeMap::new(),
            )
            .await?;

        #[derive(Deserialize)]
        struct ExolixRateResp {
            #[serde(rename = "fromAmount", default)]
            from_amount: serde_json::Value,
            #[serde(rename = "toAmount", default)]
            to_amount: serde_json::Value,
            #[serde(default)]
            message: Option<String>,
            #[serde(default)]
            error: Option<String>,
        }
        let parsed: ExolixRateResp = serde_json::from_slice(&resp.body).map_err(|e| {
            NetPrivacyError::RequestFailed(format!(
                "invalid Exolix quote response (HTTP {}): {e}",
                resp.status
            ))
        })?;
        if let Some(err_msg) = parsed.error.or(parsed.message) {
            if !err_msg.trim().is_empty() {
                return Err(NetPrivacyError::RequestFailed(format!(
                    "Exolix rejected quote: {err_msg}"
                )));
            }
        }
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }
        let from_str = json_number_to_string(&parsed.from_amount)?;
        let to_str = json_number_to_string(&parsed.to_amount)?;
        if parse_decimal_units_ceil(&to_str, 12)? == 0 {
            return Err(NetPrivacyError::RequestFailed(
                "Exolix returned zero output XMR amount".to_string(),
            ));
        }

        let deposit_units = parse_decimal_units_ceil(&from_str, req.source_asset.decimals())?;
        if deposit_units == 0 {
            return Err(NetPrivacyError::RequestFailed(
                "Exolix returned zero required deposit amount".to_string(),
            ));
        }
        let clean_round = compute_clean_round_funding_units(req.source_asset, deposit_units);

        Ok(PrivateTopUpQuote {
            quote_id: format!("exolix-{}", Uuid::new_v4()),
            provider: SwapProviderKind::Exolix,
            underlying_provider_name: "Exolix".to_string(),
            kyc_rating: "A".to_string(),
            source_asset: req.source_asset,
            exact_xmr_amount: xmr_amount.to_string(),
            mullvad_xmr_address: req.mullvad_xmr_address.trim().to_string(),
            required_deposit_display: from_str,
            required_deposit_units: deposit_units,
            recommended_clean_round_funding_units: clean_round,
            expires_at_unix: Utc::now().timestamp() + 300,
        })
    }

    async fn quote_trocador(
        &self,
        req: &PrivateTopUpQuoteRequest,
        xmr_amount: &str,
    ) -> Result<PrivateTopUpQuote, NetPrivacyError> {
        let Some(ref api_key) = self.trocador_api_key else {
            return Err(NetPrivacyError::InvalidConfig(
                "Trocador API key is required for Trocador quotes (or select keyless Exolix v2)"
                    .to_string(),
            ));
        };
        let (ticker_from, net_from) = req.source_asset.trocador_ticker_and_network();
        let mut url = Url::parse(&format!("{}/new_rate", self.trocador_base_url))
            .map_err(|e| NetPrivacyError::InvalidUrl(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("ticker_from", ticker_from)
            .append_pair("network_from", net_from)
            .append_pair("ticker_to", "xmr")
            .append_pair("network_to", "Mainnet")
            .append_pair("amount_to", xmr_amount)
            .append_pair("payment", "true")
            .append_pair("min_kycrating", "A");

        let auth = TorAuthHeader::ApiKey(api_key.clone());
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Get,
                url.as_str(),
                None,
                Vec::new(),
                Some(&auth),
                &BTreeMap::new(),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }

        #[derive(Deserialize)]
        struct TrocadorQuoteEntry {
            provider: String,
            #[serde(default)]
            kycrating: String,
            #[serde(default)]
            amount_from: serde_json::Value,
            #[serde(default)]
            fixed: serde_json::Value,
        }
        #[derive(Deserialize)]
        struct TrocadorQuotesContainer {
            #[serde(default)]
            quotes: Vec<TrocadorQuoteEntry>,
        }
        #[derive(Deserialize)]
        struct TrocadorRateResp {
            #[serde(default)]
            trade_id: Option<String>,
            #[serde(default)]
            quotes: Option<TrocadorQuotesContainer>,
            #[serde(default)]
            error: Option<String>,
        }

        let parsed: TrocadorRateResp = serde_json::from_slice(&resp.body).map_err(|e| {
            NetPrivacyError::RequestFailed(format!("invalid Trocador rate JSON: {e}"))
        })?;
        if let Some(err) = parsed.error {
            return Err(NetPrivacyError::RequestFailed(format!(
                "Trocador rejected quote: {err}"
            )));
        }

        // Strict A-rating + fixed-rate enforcement: reject EVERY B/C/D or floating quote!
        let quotes = parsed.quotes.map(|c| c.quotes).unwrap_or_default();
        let mut best: Option<(String, String, u64)> = None;
        for q in quotes {
            if !q.kycrating.trim().eq_ignore_ascii_case("A") {
                continue;
            }
            let is_fixed = match &q.fixed {
                serde_json::Value::Bool(b) => *b,
                serde_json::Value::String(s) => s.eq_ignore_ascii_case("true"),
                _ => false,
            };
            if !is_fixed {
                continue;
            }
            let Ok(from_str) = json_number_to_string(&q.amount_from) else {
                continue;
            };
            let Ok(units) = parse_decimal_units_ceil(&from_str, req.source_asset.decimals()) else {
                continue;
            };
            if units == 0 {
                continue;
            }
            if best.as_ref().is_none_or(|(_, _, prev)| units < *prev) {
                best = Some((q.provider, from_str, units));
            }
        }

        let (provider_name, from_str, deposit_units) = best.ok_or_else(|| {
            NetPrivacyError::PlanePolicyViolation(
                "Trocador returned no fixed-rate A-rated providers (B/C/D providers are strictly blocked)"
                    .to_string(),
            )
        })?;
        let clean_round = compute_clean_round_funding_units(req.source_asset, deposit_units);

        Ok(PrivateTopUpQuote {
            quote_id: parsed
                .trade_id
                .unwrap_or_else(|| format!("trocador-{}", Uuid::new_v4())),
            provider: SwapProviderKind::Trocador,
            underlying_provider_name: provider_name,
            kyc_rating: "A".to_string(),
            source_asset: req.source_asset,
            exact_xmr_amount: xmr_amount.to_string(),
            mullvad_xmr_address: req.mullvad_xmr_address.trim().to_string(),
            required_deposit_display: from_str,
            required_deposit_units: deposit_units,
            recommended_clean_round_funding_units: clean_round,
            expires_at_unix: Utc::now().timestamp() + 300,
        })
    }

    /// Books a fixed-rate exact-output swap order over a fresh ephemeral Tor circuit.
    ///
    /// Security invariants enforced BEFORE network I/O:
    /// 1. Quote is NOT expired (`expires_at_unix > now`).
    /// 2. Mullvad XMR address passes full Monero mainnet Base58 + Keccak-256 checksum validation.
    /// 3. `kyc_rating == "A"`.
    /// 4. `refund_address` is a valid Solana pubkey AND strictly equals
    ///    `expected_burner_ghost_pubkey` (preventing Master Vault / Ledger refund linking!).
    pub async fn create_trade(
        &self,
        req: &PrivateTopUpTradeRequest,
    ) -> Result<PrivateTopUpTrade, NetPrivacyError> {
        let now = Utc::now().timestamp();
        if req.quote.expires_at_unix <= now {
            return Err(NetPrivacyError::RequestFailed(
                "Private Top-Up quote has expired; fetch a fresh quote before executing".to_string(),
            ));
        }
        if !req.quote.kyc_rating.trim().eq_ignore_ascii_case("A") {
            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                "refusing non-A KYC-rated swap quote ({})",
                req.quote.kyc_rating
            )));
        }
        validate_monero_mainnet_address(&req.quote.mullvad_xmr_address)?;
        validate_positive_xmr_amount(&req.quote.exact_xmr_amount)?;
        let refund = req.refund_address.trim();
        let expected_burner = req.expected_burner_ghost_pubkey.trim();
        validate_solana_base58_address(expected_burner)?;
        if refund != expected_burner {
            return Err(NetPrivacyError::PlanePolicyViolation(
                "Private Top-Up refund_address MUST strictly equal the disposable Mullvad Pay burner Ghost address"
                    .to_string(),
            ));
        }

        let trade = match req.quote.provider {
            SwapProviderKind::Exolix => self.create_exolix_trade(req).await?,
            SwapProviderKind::Trocador => self.create_trocador_trade(req).await?,
        };

        // Post-response defense: verify provider returned a non-zero deposit amount and a valid
        // Solana deposit address != refund address (Red-Team HIGH-4).
        if trade.exact_deposit_units == 0 {
            return Err(NetPrivacyError::RequestFailed(
                "swap provider returned zero exact_deposit_units".to_string(),
            ));
        }
        validate_solana_base58_address(&trade.deposit_address)?;
        if trade.deposit_address == refund {
            return Err(NetPrivacyError::RequestFailed(
                "swap provider returned invalid deposit_address matching refund_address".to_string(),
            ));
        }
        Ok(trade)
    }

    async fn create_exolix_trade(
        &self,
        req: &PrivateTopUpTradeRequest,
    ) -> Result<PrivateTopUpTrade, NetPrivacyError> {
        let (coin_from, net_from) = req.quote.source_asset.exolix_coin_and_network();
        let xmr_norm = validate_positive_xmr_amount(&req.quote.exact_xmr_amount)?;
        let withdrawal_amount: f64 = xmr_norm.parse().map_err(|_| {
            NetPrivacyError::InvalidConfig("invalid exact_xmr_amount decimal".to_string())
        })?;
        if !withdrawal_amount.is_finite() || withdrawal_amount <= 0.0 {
            return Err(NetPrivacyError::InvalidConfig(
                "exact_xmr_amount must be a finite positive decimal".to_string(),
            ));
        }
        let payload = serde_json::json!({
            "coinFrom": coin_from,
            "networkFrom": net_from,
            "coinTo": "XMR",
            "networkTo": "XMR",
            "withdrawalAddress": req.quote.mullvad_xmr_address.trim(),
            "withdrawalAmount": withdrawal_amount,
            "refundAddress": req.refund_address.trim(),
            "rateType": "fixed",
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| NetPrivacyError::RequestFailed(e.to_string()))?;

        let auth = self
            .exolix_api_key
            .as_ref()
            .map(|k| TorAuthHeader::Bearer(k.clone()));
        let url = format!("{}/transactions", self.exolix_base_url);
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Post,
                &url,
                Some("application/json"),
                body,
                auth.as_ref(),
                &BTreeMap::new(),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }

        #[derive(Deserialize)]
        struct ExolixTxResp {
            id: String,
            #[serde(rename = "depositAddress")]
            deposit_address: String,
            #[serde(rename = "amount")]
            amount: serde_json::Value,
            #[serde(default)]
            status: String,
        }
        let parsed: ExolixTxResp = serde_json::from_slice(&resp.body).map_err(|e| {
            NetPrivacyError::RequestFailed(format!("invalid Exolix transaction JSON: {e}"))
        })?;
        let exact_dep_str = json_number_to_string(&parsed.amount)?;
        let exact_dep_units =
            parse_decimal_units_ceil(&exact_dep_str, req.quote.source_asset.decimals())?;
        let now = Utc::now().timestamp();
        Ok(PrivateTopUpTrade {
            trade_id: parsed.id,
            provider: SwapProviderKind::Exolix,
            underlying_provider_name: "Exolix".to_string(),
            kyc_rating: "A".to_string(),
            source_asset: req.quote.source_asset,
            deposit_address: parsed.deposit_address.trim().to_string(),
            exact_deposit_display: exact_dep_str,
            exact_deposit_units: exact_dep_units,
            exact_xmr_amount: req.quote.exact_xmr_amount.clone(),
            mullvad_xmr_address: req.quote.mullvad_xmr_address.clone(),
            refund_address: req.refund_address.trim().to_string(),
            status: if parsed.status.is_empty() {
                "wait".to_string()
            } else {
                parsed.status
            },
            created_at_unix: now,
            expires_at_unix: now + 1_200,
        })
    }

    async fn create_trocador_trade(
        &self,
        req: &PrivateTopUpTradeRequest,
    ) -> Result<PrivateTopUpTrade, NetPrivacyError> {
        let Some(ref api_key) = self.trocador_api_key else {
            return Err(NetPrivacyError::InvalidConfig(
                "Trocador API key is required for Trocador trades".to_string(),
            ));
        };
        let (ticker_from, net_from) = req.quote.source_asset.trocador_ticker_and_network();
        let mut url = Url::parse(&format!("{}/new_trade", self.trocador_base_url))
            .map_err(|e| NetPrivacyError::InvalidUrl(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("id", &req.quote.quote_id)
            .append_pair("ticker_from", ticker_from)
            .append_pair("network_from", net_from)
            .append_pair("ticker_to", "xmr")
            .append_pair("network_to", "Mainnet")
            .append_pair("amount_to", &req.quote.exact_xmr_amount)
            .append_pair("address", req.quote.mullvad_xmr_address.trim())
            .append_pair("refund", req.refund_address.trim())
            .append_pair("provider", &req.quote.underlying_provider_name)
            .append_pair("fixed", "true")
            .append_pair("payment", "true")
            .append_pair("min_kycrating", "A");

        let auth = TorAuthHeader::ApiKey(api_key.clone());
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Get,
                url.as_str(),
                None,
                Vec::new(),
                Some(&auth),
                &BTreeMap::new(),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }

        #[derive(Deserialize)]
        struct TrocadorTradeResp {
            trade_id: String,
            address_provider: String,
            amount_from: serde_json::Value,
            #[serde(default)]
            provider: String,
            #[serde(default)]
            kycrating: String,
            #[serde(default)]
            status: String,
        }
        let parsed: TrocadorTradeResp = serde_json::from_slice(&resp.body).map_err(|e| {
            NetPrivacyError::RequestFailed(format!("invalid Trocador trade JSON: {e}"))
        })?;
        if !parsed.kycrating.trim().eq_ignore_ascii_case("A") {
            return Err(NetPrivacyError::PlanePolicyViolation(format!(
                "Trocador trade returned missing or non-A KYC rating '{}'; refusing execution",
                parsed.kycrating
            )));
        }
        let exact_dep_str = json_number_to_string(&parsed.amount_from)?;
        let exact_dep_units =
            parse_decimal_units_ceil(&exact_dep_str, req.quote.source_asset.decimals())?;
        let now = Utc::now().timestamp();
        Ok(PrivateTopUpTrade {
            trade_id: parsed.trade_id,
            provider: SwapProviderKind::Trocador,
            underlying_provider_name: if parsed.provider.is_empty() {
                req.quote.underlying_provider_name.clone()
            } else {
                parsed.provider
            },
            kyc_rating: "A".to_string(),
            source_asset: req.quote.source_asset,
            deposit_address: parsed.address_provider.trim().to_string(),
            exact_deposit_display: exact_dep_str,
            exact_deposit_units: exact_dep_units,
            exact_xmr_amount: req.quote.exact_xmr_amount.clone(),
            mullvad_xmr_address: req.quote.mullvad_xmr_address.clone(),
            refund_address: req.refund_address.trim().to_string(),
            status: if parsed.status.is_empty() {
                "waiting".to_string()
            } else {
                parsed.status
            },
            created_at_unix: now,
            expires_at_unix: now + 1_200,
        })
    }

    /// Polls live swap order status strictly over an ephemeral one-shot Tor circuit.
    pub async fn check_trade_status(
        &self,
        provider: SwapProviderKind,
        trade_id: &str,
    ) -> Result<PrivateTopUpStatus, NetPrivacyError> {
        let trimmed_id = trade_id.trim();
        if trimmed_id.is_empty()
            || trimmed_id.len() > 64
            || !trimmed_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(NetPrivacyError::InvalidConfig(
                "invalid swap trade_id".to_string(),
            ));
        }

        match provider {
            SwapProviderKind::Exolix => {
                let auth = self
                    .exolix_api_key
                    .as_ref()
                    .map(|k| TorAuthHeader::Bearer(k.clone()));
                let url = format!("{}/transactions/{trimmed_id}", self.exolix_base_url);
                let resp = self
                    .tor_http
                    .send_authenticated_tor_request(
                        Self::ephemeral_isolation(),
                        TorApiMethod::Get,
                        &url,
                        None,
                        Vec::new(),
                        auth.as_ref(),
                        &BTreeMap::new(),
                    )
                    .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(NetPrivacyError::HttpStatus {
                        status: resp.status,
                    });
                }
                #[derive(Deserialize)]
                struct HashOut {
                    #[serde(default)]
                    hash: Option<String>,
                }
                #[derive(Deserialize)]
                struct ExolixStatusResp {
                    status: String,
                    #[serde(rename = "hashOut", default)]
                    hash_out: Option<HashOut>,
                }
                let parsed: ExolixStatusResp = serde_json::from_slice(&resp.body).map_err(|e| {
                    NetPrivacyError::RequestFailed(format!("invalid Exolix status JSON: {e}"))
                })?;
                let lower = parsed.status.to_ascii_lowercase();
                Ok(PrivateTopUpStatus {
                    trade_id: trimmed_id.to_string(),
                    provider,
                    status: parsed.status,
                    is_terminal_success: lower == "success" || lower == "finished",
                    is_terminal_failed_or_refunded: matches!(
                        lower.as_str(),
                        "overdue" | "refunded" | "failed" | "expired"
                    ),
                    payout_tx_hash: parsed.hash_out.and_then(|h| h.hash).filter(|s| !s.is_empty()),
                })
            }
            SwapProviderKind::Trocador => {
                let Some(ref api_key) = self.trocador_api_key else {
                    return Err(NetPrivacyError::InvalidConfig(
                        "Trocador API key is required for status polling".to_string(),
                    ));
                };
                let mut url = Url::parse(&format!("{}/trade", self.trocador_base_url))
                    .map_err(|e| NetPrivacyError::InvalidUrl(e.to_string()))?;
                url.query_pairs_mut().append_pair("id", trimmed_id);
                let auth = TorAuthHeader::ApiKey(api_key.clone());
                let resp = self
                    .tor_http
                    .send_authenticated_tor_request(
                        Self::ephemeral_isolation(),
                        TorApiMethod::Get,
                        url.as_str(),
                        None,
                        Vec::new(),
                        Some(&auth),
                        &BTreeMap::new(),
                    )
                    .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(NetPrivacyError::HttpStatus {
                        status: resp.status,
                    });
                }
                #[derive(Deserialize)]
                struct TrocadorStatusEntry {
                    status: String,
                    #[serde(default)]
                    hashout: Option<String>,
                }
                // Trocador `/api/trade?id=...` returns a single-element array or object.
                let val: serde_json::Value = serde_json::from_slice(&resp.body).map_err(|e| {
                    NetPrivacyError::RequestFailed(format!("invalid Trocador status JSON: {e}"))
                })?;
                let entry_val = match val {
                    serde_json::Value::Array(mut arr) => arr.drain(..).next().ok_or_else(|| {
                        NetPrivacyError::RequestFailed("empty Trocador status array".to_string())
                    })?,
                    other => other,
                };
                let parsed: TrocadorStatusEntry = serde_json::from_value(entry_val).map_err(|e| {
                    NetPrivacyError::RequestFailed(format!("invalid Trocador status entry: {e}"))
                })?;
                let lower = parsed.status.to_ascii_lowercase();
                Ok(PrivateTopUpStatus {
                    trade_id: trimmed_id.to_string(),
                    provider,
                    status: parsed.status,
                    is_terminal_success: lower == "finished" || lower == "success",
                    is_terminal_failed_or_refunded: matches!(
                        lower.as_str(),
                        "failed" | "expired" | "refunded" | "halted"
                    ),
                    payout_tx_hash: parsed.hashout.filter(|s| !s.is_empty()),
                })
            }
        }
    }
}

fn validate_positive_xmr_amount(raw: &str) -> Result<String, NetPrivacyError> {
    let trimmed = raw.trim();
    let units = parse_decimal_units_ceil(trimmed, 12)?;
    if units == 0 {
        return Err(NetPrivacyError::InvalidConfig(
            "XMR invoice amount must be greater than zero".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn json_number_to_string(v: &serde_json::Value) -> Result<String, NetPrivacyError> {
    match v {
        serde_json::Value::Number(n) => Ok(n.to_string()),
        serde_json::Value::String(s) => Ok(s.trim().to_string()),
        _ => Err(NetPrivacyError::RequestFailed(
            "missing numeric amount field in swap provider response".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_valid_xmr_address(prefix: u8, seed: u8) -> String {
        let mut raw = [0u8; 69];
        raw[0] = prefix;
        for (i, b) in raw[1..65].iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_mul(31);
        }
        let hash = Keccak256::digest(&raw[..65]);
        raw[65..69].copy_from_slice(&hash[..4]);
        encode_monero_base58_69(&raw)
    }

    #[test]
    fn monero_mainnet_address_validator_enforces_prefix_length_and_keccak256_checksum() {
        let std_addr = build_valid_xmr_address(MONERO_MAINNET_STANDARD_PREFIX, 7);
        assert!(std_addr.starts_with('4'));
        assert_eq!(
            validate_monero_mainnet_address(&std_addr).expect("valid standard XMR"),
            MoneroAddressKind::MainnetStandard
        );

        let sub_addr = build_valid_xmr_address(MONERO_MAINNET_SUBADDRESS_PREFIX, 19);
        assert!(sub_addr.starts_with('8'));
        assert_eq!(
            validate_monero_mainnet_address(&sub_addr).expect("valid subaddress XMR"),
            MoneroAddressKind::MainnetSubaddress
        );

        // 1-char tampered checksum MUST fail.
        let mut tampered = sub_addr.clone();
        let last = tampered.pop().expect("non-empty");
        tampered.push(if last == '1' { '2' } else { '1' });
        assert!(validate_monero_mainnet_address(&tampered).is_err());

        // Testnet prefix (53) MUST fail.
        let testnet = build_valid_xmr_address(53, 5);
        assert!(validate_monero_mainnet_address(&testnet).is_err());

        // Non-XMR (Solana pubkey) MUST fail.
        assert!(validate_monero_mainnet_address("9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD").is_err());
    }
}
