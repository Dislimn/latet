//! Tor-only Mullvad REST API client (`https://api.mullvad.net`).
//!
//! Verified primary-source endpoints from `mullvad/mullvadvpn-app` (`mullvad-api/src/lib.rs`):
//! - `POST /accounts/v1/accounts` (unauthenticated, empty body) -> `201 Created` `{ id?, expiry?, number }`
//! - `POST /auth/v1/token` (`{"account_number":"..."}`) -> `{ access_token, expiry }`
//! - `GET  /accounts/v1/accounts/me` (Bearer) -> `{ id, expiry, max_devices, can_add_devices }`
//! - `POST /accounts/v1/devices` (Bearer, `{"pubkey":"...","hijack_dns":false}`) -> `201 Created`
//! - `PUT  /accounts/v1/devices/{id}/pubkey` (Bearer, `{"pubkey":"..."}`) -> `200 OK`
//! - `DELETE /accounts/v1/devices/{id}` (Bearer) -> `204 No Content`
//! - `POST /app/v1/submit-voucher` (Bearer, `{"voucher_code":"..."}`) -> `{ time_added, new_expiry }`
//! - `GET  /app/v1/relays` -> `{ locations, wireguard: { port_ranges, ipv4_gateway, relays } }`
//!
//! Security guarantee:
//! - Routes 100% of API requests strictly through `TorAuthenticatedHttp` (implemented by
//!   `ArtiTorTransport`) using fresh `CompartmentIsolationKey::EphemeralOperation` circuits.
//! - NEVER dials `api.mullvad.net` over clearnet OS sockets.
//! - NEVER logs raw 16-digit account numbers, access tokens, voucher codes, or WireGuard keys.

use crate::arti_transport::{TorApiMethod, TorAuthHeader, TorAuthenticatedHttp};
use crate::mullvad::{
    MullvadRelayEndpoint, DEFAULT_WIREGUARD_PORT, MULLVAD_API_BASE_URL, MULLVAD_OFFICIAL_ONION_URL,
};
use crate::{CompartmentIsolationKey, NetPrivacyError};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::sync::Arc;
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

/// Generates a fresh random X25519 WireGuard keypair (`(private_key_zeroizing, public_key_b64)`).
pub fn generate_wireguard_keypair() -> (Zeroizing<[u8; 32]>, String) {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut raw[..]);
    let secret = X25519StaticSecret::from(*raw);
    let public = X25519PublicKey::from(&secret);
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(public.as_bytes());
    (raw, pub_b64)
}

/// Validates and normalizes a 16-digit Mullvad account number.
fn normalize_account_number(raw: &str) -> Result<Zeroizing<String>, NetPrivacyError> {
    let digits: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if digits.len() != 16 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NetPrivacyError::InvalidConfig(
            "Mullvad account number must be exactly 16 digits".to_string(),
        ));
    }
    Ok(Zeroizing::new(digits))
}

/// Validates and normalizes a 16-character Mullvad voucher code (alphanumeric, strips dashes/spaces).
pub fn normalize_mullvad_voucher(raw: &str) -> Result<Zeroizing<String>, NetPrivacyError> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.len() != 16 || !clean.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(NetPrivacyError::InvalidConfig(
            "Mullvad voucher code must be 16 alphanumeric characters (e.g. XXXX-XXXX-XXXX-XXXX)"
                .to_string(),
        ));
    }
    Ok(Zeroizing::new(clean))
}

/// Validates a Mullvad device ID for safe URL path interpolation.
fn validate_device_id(id: &str) -> Result<&str, NetPrivacyError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(NetPrivacyError::InvalidConfig(
            "invalid Mullvad device ID".to_string(),
        ));
    }
    Ok(trimmed)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadAccountInfo {
    pub id: String,
    pub expires_at_unix: i64,
    pub max_devices: u32,
    pub can_add_devices: bool,
}

/// Newly created anonymous Mullvad account returned by `POST /accounts/v1/accounts` strictly
/// over an ephemeral Tor circuit.
///
/// Redacts `account_number` in `Debug` and zeroizes it on drop (`Zeroizing<String>`).
#[derive(Clone, PartialEq, Eq)]
pub struct CreatedMullvadAccount {
    pub id: Option<String>,
    pub account_number: Zeroizing<String>,
    pub expires_at_unix: Option<i64>,
}

impl fmt::Debug for CreatedMullvadAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedMullvadAccount")
            .field("id", &self.id)
            .field("account_number", &"[REDACTED]")
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadDeviceInfo {
    pub id: String,
    pub name: String,
    pub pubkey_b64: String,
    pub ipv4_address: String,
    pub ipv6_address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadVoucherRedeemResult {
    pub time_added_secs: u64,
    pub new_expiry_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadRelayRecord {
    pub hostname: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub city_code: String,
    pub ipv4_addr: Ipv4Addr,
    pub public_key_b64: String,
    pub daita_capable: bool,
    pub owned: bool,
    pub provider: String,
    pub weight: u64,
}

impl MullvadRelayRecord {
    pub fn to_endpoint(&self, port: u16) -> MullvadRelayEndpoint {
        MullvadRelayEndpoint {
            hostname: self.hostname.clone(),
            ipv4_addr: self.ipv4_addr,
            port: if port == 0 {
                DEFAULT_WIREGUARD_PORT
            } else {
                port
            },
            public_key_b64: self.public_key_b64.clone(),
            daita_capable: self.daita_capable,
            country: self.country.clone(),
            city: self.city.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadRelayDirectory {
    pub ipv4_gateway: Ipv4Addr,
    pub port_ranges: Vec<(u16, u16)>,
    pub relays: Vec<MullvadRelayRecord>,
    pub fetched_at_unix: i64,
}

impl MullvadRelayDirectory {
    pub fn find_by_hostname(&self, hostname: &str) -> Option<&MullvadRelayRecord> {
        let lower = hostname.trim().to_ascii_lowercase();
        self.relays.iter().find(|r| r.hostname == lower)
    }

    pub fn pick_default_entry(&self, require_daita: bool) -> Option<&MullvadRelayRecord> {
        if require_daita {
            self.relays
                .iter()
                .find(|r| r.daita_capable && r.owned)
                .or_else(|| self.relays.iter().find(|r| r.daita_capable))
        } else {
            self.relays
                .iter()
                .find(|r| r.owned)
                .or_else(|| self.relays.first())
        }
    }

    pub fn pick_default_exit(&self, exclude_hostname: &str) -> Option<&MullvadRelayRecord> {
        let ex = exclude_hostname.trim().to_ascii_lowercase();
        self.relays
            .iter()
            .find(|r| r.hostname != ex && r.owned)
            .or_else(|| self.relays.iter().find(|r| r.hostname != ex))
    }
}

/// Tor-only Mullvad REST API client.
///
/// Every method routes exclusively through `TorAuthenticatedHttp` (`ArtiTorTransport`) using
/// fresh per-operation `EphemeralOperation` Tor circuits.
pub struct MullvadApiClient {
    tor_http: Arc<dyn TorAuthenticatedHttp>,
    base_url: String,
}

impl MullvadApiClient {
    pub fn new(tor_http: Arc<dyn TorAuthenticatedHttp>) -> Self {
        Self {
            tor_http,
            base_url: MULLVAD_API_BASE_URL.to_string(),
        }
    }

    /// Custom base URL constructor strictly for HTTPS-validated testing or staging overrides.
    pub fn with_base_url(
        tor_http: Arc<dyn TorAuthenticatedHttp>,
        base_url: impl Into<String>,
    ) -> Result<Self, NetPrivacyError> {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_string();
        let parsed = crate::arti_transport::parse_tor_target(&trimmed)?;
        if !parsed.use_tls {
            return Err(NetPrivacyError::InvalidUrl(
                "MullvadApiClient requires HTTPS base URL".to_string(),
            ));
        }
        Ok(Self {
            tor_http,
            base_url: trimmed,
        })
    }

    fn ephemeral_isolation() -> CompartmentIsolationKey {
        CompartmentIsolationKey::EphemeralOperation {
            op_id: Uuid::new_v4(),
        }
    }

    /// Generates a brand-new anonymous 16-digit Mullvad account (`POST /accounts/v1/accounts`)
    /// strictly over a fresh ephemeral `ArtiTorTransport` circuit (ZERO clearnet fallback).
    ///
    /// Verified against primary source `mullvad/mullvadvpn-app` (`mullvad-api/src/lib.rs`
    /// `AccountsProxy::create_account`): unauthenticated `POST /accounts/v1/accounts` returning
    /// `201 Created` with `{"id":"...","expiry":"...","number":"<16-digits>"}`.
    ///
    /// On HTTP `429` or `403` (e.g., Tor exit rate-limiting or anti-bot challenge), fails honestly
    /// with zero CAPTCHA bypass and guides the user to Mullvad's official `.onion` URL.
    pub async fn create_account(&self) -> Result<CreatedMullvadAccount, NetPrivacyError> {
        let url = format!("{}/accounts/v1/accounts", self.base_url);
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Post,
                &url,
                None,
                Vec::new(),
                None,
                &BTreeMap::new(),
            )
            .await?;

        if resp.status == 429 || resp.status == 403 {
            return Err(NetPrivacyError::RequestFailed(format!(
                "Mullvad rate-limited or blocked account creation over this Tor exit (HTTP {}). Click 'New Circuit' to try another exit, or create an account in Tor Browser at {MULLVAD_OFFICIAL_ONION_URL}",
                resp.status
            )));
        }
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }

        #[derive(Deserialize)]
        struct CreateAccountResp {
            #[serde(default)]
            id: Option<String>,
            #[serde(default)]
            expiry: Option<DateTime<Utc>>,
            number: String,
        }

        let body_zeroizing = Zeroizing::new(resp.body);
        let parsed: CreateAccountResp = serde_json::from_slice(&body_zeroizing).map_err(|e| {
            NetPrivacyError::RequestFailed(format!(
                "invalid Mullvad account creation JSON response: {e}"
            ))
        })?;
        let raw_number = Zeroizing::new(parsed.number);
        let account_number = normalize_account_number(&raw_number).map_err(|_| {
            NetPrivacyError::RequestFailed(
                "Mullvad account creation returned a malformed account number (expected 16 digits)"
                    .to_string(),
            )
        })?;

        Ok(CreatedMullvadAccount {
            id: parsed.id.filter(|s| !s.trim().is_empty()),
            account_number,
            expires_at_unix: parsed.expiry.map(|dt| dt.timestamp()),
        })
    }

    /// Exchanges a 16-digit account number for a short-lived Mullvad Bearer access token over Tor.
    pub async fn fetch_access_token(
        &self,
        raw_account_number: &str,
    ) -> Result<Zeroizing<String>, NetPrivacyError> {
        let acct = normalize_account_number(raw_account_number)?;
        let mut body_str = Zeroizing::new(format!("{{\"account_number\":\"{}\"}}", acct.as_str()));
        let body = std::mem::take(&mut *body_str).into_bytes();
        let url = format!("{}/auth/v1/token", self.base_url);
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Post,
                &url,
                Some("application/json"),
                body,
                None,
                &BTreeMap::new(),
            )
            .await?;

        if resp.status == 401 || resp.status == 404 {
            return Err(NetPrivacyError::RequestFailed(
                "Mullvad rejected account number (INVALID_ACCOUNT)".to_string(),
            ));
        }
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }

        #[derive(Deserialize)]
        struct TokenResp {
            access_token: String,
        }
        let parsed: TokenResp = serde_json::from_slice(&resp.body).map_err(|e| {
            NetPrivacyError::RequestFailed(format!("invalid Mullvad auth token JSON: {e}"))
        })?;
        if parsed.access_token.trim().is_empty() {
            return Err(NetPrivacyError::RequestFailed(
                "Mullvad returned empty access_token".to_string(),
            ));
        }
        Ok(Zeroizing::new(parsed.access_token))
    }

    /// Queries account expiry and device quota (`GET /accounts/v1/accounts/me`) over Tor.
    pub async fn get_account_info(
        &self,
        raw_account_number: &str,
    ) -> Result<MullvadAccountInfo, NetPrivacyError> {
        let token = self.fetch_access_token(raw_account_number).await?;
        let auth = TorAuthHeader::Bearer(token);
        let url = format!("{}/accounts/v1/accounts/me", self.base_url);
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Get,
                &url,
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
        struct AccountMeResp {
            #[serde(default)]
            id: String,
            expiry: DateTime<Utc>,
            #[serde(default = "default_max_devices")]
            max_devices: u32,
            #[serde(default = "default_true_bool")]
            can_add_devices: bool,
        }
        let parsed: AccountMeResp = serde_json::from_slice(&resp.body).map_err(|e| {
            NetPrivacyError::RequestFailed(format!("invalid Mullvad account JSON: {e}"))
        })?;
        Ok(MullvadAccountInfo {
            id: parsed.id,
            expires_at_unix: parsed.expiry.timestamp(),
            max_devices: parsed.max_devices,
            can_add_devices: parsed.can_add_devices,
        })
    }

    /// Registers a new WireGuard public key device (`POST /accounts/v1/devices`) over Tor.
    pub async fn register_device(
        &self,
        raw_account_number: &str,
        wg_pubkey_b64: &str,
    ) -> Result<MullvadDeviceInfo, NetPrivacyError> {
        let token = self.fetch_access_token(raw_account_number).await?;
        let auth = TorAuthHeader::Bearer(token);
        let body = serde_json::to_vec(&serde_json::json!({
            "pubkey": wg_pubkey_b64.trim(),
            "hijack_dns": false
        }))
        .map_err(|e| NetPrivacyError::RequestFailed(e.to_string()))?;

        let url = format!("{}/accounts/v1/devices", self.base_url);
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Post,
                &url,
                Some("application/json"),
                body,
                Some(&auth),
                &BTreeMap::new(),
            )
            .await?;
        if resp.status == 400 || resp.status == 409 {
            return Err(NetPrivacyError::RequestFailed(format!(
                "Mullvad device registration rejected (HTTP {} — check max 5 devices limit or duplicate key)",
                resp.status
            )));
        }
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }
        parse_device_response(&resp.body)
    }

    /// Rotates the WireGuard public key on an existing Mullvad device
    /// (`PUT /accounts/v1/devices/{id}/pubkey`) over Tor.
    pub async fn rotate_device_wg_key(
        &self,
        raw_account_number: &str,
        device_id: &str,
        new_wg_pubkey_b64: &str,
    ) -> Result<MullvadDeviceInfo, NetPrivacyError> {
        let dev_id = validate_device_id(device_id)?;
        let token = self.fetch_access_token(raw_account_number).await?;
        let auth = TorAuthHeader::Bearer(token);
        let body = serde_json::to_vec(&serde_json::json!({
            "pubkey": new_wg_pubkey_b64.trim()
        }))
        .map_err(|e| NetPrivacyError::RequestFailed(e.to_string()))?;

        let url = format!("{}/accounts/v1/devices/{dev_id}/pubkey", self.base_url);
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Put,
                &url,
                Some("application/json"),
                body,
                Some(&auth),
                &BTreeMap::new(),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }
        parse_device_response(&resp.body)
    }

    /// Revokes/deletes a Mullvad WireGuard device (`DELETE /accounts/v1/devices/{id}`) over Tor.
    pub async fn remove_device(
        &self,
        raw_account_number: &str,
        device_id: &str,
    ) -> Result<(), NetPrivacyError> {
        let dev_id = validate_device_id(device_id)?;
        let token = self.fetch_access_token(raw_account_number).await?;
        let auth = TorAuthHeader::Bearer(token);
        let url = format!("{}/accounts/v1/devices/{dev_id}", self.base_url);
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Delete,
                &url,
                None,
                Vec::new(),
                Some(&auth),
                &BTreeMap::new(),
            )
            .await?;
        if resp.status == 204 || resp.status == 200 || resp.status == 404 {
            return Ok(());
        }
        Err(NetPrivacyError::HttpStatus {
            status: resp.status,
        })
    }

    /// Redeems a 16-character Mullvad voucher (`POST /app/v1/submit-voucher`) over Tor.
    pub async fn redeem_voucher(
        &self,
        raw_account_number: &str,
        raw_voucher_code: &str,
    ) -> Result<MullvadVoucherRedeemResult, NetPrivacyError> {
        let voucher = normalize_mullvad_voucher(raw_voucher_code)?;
        let token = self.fetch_access_token(raw_account_number).await?;
        let auth = TorAuthHeader::Bearer(token);
        let mut body_str = Zeroizing::new(format!("{{\"voucher_code\":\"{}\"}}", voucher.as_str()));
        let body = std::mem::take(&mut *body_str).into_bytes();

        let url = format!("{}/app/v1/submit-voucher", self.base_url);
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Post,
                &url,
                Some("application/json"),
                body,
                Some(&auth),
                &BTreeMap::new(),
            )
            .await?;
        if resp.status == 400 || resp.status == 404 {
            return Err(NetPrivacyError::RequestFailed(
                "Mullvad voucher rejected (INVALID_VOUCHER or VOUCHER_USED)".to_string(),
            ));
        }
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }
        #[derive(Deserialize)]
        struct VoucherResp {
            time_added: u64,
            new_expiry: DateTime<Utc>,
        }
        let parsed: VoucherResp = serde_json::from_slice(&resp.body).map_err(|e| {
            NetPrivacyError::RequestFailed(format!("invalid Mullvad voucher response JSON: {e}"))
        })?;
        Ok(MullvadVoucherRedeemResult {
            time_added_secs: parsed.time_added,
            new_expiry_unix: parsed.new_expiry.timestamp(),
        })
    }

    /// Fetches Mullvad's WireGuard relay directory (`GET /app/v1/relays`) over Tor, parsing
    /// active relays, DAITA capabilities (`daita` / `features.daita`), locations, and gateways.
    pub async fn fetch_wireguard_relays(&self) -> Result<MullvadRelayDirectory, NetPrivacyError> {
        let url = format!("{}/app/v1/relays", self.base_url);
        let resp = self
            .tor_http
            .send_authenticated_tor_request(
                Self::ephemeral_isolation(),
                TorApiMethod::Get,
                &url,
                None,
                Vec::new(),
                None,
                &BTreeMap::new(),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(NetPrivacyError::HttpStatus {
                status: resp.status,
            });
        }
        parse_relay_list_json(&resp.body)
    }
}

fn default_max_devices() -> u32 {
    5
}

fn default_true_bool() -> bool {
    true
}

fn parse_device_response(body: &[u8]) -> Result<MullvadDeviceInfo, NetPrivacyError> {
    #[derive(Deserialize)]
    struct RawDevice {
        id: String,
        #[serde(default)]
        name: String,
        pubkey: String,
        ipv4_address: String,
        #[serde(default)]
        ipv6_address: Option<String>,
    }
    let parsed: RawDevice = serde_json::from_slice(body).map_err(|e| {
        NetPrivacyError::RequestFailed(format!("invalid Mullvad device response JSON: {e}"))
    })?;
    Ok(MullvadDeviceInfo {
        id: parsed.id,
        name: parsed.name,
        pubkey_b64: parsed.pubkey,
        ipv4_address: parsed.ipv4_address,
        ipv6_address: parsed.ipv6_address,
    })
}

/// Parses Mullvad's official `/app/v1/relays` JSON schema (resiliently skipping malformed entries
/// just like `mullvad/mullvadvpn-app/mullvad-api/src/relay_list.rs`).
pub fn parse_relay_list_json(body: &[u8]) -> Result<MullvadRelayDirectory, NetPrivacyError> {
    #[derive(Deserialize)]
    struct RawLocation {
        country: String,
        city: String,
    }
    #[derive(Deserialize)]
    struct RawFeatures {
        #[serde(default)]
        daita: Option<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct RawWgRelay {
        hostname: String,
        active: bool,
        #[serde(default)]
        owned: bool,
        location: String,
        #[serde(default)]
        provider: String,
        ipv4_addr_in: Ipv4Addr,
        #[serde(default)]
        weight: u64,
        public_key: String,
        #[serde(default)]
        daita: bool,
        #[serde(default)]
        features: Option<RawFeatures>,
    }
    #[derive(Deserialize)]
    struct RawWireguard {
        #[serde(default)]
        port_ranges: Vec<(u16, u16)>,
        ipv4_gateway: Ipv4Addr,
        relays: Vec<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct RawRoot {
        locations: BTreeMap<String, RawLocation>,
        wireguard: RawWireguard,
    }

    let root: RawRoot = serde_json::from_slice(body).map_err(|e| {
        NetPrivacyError::RequestFailed(format!("invalid Mullvad relay directory JSON: {e}"))
    })?;

    let mut relays = Vec::new();
    for val in root.wireguard.relays {
        let Ok(raw) = serde_json::from_value::<RawWgRelay>(val) else {
            continue;
        };
        if !raw.active {
            continue;
        }
        let loc_key = raw.location.to_ascii_lowercase();
        let (country_code, city_code) = loc_key
            .split_once('-')
            .map(|(c, ci)| (c.to_string(), ci.to_string()))
            .unwrap_or_else(|| (loc_key.clone(), String::new()));
        let (country, city) = root
            .locations
            .get(&raw.location)
            .or_else(|| root.locations.get(&loc_key))
            .map(|l| (l.country.clone(), l.city.clone()))
            .unwrap_or_else(|| (country_code.to_uppercase(), city_code.to_uppercase()));
        let daita_capable = raw.daita || raw.features.and_then(|f| f.daita).is_some();

        relays.push(MullvadRelayRecord {
            hostname: raw.hostname.to_ascii_lowercase(),
            country,
            country_code,
            city,
            city_code,
            ipv4_addr: raw.ipv4_addr_in,
            public_key_b64: raw.public_key,
            daita_capable,
            owned: raw.owned,
            provider: raw.provider,
            weight: raw.weight,
        });
    }
    relays.sort_by(|a, b| a.hostname.cmp(&b.hostname));

    Ok(MullvadRelayDirectory {
        ipv4_gateway: root.wireguard.ipv4_gateway,
        port_ranges: root.wireguard.port_ranges,
        relays,
        fetched_at_unix: Utc::now().timestamp(),
    })
}
