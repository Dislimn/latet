//! Pure-Rust encrypted Secret Vault (`Argon2id` + OS DPAPI + `XChaCha20-Poly1305`).
//!
//! Split zero-OpenSSL storage architecture (`HANDOFF.md`, `VERIFICATION_LOG.md` Step 3):
//! - ALL secrets (Master BIP-39 Mnemonic, derived Shielded Vault keys, independent Ghost
//!   private keys, Ledger cold-account metadata, and Stealth Receive registry) live exclusively
//!   inside this compact AEAD-encrypted `.vault` file — NEVER in SQLite.
//! - Key derivation combines TWO independent factors via HKDF-SHA256:
//!   1. `Argon2id(master_password, vault_salt)` (memory-hard user knowledge factor), AND
//!   2. `device_pepper` (32 random bytes protected by Windows DPAPI `CryptProtectData` / OS Keychain).
//! - The entire envelope header (magic, version, Argon2 params, salt, DPAPI blob, nonce) is bound
//!   as Associated Authenticated Data (AAD) into `XChaCha20-Poly1305`, preventing downgrade or
//!   header tampering attacks.

use crate::dpapi::{default_os_key_protector, OsKeyProtector};
use crate::error::WalletError;
use crate::ghost::{
    create_isolated_ghost, mark_ghost_retired, GhostCompartment, GhostExportRequest,
    GhostSecretKey,
};
use crate::keys::{
    mark_stealth_retired, ShieldedPublicKeys, ShieldedVaultKeys, StealthReceiveRecord,
    StealthReceiveSecretKey, StealthReceiveStatus, StealthReceiveSummary,
};
use crate::ledger::LedgerColdAccount;
use crate::policy::{
    apply_ledger_cold_inflow, check_ledger_cold_outflow, evaluate_and_apply_prewarm, InflowSource,
    OutflowDestination, PreWarmBudgetState, PreWarmPolicyConfig,
};
use crate::types::{NetworkKind, SolanaDerivationPath, SolanaPubkey, SolanaSignature};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const VAULT_MAGIC: &str = "ZKV1";
const VAULT_FORMAT_VERSION: u16 = 1;
const MIN_PASSWORD_LEN: usize = 12;
const HKDF_VAULT_AEAD_INFO: &[u8] = b"zk-wallet/v1/vault-aead-xchacha20poly1305";

/// Configurable Argon2id KDF parameters stored in the authenticated vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    /// Memory cost in KiB (production default: 65,536 KiB = 64 MiB).
    pub m_cost_kib: u32,
    /// Time cost / iterations (production default: 3).
    pub t_cost: u32,
    /// Parallelism lanes (production default: 1).
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::production()
    }
}

impl Argon2Params {
    /// OWASP-grade Argon2id defaults for interactive desktop unlock (64 MiB, 3 iterations, 1 lane).
    pub const fn production() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }

    /// Lightweight Argon2id parameters strictly for fast automated test suites.
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 8_192,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn validate(self) -> Result<Params, WalletError> {
        if self.m_cost_kib < 8_192 || self.t_cost == 0 || self.p_cost == 0 {
            return Err(WalletError::InvalidVaultFormat(
                "Argon2id parameters below minimum safety floor".to_string(),
            ));
        }
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| WalletError::KeyDerivationFailed(e.to_string()))
    }
}

/// Authenticated (unencrypted) envelope header bound as AAD to `XChaCha20-Poly1305`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VaultHeader {
    magic: String,
    version: u16,
    argon2: Argon2Params,
    salt_b64: String,
    os_protector: String,
    dpapi_wrapped_pepper_b64: String,
    nonce_b64: String,
}

/// Complete serialized `.vault` file layout on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEnvelope {
    header: VaultHeader,
    ciphertext_b64: String,
}

const fn default_true() -> bool {
    true
}

/// Validates and normalizes a Mullvad 16-digit anonymous account number (strips ASCII whitespace
/// and hyphens, then enforces exact 16 ASCII digits).
pub fn validate_mullvad_account_number(raw: &str) -> Result<Zeroizing<String>, WalletError> {
    let normalized: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if normalized.len() != 16 || !normalized.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WalletError::InvalidLabel(
            "Mullvad account number must be exactly 16 digits",
        ));
    }
    Ok(Zeroizing::new(normalized))
}

/// Formats a 16-digit Mullvad account number into a safe masked display string
/// (`•••• •••• •••• 1234`) exposing only the last 4 digits.
pub fn mask_mullvad_account_number(account: &str) -> Option<String> {
    let digits: String = account.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 16 {
        return None;
    }
    Some(format!("•••• •••• •••• {}", &digits[12..16]))
}

/// Validates a Mullvad WireGuard relay hostname (e.g. `se-got-wg-001`) to prevent malformed
/// config injection.
fn validate_optional_relay_hostname(raw: Option<String>) -> Result<Option<String>, WalletError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
    {
        return Err(WalletError::InvalidLabel(
            "invalid Mullvad relay hostname (expected lowercase ASCII alphanumeric/hyphen)",
        ));
    }
    Ok(Some(trimmed))
}

/// Encrypted Mullvad VPN state stored strictly inside `SecretVaultPayload` (`.vault` AEAD
/// ciphertext — NEVER in SQLite or plaintext files).
///
/// Redacted in `Debug` and explicitly zeroized on `Drop` / vault lock.
#[derive(Clone, Serialize, Deserialize)]
pub struct MullvadVaultConfig {
    #[serde(default)]
    pub account_number: Option<String>,
    #[serde(default)]
    pub wg_private_key: Option<[u8; 32]>,
    #[serde(default)]
    pub wg_public_key_b64: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub assigned_ipv4: Option<String>,
    #[serde(default)]
    pub assigned_ipv6: Option<String>,
    #[serde(default)]
    pub expires_at_unix: Option<i64>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub daita_enabled: bool,
    #[serde(default)]
    pub multihop_enabled: bool,
    #[serde(default)]
    pub entry_relay_hostname: Option<String>,
    #[serde(default)]
    pub exit_relay_hostname: Option<String>,
    #[serde(default)]
    pub system_wide_wintun_enabled: bool,
}

impl Default for MullvadVaultConfig {
    fn default() -> Self {
        Self {
            account_number: None,
            wg_private_key: None,
            wg_public_key_b64: None,
            device_id: None,
            device_name: None,
            assigned_ipv4: None,
            assigned_ipv6: None,
            expires_at_unix: None,
            enabled: false,
            daita_enabled: true,
            multihop_enabled: false,
            entry_relay_hostname: None,
            exit_relay_hostname: None,
            system_wide_wintun_enabled: false,
        }
    }
}

impl Zeroize for MullvadVaultConfig {
    fn zeroize(&mut self) {
        if let Some(ref mut acct) = self.account_number {
            acct.zeroize();
        }
        self.account_number = None;
        if let Some(ref mut key) = self.wg_private_key {
            key.zeroize();
        }
        self.wg_private_key = None;
        self.wg_public_key_b64 = None;
        self.device_id = None;
        self.device_name = None;
        self.assigned_ipv4 = None;
        self.assigned_ipv6 = None;
        self.expires_at_unix = None;
        self.enabled = false;
        self.system_wide_wintun_enabled = false;
    }
}

impl Drop for MullvadVaultConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for MullvadVaultConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MullvadVaultConfig")
            .field("configured", &self.account_number.is_some())
            .field("account_number", &"[REDACTED]")
            .field("wg_private_key", &"[REDACTED]")
            .field("wg_public_key_b64", &self.wg_public_key_b64)
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("assigned_ipv4", &self.assigned_ipv4)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("enabled", &self.enabled)
            .field("daita_enabled", &self.daita_enabled)
            .field("multihop_enabled", &self.multihop_enabled)
            .field("entry_relay_hostname", &self.entry_relay_hostname)
            .field("exit_relay_hostname", &self.exit_relay_hostname)
            .field(
                "system_wide_wintun_enabled",
                &self.system_wide_wintun_enabled,
            )
            .finish()
    }
}

impl MullvadVaultConfig {
    /// Produces a public-only UI summary with masked account number (`•••• •••• •••• 1234`)
    /// and ZERO secret key material.
    pub fn public_summary(&self) -> MullvadAccountSummary {
        MullvadAccountSummary {
            configured: self.account_number.is_some(),
            masked_account_number: self
                .account_number
                .as_deref()
                .and_then(mask_mullvad_account_number),
            wg_public_key_b64: self.wg_public_key_b64.clone(),
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            assigned_ipv4: self.assigned_ipv4.clone(),
            assigned_ipv6: self.assigned_ipv6.clone(),
            expires_at_unix: self.expires_at_unix,
            enabled: self.enabled,
            daita_enabled: self.daita_enabled,
            multihop_enabled: self.multihop_enabled,
            entry_relay_hostname: self.entry_relay_hostname.clone(),
            exit_relay_hostname: self.exit_relay_hostname.clone(),
            system_wide_wintun_enabled: self.system_wide_wintun_enabled,
        }
    }
}

/// Public-only Mullvad VPN summary safe to serialize over Tauri IPC to the frontend.
///
/// NEVER contains the raw 16-digit account number or WireGuard private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadAccountSummary {
    pub configured: bool,
    pub masked_account_number: Option<String>,
    pub wg_public_key_b64: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub assigned_ipv4: Option<String>,
    pub assigned_ipv6: Option<String>,
    pub expires_at_unix: Option<i64>,
    pub enabled: bool,
    pub daita_enabled: bool,
    pub multihop_enabled: bool,
    pub entry_relay_hostname: Option<String>,
    pub exit_relay_hostname: Option<String>,
    pub system_wide_wintun_enabled: bool,
}

/// New WireGuard device registration material persisted atomically inside `.vault`.
pub struct MullvadDeviceRegistration {
    pub wg_private_key: Zeroizing<[u8; 32]>,
    pub wg_public_key_b64: String,
    pub device_id: String,
    pub device_name: String,
    pub assigned_ipv4: String,
    pub assigned_ipv6: Option<String>,
}

impl fmt::Debug for MullvadDeviceRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MullvadDeviceRegistration")
            .field("wg_private_key", &"[REDACTED]")
            .field("wg_public_key_b64", &self.wg_public_key_b64)
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("assigned_ipv4", &self.assigned_ipv4)
            .field("assigned_ipv6", &self.assigned_ipv6)
            .finish()
    }
}

/// Non-secret Mullvad settings update persisted atomically inside `.vault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MullvadSettingsUpdate {
    pub enabled: Option<bool>,
    pub daita_enabled: Option<bool>,
    pub multihop_enabled: Option<bool>,
    pub entry_relay_hostname: Option<Option<String>>,
    pub exit_relay_hostname: Option<Option<String>>,
    pub system_wide_wintun_enabled: Option<bool>,
}

/// Decrypted secret payload serialized inside the AEAD ciphertext.
///
/// Redacted in `Debug` and zeroized on drop.
#[derive(Serialize, Deserialize)]
struct SecretVaultPayload {
    network: NetworkKind,
    master_mnemonic: String,
    next_stealth_index: u64,
    stealth_addresses: Vec<StealthReceiveRecord>,
    #[serde(default)]
    stealth_secrets: BTreeMap<u64, StealthReceiveSecretKey>,
    ghost_compartments: Vec<GhostCompartment>,
    ghost_secrets: BTreeMap<Uuid, GhostSecretKey>,
    ledger_cold_accounts: Vec<LedgerColdAccount>,
    #[serde(default)]
    prewarm_config: PreWarmPolicyConfig,
    #[serde(default)]
    prewarm_budget: PreWarmBudgetState,
    #[serde(default)]
    mullvad: MullvadVaultConfig,
    /// `true` for newly created vaults (defaults to fast ~2s on-chain frontier bootstrap on Mainnet);
    /// `false` for imported recovery phrases and legacy vaults so older shielded notes are never hidden.
    #[serde(default)]
    pub created_fresh_frontier_sync: bool,
    /// Optional serialized `NetworkPrivacyConfig` JSON persisted strictly inside the AEAD-encrypted
    /// `.vault` (never plaintext files or SQLite) so Tor / OHTTP / custom `.onion` RPC preferences
    /// survive restarts cleanly without leaking private endpoints.
    #[serde(default)]
    network_privacy_config_json: Option<String>,
    created_at_unix: i64,
    updated_at_unix: i64,
}

impl Zeroize for SecretVaultPayload {
    fn zeroize(&mut self) {
        self.master_mnemonic.zeroize();
        for secret in self.stealth_secrets.values_mut() {
            secret.zeroize();
        }
        self.stealth_secrets.clear();
        for secret in self.ghost_secrets.values_mut() {
            secret.zeroize();
        }
        self.ghost_secrets.clear();
        self.mullvad.zeroize();
        if let Some(ref mut net_json) = self.network_privacy_config_json {
            net_json.zeroize();
        }
        self.network_privacy_config_json = None;
    }
}

impl Drop for SecretVaultPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SecretVaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVaultPayload")
            .field("network", &self.network)
            .field("master_mnemonic", &"[REDACTED]")
            .field("stealth_count", &self.stealth_addresses.len())
            .field("stealth_secrets", &"[REDACTED]")
            .field("ghost_count", &self.ghost_compartments.len())
            .field("ghost_secrets", &"[REDACTED]")
            .field("ledger_cold_count", &self.ledger_cold_accounts.len())
            .field("prewarm_enabled", &self.prewarm_config.enabled)
            .field("created_fresh_frontier_sync", &self.created_fresh_frontier_sync)
            .field(
                "has_network_privacy_config",
                &self.network_privacy_config_json.is_some(),
            )
            .field("mullvad", &self.mullvad)
            .finish()
    }
}

/// Safe public-only summary of vault metadata (zero secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMetadataSummary {
    pub network: NetworkKind,
    pub os_protector_backend: String,
    pub shielded_public_keys: ShieldedPublicKeys,
    pub active_ghost_count: usize,
    pub retired_ghost_count: usize,
    pub ledger_cold_account_count: usize,
    pub stealth_address_count: usize,
    #[serde(default)]
    pub frontier_fast_sync_enabled: bool,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

/// Handle to the encrypted `.vault` file location and OS key protector.
pub struct VaultStorage {
    path: PathBuf,
    argon2_params: Argon2Params,
    protector: Box<dyn OsKeyProtector>,
}

impl fmt::Debug for VaultStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultStorage")
            .field("path", &self.path)
            .field("argon2_params", &self.argon2_params)
            .field("os_protector", &self.protector.backend_name())
            .finish()
    }
}

impl VaultStorage {
    /// Creates a `VaultStorage` using production Argon2id parameters and the default OS protector
    /// (Windows DPAPI on Windows).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            argon2_params: Argon2Params::production(),
            protector: default_os_key_protector(),
        }
    }

    /// Creates a `VaultStorage` with custom Argon2id parameters and OS key protector (useful for tests).
    pub fn with_config(
        path: impl Into<PathBuf>,
        argon2_params: Argon2Params,
        protector: Box<dyn OsKeyProtector>,
    ) -> Self {
        Self {
            path: path.into(),
            argon2_params,
            protector,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn os_protector_backend(&self) -> &'static str {
        self.protector.backend_name()
    }

    /// Creates a brand-new encrypted vault with a fresh 24-word BIP-39 mnemonic.
    ///
    /// Returns the unlocked vault AND the 24-word mnemonic wrapped in `Zeroizing<String>`
    /// so the UI can display it once for user paper backup without logging it.
    pub fn create_new(
        &self,
        password: &str,
        network: NetworkKind,
    ) -> Result<(UnlockedVault, Zeroizing<String>), WalletError> {
        if self.exists() {
            return Err(WalletError::VaultAlreadyExists);
        }
        validate_password_strength(password)?;
        let mnemonic = ShieldedVaultKeys::generate_24_word_mnemonic()?;
        let unlocked = self.create_from_mnemonic_inner(password, &mnemonic, network, true)?;
        Ok((unlocked, mnemonic))
    }

    /// Creates a new encrypted vault from an existing user-supplied 24-word BIP-39 mnemonic.
    ///
    /// Defaults `created_fresh_frontier_sync = false` so imported wallets perform full historical
    /// sync and NEVER silently hide older shielded notes.
    pub fn import_mnemonic(
        &self,
        password: &str,
        mnemonic_phrase: &str,
        network: NetworkKind,
    ) -> Result<UnlockedVault, WalletError> {
        if self.exists() {
            return Err(WalletError::VaultAlreadyExists);
        }
        validate_password_strength(password)?;
        self.create_from_mnemonic_inner(password, mnemonic_phrase, network, false)
    }

    fn create_from_mnemonic_inner(
        &self,
        password: &str,
        mnemonic_phrase: &str,
        network: NetworkKind,
        created_fresh_frontier_sync: bool,
    ) -> Result<UnlockedVault, WalletError> {
        let shielded_keys = ShieldedVaultKeys::derive_from_mnemonic(mnemonic_phrase)?;
        let now = Utc::now().timestamp();

        let mut salt = [0u8; 32];
        let mut device_pepper = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut device_pepper[..]);

        let dpapi_wrapped_pepper = self.protector.protect(&device_pepper[..])?;
        let aead_key = derive_vault_aead_key(
            password.as_bytes(),
            &salt,
            &device_pepper[..],
            self.argon2_params,
        )?;

        let payload = SecretVaultPayload {
            network,
            master_mnemonic: mnemonic_phrase.trim().to_string(),
            next_stealth_index: 0,
            stealth_addresses: Vec::new(),
            stealth_secrets: BTreeMap::new(),
            ghost_compartments: Vec::new(),
            ghost_secrets: BTreeMap::new(),
            ledger_cold_accounts: Vec::new(),
            prewarm_config: PreWarmPolicyConfig::default_disabled(),
            prewarm_budget: PreWarmBudgetState::default(),
            mullvad: MullvadVaultConfig::default(),
            created_fresh_frontier_sync,
            network_privacy_config_json: None,
            created_at_unix: now,
            updated_at_unix: now,
        };

        let unlocked = UnlockedVault {
            vault_path: self.path.clone(),
            argon2_params: self.argon2_params,
            os_protector_name: self.protector.backend_name().to_string(),
            salt,
            dpapi_wrapped_pepper,
            aead_key,
            shielded_keys,
            payload,
        };
        unlocked.save()?;
        Ok(unlocked)
    }

    /// Unlocks an existing `.vault` file by verifying the OS DPAPI blob, Argon2id key derivation,
    /// header AAD integrity, and `XChaCha20-Poly1305` authentication tag.
    pub fn unlock(&self, password: &str) -> Result<UnlockedVault, WalletError> {
        if !self.exists() {
            return Err(WalletError::VaultNotFound);
        }
        let raw = fs::read(&self.path).map_err(|e| WalletError::Io(e.to_string()))?;
        let envelope: VaultEnvelope = serde_json::from_slice(&raw)
            .map_err(|e| WalletError::InvalidVaultFormat(e.to_string()))?;

        if envelope.header.magic != VAULT_MAGIC {
            return Err(WalletError::InvalidVaultFormat(
                "unexpected vault magic header".to_string(),
            ));
        }
        if envelope.header.version != VAULT_FORMAT_VERSION {
            return Err(WalletError::InvalidVaultFormat(format!(
                "unsupported vault version {}",
                envelope.header.version
            )));
        }

        let salt_vec = BASE64
            .decode(&envelope.header.salt_b64)
            .map_err(|e| WalletError::InvalidVaultFormat(e.to_string()))?;
        let salt: [u8; 32] = salt_vec
            .try_into()
            .map_err(|_| WalletError::InvalidVaultFormat("salt must be 32 bytes".to_string()))?;

        let nonce_vec = BASE64
            .decode(&envelope.header.nonce_b64)
            .map_err(|e| WalletError::InvalidVaultFormat(e.to_string()))?;
        let nonce_bytes: [u8; 24] = nonce_vec
            .try_into()
            .map_err(|_| WalletError::InvalidVaultFormat("nonce must be 24 bytes".to_string()))?;

        let dpapi_wrapped_pepper = BASE64
            .decode(&envelope.header.dpapi_wrapped_pepper_b64)
            .map_err(|e| WalletError::InvalidVaultFormat(e.to_string()))?;

        let ciphertext = BASE64
            .decode(&envelope.ciphertext_b64)
            .map_err(|e| WalletError::InvalidVaultFormat(e.to_string()))?;

        // Unwrap OS-bound device pepper first (fails if moved to another Windows user/machine or tampered).
        let device_pepper = self
            .protector
            .unprotect(&dpapi_wrapped_pepper)
            .map_err(|_| WalletError::VaultAuthenticationFailed)?;

        let aead_key = derive_vault_aead_key(
            password.as_bytes(),
            &salt,
            &device_pepper[..],
            envelope.header.argon2,
        )?;

        let aad = canonical_header_aad(&envelope.header)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&aead_key[..])
            .map_err(|e| WalletError::KeyDerivationFailed(e.to_string()))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| WalletError::VaultAuthenticationFailed)?,
        );

        let payload: SecretVaultPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| WalletError::InvalidVaultFormat(e.to_string()))?;
        let shielded_keys = ShieldedVaultKeys::derive_from_mnemonic(&payload.master_mnemonic)?;

        Ok(UnlockedVault {
            vault_path: self.path.clone(),
            argon2_params: envelope.header.argon2,
            os_protector_name: envelope.header.os_protector,
            salt,
            dpapi_wrapped_pepper,
            aead_key,
            shielded_keys,
            payload,
        })
    }
}

/// Active unlocked in-memory vault. Zeroizes all secret material immediately on drop (lock).
#[derive(ZeroizeOnDrop)]
pub struct UnlockedVault {
    #[zeroize(skip)]
    vault_path: PathBuf,
    #[zeroize(skip)]
    argon2_params: Argon2Params,
    #[zeroize(skip)]
    os_protector_name: String,
    salt: [u8; 32],
    #[zeroize(skip)]
    dpapi_wrapped_pepper: Vec<u8>,
    aead_key: [u8; 32],
    shielded_keys: ShieldedVaultKeys,
    payload: SecretVaultPayload,
}

impl fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("vault_path", &self.vault_path)
            .field("os_protector", &self.os_protector_name)
            .field("aead_key", &"[REDACTED]")
            .field("shielded_keys", &self.shielded_keys)
            .field("payload", &self.payload)
            .finish()
    }
}

impl UnlockedVault {
    /// Atomically re-encrypts the vault with a fresh random 24-byte `XChaCha20-Poly1305` nonce
    /// and writes to disk via temp file + `sync_all` + rename.
    pub fn save(&self) -> Result<(), WalletError> {
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);

        let header = VaultHeader {
            magic: VAULT_MAGIC.to_string(),
            version: VAULT_FORMAT_VERSION,
            argon2: self.argon2_params,
            salt_b64: BASE64.encode(self.salt),
            os_protector: self.os_protector_name.clone(),
            dpapi_wrapped_pepper_b64: BASE64.encode(&self.dpapi_wrapped_pepper),
            nonce_b64: BASE64.encode(nonce_bytes),
        };
        let aad = canonical_header_aad(&header)?;
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&self.payload)
                .map_err(|e| WalletError::Serialization(e.to_string()))?,
        );

        let cipher = XChaCha20Poly1305::new_from_slice(&self.aead_key[..])
            .map_err(|e| WalletError::KeyDerivationFailed(e.to_string()))?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext[..],
                    aad: &aad,
                },
            )
            .map_err(|_| WalletError::KeyDerivationFailed("AEAD encryption failed".to_string()))?;

        let envelope = VaultEnvelope {
            header,
            ciphertext_b64: BASE64.encode(ciphertext),
        };
        let encoded = serde_json::to_vec_pretty(&envelope)
            .map_err(|e| WalletError::Serialization(e.to_string()))?;

        if let Some(parent) = self.vault_path.parent() {
            fs::create_dir_all(parent).map_err(|e| WalletError::Io(e.to_string()))?;
        }
        let tmp_path = self.vault_path.with_extension("vault.tmp");
        {
            use std::io::Write;
            let mut file =
                fs::File::create(&tmp_path).map_err(|e| WalletError::Io(e.to_string()))?;
            file.write_all(&encoded)
                .map_err(|e| WalletError::Io(e.to_string()))?;
            file.sync_all().map_err(|e| WalletError::Io(e.to_string()))?;
        }
        // Atomically replace the vault file in place without ever unlinking the previous
        // committed vault first (prevents crash-window vault loss on Windows).
        atomic_replace_file(&tmp_path, &self.vault_path)?;
        Ok(())
    }

    pub fn network(&self) -> NetworkKind {
        self.payload.network
    }

    /// Returns whether this vault defaults to fast zero-trust on-chain frontier sync (`true` for
    /// freshly created vaults; `false` for imported mnemonics and pre-Milestone-2.5b vaults).
    pub fn frontier_fast_sync_enabled(&self) -> bool {
        self.payload.created_fresh_frontier_sync
    }

    /// Persists an explicit user override for fast frontier sync vs full historical sync.
    pub fn set_frontier_fast_sync_enabled(&mut self, enabled: bool) -> Result<bool, WalletError> {
        self.payload.created_fresh_frontier_sync = enabled;
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(enabled)
    }

    /// Returns the encrypted persisted `NetworkPrivacyConfig` JSON blob, if saved in `.vault`.
    pub fn network_privacy_config_json(&self) -> Option<&str> {
        self.payload.network_privacy_config_json.as_deref()
    }

    /// Atomically persists serialized `NetworkPrivacyConfig` JSON inside the encrypted `.vault`.
    ///
    /// Restores the prior in-memory value and timestamp on I/O failure so RAM never diverges from
    /// disk (Red-Team MEDIUM-4), and zeroizes superseded JSON buffers only after commit succeeds.
    pub fn set_network_privacy_config_json(
        &mut self,
        json: Option<Zeroizing<String>>,
    ) -> Result<(), WalletError> {
        let incoming_ref = json.as_deref().map(String::as_str);
        if self.payload.network_privacy_config_json.as_deref() == incoming_ref {
            return Ok(());
        }
        let prev_json = self.payload.network_privacy_config_json.take();
        let prev_updated = self.payload.updated_at_unix;
        self.payload.network_privacy_config_json = json.map(|z| (*z).clone());
        self.payload.updated_at_unix = Utc::now().timestamp();
        match self.save() {
            Ok(()) => {
                if let Some(mut old) = prev_json {
                    old.zeroize();
                }
                Ok(())
            }
            Err(err) => {
                if let Some(mut failed) = self.payload.network_privacy_config_json.take() {
                    failed.zeroize();
                }
                self.payload.network_privacy_config_json = prev_json;
                self.payload.updated_at_unix = prev_updated;
                Err(err)
            }
        }
    }

    pub fn shielded_public_keys(&self) -> ShieldedPublicKeys {
        self.shielded_keys.public_keys()
    }

    /// Returns read-only reference to the derived Shielded Vault keys for local Rust proving/sync.
    pub fn shielded_keys(&self) -> &ShieldedVaultKeys {
        &self.shielded_keys
    }

    pub fn metadata_summary(&self) -> VaultMetadataSummary {
        let active_ghost_count = self
            .payload
            .ghost_compartments
            .iter()
            .filter(|g| matches!(g.status, crate::ghost::GhostStatus::Active))
            .count();
        let retired_ghost_count = self
            .payload
            .ghost_compartments
            .len()
            .saturating_sub(active_ghost_count);
        VaultMetadataSummary {
            network: self.payload.network,
            os_protector_backend: self.os_protector_name.clone(),
            shielded_public_keys: self.shielded_public_keys(),
            active_ghost_count,
            retired_ghost_count,
            ledger_cold_account_count: self.payload.ledger_cold_accounts.len(),
            stealth_address_count: self.payload.stealth_addresses.len(),
            frontier_fast_sync_enabled: self.payload.created_fresh_frontier_sync,
            created_at_unix: self.payload.created_at_unix,
            updated_at_unix: self.payload.updated_at_unix,
        }
    }

    // --- Stealth Receive ---

    /// Generates and persists a fresh one-time standard Solana receive address backed by an
    /// independent `OsRng` Ed25519 keypair stored inside the encrypted `.vault` (ZERO derivation
    /// link to the Master Mnemonic, Shielded Vault keys, Ledger accounts, or Ghost Compartments).
    pub fn generate_stealth_receive_address(
        &mut self,
        label: String,
    ) -> Result<StealthReceiveSummary, WalletError> {
        let index = self.payload.next_stealth_index;
        let (secret, pubkey) = StealthReceiveSecretKey::generate_independent();
        let record = StealthReceiveRecord {
            index,
            pubkey,
            label: if label.trim().is_empty() {
                format!("One-Time Receive #{}", index + 1)
            } else {
                label.trim().to_string()
            },
            created_at_unix: Utc::now().timestamp(),
            used: false,
            status: StealthReceiveStatus::Active,
        };
        let summary = StealthReceiveSummary::from(&record);
        self.payload.next_stealth_index = self
            .payload
            .next_stealth_index
            .checked_add(1)
            .ok_or(crate::policy::PolicyViolation::ArithmeticOverflow)?;
        self.payload.stealth_secrets.insert(index, secret);
        self.payload.stealth_addresses.push(record);
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(summary)
    }

    pub fn list_stealth_receive_addresses(&self) -> Vec<StealthReceiveSummary> {
        self.payload
            .stealth_addresses
            .iter()
            .map(StealthReceiveSummary::from)
            .collect()
    }

    pub fn get_stealth_receive_record(&self, index: u64) -> Option<&StealthReceiveRecord> {
        self.payload
            .stealth_addresses
            .iter()
            .find(|r| r.index == index)
    }

    pub fn find_stealth_receive_by_pubkey(
        &self,
        pubkey: SolanaPubkey,
    ) -> Option<&StealthReceiveRecord> {
        self.payload
            .stealth_addresses
            .iter()
            .find(|r| r.pubkey == pubkey)
    }

    /// Signs a transaction message using an active one-time Stealth Receive keypair.
    pub fn sign_with_stealth(
        &self,
        index: u64,
        message: &[u8],
    ) -> Result<SolanaSignature, WalletError> {
        let record = self
            .get_stealth_receive_record(index)
            .ok_or(WalletError::StealthAddressNotFound)?;
        let secret = self
            .payload
            .stealth_secrets
            .get(&index)
            .ok_or(WalletError::StealthAddressRetired)?;
        secret.sign_message(record, message)
    }

    /// Returns a zeroize-on-drop `SigningKey` strictly for in-memory auto-shield / Clean Sweep
    /// signing while the one-time Stealth Receive address is `Active`.
    pub fn stealth_signing_key_for_sweep(&self, index: u64) -> Result<SigningKey, WalletError> {
        let record = self
            .get_stealth_receive_record(index)
            .ok_or(WalletError::StealthAddressNotFound)?;
        let secret = self
            .payload
            .stealth_secrets
            .get(&index)
            .ok_or(WalletError::StealthAddressRetired)?;
        secret.to_signing_key_for_sweep(record)
    }

    /// Permanently retires a one-time Stealth Receive address and cryptographically wipes & deletes
    /// its independent secret key from `.vault` so it can NEVER be reused or sign again.
    pub fn retire_stealth_receive_address(
        &mut self,
        index: u64,
        reason: String,
        sweep_tx_signature: Option<String>,
    ) -> Result<StealthReceiveSummary, WalletError> {
        let record = self
            .payload
            .stealth_addresses
            .iter_mut()
            .find(|r| r.index == index)
            .ok_or(WalletError::StealthAddressNotFound)?;
        mark_stealth_retired(record, reason, sweep_tx_signature);
        if let Some(mut secret) = self.payload.stealth_secrets.remove(&index) {
            secret.zeroize();
        }
        let summary = StealthReceiveSummary::from(&*record);
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(summary)
    }

    // --- Opt-In / User-Budgeted Pre-Warming ---

    pub fn prewarm_config(&self) -> PreWarmPolicyConfig {
        self.payload.prewarm_config
    }

    pub fn prewarm_budget(&self) -> PreWarmBudgetState {
        self.payload.prewarm_budget
    }

    /// Counts currently active, **funded** (`total_funded_lamports > 0`) pre-warmed Ghost
    /// Compartments ready for instant spend.
    ///
    /// Unfunded reserved pre-warmed compartments (e.g. from a prior failed/aborted withdrawal
    /// attempt) are excluded so failed retries never deadlock pre-warming at `max_ready_ghosts`.
    pub fn count_ready_prewarmed_ghosts(&self) -> u32 {
        self.payload
            .ghost_compartments
            .iter()
            .filter(|g| {
                g.prewarmed
                    && matches!(g.status, crate::ghost::GhostStatus::Active)
                    && g.total_funded_lamports > 0
            })
            .count() as u32
    }

    /// Updates opt-in pre-warming configuration (persisted atomically in `.vault`).
    pub fn update_prewarm_config(
        &mut self,
        config: PreWarmPolicyConfig,
    ) -> Result<PreWarmPolicyConfig, WalletError> {
        if config.enabled {
            if config.max_ready_ghosts == 0 {
                return Err(crate::policy::PolicyViolation::PreWarmReadyCapZero.into());
            }
            if !crate::policy::is_clean_round_sol_chunk(config.chunk_lamports) {
                return Err(crate::policy::PolicyViolation::NonRoundChunkAmount.into());
            }
            let fresh =
                crate::policy::new_active_ghost_policy(config.per_ghost_funding_cap_lamports, None)?;
            let _ = crate::policy::apply_ghost_funding(fresh, config.chunk_lamports)?;
        }
        self.payload.prewarm_config = config;
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(config)
    }

    /// Evaluates opt-in pre-warming guardrails via `policy::evaluate_and_apply_prewarm` and
    /// persists a fresh isolated pre-warmed Ghost Compartment BEFORE broadcasting the funding
    /// withdrawal (ensuring crash-safe key persistence before funds arrive).
    ///
    /// If a prior attempt reserved an unfunded (`total_funded_lamports == 0`), `NeverExported`,
    /// `Active`, unbound pre-warmed Ghost Compartment whose withdrawal failed before funding,
    /// reuses that existing compartment on retry instead of accumulating duplicate unfunded ghosts.
    pub fn reserve_prewarmed_ghost_compartment(
        &mut self,
        label: String,
        estimated_fee_lamports: u64,
    ) -> Result<GhostCompartment, WalletError> {
        let current_ready = self.count_ready_prewarmed_ghosts();
        let (_projected_budget, _projected_ghost) = evaluate_and_apply_prewarm(
            self.payload.prewarm_config,
            self.payload.prewarm_budget,
            current_ready,
            estimated_fee_lamports,
        )?;

        if let Some(existing) = self.payload.ghost_compartments.iter_mut().find(|g| {
            g.prewarmed
                && matches!(g.status, crate::ghost::GhostStatus::Active)
                && g.total_funded_lamports == 0
                && matches!(g.export_state, crate::ghost::ExportState::NeverExported)
                && g.bound_origin.is_none()
                && self.payload.ghost_secrets.contains_key(&g.id)
        }) {
            existing.funding_cap_lamports =
                self.payload.prewarm_config.per_ghost_funding_cap_lamports;
            if !label.trim().is_empty() {
                existing.label = label.trim().to_string();
            }
            let reused = existing.clone();
            self.payload.updated_at_unix = Utc::now().timestamp();
            self.save()?;
            return Ok(reused);
        }

        let (mut compartment, secret) = create_isolated_ghost(
            &self.payload.ghost_compartments,
            label,
            self.payload.prewarm_config.per_ghost_funding_cap_lamports,
            None,
        )?;
        compartment.prewarmed = true;
        self.payload.ghost_secrets.insert(compartment.id, secret);
        self.payload.ghost_compartments.push(compartment.clone());
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(compartment)
    }

    /// Records confirmed funding and exact Privacy Cash fee spent for a reserved pre-warmed Ghost.
    pub fn commit_prewarmed_ghost_funding(
        &mut self,
        ghost_id: Uuid,
        funded_lamports: u64,
        actual_fee_lamports: u64,
    ) -> Result<(GhostCompartment, PreWarmBudgetState), WalletError> {
        let next_fee_spent = self
            .payload
            .prewarm_budget
            .fee_spent_lamports
            .checked_add(actual_fee_lamports)
            .ok_or(crate::policy::PolicyViolation::ArithmeticOverflow)?;
        if next_fee_spent > self.payload.prewarm_config.max_fee_budget_lamports {
            return Err(crate::policy::PolicyViolation::PreWarmFeeBudgetExceeded {
                attempted_fee_total: next_fee_spent,
                max_fee_budget: self.payload.prewarm_config.max_fee_budget_lamports,
            }
            .into());
        }
        let ghost = self
            .payload
            .ghost_compartments
            .iter_mut()
            .find(|g| g.id == ghost_id)
            .ok_or(WalletError::GhostNotFound)?;
        ghost.record_funding(funded_lamports)?;
        let updated_ghost = ghost.clone();

        self.payload.prewarm_budget.fee_spent_lamports = next_fee_spent;
        self.payload.prewarm_budget.total_prewarmed_count = self
            .payload
            .prewarm_budget
            .total_prewarmed_count
            .checked_add(1)
            .ok_or(crate::policy::PolicyViolation::ArithmeticOverflow)?;
        let budget = self.payload.prewarm_budget;
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok((updated_ghost, budget))
    }

    // --- Ghost Compartments ---

    /// Creates a brand-new isolated Ghost Compartment backed by an independent `OsRng` Ed25519 key.
    pub fn create_ghost_compartment(
        &mut self,
        label: String,
        funding_cap_lamports: u64,
        bound_origin: Option<String>,
    ) -> Result<GhostCompartment, WalletError> {
        let (compartment, secret) = create_isolated_ghost(
            &self.payload.ghost_compartments,
            label,
            funding_cap_lamports,
            bound_origin,
        )?;
        self.payload.ghost_secrets.insert(compartment.id, secret);
        self.payload.ghost_compartments.push(compartment.clone());
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(compartment)
    }

    pub fn list_ghost_compartments(&self) -> &[GhostCompartment] {
        &self.payload.ghost_compartments
    }

    pub fn get_ghost_compartment(&self, id: Uuid) -> Option<&GhostCompartment> {
        self.payload.ghost_compartments.iter().find(|g| g.id == id)
    }

    /// Records a validated funding increment on an active Ghost Compartment (enforcing funding cap).
    pub fn record_ghost_funding(
        &mut self,
        id: Uuid,
        additional_lamports: u64,
    ) -> Result<GhostCompartment, WalletError> {
        let ghost = self
            .payload
            .ghost_compartments
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or(WalletError::GhostNotFound)?;
        ghost.record_funding(additional_lamports)?;
        let updated = ghost.clone();
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(updated)
    }

    /// Signs a message using an active Ghost Compartment's independent keypair.
    pub fn sign_with_ghost(
        &self,
        id: Uuid,
        message: &[u8],
    ) -> Result<SolanaSignature, WalletError> {
        let ghost = self
            .payload
            .ghost_compartments
            .iter()
            .find(|g| g.id == id)
            .ok_or(WalletError::GhostNotFound)?;
        let secret = self
            .payload
            .ghost_secrets
            .get(&id)
            .ok_or(WalletError::GhostRetired)?;
        secret.sign_message(ghost, message)
    }

    /// Returns a zeroize-on-drop `SigningKey` strictly for in-memory Clean Sweep transaction
    /// signing while the Ghost Compartment is `Active`.
    pub fn ghost_signing_key_for_sweep(&self, id: Uuid) -> Result<SigningKey, WalletError> {
        let ghost = self
            .payload
            .ghost_compartments
            .iter()
            .find(|g| g.id == id)
            .ok_or(WalletError::GhostNotFound)?;
        let secret = self
            .payload
            .ghost_secrets
            .get(&id)
            .ok_or(WalletError::GhostRetired)?;
        secret.to_signing_key_for_sweep(ghost)
    }

    /// Exports ONLY a disposable Ghost Compartment private key (64-byte Solana base58) after
    /// verifying policy rules (Active, cap > 0, explicit terminal warning acknowledgment).
    ///
    /// Note: Master Vault, Shielded, and Ledger keys have NO export path in `UnlockedVault`.
    pub fn export_ghost_private_key(
        &mut self,
        id: Uuid,
        req: GhostExportRequest,
    ) -> Result<Zeroizing<String>, WalletError> {
        let ghost = self
            .payload
            .ghost_compartments
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or(WalletError::GhostNotFound)?;
        let secret = self
            .payload
            .ghost_secrets
            .get(&id)
            .ok_or(WalletError::GhostRetired)?;
        let exported = secret.export_solana_base58(ghost, req)?;
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(exported)
    }

    /// Permanently retires a Ghost Compartment and cryptographically wipes & deletes its secret key.
    pub fn retire_ghost_compartment(
        &mut self,
        id: Uuid,
        reason: String,
    ) -> Result<GhostCompartment, WalletError> {
        let ghost = self
            .payload
            .ghost_compartments
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or(WalletError::GhostNotFound)?;
        mark_ghost_retired(ghost, reason);
        if let Some(mut secret) = self.payload.ghost_secrets.remove(&id) {
            secret.zeroize();
        }
        let updated = ghost.clone();
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(updated)
    }

    // --- Ledger Cold-Storage Tier ---

    /// Registers a fresh hardened Ledger Solana cold-storage account (`m/44'/501'/i'/0'`).
    pub fn register_ledger_cold_account(
        &mut self,
        label: String,
        derivation_path: SolanaDerivationPath,
        pubkey: SolanaPubkey,
    ) -> Result<LedgerColdAccount, WalletError> {
        if self
            .payload
            .ledger_cold_accounts
            .iter()
            .any(|a| a.pubkey == pubkey || a.derivation_path == derivation_path)
        {
            return Err(WalletError::LedgerAccountAlreadyRegistered);
        }
        let account = LedgerColdAccount::new_fresh(label, derivation_path, pubkey);
        self.payload.ledger_cold_accounts.push(account.clone());
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(account)
    }

    pub fn list_ledger_cold_accounts(&self) -> &[LedgerColdAccount] {
        &self.payload.ledger_cold_accounts
    }

    pub fn get_ledger_cold_account(&self, id: Uuid) -> Option<&LedgerColdAccount> {
        self.payload.ledger_cold_accounts.iter().find(|a| a.id == id)
    }

    /// Renames a registered Ledger cold-storage account and persists atomically to `.vault`.
    pub fn rename_ledger_cold_account(
        &mut self,
        id: Uuid,
        new_label: String,
    ) -> Result<LedgerColdAccount, WalletError> {
        let trimmed = new_label.trim();
        if trimmed.is_empty() {
            return Err(WalletError::InvalidLabel("label must not be empty"));
        }
        if trimmed.chars().count() > 128 {
            return Err(WalletError::InvalidLabel(
                "label must be at most 128 characters",
            ));
        }
        let account = self
            .payload
            .ledger_cold_accounts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or(WalletError::LedgerAccountNotFound)?;
        account.label = trimmed.to_string();
        let updated = account.clone();
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(updated)
    }

    /// Removes a registered Ledger cold-storage account record from `.vault` (does not affect
    /// on-chain funds or keys held on the physical Ledger hardware device).
    pub fn remove_ledger_cold_account(&mut self, id: Uuid) -> Result<LedgerColdAccount, WalletError> {
        let pos = self
            .payload
            .ledger_cold_accounts
            .iter()
            .position(|a| a.id == id)
            .ok_or(WalletError::LedgerAccountNotFound)?;
        let removed = self.payload.ledger_cold_accounts.remove(pos);
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(removed)
    }

    /// Evaluates and records a cold-storage inflow strictly via `crate::policy::apply_ledger_cold_inflow`.
    pub fn record_ledger_cold_inflow(
        &mut self,
        id: Uuid,
        source: InflowSource,
        amount_lamports: u64,
    ) -> Result<LedgerColdAccount, WalletError> {
        let account = self
            .payload
            .ledger_cold_accounts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or(WalletError::LedgerAccountNotFound)?;
        let next = apply_ledger_cold_inflow(account.policy_state(), source, amount_lamports)?;
        account.provenance = next.provenance;
        account.total_private_inflow_lamports = next.total_private_inflow_lamports;
        let updated = account.clone();
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(updated)
    }

    /// Evaluates a cold-storage outflow strictly via `crate::policy::check_ledger_cold_outflow`.
    pub fn evaluate_ledger_cold_outflow(
        &self,
        id: Uuid,
        destination: OutflowDestination,
        amount_lamports: u64,
    ) -> Result<(), WalletError> {
        let account = self
            .payload
            .ledger_cold_accounts
            .iter()
            .find(|a| a.id == id)
            .ok_or(WalletError::LedgerAccountNotFound)?;
        check_ledger_cold_outflow(account.policy_state(), destination, amount_lamports)?;
        Ok(())
    }

    /// Records a completed hardware-signed SOL re-shield from a Ledger Cold account back into
    /// Privacy Cash so unified portfolio totals do not double-count re-shielded SOL.
    pub fn record_ledger_cold_reshield(
        &mut self,
        id: Uuid,
        amount_lamports: u64,
    ) -> Result<LedgerColdAccount, WalletError> {
        let account = self
            .payload
            .ledger_cold_accounts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or(WalletError::LedgerAccountNotFound)?;
        check_ledger_cold_outflow(
            account.policy_state(),
            OutflowDestination::ReShieldIntoPrivacyCash,
            amount_lamports,
        )?;
        account.total_reshielded_lamports = account
            .total_reshielded_lamports
            .saturating_add(amount_lamports);
        let updated = account.clone();
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(updated)
    }

    // --- Encrypted Mullvad VPN State (Milestone 2.4) ---

    /// Returns a public-only Mullvad VPN summary (masked account `•••• •••• •••• 1234`, zero secrets).
    pub fn mullvad_summary(&self) -> MullvadAccountSummary {
        self.payload.mullvad.public_summary()
    }

    /// Returns a zeroize-on-drop copy of the stored 16-digit Mullvad account number (Rust-only).
    pub fn mullvad_account_number(&self) -> Option<Zeroizing<String>> {
        self.payload
            .mullvad
            .account_number
            .as_ref()
            .map(|s| Zeroizing::new(s.clone()))
    }

    /// Returns a zeroize-on-drop copy of the stored X25519 WireGuard private key (Rust-only).
    pub fn mullvad_wg_private_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.payload
            .mullvad
            .wg_private_key
            .map(Zeroizing::new)
    }

    /// Stores or replaces the 16-digit Mullvad account number inside the AEAD-encrypted `.vault`.
    ///
    /// If switching to a different account number, explicitly zeroizes any prior WireGuard
    /// private key and clears stale device/IP bindings before persisting atomically.
    pub fn set_mullvad_account_number(
        &mut self,
        raw_account_number: &str,
        expires_at_unix: Option<i64>,
    ) -> Result<MullvadAccountSummary, WalletError> {
        let normalized = validate_mullvad_account_number(raw_account_number)?;
        let changed = self.payload.mullvad.account_number.as_deref() != Some(normalized.as_str());
        if changed {
            if let Some(ref mut old_acct) = self.payload.mullvad.account_number {
                old_acct.zeroize();
            }
            if let Some(ref mut old_key) = self.payload.mullvad.wg_private_key {
                old_key.zeroize();
            }
            self.payload.mullvad.wg_private_key = None;
            self.payload.mullvad.wg_public_key_b64 = None;
            self.payload.mullvad.device_id = None;
            self.payload.mullvad.device_name = None;
            self.payload.mullvad.assigned_ipv4 = None;
            self.payload.mullvad.assigned_ipv6 = None;
        }
        self.payload.mullvad.account_number = Some((*normalized).clone());
        if expires_at_unix.is_some() || changed {
            self.payload.mullvad.expires_at_unix = expires_at_unix;
        }
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(self.payload.mullvad.public_summary())
    }

    /// Atomically replaces the 16-digit Mullvad account number and optionally disables `mullvad.enabled`
    /// and updates persisted `network_privacy_config_json` in a single `.vault` commit (Red-Team
    /// HIGH-2/HIGH-4/MEDIUM-3). Returns `(summary, account_changed)`.
    pub fn replace_mullvad_account_atomic(
        &mut self,
        raw_account_number: &str,
        expires_at_unix: Option<i64>,
        disable_vpn: bool,
        updated_net_config_json: Option<Zeroizing<String>>,
    ) -> Result<(MullvadAccountSummary, bool), WalletError> {
        let normalized = validate_mullvad_account_number(raw_account_number)?;
        let changed = self.payload.mullvad.account_number.as_deref() != Some(normalized.as_str());

        let prev_mullvad = self.payload.mullvad.clone();
        let prev_net_json = self.payload.network_privacy_config_json.clone();
        let prev_updated = self.payload.updated_at_unix;

        if changed {
            if let Some(ref mut old_acct) = self.payload.mullvad.account_number {
                old_acct.zeroize();
            }
            if let Some(ref mut old_key) = self.payload.mullvad.wg_private_key {
                old_key.zeroize();
            }
            self.payload.mullvad.wg_private_key = None;
            self.payload.mullvad.wg_public_key_b64 = None;
            self.payload.mullvad.device_id = None;
            self.payload.mullvad.device_name = None;
            self.payload.mullvad.assigned_ipv4 = None;
            self.payload.mullvad.assigned_ipv6 = None;
        }
        self.payload.mullvad.account_number = Some((*normalized).clone());
        if expires_at_unix.is_some() || changed {
            self.payload.mullvad.expires_at_unix = expires_at_unix;
        }
        if disable_vpn {
            self.payload.mullvad.enabled = false;
        }
        if let Some(net_json) = updated_net_config_json {
            if let Some(ref mut old_net) = self.payload.network_privacy_config_json {
                old_net.zeroize();
            }
            self.payload.network_privacy_config_json = Some((*net_json).clone());
        }
        self.payload.updated_at_unix = Utc::now().timestamp();

        match self.save() {
            Ok(()) => {
                let mut old_mv = prev_mullvad;
                old_mv.zeroize();
                if let Some(mut old_n) = prev_net_json {
                    old_n.zeroize();
                }
                Ok((self.payload.mullvad.public_summary(), changed))
            }
            Err(err) => {
                self.payload.mullvad.zeroize();
                self.payload.mullvad = prev_mullvad;
                if let Some(ref mut failed_net) = self.payload.network_privacy_config_json {
                    failed_net.zeroize();
                }
                self.payload.network_privacy_config_json = prev_net_json;
                self.payload.updated_at_unix = prev_updated;
                Err(err)
            }
        }
    }

    /// Atomically clears all Mullvad account secrets/keys and optionally updates persisted
    /// `network_privacy_config_json` in a single `.vault` commit (Red-Team HIGH-2).
    pub fn clear_mullvad_account_with_net_config(
        &mut self,
        updated_net_config_json: Option<Zeroizing<String>>,
    ) -> Result<MullvadAccountSummary, WalletError> {
        let prev_mullvad = self.payload.mullvad.clone();
        let prev_net_json = self.payload.network_privacy_config_json.clone();
        let prev_updated = self.payload.updated_at_unix;

        self.payload.mullvad.zeroize();
        self.payload.mullvad = MullvadVaultConfig::default();
        if let Some(net_json) = updated_net_config_json {
            if let Some(ref mut old_net) = self.payload.network_privacy_config_json {
                old_net.zeroize();
            }
            self.payload.network_privacy_config_json = Some((*net_json).clone());
        }
        self.payload.updated_at_unix = Utc::now().timestamp();

        match self.save() {
            Ok(()) => {
                let mut old_mv = prev_mullvad;
                old_mv.zeroize();
                if let Some(mut old_n) = prev_net_json {
                    old_n.zeroize();
                }
                Ok(self.payload.mullvad.public_summary())
            }
            Err(err) => {
                self.payload.mullvad = prev_mullvad;
                if let Some(ref mut failed_net) = self.payload.network_privacy_config_json {
                    failed_net.zeroize();
                }
                self.payload.network_privacy_config_json = prev_net_json;
                self.payload.updated_at_unix = prev_updated;
                Err(err)
            }
        }
    }

    /// Updates the Mullvad account expiry timestamp atomically inside `.vault`.
    pub fn set_mullvad_expiry(
        &mut self,
        expires_at_unix: i64,
    ) -> Result<MullvadAccountSummary, WalletError> {
        if self.payload.mullvad.account_number.is_none() {
            return Err(WalletError::InvalidLabel(
                "cannot set Mullvad expiry without a configured account",
            ));
        }
        self.payload.mullvad.expires_at_unix = Some(expires_at_unix);
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(self.payload.mullvad.public_summary())
    }

    /// Stores a registered WireGuard device & keypair atomically inside `.vault`, zeroizing any
    /// previous WireGuard private key in RAM first.
    pub fn set_mullvad_device_registration(
        &mut self,
        reg: MullvadDeviceRegistration,
    ) -> Result<MullvadAccountSummary, WalletError> {
        if self.payload.mullvad.account_number.is_none() {
            return Err(WalletError::InvalidLabel(
                "cannot register Mullvad WireGuard device without a configured account",
            ));
        }
        if reg.wg_public_key_b64.trim().is_empty()
            || reg.device_id.trim().is_empty()
            || reg.assigned_ipv4.trim().is_empty()
        {
            return Err(WalletError::InvalidLabel(
                "Mullvad device registration requires non-empty pubkey, device_id, and assigned_ipv4",
            ));
        }
        if let Some(ref mut old_key) = self.payload.mullvad.wg_private_key {
            old_key.zeroize();
        }
        self.payload.mullvad.wg_private_key = Some(*reg.wg_private_key);
        self.payload.mullvad.wg_public_key_b64 = Some(reg.wg_public_key_b64.trim().to_string());
        self.payload.mullvad.device_id = Some(reg.device_id.trim().to_string());
        self.payload.mullvad.device_name = Some(reg.device_name.trim().to_string());
        self.payload.mullvad.assigned_ipv4 = Some(reg.assigned_ipv4.trim().to_string());
        self.payload.mullvad.assigned_ipv6 = reg
            .assigned_ipv6
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(self.payload.mullvad.public_summary())
    }

    /// Updates non-secret Mullvad tunnel preferences (`enabled`, `daita_enabled`,
    /// `multihop_enabled`, entry/exit relays, optional Wintun toggle) atomically in `.vault`.
    pub fn update_mullvad_settings(
        &mut self,
        update: MullvadSettingsUpdate,
    ) -> Result<MullvadAccountSummary, WalletError> {
        if let Some(entry_opt) = update.entry_relay_hostname {
            self.payload.mullvad.entry_relay_hostname =
                validate_optional_relay_hostname(entry_opt)?;
        }
        if let Some(exit_opt) = update.exit_relay_hostname {
            self.payload.mullvad.exit_relay_hostname = validate_optional_relay_hostname(exit_opt)?;
        }
        if let Some(enabled) = update.enabled {
            self.payload.mullvad.enabled = enabled;
        }
        if let Some(daita) = update.daita_enabled {
            self.payload.mullvad.daita_enabled = daita;
        }
        if let Some(multihop) = update.multihop_enabled {
            self.payload.mullvad.multihop_enabled = multihop;
        }
        if let Some(wintun) = update.system_wide_wintun_enabled {
            self.payload.mullvad.system_wide_wintun_enabled = wintun;
        }
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(self.payload.mullvad.public_summary())
    }

    /// Cryptographically wipes the stored Mullvad account number & WireGuard private key and
    /// disables Mullvad inside `.vault`.
    pub fn clear_mullvad_account(&mut self) -> Result<MullvadAccountSummary, WalletError> {
        self.payload.mullvad.zeroize();
        self.payload.mullvad = MullvadVaultConfig::default();
        self.payload.updated_at_unix = Utc::now().timestamp();
        self.save()?;
        Ok(self.payload.mullvad.public_summary())
    }
}

fn validate_password_strength(password: &str) -> Result<(), WalletError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(WalletError::WeakPassword(
            "master password must be at least 12 characters long",
        ));
    }
    Ok(())
}

fn canonical_header_aad(header: &VaultHeader) -> Result<Vec<u8>, WalletError> {
    serde_json::to_vec(header).map_err(|e| WalletError::Serialization(e.to_string()))
}

fn derive_vault_aead_key(
    password: &[u8],
    salt: &[u8; 32],
    device_pepper: &[u8],
    argon2_params: Argon2Params,
) -> Result<[u8; 32], WalletError> {
    let params = argon2_params.validate()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut pw_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, salt, &mut pw_key[..])
        .map_err(|e| WalletError::KeyDerivationFailed(e.to_string()))?;

    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + device_pepper.len()));
    ikm.extend_from_slice(&pw_key[..]);
    ikm.extend_from_slice(device_pepper);

    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm[..]);
    let mut aead_key = [0u8; 32];
    hk.expand(HKDF_VAULT_AEAD_INFO, &mut aead_key)
        .map_err(|e| WalletError::KeyDerivationFailed(e.to_string()))?;

    Ok(aead_key)
}

#[cfg(windows)]
fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), WalletError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0u16)).collect()
    }

    let src_wide = to_wide_null(src.as_os_str());
    let dst_wide = to_wide_null(dst.as_os_str());
    // SAFETY: Both pointers reference valid null-terminated UTF-16 buffers that outlive
    // the synchronous Win32 MoveFileExW call. MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    // atomically replaces `dst` with `src` and flushes metadata to stable storage without any
    // intermediate window where `dst` is absent.
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(src);
        return Err(WalletError::Io(format!("MoveFileExW failed: {err}")));
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), WalletError> {
    fs::rename(src, dst).map_err(|e| WalletError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn fresh_vault_defaults_frontier_sync_true_while_imported_and_legacy_default_false() {
        let dir = tempdir().expect("tempdir");

        // 1. Fresh vault -> frontier_fast_sync_enabled == true (persists across lock/unlock)
        let fresh_path = dir.path().join("fresh.vault");
        let fresh_store = VaultStorage::with_config(
            &fresh_path,
            Argon2Params::fast_for_tests(),
            default_os_key_protector(),
        );
        let (fresh_vault, mnemonic) = fresh_store
            .create_new("Strong-Test-Passphrase-2026!", NetworkKind::Mainnet)
            .expect("create_new");
        assert!(fresh_vault.frontier_fast_sync_enabled());
        assert!(fresh_vault.metadata_summary().frontier_fast_sync_enabled);
        drop(fresh_vault);
        let unlocked_fresh = fresh_store
            .unlock("Strong-Test-Passphrase-2026!")
            .expect("unlock fresh");
        assert!(unlocked_fresh.frontier_fast_sync_enabled());

        // 2. Imported vault -> frontier_fast_sync_enabled == false (never hides historical notes!)
        let import_path = dir.path().join("imported.vault");
        let import_store = VaultStorage::with_config(
            &import_path,
            Argon2Params::fast_for_tests(),
            default_os_key_protector(),
        );
        let mut imported_vault = import_store
            .import_mnemonic(
                "Strong-Test-Passphrase-2026!",
                &mnemonic,
                NetworkKind::Mainnet,
            )
            .expect("import_mnemonic");
        assert!(!imported_vault.frontier_fast_sync_enabled());
        assert!(!imported_vault.metadata_summary().frontier_fast_sync_enabled);

        // Explicit user toggle persists across lock/unlock
        assert!(imported_vault
            .set_frontier_fast_sync_enabled(true)
            .expect("enable"));
        drop(imported_vault);
        let reopened_import = import_store
            .unlock("Strong-Test-Passphrase-2026!")
            .expect("unlock import");
        assert!(reopened_import.frontier_fast_sync_enabled());

        // 3. Backward compatibility: legacy SecretVaultPayload JSON omitting
        //    `created_fresh_frontier_sync` MUST deserialize as `false`.
        let legacy_json = serde_json::json!({
            "network": "mainnet",
            "master_mnemonic": mnemonic.as_str(),
            "next_stealth_index": 0,
            "stealth_addresses": [],
            "ghost_compartments": [],
            "ghost_secrets": {},
            "ledger_cold_accounts": [],
            "created_at_unix": 1700000000,
            "updated_at_unix": 1700000000
        });
        let parsed: SecretVaultPayload =
            serde_json::from_value(legacy_json).expect("legacy payload deserialize");
        assert!(!parsed.created_fresh_frontier_sync);
    }
}
