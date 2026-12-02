//! Master Mnemonic, Shielded Vault root keys, and isolated one-time Stealth Receive records.
//!
//! Security guarantees:
//! - Every secret struct implements `Zeroize` + `ZeroizeOnDrop`.
//! - Every secret struct implements a redacted `Debug` output (`[REDACTED]`) so secrets
//!   cannot leak into crash traces, test logs, or IPC diagnostics.
//! - Ghost Compartment keys AND one-time Stealth Receive keys are NEVER derived from the Master
//!   Mnemonic; both use independent OS CSPRNG (`OsRng`) entropy stored inside the encrypted `.vault`
//!   so there is zero derivation link to Master Vault, Ledger, or Ghosts, and each one-time
//!   Stealth Receive key is permanently retired and cryptographically wiped after sweep.

use crate::error::WalletError;
use crate::policy::{check_stealth_sign, retire_stealth_policy, StealthLifecycle};
use crate::types::{SolanaPubkey, SolanaSignature};
use bip39::{Language, Mnemonic};
use chrono::Utc;
use ed25519_dalek::{Signer as _, SigningKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const HKDF_SALT_V1: &[u8] = b"ZK-Solana-Wallet-OS-KeyHierarchy-v1";
const INFO_SHIELDED_SPENDING: &[u8] = b"zk-wallet/v1/shielded/spending";
const INFO_SHIELDED_VIEWING_X25519: &[u8] = b"zk-wallet/v1/shielded/viewing-x25519";
const INFO_SHIELDED_NULLIFIER: &[u8] = b"zk-wallet/v1/shielded/nullifier";

/// Safe public-only identifiers for the Master Shielded Vault (safe to render in UI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedPublicKeys {
    /// Hex-encoded 32-byte X25519 viewing public key (used by compatible wallets for note encryption).
    pub viewing_public_key_hex: String,
    /// Hex-encoded 32-byte public shielded commitment fingerprint (`SHA-256("zk-shielded-id" || pub_view)`).
    pub shielded_vault_id_hex: String,
}

/// Sensitive key material derived from the Master BIP-39 Mnemonic.
///
/// Automatically zeroized on drop and redacted from `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ShieldedVaultKeys {
    spending_key: [u8; 32],
    viewing_secret: [u8; 32],
    nullifier_key: [u8; 32],
}

impl fmt::Debug for ShieldedVaultKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShieldedVaultKeys")
            .field("spending_key", &"[REDACTED]")
            .field("viewing_secret", &"[REDACTED]")
            .field("nullifier_key", &"[REDACTED]")
            .finish()
    }
}

impl ShieldedVaultKeys {
    /// Derives deterministic Shielded Vault root keys from a 24-word BIP-39 mnemonic.
    pub fn derive_from_mnemonic(mnemonic_phrase: &str) -> Result<Self, WalletError> {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, mnemonic_phrase)
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let seed = Zeroizing::new(mnemonic.to_seed_normalized(""));
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_V1), &seed[..]);

        let mut spending_key = [0u8; 32];
        let mut viewing_secret = [0u8; 32];
        let mut nullifier_key = [0u8; 32];

        hk.expand(INFO_SHIELDED_SPENDING, &mut spending_key)
            .map_err(|e| WalletError::KeyDerivationFailed(e.to_string()))?;
        hk.expand(INFO_SHIELDED_VIEWING_X25519, &mut viewing_secret)
            .map_err(|e| WalletError::KeyDerivationFailed(e.to_string()))?;
        hk.expand(INFO_SHIELDED_NULLIFIER, &mut nullifier_key)
            .map_err(|e| WalletError::KeyDerivationFailed(e.to_string()))?;

        Ok(Self {
            spending_key,
            viewing_secret,
            nullifier_key,
        })
    }

    /// Generates a brand-new 24-word (256-bit) BIP-39 mnemonic using OS CSPRNG.
    pub fn generate_24_word_mnemonic() -> Result<Zeroizing<String>, WalletError> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut entropy[..]);
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy[..])
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        Ok(Zeroizing::new(mnemonic.to_string()))
    }

    /// Returns the public-only shielded identifiers safe for display.
    pub fn public_keys(&self) -> ShieldedPublicKeys {
        use sha2::Digest;

        let x25519_secret = X25519StaticSecret::from(self.viewing_secret);
        let x25519_pub = X25519PublicKey::from(&x25519_secret);
        let pub_bytes = x25519_pub.to_bytes();

        let mut hasher = Sha256::new();
        hasher.update(b"zk-wallet/v1/shielded-vault-id");
        hasher.update(pub_bytes);
        let vault_id = hasher.finalize();

        ShieldedPublicKeys {
            viewing_public_key_hex: hex::encode(pub_bytes),
            shielded_vault_id_hex: hex::encode(vault_id),
        }
    }

    /// Accessor reserved strictly for local native Rust Groth16 proving (`crates/prover-client`).
    pub fn spending_key_bytes(&self) -> &[u8; 32] {
        &self.spending_key
    }

    /// Accessor reserved strictly for local note decryption in Rust.
    pub fn viewing_secret_bytes(&self) -> &[u8; 32] {
        &self.viewing_secret
    }

    /// Accessor reserved strictly for local nullifier computation in Rust.
    pub fn nullifier_key_bytes(&self) -> &[u8; 32] {
        &self.nullifier_key
    }
}

/// Lifecycle status of a one-time Stealth Receive address.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum StealthReceiveStatus {
    #[default]
    Active,
    Retired {
        retired_at_unix: i64,
        reason: String,
        #[serde(default)]
        sweep_tx_signature: Option<String>,
    },
}

/// Encrypted-at-rest independent Ed25519 secret seed for one active Stealth Receive address.
///
/// Generated straight from `OsRng` with ZERO derivation link to the Master Mnemonic,
/// Shielded Vault keys, Ledger accounts, or Ghost Compartments. Permanently wiped on retirement.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct StealthReceiveSecretKey {
    seed: [u8; 32],
}

impl fmt::Debug for StealthReceiveSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StealthReceiveSecretKey([REDACTED])")
    }
}

impl StealthReceiveSecretKey {
    /// Generates a completely independent Ed25519 keypair from OS CSPRNG (`OsRng`).
    pub fn generate_independent() -> (Self, SolanaPubkey) {
        let signing = SigningKey::generate(&mut OsRng);
        let pubkey = SolanaPubkey::new(signing.verifying_key().to_bytes());
        let seed = signing.to_bytes();
        (Self { seed }, pubkey)
    }

    /// Signs a transaction message iff the stealth address is still `Active`.
    pub fn sign_message(
        &self,
        record: &StealthReceiveRecord,
        message: &[u8],
    ) -> Result<SolanaSignature, WalletError> {
        check_stealth_sign(record.lifecycle())?;
        let signing = SigningKey::from_bytes(&self.seed);
        let sig = signing.sign(message);
        Ok(SolanaSignature::new(sig.to_bytes()))
    }

    /// Returns a zeroize-on-drop `SigningKey` strictly for in-memory auto-shield / Clean Sweep
    /// transaction signing while the stealth receive address is `Active`.
    pub fn to_signing_key_for_sweep(
        &self,
        record: &StealthReceiveRecord,
    ) -> Result<SigningKey, WalletError> {
        check_stealth_sign(record.lifecycle())?;
        Ok(SigningKey::from_bytes(&self.seed))
    }
}

/// Persisted metadata for an issued one-time Stealth Receive address (never stores private bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthReceiveRecord {
    pub index: u64,
    pub pubkey: SolanaPubkey,
    pub label: String,
    pub created_at_unix: i64,
    /// True once swept/shielded into the Master Shielded Vault so the address is never reused.
    pub used: bool,
    #[serde(default)]
    pub status: StealthReceiveStatus,
}

impl StealthReceiveRecord {
    /// Maps this record to the pure `StealthLifecycle` checked by `crate::policy`.
    pub fn lifecycle(&self) -> StealthLifecycle {
        if self.used || matches!(self.status, StealthReceiveStatus::Retired { .. }) {
            StealthLifecycle::Retired
        } else {
            StealthLifecycle::Active
        }
    }
}

/// Irreversibly retires a one-time Stealth Receive record via `crate::policy::retire_stealth_policy`.
pub fn mark_stealth_retired(
    record: &mut StealthReceiveRecord,
    reason: String,
    sweep_tx_signature: Option<String>,
) {
    let _retired = retire_stealth_policy(record.lifecycle());
    record.used = true;
    if !matches!(record.status, StealthReceiveStatus::Retired { .. }) {
        record.status = StealthReceiveStatus::Retired {
            retired_at_unix: Utc::now().timestamp(),
            reason: if reason.trim().is_empty() {
                "Auto-shielded and permanently retired".to_string()
            } else {
                reason.trim().to_string()
            },
            sweep_tx_signature,
        };
    }
}

/// UI-safe summary of a generated Stealth Receive address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthReceiveSummary {
    pub index: u64,
    pub address: String,
    pub label: String,
    pub created_at_unix: i64,
    pub used: bool,
    pub status: StealthReceiveStatus,
}

impl From<&StealthReceiveRecord> for StealthReceiveSummary {
    fn from(record: &StealthReceiveRecord) -> Self {
        let status = if record.used && matches!(record.status, StealthReceiveStatus::Active) {
            StealthReceiveStatus::Retired {
                retired_at_unix: record.created_at_unix,
                reason: "Retired".to_string(),
                sweep_tx_signature: None,
            }
        } else {
            record.status.clone()
        };
        Self {
            index: record.index,
            address: record.pubkey.to_base58(),
            label: record.label.clone(),
            created_at_unix: record.created_at_unix,
            used: record.used || matches!(status, StealthReceiveStatus::Retired { .. }),
            status,
        }
    }
}
