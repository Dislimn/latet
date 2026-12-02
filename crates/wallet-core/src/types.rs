//! Fundamental Solana L1 types used across `zk-wallet-core`.

use crate::error::WalletError;
use crate::policy::{
    validate_hardened_solana_path, BIP44_PURPOSE_HARDENED, HARDENED_BIT,
    SOLANA_CHANGE_ZERO_HARDENED, SOLANA_COIN_TYPE_HARDENED,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// 32-byte Ed25519 Solana public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SolanaPubkey(pub [u8; 32]);

impl SolanaPubkey {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub fn to_base58(&self) -> String {
        bs58::encode(self.0).into_string()
    }

    /// Parses any valid 32-byte canonical Solana L1 address (including off-curve PDAs, ALTs,
    /// and system/pseudo-mint addresses such as `11111111111111111111111111111112`).
    pub fn from_base58(input: &str) -> Result<Self, WalletError> {
        let decoded = bs58::decode(input.trim())
            .into_vec()
            .map_err(|e| WalletError::InvalidPublicKey(format!("base58 decode failed: {e}")))?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
            WalletError::InvalidPublicKey(format!("expected 32 bytes, got {}", v.len()))
        })?;
        Ok(Self(bytes))
    }

    /// Returns `true` if this 32-byte address is a valid point on the Ed25519 curve
    /// (i.e. a user keypair rather than an off-curve Solana Program Derived Address).
    pub fn is_on_curve(&self) -> bool {
        ed25519_dalek::VerifyingKey::from_bytes(&self.0).is_ok()
    }

    /// Parses a base58 Solana address and additionally requires it to lie on the Ed25519 curve.
    pub fn from_base58_ed25519(input: &str) -> Result<Self, WalletError> {
        let pk = Self::from_base58(input)?;
        ed25519_dalek::VerifyingKey::from_bytes(&pk.0).map_err(|e| {
            WalletError::InvalidPublicKey(format!("not a valid Ed25519 public key: {e}"))
        })?;
        Ok(pk)
    }
}

impl fmt::Display for SolanaPubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl fmt::Debug for SolanaPubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SolanaPubkey({})", self.to_base58())
    }
}

impl Serialize for SolanaPubkey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_base58())
    }
}

impl<'de> Deserialize<'de> for SolanaPubkey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_base58(&s).map_err(serde::de::Error::custom)
    }
}

/// 64-byte Ed25519 Solana signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SolanaSignature(pub [u8; 64]);

impl SolanaSignature {
    pub const fn new(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(&self) -> [u8; 64] {
        self.0
    }

    pub fn to_base58(&self) -> String {
        bs58::encode(self.0).into_string()
    }
}

impl fmt::Display for SolanaSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl fmt::Debug for SolanaSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SolanaSignature({})", self.to_base58())
    }
}

/// Strictly validated hardened Solana BIP-44 derivation path `m/44'/501'/i'/0'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SolanaDerivationPath {
    account_index: u32,
}

impl SolanaDerivationPath {
    /// Creates `m/44'/501'/<account_index>'/0'`, validating via the pure policy core.
    pub fn hardened_account(account_index: u32) -> Result<Self, WalletError> {
        if (account_index & HARDENED_BIT) != 0 {
            return Err(WalletError::InvalidDerivationPath(
                "account index must be < 2^31 (pass unmasked index)".to_string(),
            ));
        }
        let verified = validate_hardened_solana_path(
            BIP44_PURPOSE_HARDENED,
            SOLANA_COIN_TYPE_HARDENED,
            account_index | HARDENED_BIT,
            SOLANA_CHANGE_ZERO_HARDENED,
        )?;
        Ok(Self {
            account_index: verified,
        })
    }

    /// Parses a string path strictly matching `m/44'/501'/<index>'/0'`.
    pub fn parse(path: &str) -> Result<Self, WalletError> {
        let trimmed = path.trim();
        let rest = trimmed.strip_prefix("m/").ok_or_else(|| {
            WalletError::InvalidDerivationPath("path must start with m/".to_string())
        })?;
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 4 {
            return Err(WalletError::InvalidDerivationPath(
                "Solana Ledger path must have exactly 4 components: m/44'/501'/i'/0'".to_string(),
            ));
        }
        let parse_component = |raw: &str| -> Result<u32, WalletError> {
            let (digits, hardened) = if let Some(stripped) = raw.strip_suffix('\'') {
                (stripped, true)
            } else if let Some(stripped) = raw.strip_suffix('h') {
                (stripped, true)
            } else {
                (raw, false)
            };
            let val: u32 = digits.parse().map_err(|_| {
                WalletError::InvalidDerivationPath(format!("invalid path component: {raw}"))
            })?;
            if val >= HARDENED_BIT {
                return Err(WalletError::InvalidDerivationPath(format!(
                    "component out of range: {raw}"
                )));
            }
            Ok(if hardened { val | HARDENED_BIT } else { val })
        };

        let purpose = parse_component(parts[0])?;
        let coin = parse_component(parts[1])?;
        let account = parse_component(parts[2])?;
        let change = parse_component(parts[3])?;

        let verified = validate_hardened_solana_path(purpose, coin, account, change)?;
        Ok(Self {
            account_index: verified,
        })
    }

    pub const fn account_index(&self) -> u32 {
        self.account_index
    }

    /// Encodes the path as raw big-endian BIP-32 components for Ledger Solana APDU payloads:
    /// `[length = 4, 44', 501', account', 0']`.
    pub fn to_ledger_apdu_bytes(&self) -> [u8; 17] {
        let mut out = [0u8; 17];
        out[0] = 4;
        out[1..5].copy_from_slice(&BIP44_PURPOSE_HARDENED.to_be_bytes());
        out[5..9].copy_from_slice(&SOLANA_COIN_TYPE_HARDENED.to_be_bytes());
        out[9..13].copy_from_slice(&(self.account_index | HARDENED_BIT).to_be_bytes());
        out[13..17].copy_from_slice(&SOLANA_CHANGE_ZERO_HARDENED.to_be_bytes());
        out
    }
}

impl fmt::Display for SolanaDerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "m/44'/501'/{}'/0'", self.account_index)
    }
}

/// Target Solana L1 cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkKind {
    Mainnet,
    Devnet,
}

impl NetworkKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet-beta",
            Self::Devnet => "devnet",
        }
    }
}
