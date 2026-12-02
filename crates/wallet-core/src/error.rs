//! Error types for `zk-wallet-core`.
//!
//! Security rule: No error variant or `Display` implementation may ever include
//! mnemonics, private keys, viewing keys, passwords, or decrypted vault bytes.

use crate::policy::PolicyViolation;
use thiserror::Error;

/// All fallible operations in `zk-wallet-core`.
#[derive(Debug, Error)]
pub enum WalletError {
    #[error("policy guardrail rejected operation: {0}")]
    PolicyViolation(#[from] PolicyViolation),

    #[error("vault is locked; unlock with master password first")]
    VaultLocked,

    #[error("vault already exists at target path")]
    VaultAlreadyExists,

    #[error("vault file not found")]
    VaultNotFound,

    #[error("password does not meet minimum strength requirements: {0}")]
    WeakPassword(&'static str),

    #[error("invalid BIP-39 recovery mnemonic: {0}")]
    InvalidMnemonic(String),

    #[error("vault authentication failed (wrong password, wrong OS user, or tampered vault)")]
    VaultAuthenticationFailed,

    #[error("corrupted or unsupported vault envelope: {0}")]
    InvalidVaultFormat(String),

    #[error("OS key protection (DPAPI/Keychain) failed: {0}")]
    OsKeyProtectionFailed(String),

    #[error("cryptographic key derivation failed: {0}")]
    KeyDerivationFailed(String),

    #[error("ghost compartment not found")]
    GhostNotFound,

    #[error("ghost compartment is permanently retired and cannot sign, fund, or export")]
    GhostRetired,

    #[error("stealth receive address not found")]
    StealthAddressNotFound,

    #[error("stealth receive address is permanently retired and cannot sign or be reused")]
    StealthAddressRetired,

    #[error("ghost origin is invalid: {0}")]
    InvalidOrigin(String),

    #[error("origin is already bound to another active ghost compartment")]
    OriginAlreadyBound,

    #[error("invalid Solana public key: {0}")]
    InvalidPublicKey(String),

    #[error("invalid Solana derivation path: {0}")]
    InvalidDerivationPath(String),

    #[error("ledger account already registered")]
    LedgerAccountAlreadyRegistered,

    #[error("ledger account not found")]
    LedgerAccountNotFound,

    #[error("invalid account label: {0}")]
    InvalidLabel(&'static str),

    #[error("ledger HID transport error: {0}")]
    LedgerTransport(String),

    #[error("ledger device returned status word 0x{code:04X}: {message}")]
    LedgerApduStatus { code: u16, message: &'static str },

    #[error("public SQLite cache error: {0}")]
    PublicCache(String),

    #[error("sequential Merkle commitment invariant violated: expected leaf {expected}, got {actual}")]
    NonSequentialLeaf { expected: u64, actual: u64 },

    #[error("clipboard security operation failed: {0}")]
    ClipboardFailed(String),

    #[error("I/O error: {0}")]
    Io(String),

    #[error("serialization error: {0}")]
    Serialization(String),
}
