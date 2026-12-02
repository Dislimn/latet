//! Pluggable `WalletSigner` and `KeyProvider` traits unifying local software signers
//! (isolated Ghost Compartments, one-time Stealth Receive keys) and hardware wallets (Ledger USB HID).

use crate::error::WalletError;
use crate::policy::{check_ledger_tx_version, TxWireVersion};
use crate::types::{SolanaPubkey, SolanaSignature};
use crate::vault::UnlockedVault;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Identifies the cryptographic isolation tier of a signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerKind {
    /// Independent random Ed25519 Ghost Compartment held in the local encrypted vault.
    LocalGhost,
    /// Fresh one-time Stealth Receive address derived for auto-shielding incoming funds.
    LocalStealthReceive,
    /// Hardware Ledger Solana cold-storage account (`m/44'/501'/i'/0'`).
    LedgerHardwareCold,
}

/// Unified signing interface across software compartments and Ledger hardware devices.
pub trait WalletSigner: Send + Sync {
    fn pubkey(&self) -> SolanaPubkey;

    fn kind(&self) -> SignerKind;

    /// Validates whether this signer supports signing a given Solana transaction wire format.
    fn supports_tx_version(&self, version: TxWireVersion) -> Result<(), WalletError> {
        match self.kind() {
            SignerKind::LedgerHardwareCold => {
                check_ledger_tx_version(version)?;
                Ok(())
            }
            SignerKind::LocalGhost | SignerKind::LocalStealthReceive => Ok(()),
        }
    }

    /// Signs a serialized Solana transaction message after verifying wire-version compatibility.
    fn sign_transaction_message(
        &self,
        message: &[u8],
        tx_version: TxWireVersion,
    ) -> Result<SolanaSignature, WalletError>;
}

/// Abstract provider capable of resolving active signers by public key.
pub trait KeyProvider {
    fn list_public_keys(&self) -> Vec<(SolanaPubkey, SignerKind)>;

    fn sign_for_pubkey(
        &self,
        pubkey: SolanaPubkey,
        message: &[u8],
        tx_version: TxWireVersion,
    ) -> Result<SolanaSignature, WalletError>;
}

/// Software signer handle bound to a specific Ghost Compartment inside an `UnlockedVault`.
pub struct LocalGhostSigner<'a> {
    vault: &'a UnlockedVault,
    ghost_id: Uuid,
    pubkey: SolanaPubkey,
}

impl<'a> LocalGhostSigner<'a> {
    pub fn new(vault: &'a UnlockedVault, ghost_id: Uuid) -> Result<Self, WalletError> {
        let ghost = vault
            .get_ghost_compartment(ghost_id)
            .ok_or(WalletError::GhostNotFound)?;
        Ok(Self {
            vault,
            ghost_id,
            pubkey: ghost.pubkey,
        })
    }
}

impl WalletSigner for LocalGhostSigner<'_> {
    fn pubkey(&self) -> SolanaPubkey {
        self.pubkey
    }

    fn kind(&self) -> SignerKind {
        SignerKind::LocalGhost
    }

    fn sign_transaction_message(
        &self,
        message: &[u8],
        _tx_version: TxWireVersion,
    ) -> Result<SolanaSignature, WalletError> {
        self.vault.sign_with_ghost(self.ghost_id, message)
    }
}

/// Software signer handle bound to a specific one-time Stealth Receive address inside `UnlockedVault`.
pub struct LocalStealthSigner<'a> {
    vault: &'a UnlockedVault,
    stealth_index: u64,
    pubkey: SolanaPubkey,
}

impl<'a> LocalStealthSigner<'a> {
    pub fn new(vault: &'a UnlockedVault, stealth_index: u64) -> Result<Self, WalletError> {
        let record = vault
            .get_stealth_receive_record(stealth_index)
            .ok_or(WalletError::StealthAddressNotFound)?;
        Ok(Self {
            vault,
            stealth_index,
            pubkey: record.pubkey,
        })
    }
}

impl WalletSigner for LocalStealthSigner<'_> {
    fn pubkey(&self) -> SolanaPubkey {
        self.pubkey
    }

    fn kind(&self) -> SignerKind {
        SignerKind::LocalStealthReceive
    }

    fn sign_transaction_message(
        &self,
        message: &[u8],
        _tx_version: TxWireVersion,
    ) -> Result<SolanaSignature, WalletError> {
        self.vault.sign_with_stealth(self.stealth_index, message)
    }
}

impl KeyProvider for UnlockedVault {
    fn list_public_keys(&self) -> Vec<(SolanaPubkey, SignerKind)> {
        let mut keys: Vec<(SolanaPubkey, SignerKind)> = self
            .list_ghost_compartments()
            .iter()
            .filter(|g| matches!(g.status, crate::ghost::GhostStatus::Active))
            .map(|g| (g.pubkey, SignerKind::LocalGhost))
            .collect();
        for summary in self.list_stealth_receive_addresses() {
            if !summary.used {
                if let Ok(pk) = SolanaPubkey::from_base58(&summary.address) {
                    keys.push((pk, SignerKind::LocalStealthReceive));
                }
            }
        }
        keys
    }

    fn sign_for_pubkey(
        &self,
        pubkey: SolanaPubkey,
        message: &[u8],
        tx_version: TxWireVersion,
    ) -> Result<SolanaSignature, WalletError> {
        if let Some(ghost) = self
            .list_ghost_compartments()
            .iter()
            .find(|g| g.pubkey == pubkey)
        {
            let signer = LocalGhostSigner::new(self, ghost.id)?;
            return signer.sign_transaction_message(message, tx_version);
        }
        if let Some(stealth) = self.find_stealth_receive_by_pubkey(pubkey) {
            let signer = LocalStealthSigner::new(self, stealth.index)?;
            return signer.sign_transaction_message(message, tx_version);
        }
        Err(WalletError::GhostNotFound)
    }
}
