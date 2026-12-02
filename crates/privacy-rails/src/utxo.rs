//! Exact Privacy Cash UTXO keypair, note commitment, signature, and nullifier math
//! verified against `circuits/transaction.circom`, `circuits/keypair.circom`, and
//! `privacy-cash-sdk/src/models/{keypair.ts, utxo.ts}`.

use crate::assets::mint_address_to_circuit_field;
use crate::merkle::{fr_to_be_bytes, fr_to_decimal, poseidon_hash_fr};
use crate::RailError;
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use num_bigint::BigUint;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Keccak256;
use std::fmt;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zk_wallet_core::{ShieldedVaultKeys, SolanaPubkey};

/// Encryption / key derivation version of a Privacy Cash UTXO note.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtxoKeyVersion {
    /// Legacy V1 key (`SHA-256(sig[0..31]) mod Fr`, AES-128-CTR + HMAC-SHA256).
    V1,
    /// Current V2 key (`Keccak256(Keccak256(sig)) mod Fr`, AES-256-GCM).
    V2,
}

/// Privacy Cash Poseidon UTXO keypair (`pubkey = Poseidon1(privkey)`).
///
/// Zeroizes private scalar bytes on drop and redacts secrets from `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PrivacyCashUtxoKeypair {
    privkey_be: [u8; 32],
    #[zeroize(skip)]
    pubkey: Fr,
}

impl fmt::Debug for PrivacyCashUtxoKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivacyCashUtxoKeypair")
            .field("privkey", &"[REDACTED]")
            .field("pubkey_dec", &fr_to_decimal(&self.pubkey))
            .finish()
    }
}

impl PrivacyCashUtxoKeypair {
    /// Creates a UTXO keypair from raw big-endian scalar bytes (reduced mod `Fr::MODULUS`).
    pub fn from_raw_be_bytes(raw: &[u8]) -> Result<Self, RailError> {
        let priv_fr = Fr::from_be_bytes_mod_order(raw);
        let pubkey = poseidon_hash_fr(&[priv_fr])?;
        Ok(Self {
            privkey_be: fr_to_be_bytes(&priv_fr),
            pubkey,
        })
    }

    /// Creates a UTXO keypair from an `Fr` scalar.
    pub fn from_fr(priv_fr: Fr) -> Result<Self, RailError> {
        let pubkey = poseidon_hash_fr(&[priv_fr])?;
        Ok(Self {
            privkey_be: fr_to_be_bytes(&priv_fr),
            pubkey,
        })
    }

    /// Generates an independent random UTXO keypair using OS CSPRNG.
    pub fn generate_random() -> Result<Self, RailError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut raw[..]);
        Self::from_raw_be_bytes(&raw[..])
    }

    pub fn privkey_fr(&self) -> Fr {
        Fr::from_be_bytes_mod_order(&self.privkey_be)
    }

    pub fn privkey_decimal(&self) -> String {
        fr_to_decimal(&self.privkey_fr())
    }

    pub fn pubkey_fr(&self) -> Fr {
        self.pubkey
    }

    pub fn pubkey_decimal(&self) -> String {
        fr_to_decimal(&self.pubkey)
    }

    /// Computes Privacy Cash's circuit signature (`circuits/keypair.circom:15-26`):
    /// `Poseidon3(privateKey, commitment, merklePath)`.
    pub fn sign_nullifier_input(&self, commitment: Fr, leaf_index: u64) -> Result<Fr, RailError> {
        poseidon_hash_fr(&[self.privkey_fr(), commitment, Fr::from(leaf_index)])
    }
}

/// Canonical 64-byte recipient address for cross-party Privacy Cash shielded transfers:
/// - `utxo_pubkey_be`: exact 32-byte canonical BN254 `Fr` Poseidon UTXO public key (`< Fr::MODULUS`)
/// - `viewing_pubkey_x25519`: exact 32-byte X25519 viewing public key for V3 ECIES note encryption
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShieldedRecipientAddress {
    pub utxo_pubkey_be: [u8; 32],
    pub viewing_pubkey_x25519: [u8; 32],
}

impl ShieldedRecipientAddress {
    pub fn utxo_pubkey_hex(&self) -> String {
        hex::encode(self.utxo_pubkey_be)
    }

    pub fn viewing_pubkey_hex(&self) -> String {
        hex::encode(self.viewing_pubkey_x25519)
    }

    pub fn utxo_pubkey_fr(&self) -> Result<Fr, RailError> {
        parse_canonical_bn254_fr_be(&self.utxo_pubkey_be)
    }
}

/// Strictly parses a 32-byte big-endian canonical BN254 `Fr` field element (`0 < x < Fr::MODULUS`),
/// rejecting wrong lengths, zero, or non-canonical values (`>= Fr::MODULUS`) instead of silently
/// reducing modulo `Fr::MODULUS`.
pub fn parse_canonical_bn254_fr_be(bytes: &[u8]) -> Result<Fr, RailError> {
    if bytes.len() != 32 {
        return Err(RailError::Protocol(format!(
            "recipient UTXO pubkey must be exactly 32 bytes, got {}",
            bytes.len()
        )));
    }
    let val = BigUint::from_bytes_be(bytes);
    let modulus = BigUint::from_bytes_be(&Fr::MODULUS.to_bytes_be());
    if val >= modulus {
        return Err(RailError::Protocol(
            "recipient UTXO pubkey is not a canonical BN254 Fr scalar (>= Fr::MODULUS)".to_string(),
        ));
    }
    let fr = Fr::from_be_bytes_mod_order(bytes);
    if fr == Fr::from(0u64) {
        return Err(RailError::Protocol(
            "recipient UTXO pubkey must be non-zero".to_string(),
        ));
    }
    Ok(fr)
}

/// Strictly parses a hex-encoded 32-byte canonical BN254 `Fr` UTXO public key.
pub fn parse_canonical_bn254_fr_be_hex(hex_str: &str) -> Result<([u8; 32], Fr), RailError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| RailError::Protocol(format!("invalid recipient UTXO pubkey hex: {e}")))?;
    let fr = parse_canonical_bn254_fr_be(&raw)?;
    let arr: [u8; 32] = raw.try_into().expect("checked 32 bytes");
    Ok((arr, fr))
}

/// Strictly parses a hex-encoded 32-byte X25519 viewing public key, rejecting wrong lengths
/// and all-zero / low-order non-contributory points.
pub fn parse_x25519_pubkey_hex(hex_str: &str) -> Result<[u8; 32], RailError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| RailError::Protocol(format!("invalid recipient viewing pubkey hex: {e}")))?;
    let arr: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
        RailError::Protocol(format!(
            "recipient viewing pubkey must be exactly 32 bytes, got {}",
            v.len()
        ))
    })?;
    if arr.iter().all(|&b| b == 0) {
        return Err(RailError::Crypto(
            "recipient X25519 viewing pubkey must not be all-zero".to_string(),
        ));
    }
    // Verify the point is contributory under X25519 DH (rejects all 8 small-order points).
    let probe_secret = X25519StaticSecret::from([0x42u8; 32]);
    let shared = probe_secret.diffie_hellman(&X25519PublicKey::from(arr));
    if !shared.was_contributory() {
        return Err(RailError::Crypto(
            "recipient X25519 viewing pubkey is a low-order non-contributory point".to_string(),
        ));
    }
    Ok(arr)
}

/// Combined Privacy Cash V2/V1 key material (plus X25519 viewing keypair for V3 asymmetric
/// cross-party note encryption) derived deterministically from `zk_wallet_core::ShieldedVaultKeys`
/// OR from a legacy Privacy Cash SDK wallet signature.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PrivacyCashKeyBundle {
    encryption_key_v1: Option<[u8; 31]>,
    encryption_key_v2: [u8; 32],
    viewing_secret_x25519: Option<[u8; 32]>,
    #[zeroize(skip)]
    viewing_pubkey_x25519: Option<[u8; 32]>,
    utxo_keypair_v1: Option<PrivacyCashUtxoKeypair>,
    utxo_keypair_v2: PrivacyCashUtxoKeypair,
}

impl fmt::Debug for PrivacyCashKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivacyCashKeyBundle")
            .field("encryption_key_v1", &"[REDACTED]")
            .field("encryption_key_v2", &"[REDACTED]")
            .field("viewing_secret_x25519", &"[REDACTED]")
            .field(
                "viewing_pubkey_x25519_hex",
                &self.viewing_pubkey_x25519.map(hex::encode),
            )
            .field("utxo_keypair_v2", &self.utxo_keypair_v2)
            .finish()
    }
}

impl PrivacyCashKeyBundle {
    /// Derives deterministic V2 Privacy Cash encryption, UTXO, and X25519 asymmetric viewing keys
    /// from the local `ShieldedVaultKeys` (Master Mnemonic -> HKDF -> `spending_key` & `viewing_secret`).
    ///
    /// Never requires signing an external wallet prompt or exposing any Solana Ed25519 key.
    pub fn derive_from_vault_keys(keys: &ShieldedVaultKeys) -> Result<Self, RailError> {
        let mut h_enc = Keccak256::new();
        h_enc.update(b"zk-wallet/v1/privacy-cash/enc-v2");
        h_enc.update(keys.viewing_secret_bytes());
        h_enc.update(keys.spending_key_bytes());
        let enc_v2: [u8; 32] = h_enc.finalize().into();

        // Mirror Privacy Cash V2 convention: utxo_privkey = Keccak256(enc_v2) mod Fr.
        let utxo_seed_v2: [u8; 32] = Keccak256::digest(enc_v2).into();
        let utxo_keypair_v2 = PrivacyCashUtxoKeypair::from_raw_be_bytes(&utxo_seed_v2)?;

        let viewing_secret_bytes = *keys.viewing_secret_bytes();
        let x25519_secret = X25519StaticSecret::from(viewing_secret_bytes);
        let x25519_pub = X25519PublicKey::from(&x25519_secret).to_bytes();

        Ok(Self {
            encryption_key_v1: None,
            encryption_key_v2: enc_v2,
            viewing_secret_x25519: Some(viewing_secret_bytes),
            viewing_pubkey_x25519: Some(x25519_pub),
            utxo_keypair_v1: None,
            utxo_keypair_v2,
        })
    }

    /// Exact compatibility derivation from a 64-byte Ed25519 signature over
    /// `"Privacy Money account sign in"` (`privacy-cash-sdk/src/utils/encryption.ts:44-70`).
    pub fn derive_from_sdk_signature(signature: &[u8]) -> Result<Self, RailError> {
        if signature.len() < 31 {
            return Err(RailError::Crypto(
                "signature must be at least 31 bytes".to_string(),
            ));
        }
        let mut enc_v1 = [0u8; 31];
        enc_v1.copy_from_slice(&signature[..31]);
        let seed_v1: [u8; 32] = Sha256::digest(enc_v1).into();
        let utxo_keypair_v1 = PrivacyCashUtxoKeypair::from_raw_be_bytes(&seed_v1)?;

        let enc_v2: [u8; 32] = Keccak256::digest(signature).into();
        let seed_v2: [u8; 32] = Keccak256::digest(enc_v2).into();
        let utxo_keypair_v2 = PrivacyCashUtxoKeypair::from_raw_be_bytes(&seed_v2)?;

        Ok(Self {
            encryption_key_v1: Some(enc_v1),
            encryption_key_v2: enc_v2,
            viewing_secret_x25519: None,
            viewing_pubkey_x25519: None,
            utxo_keypair_v1: Some(utxo_keypair_v1),
            utxo_keypair_v2,
        })
    }

    pub fn encryption_key_v1(&self) -> Option<&[u8; 31]> {
        self.encryption_key_v1.as_ref()
    }

    pub fn encryption_key_v2(&self) -> &[u8; 32] {
        &self.encryption_key_v2
    }

    pub fn viewing_secret_x25519(&self) -> Option<&[u8; 32]> {
        self.viewing_secret_x25519.as_ref()
    }

    pub fn viewing_pubkey_x25519(&self) -> Option<[u8; 32]> {
        self.viewing_pubkey_x25519
    }

    /// Returns this wallet's public shielded receive address `(utxo_pubkey_be, viewing_pubkey_x25519)`
    /// for receiving asymmetric V3 ECIES cross-party shielded transfers.
    pub fn shielded_recipient_address(&self) -> Result<ShieldedRecipientAddress, RailError> {
        let viewing_pubkey_x25519 = self.viewing_pubkey_x25519.ok_or_else(|| {
            RailError::Crypto(
                "X25519 viewing keypair unavailable (derive from ShieldedVaultKeys for asymmetric receive)"
                    .to_string(),
            )
        })?;
        Ok(ShieldedRecipientAddress {
            utxo_pubkey_be: fr_to_be_bytes(&self.utxo_keypair_v2.pubkey_fr()),
            viewing_pubkey_x25519,
        })
    }

    pub fn utxo_keypair(&self, version: UtxoKeyVersion) -> Option<&PrivacyCashUtxoKeypair> {
        match version {
            UtxoKeyVersion::V1 => self.utxo_keypair_v1.as_ref(),
            UtxoKeyVersion::V2 => Some(&self.utxo_keypair_v2),
        }
    }

    pub fn utxo_keypair_v2(&self) -> &PrivacyCashUtxoKeypair {
        &self.utxo_keypair_v2
    }
}

/// Decrypted or newly constructed Privacy Cash UTXO note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldedUtxo {
    pub amount: u64,
    pub blinding: Fr,
    pub pubkey: Fr,
    pub leaf_index: u64,
    pub mint: SolanaPubkey,
    pub version: UtxoKeyVersion,
}

impl ShieldedUtxo {
    /// Creates a new V2 UTXO note with fresh cryptographically random 128-bit (16-byte) blinding
    /// factor (full 128-bit CSPRNG hiding strength while keeping decimal ciphertext compact so
    /// SOL and SPL v0+ALT deposit wire transactions fit comfortably within Solana's 1,232-byte MTU).
    pub fn new_random_v2(
        amount: u64,
        owner_pubkey: Fr,
        leaf_index: u64,
        mint: SolanaPubkey,
    ) -> Self {
        let mut blind_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut blind_bytes);
        let blinding = Fr::from_be_bytes_mod_order(&blind_bytes);
        Self {
            amount,
            blinding,
            pubkey: owner_pubkey,
            leaf_index,
            mint,
            version: UtxoKeyVersion::V2,
        }
    }

    /// Creates a dummy zero-amount input UTXO with fresh random blinding factor so two dummy
    /// inputs NEVER produce colliding nullifiers (`transaction.circom:115-126` enforces
    /// `inputNullifier[0] != inputNullifier[1]`!).
    pub fn dummy(owner_pubkey: Fr, mint: SolanaPubkey) -> Self {
        Self::new_random_v2(0, owner_pubkey, 0, mint)
    }

    /// Computes exact Privacy Cash note commitment (`circuits/transaction.circom:58-62`):
    /// `Poseidon4(amount, pubkey, blinding, mintAddressField)`.
    pub fn commitment_fr(&self) -> Result<Fr, RailError> {
        let mint_field = mint_address_to_circuit_field(&self.mint);
        poseidon_hash_fr(&[Fr::from(self.amount), self.pubkey, self.blinding, mint_field])
    }

    pub fn commitment_be(&self) -> Result<[u8; 32], RailError> {
        Ok(fr_to_be_bytes(&self.commitment_fr()?))
    }

    pub fn commitment_decimal(&self) -> Result<String, RailError> {
        Ok(fr_to_decimal(&self.commitment_fr()?))
    }

    /// Computes exact Privacy Cash nullifier (`circuits/transaction.circom:64-73`):
    /// `Poseidon3(commitment, leaf_index, Poseidon3(privkey, commitment, leaf_index))`.
    pub fn nullifier_fr(&self, keypair: &PrivacyCashUtxoKeypair) -> Result<Fr, RailError> {
        if keypair.pubkey_fr() != self.pubkey {
            return Err(RailError::Crypto(
                "UTXO keypair pubkey does not match note owner pubkey".to_string(),
            ));
        }
        let comm = self.commitment_fr()?;
        let sig = keypair.sign_nullifier_input(comm, self.leaf_index)?;
        poseidon_hash_fr(&[comm, Fr::from(self.leaf_index), sig])
    }

    pub fn nullifier_be(&self, keypair: &PrivacyCashUtxoKeypair) -> Result<[u8; 32], RailError> {
        Ok(fr_to_be_bytes(&self.nullifier_fr(keypair)?))
    }

    pub fn nullifier_decimal(&self, keypair: &PrivacyCashUtxoKeypair) -> Result<String, RailError> {
        Ok(fr_to_decimal(&self.nullifier_fr(keypair)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::PRIVACY_CASH_SOL_MINT_STR;

    #[test]
    fn dummy_utxos_produce_distinct_nullifiers_and_debug_redacts_secrets() {
        let kp = PrivacyCashUtxoKeypair::generate_random().expect("kp");
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("[REDACTED]"));

        let sol = SolanaPubkey::from_base58(PRIVACY_CASH_SOL_MINT_STR).expect("sol");
        let d0 = ShieldedUtxo::dummy(kp.pubkey_fr(), sol);
        let d1 = ShieldedUtxo::dummy(kp.pubkey_fr(), sol);
        assert_ne!(
            d0.nullifier_be(&kp).expect("n0"),
            d1.nullifier_be(&kp).expect("n1"),
            "two dummy inputs must never collide on nullifier (circuit forbids identical nullifiers)"
        );
    }

    #[test]
    fn wrong_keypair_cannot_derive_nullifier_for_another_owners_note() {
        let alice = PrivacyCashUtxoKeypair::generate_random().expect("alice");
        let bob = PrivacyCashUtxoKeypair::generate_random().expect("bob");
        let sol = SolanaPubkey::from_base58(PRIVACY_CASH_SOL_MINT_STR).expect("sol");
        let note = ShieldedUtxo::new_random_v2(1_000_000_000, alice.pubkey_fr(), 42, sol);
        assert!(note.nullifier_be(&alice).is_ok());
        assert!(note.nullifier_be(&bob).is_err());

        // Verify 16-byte (128-bit) CSPRNG blinding stays strictly < 2^128 (<= 39 decimal digits).
        let blind_dec = fr_to_decimal(&note.blinding);
        assert!(
            blind_dec.len() <= 39,
            "128-bit blinding should be <= 39 decimal digits, got {}",
            blind_dec.len()
        );
    }

    #[test]
    fn strict_32_byte_canonical_recipient_key_validation_rejects_malformed_inputs() {
        // Reject short / long hex.
        assert!(parse_canonical_bn254_fr_be_hex("0102").is_err());
        assert!(parse_x25519_pubkey_hex("0102").is_err());

        // Reject all-zero BN254 Fr and all-zero X25519 pubkey.
        let zeros = hex::encode([0u8; 32]);
        assert!(parse_canonical_bn254_fr_be_hex(&zeros).is_err());
        assert!(parse_x25519_pubkey_hex(&zeros).is_err());

        // Reject non-canonical BN254 scalar >= Fr::MODULUS (must not silently reduce!).
        let non_canonical = hex::encode([0xFFu8; 32]);
        assert!(parse_canonical_bn254_fr_be_hex(&non_canonical).is_err());

        // Reject small-order X25519 point (u = 1 has order 4 on Curve25519).
        let mut small_order = [0u8; 32];
        small_order[0] = 1;
        assert!(parse_x25519_pubkey_hex(&hex::encode(small_order)).is_err());

        // Valid recipient address derived from ShieldedVaultKeys passes cleanly.
        let m = zk_wallet_core::ShieldedVaultKeys::generate_24_word_mnemonic().expect("m");
        let vk = zk_wallet_core::ShieldedVaultKeys::derive_from_mnemonic(&m).expect("vk");
        let pc = PrivacyCashKeyBundle::derive_from_vault_keys(&vk).expect("pc");
        let addr = pc.shielded_recipient_address().expect("addr");
        assert!(parse_canonical_bn254_fr_be_hex(&addr.utxo_pubkey_hex()).is_ok());
        assert!(parse_x25519_pubkey_hex(&addr.viewing_pubkey_hex()).is_ok());
    }
}
