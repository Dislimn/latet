//! Exact Privacy Cash V2 (AES-256-GCM) and legacy V1 (AES-128-CTR + HMAC-SHA256)
//! note encryption/decryption verified against `privacy-cash-sdk/src/utils/encryption.ts`.
//!
//! Security improvements over `privacy-cash-sdk`:
//! - Never posts decrypted `encrypted_outputs` to `/utxos/indices` (Leak #1 eliminated):
//!   always authenticates and binds the decrypted note against the verified sequential
//!   on-chain `(leaf_index, commitment)` stored in `PublicSyncCache`.

use crate::merkle::fr_to_decimal;
use crate::utxo::{PrivacyCashKeyBundle, ShieldedUtxo, UtxoKeyVersion};
use crate::RailError;
use aes::Aes128;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::Num;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{
    EphemeralSecret as X25519EphemeralSecret, PublicKey as X25519PublicKey,
    StaticSecret as X25519StaticSecret,
};
use zeroize::Zeroizing;
use zk_wallet_core::SolanaPubkey;

type Aes128Ctr128Be = ctr::Ctr128BE<Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// Exact 8-byte V2 self-encryption prefix (`encryption.ts:32`).
pub const ENCRYPTION_VERSION_V2: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02];

/// 8-byte V3 asymmetric X25519 + HKDF-SHA256 + AES-256-GCM ECIES envelope prefix for
/// cross-party shielded transfers (`[V3 (8B)][eph_pub (32B)][nonce (12B)][tag (16B)][ct]`).
pub const ENCRYPTION_VERSION_V3_ECIES: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03];

const ECIES_V3_HKDF_INFO: &[u8] = b"zk-wallet/v3/privacy-cash/ecies-note";

/// Encrypts a `ShieldedUtxo` into Privacy Cash's exact V2 wire format:
/// `[VERSION_V2 (8B)] || [IV (12B)] || [GCM Auth Tag (16B)] || [Ciphertext]`
/// over compact pipe-delimited plaintext `"{amount}|{blinding}|{index}|{mint_base58}"`.
pub fn encrypt_utxo_v2(
    keys: &PrivacyCashKeyBundle,
    utxo: &ShieldedUtxo,
) -> Result<Vec<u8>, RailError> {
    let plaintext = Zeroizing::new(format!(
        "{}|{}|{}|{}",
        utxo.amount,
        fr_to_decimal(&utxo.blinding),
        utxo.leaf_index,
        utxo.mint.to_base58()
    ));
    encrypt_raw_v2(keys.encryption_key_v2(), plaintext.as_bytes())
}

/// Encrypts raw bytes using Privacy Cash's exact V2 AES-256-GCM wire format.
pub fn encrypt_raw_v2(key_v2: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, RailError> {
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);

    let cipher = Aes256Gcm::new_from_slice(key_v2)
        .map_err(|e| RailError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut buf)
        .map_err(|e| RailError::Crypto(format!("AES-256-GCM encrypt failed: {e}")))?;

    let mut out = Vec::with_capacity(8 + 12 + 16 + buf.len());
    out.extend_from_slice(&ENCRYPTION_VERSION_V2);
    out.extend_from_slice(&iv);
    out.extend_from_slice(tag.as_slice());
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Encrypts a `ShieldedUtxo` asymmetrically to `recipient_viewing_x25519` using X25519 ECIES
/// + HKDF-SHA256 + AES-256-GCM (`ENCRYPTION_VERSION_V3_ECIES`).
///
/// Wire layout:
/// `[VERSION_V3 (8B)] || [ephemeral_x25519_pub (32B)] || [IV (12B)] || [GCM Auth Tag (16B)] || [Ciphertext]`
/// with AAD binding `VERSION_V3 || ephemeral_x25519_pub || recipient_viewing_x25519`.
pub fn encrypt_utxo_v3_asymmetric(
    recipient_viewing_x25519: &[u8; 32],
    utxo: &ShieldedUtxo,
) -> Result<Vec<u8>, RailError> {
    let plaintext = Zeroizing::new(format!(
        "{}|{}|{}|{}",
        utxo.amount,
        fr_to_decimal(&utxo.blinding),
        utxo.leaf_index,
        utxo.mint.to_base58()
    ));
    encrypt_raw_v3_asymmetric(recipient_viewing_x25519, plaintext.as_bytes())
}

/// Encrypts raw bytes asymmetrically to `recipient_viewing_x25519` using X25519 ECIES + AES-256-GCM.
pub fn encrypt_raw_v3_asymmetric(
    recipient_viewing_x25519: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, RailError> {
    if recipient_viewing_x25519.iter().all(|&b| b == 0) {
        return Err(RailError::Crypto(
            "recipient X25519 viewing pubkey must not be all-zero".to_string(),
        ));
    }

    let eph_secret = X25519EphemeralSecret::random_from_rng(OsRng);
    let eph_pub_bytes = X25519PublicKey::from(&eph_secret).to_bytes();
    let recipient_pub = X25519PublicKey::from(*recipient_viewing_x25519);
    let shared = eph_secret.diffie_hellman(&recipient_pub);
    if !shared.was_contributory() {
        return Err(RailError::Crypto(
            "non-contributory X25519 recipient viewing pubkey rejected".to_string(),
        ));
    }

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(&eph_pub_bytes);
    salt[32..].copy_from_slice(recipient_viewing_x25519);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let mut aead_key = Zeroizing::new([0u8; 32]);
    hk.expand(ECIES_V3_HKDF_INFO, &mut aead_key[..])
        .map_err(|e| RailError::Crypto(format!("HKDF-SHA256 expand failed: {e}")))?;

    let mut aad = [0u8; 72];
    aad[..8].copy_from_slice(&ENCRYPTION_VERSION_V3_ECIES);
    aad[8..40].copy_from_slice(&eph_pub_bytes);
    aad[40..72].copy_from_slice(recipient_viewing_x25519);

    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);

    let cipher = Aes256Gcm::new_from_slice(&aead_key[..])
        .map_err(|e| RailError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&iv), &aad, &mut buf)
        .map_err(|e| RailError::Crypto(format!("AES-256-GCM ECIES encrypt failed: {e}")))?;

    let mut out = Vec::with_capacity(8 + 32 + 12 + 16 + buf.len());
    out.extend_from_slice(&ENCRYPTION_VERSION_V3_ECIES);
    out.extend_from_slice(&eph_pub_bytes);
    out.extend_from_slice(&iv);
    out.extend_from_slice(tag.as_slice());
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Attempts to locally decrypt a public on-chain `encrypted_output` using `keys` (V3 ECIES, V2, or V1),
/// binds it to the verified sequential on-chain `actual_leaf_index`, and verifies its
/// recomputed Poseidon commitment matches `expected_commitment` byte-for-byte.
///
/// Returns `None` cleanly for outputs belonging to other users (or tampered/spoofed ciphertexts).
pub fn try_decrypt_owned_utxo(
    keys: &PrivacyCashKeyBundle,
    encrypted_output: &[u8],
    actual_leaf_index: u64,
    expected_commitment: &[u8; 32],
) -> Option<ShieldedUtxo> {
    let (version, plaintext) = decrypt_raw_auto(keys, encrypted_output).ok()?;
    let text = std::str::from_utf8(&plaintext).ok()?;
    let parts: Vec<&str> = text.split('|').collect();
    if parts.len() != 4 {
        return None;
    }

    let amount: u64 = parts[0].parse().ok()?;
    let blinding_big = BigUint::from_str_radix(parts[1], 10).ok()?;
    let blinding = Fr::from_be_bytes_mod_order(&blinding_big.to_bytes_be());
    let _embedded_index: u64 = parts[2].parse().ok()?;
    let mint = SolanaPubkey::from_base58(parts[3]).ok()?;

    let keypair = keys.utxo_keypair(version)?;
    let utxo = ShieldedUtxo {
        amount,
        blinding,
        pubkey: keypair.pubkey_fr(),
        // ALWAYS trust the verified on-chain sequential leaf index rather than the hint inside
        // the ciphertext (handles concurrent txs cleanly with ZERO `/utxos/indices` calls!).
        leaf_index: actual_leaf_index,
        mint,
        version,
    };

    // Cryptographic commitment binding: guarantees the decrypted fields actually correspond
    // to the exact commitment inserted at `actual_leaf_index` in the Merkle tree.
    let computed_comm = utxo.commitment_be().ok()?;
    if &computed_comm != expected_commitment {
        return None;
    }

    Some(utxo)
}

/// Decrypts a raw Privacy Cash V3 ECIES, V2 symmetric, or legacy V1 encrypted output buffer.
pub fn decrypt_raw_auto(
    keys: &PrivacyCashKeyBundle,
    encrypted: &[u8],
) -> Result<(UtxoKeyVersion, Zeroizing<Vec<u8>>), RailError> {
    if encrypted.len() >= 68 && encrypted[0..8] == ENCRYPTION_VERSION_V3_ECIES {
        let viewing_secret = keys.viewing_secret_x25519().ok_or_else(|| {
            RailError::Crypto(
                "V3 ECIES encrypted output encountered without X25519 viewing secret".to_string(),
            )
        })?;
        let viewing_pubkey = keys.viewing_pubkey_x25519().ok_or_else(|| {
            RailError::Crypto(
                "V3 ECIES encrypted output encountered without X25519 viewing pubkey".to_string(),
            )
        })?;
        let pt = decrypt_raw_v3_asymmetric(viewing_secret, &viewing_pubkey, encrypted)?;
        Ok((UtxoKeyVersion::V2, pt))
    } else if encrypted.len() >= 36 && encrypted[0..8] == ENCRYPTION_VERSION_V2 {
        let pt = decrypt_raw_v2(keys.encryption_key_v2(), encrypted)?;
        Ok((UtxoKeyVersion::V2, pt))
    } else if encrypted.len() >= 32 {
        let key_v1 = keys.encryption_key_v1().ok_or_else(|| {
            RailError::Crypto("V1 encrypted output encountered without V1 key".to_string())
        })?;
        let pt = decrypt_raw_v1(key_v1, encrypted)?;
        Ok((UtxoKeyVersion::V1, pt))
    } else {
        Err(RailError::Crypto("encrypted output too short".to_string()))
    }
}

fn decrypt_raw_v3_asymmetric(
    viewing_secret_x25519: &[u8; 32],
    viewing_pubkey_x25519: &[u8; 32],
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RailError> {
    if encrypted.len() < 68 || encrypted[0..8] != ENCRYPTION_VERSION_V3_ECIES {
        return Err(RailError::Crypto("invalid V3 ECIES envelope".to_string()));
    }
    let eph_pub_bytes: [u8; 32] = encrypted[8..40].try_into().expect("32B");
    let iv = &encrypted[40..52];
    let tag = &encrypted[52..68];
    let mut buf = Zeroizing::new(encrypted[68..].to_vec());

    let my_secret = X25519StaticSecret::from(*viewing_secret_x25519);
    let shared = my_secret.diffie_hellman(&X25519PublicKey::from(eph_pub_bytes));
    if !shared.was_contributory() {
        return Err(RailError::Crypto(
            "non-contributory X25519 ephemeral key in V3 envelope".to_string(),
        ));
    }

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(&eph_pub_bytes);
    salt[32..].copy_from_slice(viewing_pubkey_x25519);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let mut aead_key = Zeroizing::new([0u8; 32]);
    hk.expand(ECIES_V3_HKDF_INFO, &mut aead_key[..])
        .map_err(|e| RailError::Crypto(format!("HKDF-SHA256 expand failed: {e}")))?;

    let mut aad = [0u8; 72];
    aad[..8].copy_from_slice(&ENCRYPTION_VERSION_V3_ECIES);
    aad[8..40].copy_from_slice(&eph_pub_bytes);
    aad[40..72].copy_from_slice(viewing_pubkey_x25519);

    let cipher = Aes256Gcm::new_from_slice(&aead_key[..])
        .map_err(|e| RailError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(iv), &aad, &mut buf, Tag::from_slice(tag))
        .map_err(|_| RailError::Crypto("V3 ECIES AES-256-GCM authentication failed".to_string()))?;
    Ok(buf)
}

fn decrypt_raw_v2(key_v2: &[u8; 32], encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, RailError> {
    if encrypted.len() < 36 || encrypted[0..8] != ENCRYPTION_VERSION_V2 {
        return Err(RailError::Crypto("invalid V2 envelope".to_string()));
    }
    let iv = &encrypted[8..20];
    let tag = &encrypted[20..36];
    let mut buf = Zeroizing::new(encrypted[36..].to_vec());

    let cipher = Aes256Gcm::new_from_slice(key_v2)
        .map_err(|e| RailError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(iv), b"", &mut buf, Tag::from_slice(tag))
        .map_err(|_| RailError::Crypto("AES-256-GCM authentication failed".to_string()))?;
    Ok(buf)
}

/// Legacy V1 decryption (`encryption.ts:184-222`):
/// `[IV (16B)] || [HMAC-SHA256(key_v1[16..31], iv || ct)[0..16]] || [AES-128-CTR(key_v1[0..16], iv)]`.
fn decrypt_raw_v1(key_v1: &[u8; 31], encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, RailError> {
    if encrypted.len() < 32 {
        return Err(RailError::Crypto("V1 ciphertext too short".to_string()));
    }
    let iv = &encrypted[0..16];
    let auth_tag = &encrypted[16..32];
    let data = &encrypted[32..];

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key_v1[16..31])
        .map_err(|e| RailError::Crypto(format!("HMAC init failed: {e}")))?;
    mac.update(iv);
    mac.update(data);
    let computed = mac.finalize().into_bytes();

    // Constant-time 16-byte tag comparison.
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= auth_tag[i] ^ computed[i];
    }
    if diff != 0 {
        return Err(RailError::Crypto("V1 HMAC verification failed".to_string()));
    }

    let mut buf = Zeroizing::new(data.to_vec());
    let mut cipher = Aes128Ctr128Be::new(key_v1[0..16].into(), iv.into());
    cipher.apply_keystream(&mut buf);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::PRIVACY_CASH_SOL_MINT_STR;
    use zk_wallet_core::ShieldedVaultKeys;

    #[test]
    fn v2_encrypt_decrypt_roundtrip_and_tamper_rejection() {
        let mnemonic = ShieldedVaultKeys::generate_24_word_mnemonic().expect("mnemonic");
        let vault_keys = ShieldedVaultKeys::derive_from_mnemonic(&mnemonic).expect("keys");
        let pc_keys = PrivacyCashKeyBundle::derive_from_vault_keys(&vault_keys).expect("pc keys");

        let other_mnemonic = ShieldedVaultKeys::generate_24_word_mnemonic().expect("m2");
        let other_keys = PrivacyCashKeyBundle::derive_from_vault_keys(
            &ShieldedVaultKeys::derive_from_mnemonic(&other_mnemonic).expect("k2"),
        )
        .expect("pc2");

        let sol = SolanaPubkey::from_base58(PRIVACY_CASH_SOL_MINT_STR).expect("sol");
        let note = ShieldedUtxo::new_random_v2(
            5_000_000_000,
            pc_keys.utxo_keypair_v2().pubkey_fr(),
            123,
            sol,
        );
        let expected_comm = note.commitment_be().expect("comm");
        let enc = encrypt_utxo_v2(&pc_keys, &note).expect("encrypt");
        assert_eq!(&enc[0..8], &ENCRYPTION_VERSION_V2);

        // Owner decrypts cleanly and binds actual_leaf_index (even if concurrent tx shifted index!).
        let dec = try_decrypt_owned_utxo(&pc_keys, &enc, 125, &expected_comm).expect("decrypt");
        assert_eq!(dec.amount, 5_000_000_000);
        assert_eq!(dec.leaf_index, 125);
        assert_eq!(dec.commitment_be().expect("comm"), expected_comm);

        // Wrong owner returns None.
        assert!(try_decrypt_owned_utxo(&other_keys, &enc, 125, &expected_comm).is_none());

        // Mismatched on-chain commitment returns None (anti-spoofing).
        let mut wrong_comm = expected_comm;
        wrong_comm[0] ^= 0xFF;
        assert!(try_decrypt_owned_utxo(&pc_keys, &enc, 125, &wrong_comm).is_none());

        // Tampered ciphertext byte fails GCM auth.
        let mut tampered = enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(try_decrypt_owned_utxo(&pc_keys, &tampered, 125, &expected_comm).is_none());
    }

    #[test]
    fn v1_legacy_signature_decryption_compatibility() {
        let sig = [0x42u8; 64];
        let keys = PrivacyCashKeyBundle::derive_from_sdk_signature(&sig).expect("sdk keys");
        let key_v1 = keys.encryption_key_v1().expect("v1 key");

        // Encrypt using exact legacy V1 layout (IV || HMAC16 || AES-128-CTR).
        let sol = SolanaPubkey::from_base58(PRIVACY_CASH_SOL_MINT_STR).expect("sol");
        let note = ShieldedUtxo {
            amount: 1_000_000_000,
            blinding: Fr::from(99999u64),
            pubkey: keys
                .utxo_keypair(UtxoKeyVersion::V1)
                .expect("v1 kp")
                .pubkey_fr(),
            leaf_index: 7,
            mint: sol,
            version: UtxoKeyVersion::V1,
        };
        let comm = note.commitment_be().expect("comm");
        let pt = format!("1000000000|99999|7|{PRIVACY_CASH_SOL_MINT_STR}");
        let iv = [0x11u8; 16];
        let mut ct = pt.into_bytes();
        let mut cipher = Aes128Ctr128Be::new(key_v1[0..16].into(), (&iv).into());
        cipher.apply_keystream(&mut ct);

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&key_v1[16..31]).expect("hmac");
        mac.update(&iv);
        mac.update(&ct);
        let tag = &mac.finalize().into_bytes()[0..16];

        let mut envelope = Vec::new();
        envelope.extend_from_slice(&iv);
        envelope.extend_from_slice(tag);
        envelope.extend_from_slice(&ct);

        let dec = try_decrypt_owned_utxo(&keys, &envelope, 7, &comm).expect("v1 decrypt");
        assert_eq!(dec.version, UtxoKeyVersion::V1);
        assert_eq!(dec.amount, 1_000_000_000);
        assert_eq!(dec.commitment_be().expect("comm"), comm);
    }

    #[test]
    fn v3_asymmetric_ecies_recipient_decrypts_sender_and_third_party_cannot_and_tamper_fails() {
        let alice_keys = PrivacyCashKeyBundle::derive_from_vault_keys(
            &ShieldedVaultKeys::derive_from_mnemonic(
                &ShieldedVaultKeys::generate_24_word_mnemonic().expect("alice m"),
            )
            .expect("alice vk"),
        )
        .expect("alice pc");
        let bob_keys = PrivacyCashKeyBundle::derive_from_vault_keys(
            &ShieldedVaultKeys::derive_from_mnemonic(
                &ShieldedVaultKeys::generate_24_word_mnemonic().expect("bob m"),
            )
            .expect("bob vk"),
        )
        .expect("bob pc");
        let charlie_keys = PrivacyCashKeyBundle::derive_from_vault_keys(
            &ShieldedVaultKeys::derive_from_mnemonic(
                &ShieldedVaultKeys::generate_24_word_mnemonic().expect("charlie m"),
            )
            .expect("charlie vk"),
        )
        .expect("charlie pc");

        let bob_addr = bob_keys.shielded_recipient_address().expect("bob addr");
        let sol = SolanaPubkey::from_base58(PRIVACY_CASH_SOL_MINT_STR).expect("sol");
        let note = ShieldedUtxo::new_random_v2(
            2_500_000_000,
            bob_addr.utxo_pubkey_fr().expect("bob fr"),
            88,
            sol,
        );
        let expected_comm = note.commitment_be().expect("comm");

        // Alice encrypts output note asymmetrically to Bob's X25519 viewing pubkey.
        let ct = encrypt_utxo_v3_asymmetric(&bob_addr.viewing_pubkey_x25519, &note).expect("v3 enc");
        assert_eq!(&ct[0..8], &ENCRYPTION_VERSION_V3_ECIES);

        // Bob decrypts, binds actual_leaf_index, and verifies exact commitment ownership.
        let bob_dec = try_decrypt_owned_utxo(&bob_keys, &ct, 91, &expected_comm)
            .expect("Bob must decrypt V3 ECIES note");
        assert_eq!(bob_dec.amount, 2_500_000_000);
        assert_eq!(bob_dec.leaf_index, 91);
        assert_eq!(bob_dec.commitment_be().expect("comm"), expected_comm);
        assert!(bob_dec.nullifier_be(bob_keys.utxo_keypair_v2()).is_ok());

        // Sender (Alice) and 3rd party (Charlie) MUST NOT be able to decrypt Bob's V3 note.
        assert!(try_decrypt_owned_utxo(&alice_keys, &ct, 91, &expected_comm).is_none());
        assert!(try_decrypt_owned_utxo(&charlie_keys, &ct, 91, &expected_comm).is_none());

        // Flipping 1 bit in ephemeral key, tag, or ciphertext MUST fail authentication.
        for flip_pos in [8usize, 40, 52, ct.len() - 1] {
            let mut tampered = ct.clone();
            tampered[flip_pos] ^= 0x01;
            assert!(
                try_decrypt_owned_utxo(&bob_keys, &tampered, 91, &expected_comm).is_none(),
                "tampered byte at {flip_pos} must be rejected"
            );
        }

        // Commitment mismatch (e.g., encrypted to Bob's viewing key but owned by Alice's UTXO pubkey)
        // MUST be rejected so Bob never accepts an unspendable note!
        let unspendable_note =
            ShieldedUtxo::new_random_v2(2_500_000_000, alice_keys.utxo_keypair_v2().pubkey_fr(), 91, sol);
        let alice_comm = unspendable_note.commitment_be().expect("alice comm");
        let spoofed_ct =
            encrypt_utxo_v3_asymmetric(&bob_addr.viewing_pubkey_x25519, &unspendable_note)
                .expect("enc");
        assert!(try_decrypt_owned_utxo(&bob_keys, &spoofed_ct, 91, &alice_comm).is_none());

        // All-zero X25519 key is strictly rejected.
        assert!(encrypt_utxo_v3_asymmetric(&[0u8; 32], &note).is_err());
    }
}
