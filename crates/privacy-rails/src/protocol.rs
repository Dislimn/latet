//! Exact Privacy Cash Solana L1 protocol codec, PDA derivation, Anchor account/event/instruction
//! serializers & parsers, `ext_data_hash`, `check_public_amount`, and Circom witness JSON builder.
//!
//! Verified line-for-line against:
//! - `Privacy-Cash/privacy-cash/anchor/programs/zkcash/src/lib.rs`
//! - `Privacy-Cash/privacy-cash/anchor/programs/zkcash/src/utils.rs`
//! - `Privacy-Cash/privacy-cash/anchor/programs/zkcash/tests/unit/groth16_test.rs`
//! - `Privacy-Cash/privacy-cash-sdk/src/utils/{constants.ts, encryption.ts, utils.ts}`

use crate::assets::{
    mint_address_to_circuit_decimal, COMPUTE_BUDGET_PROGRAM_ID_STR, PRIVACY_CASH_SOL_MINT_STR,
    SPL_ASSOCIATED_TOKEN_PROGRAM_ID_STR, SPL_TOKEN_PROGRAM_ID_STR, SYSTEM_PROGRAM_ID_STR,
};
use crate::merkle::{be_bytes_to_decimal, fr_to_be_bytes, fr_to_decimal, LocalMerkleProof};
use crate::utxo::{PrivacyCashUtxoKeypair, ShieldedUtxo};
use crate::{RailError, PRIVACY_CASH_MERKLE_HEIGHT};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use zk_prover_client::Groth16ProofBundle;
use zk_wallet_core::SolanaPubkey;

/// Anchor `global:transact` instruction discriminator (`constants.ts:12`).
pub const TRANSACT_IX_DISCRIMINATOR: [u8; 8] = [217, 149, 130, 143, 221, 52, 252, 119];

/// Anchor `global:transact_spl` instruction discriminator (`constants.ts:14`).
pub const TRANSACT_SPL_IX_DISCRIMINATOR: [u8; 8] = [154, 66, 244, 204, 78, 225, 163, 151];

/// Anchor `global:initialize` instruction discriminator (`initialize_devnet.ts:35`).
pub const INITIALIZE_IX_DISCRIMINATOR: [u8; 8] = [175, 175, 109, 31, 13, 152, 155, 237];

/// Default Privacy Cash hosted fee recipient (`constants.ts:8`).
pub const PRIVACY_CASH_HOSTED_FEE_RECIPIENT: &str =
    "97rSMQUukMDjA7PYErccyx7ZxbHvSDaeXp2ig5BwSrTf";

/// Computes Anchor's 8-byte event discriminator `SHA-256("event:<Name>")[0..8]`.
pub fn anchor_event_discriminator(event_name: &str) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(b"event:");
    h.update(event_name.as_bytes());
    let digest = h.finalize();
    digest[0..8].try_into().expect("8B")
}

/// Computes Anchor's 8-byte account discriminator `SHA-256("account:<Name>")[0..8]`.
pub fn anchor_account_discriminator(account_name: &str) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(b"account:");
    h.update(account_name.as_bytes());
    let digest = h.finalize();
    digest[0..8].try_into().expect("8B")
}

/// Exact Solana `Pubkey::find_program_address(seeds, program_id)` using Ed25519 off-curve check.
pub fn find_program_address(
    seeds: &[&[u8]],
    program_id: &SolanaPubkey,
) -> Result<(SolanaPubkey, u8), RailError> {
    for bump in (0u8..=255u8).rev() {
        let mut h = Sha256::new();
        for seed in seeds {
            h.update(seed);
        }
        h.update([bump]);
        h.update(program_id.to_bytes());
        h.update(b"ProgramDerivedAddress");
        let hash: [u8; 32] = h.finalize().into();
        // A valid Solana PDA MUST NOT lie on the Ed25519 curve.
        if CompressedEdwardsY(hash).decompress().is_none() {
            return Ok((SolanaPubkey::new(hash), bump));
        }
    }
    Err(RailError::Protocol(
        "failed to find off-curve Solana PDA bump".to_string(),
    ))
}

/// Derives Privacy Cash's SOL MerkleTreeAccount PDA (`seeds = [b"merkle_tree"]`).
pub fn derive_sol_tree_pda(program_id: &SolanaPubkey) -> Result<(SolanaPubkey, u8), RailError> {
    find_program_address(&[b"merkle_tree"], program_id)
}

/// Derives Privacy Cash's SPL MerkleTreeAccount PDA (`seeds = [b"merkle_tree", mint]`).
pub fn derive_spl_tree_pda(
    program_id: &SolanaPubkey,
    mint: &SolanaPubkey,
) -> Result<(SolanaPubkey, u8), RailError> {
    let mint_bytes = mint.to_bytes();
    find_program_address(&[b"merkle_tree", &mint_bytes], program_id)
}

/// Derives Privacy Cash's SOL vault `TreeTokenAccount` PDA (`seeds = [b"tree_token"]`).
pub fn derive_tree_token_pda(program_id: &SolanaPubkey) -> Result<(SolanaPubkey, u8), RailError> {
    find_program_address(&[b"tree_token"], program_id)
}

/// Derives Privacy Cash's `GlobalConfig` PDA (`seeds = [b"global_config"]`).
pub fn derive_global_config_pda(
    program_id: &SolanaPubkey,
) -> Result<(SolanaPubkey, u8), RailError> {
    find_program_address(&[b"global_config"], program_id)
}

/// All 4 Nullifier PDAs required by `Transact` and `TransactSpl` (`lib.rs:604-636`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NullifierPdaSet {
    pub nullifier0: SolanaPubkey,
    pub nullifier1: SolanaPubkey,
    /// Cross-check PDA: `[b"nullifier0", input_nullifiers[1]]`
    pub nullifier2_crosscheck: SolanaPubkey,
    /// Cross-check PDA: `[b"nullifier1", input_nullifiers[0]]`
    pub nullifier3_crosscheck: SolanaPubkey,
}

/// Derives all 4 Nullifier PDAs (`nullifier0`, `nullifier1`, cross-check `nullifier2` & `nullifier3`).
pub fn derive_nullifier_pdas(
    program_id: &SolanaPubkey,
    nullifier0_be: &[u8; 32],
    nullifier1_be: &[u8; 32],
) -> Result<NullifierPdaSet, RailError> {
    let (nullifier0, _) = find_program_address(&[b"nullifier0", nullifier0_be], program_id)?;
    let (nullifier1, _) = find_program_address(&[b"nullifier1", nullifier1_be], program_id)?;
    let (nullifier2_crosscheck, _) =
        find_program_address(&[b"nullifier0", nullifier1_be], program_id)?;
    let (nullifier3_crosscheck, _) =
        find_program_address(&[b"nullifier1", nullifier0_be], program_id)?;
    Ok(NullifierPdaSet {
        nullifier0,
        nullifier1,
        nullifier2_crosscheck,
        nullifier3_crosscheck,
    })
}

/// Derives a standard SPL Associated Token Account address (`[owner, TOKEN_PROGRAM_ID, mint]`).
pub fn derive_associated_token_address(
    owner: &SolanaPubkey,
    mint: &SolanaPubkey,
) -> Result<SolanaPubkey, RailError> {
    let token_prog = SolanaPubkey::from_base58(SPL_TOKEN_PROGRAM_ID_STR)
        .expect("static SPL Token Program ID");
    let ata_prog = SolanaPubkey::from_base58(SPL_ASSOCIATED_TOKEN_PROGRAM_ID_STR)
        .expect("static SPL ATA Program ID");
    let owner_bytes = owner.to_bytes();
    let token_bytes = token_prog.to_bytes();
    let mint_bytes = mint.to_bytes();
    let (ata, _) = find_program_address(&[&owner_bytes, &token_bytes, &mint_bytes], &ata_prog)?;
    Ok(ata)
}

/// Deserialized on-chain `MerkleTreeAccount` (`lib.rs:898-912`, 4,136 bytes total).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTreeAccountState {
    pub authority: SolanaPubkey,
    pub next_index: u64,
    pub subtrees: [[u8; 32]; PRIVACY_CASH_MERKLE_HEIGHT as usize],
    pub root: [u8; 32],
    pub root_history: Vec<[u8; 32]>,
    pub root_index: u64,
    pub max_deposit_amount: u64,
    pub height: u8,
    pub root_history_size: u8,
    pub bump: u8,
}

impl MerkleTreeAccountState {
    pub const EXPECTED_ACCOUNT_BYTES: usize = 4_136;

    pub fn from_account_data(data: &[u8]) -> Result<Self, RailError> {
        if data.len() < Self::EXPECTED_ACCOUNT_BYTES {
            return Err(RailError::Protocol(format!(
                "MerkleTreeAccount too short: expected >= {}, got {}",
                Self::EXPECTED_ACCOUNT_BYTES,
                data.len()
            )));
        }
        let expected_disc = anchor_account_discriminator("MerkleTreeAccount");
        if data[0..8] != expected_disc {
            return Err(RailError::Protocol(
                "MerkleTreeAccount Anchor discriminator mismatch".to_string(),
            ));
        }

        let authority = SolanaPubkey::new(data[8..40].try_into().expect("32B"));
        let next_index = u64::from_le_bytes(data[40..48].try_into().expect("8B"));
        let mut subtrees = [[0u8; 32]; PRIVACY_CASH_MERKLE_HEIGHT as usize];
        for (i, slot) in subtrees.iter_mut().enumerate() {
            let start = 48 + i * 32;
            slot.copy_from_slice(&data[start..start + 32]);
        }
        let root: [u8; 32] = data[880..912].try_into().expect("32B");
        let mut root_history = Vec::with_capacity(100);
        for i in 0..100 {
            let start = 912 + i * 32;
            root_history.push(data[start..start + 32].try_into().expect("32B"));
        }
        let root_index = u64::from_le_bytes(data[4112..4120].try_into().expect("8B"));
        let max_deposit_amount = u64::from_le_bytes(data[4120..4128].try_into().expect("8B"));
        let height = data[4128];
        let root_history_size = data[4129];
        let bump = data[4130];

        Ok(Self {
            authority,
            next_index,
            subtrees,
            root,
            root_history,
            root_index,
            max_deposit_amount,
            height,
            root_history_size,
            bump,
        })
    }
}

/// Deserialized on-chain `GlobalConfig` (`lib.rs:882-889`, 47 bytes total).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalConfigState {
    pub authority: SolanaPubkey,
    pub deposit_fee_rate: u16,
    pub withdrawal_fee_rate: u16,
    pub fee_error_margin: u16,
    pub bump: u8,
}

impl GlobalConfigState {
    pub const EXPECTED_ACCOUNT_BYTES: usize = 47;

    pub fn from_account_data(data: &[u8]) -> Result<Self, RailError> {
        if data.len() < Self::EXPECTED_ACCOUNT_BYTES {
            return Err(RailError::Protocol(format!(
                "GlobalConfig too short: expected >= {}, got {}",
                Self::EXPECTED_ACCOUNT_BYTES,
                data.len()
            )));
        }
        let expected_disc = anchor_account_discriminator("GlobalConfig");
        if data[0..8] != expected_disc {
            return Err(RailError::Protocol(
                "GlobalConfig Anchor discriminator mismatch".to_string(),
            ));
        }

        Ok(Self {
            authority: SolanaPubkey::new(data[8..40].try_into().expect("32B")),
            deposit_fee_rate: u16::from_le_bytes(data[40..42].try_into().expect("2B")),
            withdrawal_fee_rate: u16::from_le_bytes(data[42..44].try_into().expect("2B")),
            fee_error_margin: u16::from_le_bytes(data[44..46].try_into().expect("2B")),
            bump: data[46],
        })
    }
}

/// Exact Borsh struct hashed by `zkcash::utils::calculate_complete_ext_data_hash` (`utils.rs:285-311`).
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct CompleteExtData {
    pub recipient: [u8; 32],
    pub ext_amount: i64,
    pub encrypted_output1: Vec<u8>,
    pub encrypted_output2: Vec<u8>,
    pub fee: u64,
    pub fee_recipient: [u8; 32],
    pub mint_address: [u8; 32],
}

/// Result of `calculate_complete_ext_data_hash`:
/// - `sha256_raw`: raw 32-byte SHA-256 of Borsh-serialized `CompleteExtData`
/// - `circuit_fr`: `Fr::from_le_bytes_mod_order(&sha256_raw)` (exact `lib.rs:240` LE reduction!)
/// - `proof_be_bytes`: 32-byte BIG-ENDIAN encoding matching `Proof.ext_data_hash`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtDataHashResult {
    pub sha256_raw: [u8; 32],
    pub circuit_fr: Fr,
    pub proof_be_bytes: [u8; 32],
}

/// Computes Privacy Cash's exact `ext_data_hash` matching `utils.rs:276-311` and `lib.rs:240`.
pub fn calculate_complete_ext_data_hash(
    recipient: &SolanaPubkey,
    ext_amount: i64,
    encrypted_output1: &[u8],
    encrypted_output2: &[u8],
    fee: u64,
    fee_recipient: &SolanaPubkey,
    mint_address: &SolanaPubkey,
) -> Result<ExtDataHashResult, RailError> {
    let payload = CompleteExtData {
        recipient: recipient.to_bytes(),
        ext_amount,
        encrypted_output1: encrypted_output1.to_vec(),
        encrypted_output2: encrypted_output2.to_vec(),
        fee,
        fee_recipient: fee_recipient.to_bytes(),
        mint_address: mint_address.to_bytes(),
    };
    let serialized = borsh::to_vec(&payload)
        .map_err(|e| RailError::Protocol(format!("CompleteExtData borsh serialize: {e}")))?;
    let sha256_raw: [u8; 32] = Sha256::digest(&serialized).into();
    // Critical verified endianness (`lib.rs:240`, `groth16_test.rs:282-283`):
    // SHA-256 digest is reduced into BN254 Fr in LITTLE-ENDIAN, then emitted as BIG-ENDIAN in Proof.
    let circuit_fr = Fr::from_le_bytes_mod_order(&sha256_raw);
    let proof_be_bytes = fr_to_be_bytes(&circuit_fr);
    Ok(ExtDataHashResult {
        sha256_raw,
        circuit_fr,
        proof_be_bytes,
    })
}

/// Computes the expected circuit `publicAmount` BN254 `Fr` element matching
/// `zkcash::utils::check_public_amount` (`utils.rs:92-128`).
///
/// Strictly rejects `ext_amount == i64::MIN` AND `ext_amount >= 0 && ext_amount <= fee`
/// (which includes `ext_amount == 0` for all `fee >= 0`!).
pub fn compute_public_amount_fr(ext_amount: i64, fee: u64) -> Result<Fr, RailError> {
    if ext_amount == i64::MIN {
        return Err(RailError::Protocol(
            "ext_amount cannot be i64::MIN".to_string(),
        ));
    }
    let fee_fr = Fr::from(fee);
    if ext_amount >= 0 {
        let ext_fr = Fr::from(ext_amount as u64);
        // Exact on-chain check (`utils.rs:111`): rejects ext_amount == 0 and ext_amount <= fee!
        if ext_fr <= fee_fr {
            return Err(RailError::Protocol(format!(
                "Privacy Cash on-chain check_public_amount rejects ext_amount={ext_amount} <= fee={fee}"
            )));
        }
        Ok(ext_fr - fee_fr)
    } else {
        let abs = ext_amount
            .checked_neg()
            .ok_or_else(|| RailError::Protocol("ext_amount negation overflow".to_string()))?
            as u64;
        let ext_fr = Fr::from(abs);
        Ok(-(ext_fr + fee_fr))
    }
}

/// Exact mirror of on-chain `zkcash::utils::check_public_amount` (`utils.rs:92-128`).
pub fn check_public_amount(ext_amount: i64, fee: u64, public_amount_be: &[u8; 32]) -> bool {
    match compute_public_amount_fr(ext_amount, fee) {
        Ok(expected) => expected == Fr::from_be_bytes_mod_order(public_amount_be),
        Err(_) => false,
    }
}

/// On-chain `Proof` struct layout (`lib.rs:541-551`).
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct OnChainProof {
    pub proof_a: [u8; 64],
    pub proof_b: [u8; 128],
    pub proof_c: [u8; 64],
    pub root: [u8; 32],
    pub public_amount: [u8; 32],
    pub ext_data_hash: [u8; 32],
    pub input_nullifiers: [[u8; 32]; 2],
    pub output_commitments: [[u8; 32]; 2],
}

impl OnChainProof {
    pub fn from_prover_bundle(bundle: &Groth16ProofBundle) -> Result<Self, RailError> {
        if bundle.proof_a.len() != 64
            || bundle.proof_b.len() != 128
            || bundle.proof_c.len() != 64
            || bundle.public_inputs.len() != 7
        {
            return Err(RailError::Protocol(
                "Groth16ProofBundle dimensions do not match Privacy Cash Proof".to_string(),
            ));
        }
        Ok(Self {
            proof_a: bundle.proof_a.as_slice().try_into().expect("64B"),
            proof_b: bundle.proof_b.as_slice().try_into().expect("128B"),
            proof_c: bundle.proof_c.as_slice().try_into().expect("64B"),
            root: bundle.public_inputs[0],
            public_amount: bundle.public_inputs[1],
            ext_data_hash: bundle.public_inputs[2],
            input_nullifiers: [bundle.public_inputs[3], bundle.public_inputs[4]],
            output_commitments: [bundle.public_inputs[5], bundle.public_inputs[6]],
        })
    }

    pub fn to_prover_bundle(&self) -> Groth16ProofBundle {
        Groth16ProofBundle {
            proof_a: self.proof_a.to_vec(),
            proof_b: self.proof_b.to_vec(),
            proof_c: self.proof_c.to_vec(),
            public_inputs: vec![
                self.root,
                self.public_amount,
                self.ext_data_hash,
                self.input_nullifiers[0],
                self.input_nullifiers[1],
                self.output_commitments[0],
                self.output_commitments[1],
            ],
        }
    }
}

/// On-chain `ExtDataMinified` (`lib.rs:562-566`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ExtDataMinified {
    pub ext_amount: i64,
    pub fee: u64,
}

/// Serializes Privacy Cash's exact Anchor instruction data for `transact` or `transact_spl`
/// (`encryption.ts:429-464`, `lib.rs:215, 373`).
pub fn serialize_transact_ix_data(
    proof: &OnChainProof,
    ext_data_minified: ExtDataMinified,
    encrypted_output1: &[u8],
    encrypted_output2: &[u8],
    is_spl: bool,
) -> Result<Vec<u8>, RailError> {
    let disc = if is_spl {
        TRANSACT_SPL_IX_DISCRIMINATOR
    } else {
        TRANSACT_IX_DISCRIMINATOR
    };
    let mut out = Vec::with_capacity(8 + 480 + 16 + 8 + encrypted_output1.len() + encrypted_output2.len());
    out.extend_from_slice(&disc);
    BorshSerialize::serialize(proof, &mut out)
        .map_err(|e| RailError::Protocol(format!("serialize proof: {e}")))?;
    BorshSerialize::serialize(&ext_data_minified, &mut out)
        .map_err(|e| RailError::Protocol(format!("serialize ext_data_minified: {e}")))?;
    let enc1_vec = encrypted_output1.to_vec();
    let enc2_vec = encrypted_output2.to_vec();
    BorshSerialize::serialize(&enc1_vec, &mut out)
        .map_err(|e| RailError::Protocol(format!("serialize enc1: {e}")))?;
    BorshSerialize::serialize(&enc2_vec, &mut out)
        .map_err(|e| RailError::Protocol(format!("serialize enc2: {e}")))?;
    Ok(out)
}

/// Parsed fields from a public on-chain `transact` or `transact_spl` instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTransactIx {
    pub is_spl: bool,
    pub proof: OnChainProof,
    pub ext_data: ExtDataMinified,
    pub encrypted_output1: Vec<u8>,
    pub encrypted_output2: Vec<u8>,
}

/// Parses a public on-chain `transact` or `transact_spl` instruction data buffer,
/// enabling 100% local spent-nullifier extraction without any per-user RPC account lookups.
pub fn parse_transact_ix_data(data: &[u8]) -> Result<Option<ParsedTransactIx>, RailError> {
    if data.len() < 8 {
        return Ok(None);
    }
    let disc: [u8; 8] = data[0..8].try_into().expect("8B");
    let is_spl = if disc == TRANSACT_IX_DISCRIMINATOR {
        false
    } else if disc == TRANSACT_SPL_IX_DISCRIMINATOR {
        true
    } else {
        return Ok(None);
    };

    let mut slice = &data[8..];
    let proof = <OnChainProof as BorshDeserialize>::deserialize(&mut slice)
        .map_err(|e| RailError::Protocol(format!("deserialize Proof: {e}")))?;
    let ext_data = <ExtDataMinified as BorshDeserialize>::deserialize(&mut slice)
        .map_err(|e| RailError::Protocol(format!("deserialize ExtDataMinified: {e}")))?;
    let encrypted_output1 = <Vec<u8> as BorshDeserialize>::deserialize(&mut slice)
        .map_err(|e| RailError::Protocol(format!("deserialize encrypted_output1: {e}")))?;
    let encrypted_output2 = <Vec<u8> as BorshDeserialize>::deserialize(&mut slice)
        .map_err(|e| RailError::Protocol(format!("deserialize encrypted_output2: {e}")))?;

    Ok(Some(ParsedTransactIx {
        is_spl,
        proof,
        ext_data,
        encrypted_output1,
        encrypted_output2,
    }))
}

/// Parsed Anchor `CommitmentData` or `SplCommitmentData` event emitted in `Program data:` logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedCommitmentEvent {
    pub index: u64,
    /// `None` for SOL (`CommitmentData`), `Some(mint)` for SPL (`SplCommitmentData`).
    pub mint_address: Option<SolanaPubkey>,
    pub commitment: [u8; 32],
    pub encrypted_output: Vec<u8>,
}

#[derive(BorshDeserialize)]
struct RawSolCommitmentEvent {
    index: u64,
    commitment: [u8; 32],
    encrypted_output: Vec<u8>,
}

#[derive(BorshDeserialize)]
struct RawSplCommitmentEvent {
    index: u64,
    mint_address: [u8; 32],
    commitment: [u8; 32],
    encrypted_output: Vec<u8>,
}

/// Extracts all Anchor `CommitmentData` and `SplCommitmentData` events from a confirmed
/// Solana transaction's `meta.logMessages`.
pub fn parse_commitment_events_from_logs(
    log_messages: &[String],
) -> Result<Vec<EmittedCommitmentEvent>, RailError> {
    let sol_disc = anchor_event_discriminator("CommitmentData");
    let spl_disc = anchor_event_discriminator("SplCommitmentData");
    let mut events = Vec::new();

    for line in log_messages {
        let Some(b64) = line.strip_prefix("Program data: ") else {
            continue;
        };
        let Ok(raw) = BASE64.decode(b64.trim()) else {
            continue;
        };
        if raw.len() < 8 {
            continue;
        }
        let disc: [u8; 8] = raw[0..8].try_into().expect("8B");
        if disc == sol_disc {
            let mut slice = &raw[8..];
            if let Ok(ev) = RawSolCommitmentEvent::deserialize(&mut slice) {
                events.push(EmittedCommitmentEvent {
                    index: ev.index,
                    mint_address: None,
                    commitment: ev.commitment,
                    encrypted_output: ev.encrypted_output,
                });
            }
        } else if disc == spl_disc {
            let mut slice = &raw[8..];
            if let Ok(ev) = RawSplCommitmentEvent::deserialize(&mut slice) {
                events.push(EmittedCommitmentEvent {
                    index: ev.index,
                    mint_address: Some(SolanaPubkey::new(ev.mint_address)),
                    commitment: ev.commitment,
                    encrypted_output: ev.encrypted_output,
                });
            }
        }
    }

    Ok(events)
}

/// Builds the exact JSON witness input map consumed by Privacy Cash's `transaction2.wasm`
/// (`circuits/transaction.circom:22-44`), wrapped in `Zeroizing<Vec<u8>>`.
#[allow(clippy::too_many_arguments)]
pub fn build_transact_witness_json(
    root: &[u8; 32],
    ext_amount: i64,
    fee: u64,
    ext_data_hash_fr: Fr,
    mint: &SolanaPubkey,
    inputs: [&ShieldedUtxo; 2],
    input_keypairs: [&PrivacyCashUtxoKeypair; 2],
    input_merkle_proofs: [&LocalMerkleProof; 2],
    outputs: [&ShieldedUtxo; 2],
) -> Result<Zeroizing<Vec<u8>>, RailError> {
    let public_amount_fr = compute_public_amount_fr(ext_amount, fee)?;
    let nullifier0 = inputs[0].nullifier_decimal(input_keypairs[0])?;
    let nullifier1 = inputs[1].nullifier_decimal(input_keypairs[1])?;
    let out_comm0 = outputs[0].commitment_decimal()?;
    let out_comm1 = outputs[1].commitment_decimal()?;

    let witness_obj = serde_json::json!({
        "root": be_bytes_to_decimal(root),
        "publicAmount": fr_to_decimal(&public_amount_fr),
        "extDataHash": fr_to_decimal(&ext_data_hash_fr),
        "mintAddress": mint_address_to_circuit_decimal(mint),
        "inputNullifier": [nullifier0, nullifier1],
        "inAmount": [inputs[0].amount.to_string(), inputs[1].amount.to_string()],
        "inPrivateKey": [input_keypairs[0].privkey_decimal(), input_keypairs[1].privkey_decimal()],
        "inBlinding": [fr_to_decimal(&inputs[0].blinding), fr_to_decimal(&inputs[1].blinding)],
        "inPathIndices": [
            if inputs[0].amount > 0 { inputs[0].leaf_index.to_string() } else { "0".to_string() },
            if inputs[1].amount > 0 { inputs[1].leaf_index.to_string() } else { "0".to_string() },
        ],
        "inPathElements": [
            input_merkle_proofs[0].path_elements_decimal(),
            input_merkle_proofs[1].path_elements_decimal(),
        ],
        "outputCommitment": [out_comm0, out_comm1],
        "outAmount": [outputs[0].amount.to_string(), outputs[1].amount.to_string()],
        "outPubkey": [fr_to_decimal(&outputs[0].pubkey), fr_to_decimal(&outputs[1].pubkey)],
        "outBlinding": [fr_to_decimal(&outputs[0].blinding), fr_to_decimal(&outputs[1].blinding)],
    });

    let bytes = serde_json::to_vec(&witness_obj)
        .map_err(|e| RailError::Protocol(format!("serialize witness JSON: {e}")))?;
    Ok(Zeroizing::new(bytes))
}

/// Account metadata entry for a Solana instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolanaAccountMeta {
    pub pubkey: SolanaPubkey,
    pub is_signer: bool,
    pub is_writable: bool,
}

/// Complete Solana instruction ready for transaction compilation or trace inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolanaInstruction {
    pub program_id: SolanaPubkey,
    pub accounts: Vec<SolanaAccountMeta>,
    pub data: Vec<u8>,
}

/// Builds the exact 11-account `Transact` instruction for native SOL (`lib.rs:590-664`).
#[allow(clippy::too_many_arguments)]
pub fn build_sol_transact_instruction(
    program_id: &SolanaPubkey,
    proof: &OnChainProof,
    ext_data_minified: ExtDataMinified,
    encrypted_output1: &[u8],
    encrypted_output2: &[u8],
    recipient: &SolanaPubkey,
    fee_recipient: &SolanaPubkey,
    signer: &SolanaPubkey,
) -> Result<SolanaInstruction, RailError> {
    let (tree_account, _) = derive_sol_tree_pda(program_id)?;
    let (tree_token_account, _) = derive_tree_token_pda(program_id)?;
    let (global_config, _) = derive_global_config_pda(program_id)?;
    let nfs = derive_nullifier_pdas(
        program_id,
        &proof.input_nullifiers[0],
        &proof.input_nullifiers[1],
    )?;
    let system_program =
        SolanaPubkey::from_base58(SYSTEM_PROGRAM_ID_STR).expect("static system program");
    let data = serialize_transact_ix_data(
        proof,
        ext_data_minified,
        encrypted_output1,
        encrypted_output2,
        false,
    )?;

    Ok(SolanaInstruction {
        program_id: *program_id,
        accounts: vec![
            SolanaAccountMeta { pubkey: tree_account, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: nfs.nullifier0, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: nfs.nullifier1, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: nfs.nullifier2_crosscheck, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: nfs.nullifier3_crosscheck, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: tree_token_account, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: global_config, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: *recipient, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: *fee_recipient, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: *signer, is_signer: true, is_writable: true },
            SolanaAccountMeta { pubkey: system_program, is_signer: false, is_writable: false },
        ],
        data,
    })
}

/// Builds the exact 16-account `TransactSpl` instruction for SPL tokens (`lib.rs:666-767`).
#[allow(clippy::too_many_arguments)]
pub fn build_spl_transact_instruction(
    program_id: &SolanaPubkey,
    mint: &SolanaPubkey,
    proof: &OnChainProof,
    ext_data_minified: ExtDataMinified,
    encrypted_output1: &[u8],
    encrypted_output2: &[u8],
    signer: &SolanaPubkey,
    signer_token_account: &SolanaPubkey,
    recipient: &SolanaPubkey,
    recipient_token_account: &SolanaPubkey,
    fee_recipient_ata: &SolanaPubkey,
) -> Result<SolanaInstruction, RailError> {
    let (tree_account, _) = derive_spl_tree_pda(program_id, mint)?;
    let (global_config, _) = derive_global_config_pda(program_id)?;
    let tree_ata = derive_associated_token_address(&global_config, mint)?;
    let nfs = derive_nullifier_pdas(
        program_id,
        &proof.input_nullifiers[0],
        &proof.input_nullifiers[1],
    )?;
    let token_program =
        SolanaPubkey::from_base58(SPL_TOKEN_PROGRAM_ID_STR).expect("static token program");
    let ata_program =
        SolanaPubkey::from_base58(SPL_ASSOCIATED_TOKEN_PROGRAM_ID_STR).expect("static ata program");
    let system_program =
        SolanaPubkey::from_base58(SYSTEM_PROGRAM_ID_STR).expect("static system program");
    let data = serialize_transact_ix_data(
        proof,
        ext_data_minified,
        encrypted_output1,
        encrypted_output2,
        true,
    )?;

    Ok(SolanaInstruction {
        program_id: *program_id,
        accounts: vec![
            SolanaAccountMeta { pubkey: tree_account, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: nfs.nullifier0, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: nfs.nullifier1, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: nfs.nullifier2_crosscheck, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: nfs.nullifier3_crosscheck, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: global_config, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: *signer, is_signer: true, is_writable: true },
            SolanaAccountMeta { pubkey: *mint, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: *signer_token_account, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: *recipient, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: *recipient_token_account, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: tree_ata, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: *fee_recipient_ata, is_signer: false, is_writable: true },
            SolanaAccountMeta { pubkey: token_program, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: ata_program, is_signer: false, is_writable: false },
            SolanaAccountMeta { pubkey: system_program, is_signer: false, is_writable: false },
        ],
        data,
    })
}

/// Builds a `ComputeBudget::SetComputeUnitLimit` instruction (`units = 400_000` default for Groth16).
pub fn build_compute_unit_limit_ix(units: u32) -> SolanaInstruction {
    let mut data = Vec::with_capacity(5);
    data.push(2u8); // SetComputeUnitLimit discriminant
    data.extend_from_slice(&units.to_le_bytes());
    SolanaInstruction {
        program_id: SolanaPubkey::from_base58(COMPUTE_BUDGET_PROGRAM_ID_STR)
            .expect("compute budget id"),
        accounts: Vec::new(),
        data,
    }
}

/// Builds a `ComputeBudget::SetComputeUnitPrice` instruction (`[3u8, micro_lamports u64 LE]`).
pub fn build_compute_unit_price_ix(micro_lamports: u64) -> SolanaInstruction {
    let mut data = Vec::with_capacity(9);
    data.push(3u8); // SetComputeUnitPrice discriminant
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    SolanaInstruction {
        program_id: SolanaPubkey::from_base58(COMPUTE_BUDGET_PROGRAM_ID_STR)
            .expect("compute budget id"),
        accounts: Vec::new(),
        data,
    }
}

/// Solana's hard wire-packet MTU for Legacy and Versioned v0 transactions (`PACKET_DATA_SIZE`).
pub const MAX_LEGACY_OR_V0_TX_BYTES: usize = 1_232;

/// Solana SIMD-0296 / SIMD-0385 maximum Transaction v1 wire size (`0385-transaction-v1.md:205`).
pub const MAX_V1_TX_BYTES: usize = 4_096;

/// Solana Versioned Message v0 prefix byte (`0x80 | 0`).
pub const V0_MESSAGE_VERSION_PREFIX: u8 = 0x80;

/// Solana SIMD-0385 Transaction v1 leading version byte (`129 = 0x81`, `0385-transaction-v1.md:76`).
pub const SIMD0385_TX_V1_VERSION_BYTE: u8 = 0x81;

/// Fixed bincode metadata header size of a Solana Address Lookup Table account (`state.rs`).
pub const LOOKUP_TABLE_META_SIZE: usize = 56;

/// Maximum addresses stored in a single Solana Address Lookup Table (`u8` index space).
pub const LOOKUP_TABLE_MAX_ADDRESSES: usize = 256;

/// Deserialized on-chain Solana Address Lookup Table (`AddressLookupTab1e1111111111111111111111111`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressLookupTableAccount {
    pub key: SolanaPubkey,
    pub deactivation_slot: u64,
    pub last_extended_slot: u64,
    pub last_extended_slot_start_index: u8,
    pub authority: Option<SolanaPubkey>,
    pub addresses: Vec<SolanaPubkey>,
}

impl AddressLookupTableAccount {
    /// Deserializes an on-chain Solana ALT account (`56B LookupTableMeta + N * 32B pubkeys`).
    pub fn from_account_data(key: SolanaPubkey, data: &[u8]) -> Result<Self, RailError> {
        if data.len() < LOOKUP_TABLE_META_SIZE {
            return Err(RailError::Protocol(format!(
                "ALT account {} too short: {} < {}",
                key,
                data.len(),
                LOOKUP_TABLE_META_SIZE
            )));
        }
        let state_tag = u32::from_le_bytes(data[0..4].try_into().expect("4B"));
        if state_tag != 1 {
            return Err(RailError::Protocol(format!(
                "ALT account {} is not initialized LookupTable state (tag={state_tag})",
                key
            )));
        }
        let deactivation_slot = u64::from_le_bytes(data[4..12].try_into().expect("8B"));
        let last_extended_slot = u64::from_le_bytes(data[12..20].try_into().expect("8B"));
        let last_extended_slot_start_index = data[20];
        let authority = match data[21] {
            0 => None,
            1 => Some(SolanaPubkey::new(data[22..54].try_into().expect("32B"))),
            other => {
                return Err(RailError::Protocol(format!(
                    "ALT account {} has invalid authority Option tag {other}",
                    key
                )));
            }
        };

        let addr_bytes = &data[LOOKUP_TABLE_META_SIZE..];
        if !addr_bytes.len().is_multiple_of(32) {
            return Err(RailError::Protocol(format!(
                "ALT account {} address section length {} is not a multiple of 32",
                key,
                addr_bytes.len()
            )));
        }
        let count = addr_bytes.len() / 32;
        if count > LOOKUP_TABLE_MAX_ADDRESSES {
            return Err(RailError::Protocol(format!(
                "ALT account {} exceeds max {LOOKUP_TABLE_MAX_ADDRESSES} addresses: {count}",
                key
            )));
        }

        let mut addresses = Vec::with_capacity(count);
        for &chunk in addr_bytes.as_chunks::<32>().0 {
            addresses.push(SolanaPubkey::new(chunk));
        }

        Ok(Self {
            key,
            deactivation_slot,
            last_extended_slot,
            last_extended_slot_start_index,
            authority,
            addresses,
        })
    }

    /// Serializes an `AddressLookupTableAccount` to exact Solana on-chain binary layout
    /// (`56B LookupTableMeta + N * 32B pubkeys`).
    pub fn to_account_data(&self) -> Result<Vec<u8>, RailError> {
        if self.addresses.len() > LOOKUP_TABLE_MAX_ADDRESSES {
            return Err(RailError::Protocol(format!(
                "ALT cannot exceed {LOOKUP_TABLE_MAX_ADDRESSES} addresses"
            )));
        }
        let mut out = Vec::with_capacity(LOOKUP_TABLE_META_SIZE + self.addresses.len() * 32);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&self.deactivation_slot.to_le_bytes());
        out.extend_from_slice(&self.last_extended_slot.to_le_bytes());
        out.push(self.last_extended_slot_start_index);
        match self.authority {
            None => {
                out.push(0u8);
                out.extend_from_slice(&[0u8; 32]);
            }
            Some(auth) => {
                out.push(1u8);
                out.extend_from_slice(&auth.to_bytes());
            }
        }
        out.extend_from_slice(&0u16.to_le_bytes()); // _padding
        debug_assert_eq!(out.len(), LOOKUP_TABLE_META_SIZE);
        for addr in &self.addresses {
            out.extend_from_slice(&addr.to_bytes());
        }
        Ok(out)
    }
}

/// Native header resource/fee configuration for SIMD-0385 Transaction v1 (`0385-transaction-v1.md:211-255`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxV1Config {
    /// Bits `[0, 1]`: total priority-fee lamports (`u64` LE).
    pub priority_fee_lamports: Option<u64>,
    /// Bit `[2]`: requested compute-unit limit (`u32` LE).
    pub compute_unit_limit: Option<u32>,
    /// Bit `[3]`: requested loaded accounts data size limit in bytes (`u32` LE).
    /// Important: in SIMD-0385 v1, omitting bit 3 defaults to 0 (NOT 64 MiB), so this must
    /// be explicitly set for Groth16 program execution.
    pub loaded_accounts_data_size_limit: Option<u32>,
    /// Bit `[4]`: requested heap size in bytes (`u32` LE; multiple of 1 KiB in `[32 KiB, 256 KiB]`).
    pub heap_size: Option<u32>,
}

impl TxV1Config {
    /// Default SIMD-0385 v1 resource config for Privacy Cash Groth16 deposit/merge transactions.
    pub const fn privacy_cash_default() -> Self {
        Self {
            priority_fee_lamports: None,
            compute_unit_limit: Some(400_000),
            loaded_accounts_data_size_limit: Some(2 * 1024 * 1024),
            heap_size: None,
        }
    }

    /// Encodes `TransactionConfigMask` (`u32` LE) and ordered `ConfigValues` (`Vec<[u8; 4]>`)
    /// strictly per `0385-transaction-v1.md:218-255`.
    pub fn encode(&self) -> Result<(u32, Vec<[u8; 4]>), RailError> {
        let mut mask = 0u32;
        let mut values = Vec::new();
        if let Some(fee) = self.priority_fee_lamports {
            mask |= 0b00011;
            let bytes = fee.to_le_bytes();
            values.push(bytes[0..4].try_into().expect("4B"));
            values.push(bytes[4..8].try_into().expect("4B"));
        }
        if let Some(cu) = self.compute_unit_limit {
            mask |= 1 << 2;
            values.push(cu.to_le_bytes());
        }
        if let Some(loaded_bytes) = self.loaded_accounts_data_size_limit {
            mask |= 1 << 3;
            values.push(loaded_bytes.to_le_bytes());
        }
        if let Some(heap) = self.heap_size {
            if !(32 * 1024..=256 * 1024).contains(&heap) || !heap.is_multiple_of(1024) {
                return Err(RailError::Protocol(format!(
                    "SIMD-0385 v1 heap_size must be a multiple of 1 KiB in [32 KiB, 256 KiB], got {heap}"
                )));
            }
            mask |= 1 << 4;
            values.push(heap.to_le_bytes());
        }
        debug_assert_eq!(mask.count_ones() as usize, values.len());
        Ok((mask, values))
    }

    /// Decodes `TransactionConfigMask` and `ConfigValues` strictly per `0385-transaction-v1.md`.
    pub fn decode(mask: u32, raw_values: &[[u8; 4]]) -> Result<Self, RailError> {
        if (mask & !0b1_1111) != 0 {
            return Err(RailError::Protocol(format!(
                "unsupported SIMD-0385 TransactionConfigMask bits set: 0x{mask:08x}"
            )));
        }
        let prio_bits = mask & 0b11;
        if prio_bits != 0 && prio_bits != 0b11 {
            return Err(RailError::Protocol(
                "SIMD-0385 invalid priority-fee config mask: bits [0, 1] must be set together"
                    .to_string(),
            ));
        }
        if raw_values.len() != mask.count_ones() as usize {
            return Err(RailError::Protocol(format!(
                "SIMD-0385 ConfigValues length {} != popcount(mask) {}",
                raw_values.len(),
                mask.count_ones()
            )));
        }

        let mut idx = 0usize;
        let priority_fee_lamports = if prio_bits == 0b11 {
            let mut b = [0u8; 8];
            b[0..4].copy_from_slice(&raw_values[idx]);
            b[4..8].copy_from_slice(&raw_values[idx + 1]);
            idx += 2;
            Some(u64::from_le_bytes(b))
        } else {
            None
        };
        let compute_unit_limit = if (mask & (1 << 2)) != 0 {
            let v = u32::from_le_bytes(raw_values[idx]);
            idx += 1;
            Some(v)
        } else {
            None
        };
        let loaded_accounts_data_size_limit = if (mask & (1 << 3)) != 0 {
            let v = u32::from_le_bytes(raw_values[idx]);
            idx += 1;
            Some(v)
        } else {
            None
        };
        let heap_size = if (mask & (1 << 4)) != 0 {
            let heap = u32::from_le_bytes(raw_values[idx]);
            if !(32 * 1024..=256 * 1024).contains(&heap) || !heap.is_multiple_of(1024) {
                return Err(RailError::Protocol(format!(
                    "SIMD-0385 invalid heap_size {heap}"
                )));
            }
            Some(heap)
        } else {
            None
        };

        Ok(Self {
            priority_fee_lamports,
            compute_unit_limit,
            loaded_accounts_data_size_limit,
            heap_size,
        })
    }
}

/// Solana wire transaction version detected by `parse_and_verify_signed_tx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SolanaTxWireVersion {
    Legacy,
    V0,
    V1,
}

/// Verified parsed Solana wire transaction (Legacy, Versioned v0+ALT, or SIMD-0385 v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSignedTx {
    pub version: SolanaTxWireVersion,
    pub wire_len: usize,
    /// Ordered signer public keys (`signers[0]` is always the Solana transaction fee payer).
    pub signers: Vec<SolanaPubkey>,
    pub signatures: Vec<[u8; 64]>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<SolanaInstruction>,
    pub alt_lookup_count: usize,
    pub v1_config: Option<TxV1Config>,
}

/// Partially-signed Solana wire transaction (v0+ALT `<= 1,232 B` or SIMD-0385 v1 `<= 4,096 B`)
/// where signer `0` (fee payer / flash-sponsor) has a `[0u8; 64]` placeholder signature and all
/// non-payer signers (e.g., one-time Stealth Receive address) have already signed the immutable
/// wire message bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartiallySignedWireTx {
    pub version: SolanaTxWireVersion,
    pub tx_bytes: Vec<u8>,
    pub signers: Vec<SolanaPubkey>,
}

/// Compiles and signs a Solana Legacy wire transaction, enforcing Solana's hard
/// `<= 1,232`-byte packet MTU (`MAX_LEGACY_OR_V0_TX_BYTES`).
pub fn compile_and_sign_legacy_tx(
    payer: &SigningKey,
    recent_blockhash: &[u8; 32],
    instructions: &[SolanaInstruction],
) -> Result<(Vec<u8>, String), RailError> {
    let payer_pk = SolanaPubkey::new(payer.verifying_key().to_bytes());
    let mut writable_signers = vec![payer_pk];
    let mut readonly_signers = Vec::new();
    let mut writable_non_signers = Vec::new();
    let mut readonly_non_signers = Vec::new();

    // Collect every referenced account with its highest privilege level.
    let mut map: std::collections::BTreeMap<[u8; 32], (bool, bool)> =
        std::collections::BTreeMap::new();
    map.insert(payer_pk.to_bytes(), (true, true));
    for ix in instructions {
        map.entry(ix.program_id.to_bytes()).or_insert((false, false));
        for acc in &ix.accounts {
            let entry = map.entry(acc.pubkey.to_bytes()).or_insert((false, false));
            entry.0 |= acc.is_signer;
            entry.1 |= acc.is_writable;
        }
    }

    for (bytes, (is_signer, is_writable)) in map {
        let pk = SolanaPubkey::new(bytes);
        if pk == payer_pk {
            continue;
        }
        match (is_signer, is_writable) {
            (true, true) => writable_signers.push(pk),
            (true, false) => readonly_signers.push(pk),
            (false, true) => writable_non_signers.push(pk),
            (false, false) => readonly_non_signers.push(pk),
        }
    }

    if writable_signers.len() + readonly_signers.len() != 1 {
        return Err(RailError::Protocol(
            "compile_and_sign_legacy_tx supports single-signer transactions".to_string(),
        ));
    }

    let num_required_signatures = 1u8;
    let num_readonly_signed = readonly_signers.len() as u8;
    let num_readonly_unsigned = readonly_non_signers.len() as u8;

    let mut account_keys = Vec::new();
    account_keys.extend_from_slice(&writable_signers);
    account_keys.extend_from_slice(&readonly_signers);
    account_keys.extend_from_slice(&writable_non_signers);
    account_keys.extend_from_slice(&readonly_non_signers);

    let index_of = |pk: &SolanaPubkey| -> Result<u8, RailError> {
        account_keys
            .iter()
            .position(|k| k == pk)
            .and_then(|i| u8::try_from(i).ok())
            .ok_or_else(|| RailError::Protocol("account index overflow".to_string()))
    };

    let mut message = Vec::new();
    message.push(num_required_signatures);
    message.push(num_readonly_signed);
    message.push(num_readonly_unsigned);
    encode_short_u16(account_keys.len(), &mut message)?;
    for pk in &account_keys {
        message.extend_from_slice(&pk.to_bytes());
    }
    message.extend_from_slice(recent_blockhash);
    encode_short_u16(instructions.len(), &mut message)?;
    for ix in instructions {
        message.push(index_of(&ix.program_id)?);
        encode_short_u16(ix.accounts.len(), &mut message)?;
        for acc in &ix.accounts {
            message.push(index_of(&acc.pubkey)?);
        }
        encode_short_u16(ix.data.len(), &mut message)?;
        message.extend_from_slice(&ix.data);
    }

    let sig = payer.sign(&message).to_bytes();
    let mut tx = Vec::with_capacity(1 + 64 + message.len());
    encode_short_u16(1, &mut tx)?;
    tx.extend_from_slice(&sig);
    tx.extend_from_slice(&message);

    if tx.len() > MAX_LEGACY_OR_V0_TX_BYTES {
        return Err(RailError::Protocol(format!(
            "legacy transaction wire size {} bytes exceeds Solana {} byte limit (use v0+ALT or v1)",
            tx.len(),
            MAX_LEGACY_OR_V0_TX_BYTES
        )));
    }

    Ok((tx, bs58::encode(sig).into_string()))
}

/// Compiles a Solana Versioned v0 (`0x80`) unsigned message bytes + ordered signer list
/// (`signers[0] == payer_pk`), compressing eligible non-signer, non-invoked-program accounts
/// through `lookup_tables`.
pub fn compile_v0_message(
    payer_pk: SolanaPubkey,
    recent_blockhash: &[u8; 32],
    instructions: &[SolanaInstruction],
    lookup_tables: &[AddressLookupTableAccount],
) -> Result<(Vec<u8>, Vec<SolanaPubkey>), RailError> {
    // Collect every referenced account with its highest privilege level AND track invoked programs.
    let mut map: std::collections::BTreeMap<[u8; 32], (bool, bool)> =
        std::collections::BTreeMap::new();
    let mut invoked_programs: std::collections::BTreeSet<[u8; 32]> =
        std::collections::BTreeSet::new();

    map.insert(payer_pk.to_bytes(), (true, true));
    for ix in instructions {
        invoked_programs.insert(ix.program_id.to_bytes());
        map.entry(ix.program_id.to_bytes()).or_insert((false, false));
        for acc in &ix.accounts {
            let entry = map.entry(acc.pubkey.to_bytes()).or_insert((false, false));
            entry.0 |= acc.is_signer;
            entry.1 |= acc.is_writable;
        }
    }

    let mut writable_signers = vec![payer_pk];
    let mut readonly_signers = Vec::new();
    let mut static_writable_non_signers = Vec::new();
    let mut static_readonly_non_signers = Vec::new();

    // Per-ALT matched writable & readonly indices + resolved pubkeys.
    let mut alt_writable_idxs: Vec<Vec<u8>> = vec![Vec::new(); lookup_tables.len()];
    let mut alt_readonly_idxs: Vec<Vec<u8>> = vec![Vec::new(); lookup_tables.len()];
    let mut alt_writable_keys: Vec<Vec<SolanaPubkey>> = vec![Vec::new(); lookup_tables.len()];
    let mut alt_readonly_keys: Vec<Vec<SolanaPubkey>> = vec![Vec::new(); lookup_tables.len()];

    for (bytes, (is_signer, is_writable)) in map {
        let pk = SolanaPubkey::new(bytes);
        if pk == payer_pk {
            continue;
        }
        if is_signer {
            if is_writable {
                writable_signers.push(pk);
            } else {
                readonly_signers.push(pk);
            }
            continue;
        }

        // Solana v0 forbids resolving invoked program IDs from an Address Lookup Table.
        let is_invoked_program = invoked_programs.contains(&bytes);
        let mut found_in_alt = false;
        if !is_invoked_program {
            'alt_search: for (t_idx, table) in lookup_tables.iter().enumerate() {
                if let Some(pos) = table.addresses.iter().position(|a| *a == pk) {
                    if let Ok(pos_u8) = u8::try_from(pos) {
                        if is_writable {
                            alt_writable_idxs[t_idx].push(pos_u8);
                            alt_writable_keys[t_idx].push(pk);
                        } else {
                            alt_readonly_idxs[t_idx].push(pos_u8);
                            alt_readonly_keys[t_idx].push(pk);
                        }
                        found_in_alt = true;
                        break 'alt_search;
                    }
                }
            }
        }

        if !found_in_alt {
            if is_writable {
                static_writable_non_signers.push(pk);
            } else {
                static_readonly_non_signers.push(pk);
            }
        }
    }

    let mut ordered_signers = writable_signers.clone();
    ordered_signers.extend_from_slice(&readonly_signers);
    if ordered_signers.len() > 12 {
        return Err(RailError::Protocol(format!(
            "v0 transaction exceeds max 12 signers: {}",
            ordered_signers.len()
        )));
    }

    let mut static_account_keys = Vec::new();
    static_account_keys.extend_from_slice(&writable_signers);
    static_account_keys.extend_from_slice(&readonly_signers);
    static_account_keys.extend_from_slice(&static_writable_non_signers);
    static_account_keys.extend_from_slice(&static_readonly_non_signers);

    // Build flat account index table strictly per `solana-message::v0::LoadedAddresses`:
    // [static_account_keys..., all_alt_writable_keys..., all_alt_readonly_keys...]
    let mut all_account_keys = static_account_keys.clone();
    let mut active_tables = Vec::new();
    for t_idx in 0..lookup_tables.len() {
        if !alt_writable_idxs[t_idx].is_empty() || !alt_readonly_idxs[t_idx].is_empty() {
            active_tables.push(t_idx);
        }
    }
    for &t_idx in &active_tables {
        all_account_keys.extend_from_slice(&alt_writable_keys[t_idx]);
    }
    for &t_idx in &active_tables {
        all_account_keys.extend_from_slice(&alt_readonly_keys[t_idx]);
    }

    if all_account_keys.len() > 256 {
        return Err(RailError::Protocol(format!(
            "v0 transaction exceeds 256 total account keys: {}",
            all_account_keys.len()
        )));
    }

    let static_index_of = |pk: &SolanaPubkey| -> Result<u8, RailError> {
        static_account_keys
            .iter()
            .position(|k| k == pk)
            .and_then(|i| u8::try_from(i).ok())
            .ok_or_else(|| {
                RailError::Protocol(format!("invoked program {} missing from static keys", pk))
            })
    };
    let any_index_of = |pk: &SolanaPubkey| -> Result<u8, RailError> {
        all_account_keys
            .iter()
            .position(|k| k == pk)
            .and_then(|i| u8::try_from(i).ok())
            .ok_or_else(|| RailError::Protocol(format!("account {} missing from v0 key table", pk)))
    };

    let num_required_signatures = u8::try_from(ordered_signers.len())
        .map_err(|_| RailError::Protocol("signer count overflow".to_string()))?;
    let num_readonly_signed = u8::try_from(readonly_signers.len())
        .map_err(|_| RailError::Protocol("readonly signed count overflow".to_string()))?;
    let num_readonly_unsigned = u8::try_from(static_readonly_non_signers.len())
        .map_err(|_| RailError::Protocol("readonly unsigned count overflow".to_string()))?;

    let mut message = vec![
        V0_MESSAGE_VERSION_PREFIX,
        num_required_signatures,
        num_readonly_signed,
        num_readonly_unsigned,
    ];
    encode_short_u16(static_account_keys.len(), &mut message)?;
    for pk in &static_account_keys {
        message.extend_from_slice(&pk.to_bytes());
    }
    message.extend_from_slice(recent_blockhash);
    encode_short_u16(instructions.len(), &mut message)?;
    for ix in instructions {
        message.push(static_index_of(&ix.program_id)?);
        encode_short_u16(ix.accounts.len(), &mut message)?;
        for acc in &ix.accounts {
            message.push(any_index_of(&acc.pubkey)?);
        }
        encode_short_u16(ix.data.len(), &mut message)?;
        message.extend_from_slice(&ix.data);
    }
    encode_short_u16(active_tables.len(), &mut message)?;
    for &t_idx in &active_tables {
        message.extend_from_slice(&lookup_tables[t_idx].key.to_bytes());
        encode_short_u16(alt_writable_idxs[t_idx].len(), &mut message)?;
        message.extend_from_slice(&alt_writable_idxs[t_idx]);
        encode_short_u16(alt_readonly_idxs[t_idx].len(), &mut message)?;
        message.extend_from_slice(&alt_readonly_idxs[t_idx]);
    }

    Ok((message, ordered_signers))
}

/// Compiles and signs a multi-signer Solana Versioned Transaction v0 (`0x80`), enforcing Solana's
/// hard `<= 1,232`-byte packet MTU.
pub fn compile_and_sign_v0_tx_multi(
    payer: &SigningKey,
    extra_signers: &[&SigningKey],
    recent_blockhash: &[u8; 32],
    instructions: &[SolanaInstruction],
    lookup_tables: &[AddressLookupTableAccount],
) -> Result<(Vec<u8>, String), RailError> {
    let payer_pk = SolanaPubkey::new(payer.verifying_key().to_bytes());
    let (message, ordered_signers) =
        compile_v0_message(payer_pk, recent_blockhash, instructions, lookup_tables)?;

    let mut all_keys: Vec<&SigningKey> = Vec::with_capacity(1 + extra_signers.len());
    all_keys.push(payer);
    all_keys.extend_from_slice(extra_signers);

    let mut tx = Vec::with_capacity(2 + ordered_signers.len() * 64 + message.len());
    encode_short_u16(ordered_signers.len(), &mut tx)?;
    let mut first_sig = [0u8; 64];
    for (idx, req_pk) in ordered_signers.iter().enumerate() {
        let key = all_keys
            .iter()
            .copied()
            .find(|k| SolanaPubkey::new(k.verifying_key().to_bytes()) == *req_pk)
            .ok_or_else(|| {
                RailError::Protocol(format!("missing required signer {req_pk} for v0 tx"))
            })?;
        let sig = key.sign(&message).to_bytes();
        if idx == 0 {
            first_sig = sig;
        }
        tx.extend_from_slice(&sig);
    }
    tx.extend_from_slice(&message);

    if tx.len() > MAX_LEGACY_OR_V0_TX_BYTES {
        return Err(RailError::Protocol(format!(
            "v0 transaction wire size {} bytes exceeds Solana {} byte limit",
            tx.len(),
            MAX_LEGACY_OR_V0_TX_BYTES
        )));
    }

    Ok((tx, bs58::encode(first_sig).into_string()))
}

/// Compiles and signs a single-signer Solana Versioned Transaction v0 (`0x80`) compressing eligible
/// non-signer, non-invoked-program accounts through `lookup_tables`, enforcing `<= 1,232`-byte MTU.
pub fn compile_and_sign_v0_tx(
    payer: &SigningKey,
    recent_blockhash: &[u8; 32],
    instructions: &[SolanaInstruction],
    lookup_tables: &[AddressLookupTableAccount],
) -> Result<(Vec<u8>, String), RailError> {
    compile_and_sign_v0_tx_multi(payer, &[], recent_blockhash, instructions, lookup_tables)
}

/// Assembles a single-signer Solana Versioned Transaction v0 (`0x80`) from pre-compiled v0
/// `message` bytes and an externally produced Ed25519 signature (e.g., physical Ledger hardware
/// device via USB HID `INS 0x06`), enforcing:
/// - Strict Versioned v0 prefix (`0x80`), NEVER SIMD-0385 v1 (`0x81`),
/// - Exact single signer matching `payer_pk`,
/// - Strict cryptographic Ed25519 verification of `signature` against `payer_pk` and `message`,
/// - Hard Solana `<= 1,232`-byte packet MTU (`MAX_LEGACY_OR_V0_TX_BYTES`).
pub fn assemble_signed_v0_tx(
    payer_pk: SolanaPubkey,
    message: &[u8],
    ordered_signers: &[SolanaPubkey],
    signature: zk_wallet_core::SolanaSignature,
) -> Result<(Vec<u8>, String), RailError> {
    if message.len() < 4 || message[0] != V0_MESSAGE_VERSION_PREFIX || message[1] != 1 {
        return Err(RailError::Protocol(
            "external signer transaction must be a single-signer Solana Versioned v0 (0x80) message"
                .to_string(),
        ));
    }
    if ordered_signers.len() != 1 || ordered_signers[0] != payer_pk {
        return Err(RailError::Protocol(
            "external v0 transaction requires exactly one signer matching payer_pk".to_string(),
        ));
    }

    let vk = ed25519_dalek::VerifyingKey::from_bytes(&payer_pk.to_bytes())
        .map_err(|e| RailError::Crypto(format!("invalid payer Ed25519 pubkey: {e}")))?;
    let dalek_sig = ed25519_dalek::Signature::from_bytes(&signature.to_bytes());
    vk.verify_strict(message, &dalek_sig).map_err(|e| {
        RailError::Crypto(format!(
            "external signer returned invalid Ed25519 signature for v0 message: {e}"
        ))
    })?;

    let mut tx = Vec::with_capacity(1 + 64 + message.len());
    encode_short_u16(1, &mut tx)?;
    tx.extend_from_slice(&signature.to_bytes());
    tx.extend_from_slice(message);

    if tx.len() > MAX_LEGACY_OR_V0_TX_BYTES {
        return Err(RailError::Protocol(format!(
            "v0 transaction wire size {} bytes exceeds Solana {} byte limit",
            tx.len(),
            MAX_LEGACY_OR_V0_TX_BYTES
        )));
    }

    Ok((tx, signature.to_base58()))
}

/// Compiles the signable body of a Solana SIMD-0385 Transaction v1 (`0x81`, no ALT, up to
/// `4,096` bytes) plus the ordered signer list (`signers[0] == payer_pk`).
pub fn compile_v1_signable(
    payer_pk: SolanaPubkey,
    recent_blockhash: &[u8; 32],
    instructions: &[SolanaInstruction],
    config: TxV1Config,
) -> Result<(Vec<u8>, Vec<SolanaPubkey>), RailError> {
    let cb_program =
        SolanaPubkey::from_base58(COMPUTE_BUDGET_PROGRAM_ID_STR).expect("compute budget id");
    let filtered_ixs: Vec<&SolanaInstruction> = instructions
        .iter()
        .filter(|ix| ix.program_id != cb_program)
        .collect();
    if filtered_ixs.is_empty() {
        return Err(RailError::Protocol(
            "v1 transaction requires at least one non-ComputeBudget instruction".to_string(),
        ));
    }
    if filtered_ixs.len() > 64 {
        return Err(RailError::Protocol(format!(
            "SIMD-0385 v1 exceeds max 64 instructions: {}",
            filtered_ixs.len()
        )));
    }

    let (config_mask, config_values) = config.encode()?;

    let mut map: std::collections::BTreeMap<[u8; 32], (bool, bool)> =
        std::collections::BTreeMap::new();
    map.insert(payer_pk.to_bytes(), (true, true));
    for ix in &filtered_ixs {
        map.entry(ix.program_id.to_bytes()).or_insert((false, false));
        for acc in &ix.accounts {
            let entry = map.entry(acc.pubkey.to_bytes()).or_insert((false, false));
            entry.0 |= acc.is_signer;
            entry.1 |= acc.is_writable;
        }
    }

    let mut writable_signers = vec![payer_pk];
    let mut readonly_signers = Vec::new();
    let mut writable_non_signers = Vec::new();
    let mut readonly_non_signers = Vec::new();

    for (bytes, (is_signer, is_writable)) in map {
        let pk = SolanaPubkey::new(bytes);
        if pk == payer_pk {
            continue;
        }
        match (is_signer, is_writable) {
            (true, true) => writable_signers.push(pk),
            (true, false) => readonly_signers.push(pk),
            (false, true) => writable_non_signers.push(pk),
            (false, false) => readonly_non_signers.push(pk),
        }
    }

    let mut ordered_signers = writable_signers.clone();
    ordered_signers.extend_from_slice(&readonly_signers);
    if ordered_signers.len() > 12 {
        return Err(RailError::Protocol(format!(
            "SIMD-0385 v1 exceeds max 12 signers: {}",
            ordered_signers.len()
        )));
    }

    let mut addresses = Vec::new();
    addresses.extend_from_slice(&writable_signers);
    addresses.extend_from_slice(&readonly_signers);
    addresses.extend_from_slice(&writable_non_signers);
    addresses.extend_from_slice(&readonly_non_signers);

    if addresses.len() > 64 {
        return Err(RailError::Protocol(format!(
            "SIMD-0385 v1 exceeds max 64 addresses: {}",
            addresses.len()
        )));
    }

    let index_of = |pk: &SolanaPubkey| -> Result<u8, RailError> {
        addresses
            .iter()
            .position(|k| k == pk)
            .and_then(|i| u8::try_from(i).ok())
            .ok_or_else(|| RailError::Protocol("v1 address index overflow".to_string()))
    };

    // 1. VersionByte = 129 (0x81) + 2. LegacyHeader (3 bytes)
    let mut signable = vec![
        SIMD0385_TX_V1_VERSION_BYTE,
        ordered_signers.len() as u8,
        readonly_signers.len() as u8,
        readonly_non_signers.len() as u8,
    ];
    // 3. TransactionConfigMask (u32 LE)
    signable.extend_from_slice(&config_mask.to_le_bytes());
    // 4. LifetimeSpecifier (32B recent blockhash)
    signable.extend_from_slice(recent_blockhash);
    // 5. NumInstructions (u8) & 6. NumAddresses (u8)
    signable.push(filtered_ixs.len() as u8);
    signable.push(addresses.len() as u8);
    // 7. Addresses ([[u8; 32]])
    for pk in &addresses {
        signable.extend_from_slice(&pk.to_bytes());
    }
    // 8. ConfigValues ([[u8; 4]])
    for chunk in &config_values {
        signable.extend_from_slice(chunk);
    }
    // 9. InstructionHeaders [(ProgramAccountIndex: u8, NumAccounts: u8, NumDataBytes: u16 LE)]
    let mut payloads = Vec::new();
    for ix in &filtered_ixs {
        let prog_idx = index_of(&ix.program_id)?;
        let num_accs = u8::try_from(ix.accounts.len()).map_err(|_| {
            RailError::Protocol("v1 instruction exceeds 255 accounts".to_string())
        })?;
        let data_len = u16::try_from(ix.data.len()).map_err(|_| {
            RailError::Protocol("v1 instruction data exceeds u16::MAX".to_string())
        })?;
        signable.push(prog_idx);
        signable.push(num_accs);
        signable.extend_from_slice(&data_len.to_le_bytes());

        for acc in &ix.accounts {
            payloads.push(index_of(&acc.pubkey)?);
        }
        payloads.extend_from_slice(&ix.data);
    }
    // 10. InstructionPayloads
    signable.extend_from_slice(&payloads);

    Ok((signable, ordered_signers))
}

/// Compiles and signs a multi-signer Solana SIMD-0385 Transaction v1 (`0x81`, up to `4,096` bytes).
pub fn compile_and_sign_v1_tx_multi(
    payer: &SigningKey,
    extra_signers: &[&SigningKey],
    recent_blockhash: &[u8; 32],
    instructions: &[SolanaInstruction],
    config: TxV1Config,
) -> Result<(Vec<u8>, String), RailError> {
    let payer_pk = SolanaPubkey::new(payer.verifying_key().to_bytes());
    let (signable, ordered_signers) =
        compile_v1_signable(payer_pk, recent_blockhash, instructions, config)?;

    let mut all_keys: Vec<&SigningKey> = Vec::with_capacity(1 + extra_signers.len());
    all_keys.push(payer);
    all_keys.extend_from_slice(extra_signers);

    let mut tx = Vec::with_capacity(signable.len() + ordered_signers.len() * 64);
    tx.extend_from_slice(&signable);
    let mut first_sig = [0u8; 64];
    for (idx, req_pk) in ordered_signers.iter().enumerate() {
        let key = all_keys
            .iter()
            .copied()
            .find(|k| SolanaPubkey::new(k.verifying_key().to_bytes()) == *req_pk)
            .ok_or_else(|| {
                RailError::Protocol(format!("missing required signer {req_pk} for v1 tx"))
            })?;
        let sig = key.sign(&signable).to_bytes();
        if idx == 0 {
            first_sig = sig;
        }
        tx.extend_from_slice(&sig);
    }

    if tx.len() > MAX_V1_TX_BYTES {
        return Err(RailError::Protocol(format!(
            "SIMD-0385 v1 transaction wire size {} bytes exceeds {} byte limit",
            tx.len(),
            MAX_V1_TX_BYTES
        )));
    }

    Ok((tx, bs58::encode(first_sig).into_string()))
}

/// Compiles and signs a single-signer Solana SIMD-0385 Transaction v1 (`0x81`, up to `4,096` bytes).
pub fn compile_and_sign_v1_tx(
    payer: &SigningKey,
    recent_blockhash: &[u8; 32],
    instructions: &[SolanaInstruction],
    config: TxV1Config,
) -> Result<(Vec<u8>, String), RailError> {
    compile_and_sign_v1_tx_multi(payer, &[], recent_blockhash, instructions, config)
}

/// Builds a partially-signed 2-signer wire transaction for a non-custodial 1-tx atomic
/// flash-sponsor flow (`sponsor_pubkey` = signer 0 / fee payer, `user_signer` = signer 1).
///
/// Selects **Versioned v0 + ALT** (`<= 1,232 B`) if `lookup_tables` are provided and the compiled
/// wire packet fits within `1,232` bytes; otherwise automatically uses **SIMD-0385 Transaction v1**
/// (`<= 4,096 B`) with explicit `TxV1Config` resource budgets.
///
/// Security guarantee: `user_signer` signs the immutable message bytes committing to all
/// instructions (including Privacy Cash's Groth16 proof targeting Master Vault and `CloseAccount`).
/// The sponsor cannot alter any instruction or recipient without invalidating `user_signer`'s signature.
pub fn build_partially_signed_tx_for_sponsor(
    sponsor_pubkey: SolanaPubkey,
    user_signer: &SigningKey,
    recent_blockhash: &[u8; 32],
    instructions: &[SolanaInstruction],
    lookup_tables: &[AddressLookupTableAccount],
    v1_config: TxV1Config,
) -> Result<PartiallySignedWireTx, RailError> {
    let user_pk = SolanaPubkey::new(user_signer.verifying_key().to_bytes());
    if sponsor_pubkey == user_pk {
        return Err(RailError::Protocol(
            "flash-sponsor pubkey must be distinct from stealth/user signer".to_string(),
        ));
    }

    // Attempt v0+ALT first if lookup tables are supplied and total wire size fits <= 1,232 B.
    if !lookup_tables.is_empty() {
        let mut v0_ixs = Vec::with_capacity(instructions.len() + 1);
        let cb_prog =
            SolanaPubkey::from_base58(COMPUTE_BUDGET_PROGRAM_ID_STR).expect("compute budget id");
        if !instructions.iter().any(|ix| ix.program_id == cb_prog) {
            v0_ixs.push(build_compute_unit_limit_ix(
                v1_config.compute_unit_limit.unwrap_or(400_000),
            ));
        }
        v0_ixs.extend_from_slice(instructions);
        if let Ok((message, signers)) =
            compile_v0_message(sponsor_pubkey, recent_blockhash, &v0_ixs, lookup_tables)
        {
            if signers.len() == 2 && signers[0] == sponsor_pubkey && signers[1] == user_pk {
                let mut tx = Vec::with_capacity(1 + 128 + message.len());
                encode_short_u16(2, &mut tx)?;
                tx.extend_from_slice(&[0u8; 64]); // sponsor placeholder slot 0
                tx.extend_from_slice(&user_signer.sign(&message).to_bytes()); // stealth slot 1
                tx.extend_from_slice(&message);
                if tx.len() <= MAX_LEGACY_OR_V0_TX_BYTES {
                    return Ok(PartiallySignedWireTx {
                        version: SolanaTxWireVersion::V0,
                        tx_bytes: tx,
                        signers,
                    });
                }
            }
        }
    }

    // SIMD-0385 Transaction v1 (<= 4,096 B, no ALT required).
    let (signable, signers) =
        compile_v1_signable(sponsor_pubkey, recent_blockhash, instructions, v1_config)?;
    if signers.len() != 2 || signers[0] != sponsor_pubkey || signers[1] != user_pk {
        return Err(RailError::Protocol(format!(
            "flash-sponsor tx must require exactly [sponsor, stealth] signers, got {:?}",
            signers
        )));
    }
    let mut tx = Vec::with_capacity(signable.len() + 128);
    tx.extend_from_slice(&signable);
    tx.extend_from_slice(&[0u8; 64]); // sponsor placeholder slot 0
    tx.extend_from_slice(&user_signer.sign(&signable).to_bytes()); // stealth slot 1
    if tx.len() > MAX_V1_TX_BYTES {
        return Err(RailError::Protocol(format!(
            "flash-sponsor SIMD-0385 v1 tx {} bytes exceeds {} byte limit",
            tx.len(),
            MAX_V1_TX_BYTES
        )));
    }
    Ok(PartiallySignedWireTx {
        version: SolanaTxWireVersion::V1,
        tx_bytes: tx,
        signers,
    })
}

/// Parses a partially-signed v0 or SIMD-0385 v1 wire transaction, cryptographically verifies
/// ALL non-payer signatures (`1..num_req_sigs`), and returns `(parsed, signable_bytes, slot0_offset)`
/// so a non-custodial sponsor can inspect every instruction before co-signing slot 0.
pub fn inspect_partially_signed_tx(
    tx_bytes: &[u8],
    lookup_tables: &[AddressLookupTableAccount],
) -> Result<(ParsedSignedTx, Vec<u8>, usize), RailError> {
    if tx_bytes.is_empty() {
        return Err(RailError::Protocol("empty partial tx bytes".to_string()));
    }
    if tx_bytes[0] == SIMD0385_TX_V1_VERSION_BYTE {
        parse_v1_tx_inner(tx_bytes, false)
    } else {
        parse_legacy_or_v0_tx_inner(tx_bytes, lookup_tables, false)
    }
}

/// Co-signs a partially-signed v0 or SIMD-0385 v1 wire transaction as fee payer (`signers[0]`),
/// verifying all non-payer signatures BEFORE signing and full multi-signer verification AFTER.
pub fn cosign_partially_signed_tx_as_fee_payer(
    partial_tx_bytes: &[u8],
    sponsor_key: &SigningKey,
    lookup_tables: &[AddressLookupTableAccount],
) -> Result<(Vec<u8>, String, ParsedSignedTx), RailError> {
    let sponsor_pk = SolanaPubkey::new(sponsor_key.verifying_key().to_bytes());
    let (parsed, signable, slot0_offset) =
        inspect_partially_signed_tx(partial_tx_bytes, lookup_tables)?;
    if parsed.signers.first().copied() != Some(sponsor_pk) {
        return Err(RailError::Protocol(
            "partial tx fee payer (signers[0]) does not match sponsor key".to_string(),
        ));
    }
    let sponsor_sig = sponsor_key.sign(&signable).to_bytes();
    let mut finalized = partial_tx_bytes.to_vec();
    finalized[slot0_offset..slot0_offset + 64].copy_from_slice(&sponsor_sig);

    let verified = parse_and_verify_signed_tx(&finalized, lookup_tables)?;
    Ok((finalized, bs58::encode(sponsor_sig).into_string(), verified))
}

/// Parses and cryptographically verifies ANY signed Solana wire transaction (Legacy, Versioned v0
/// with Address Lookup Tables, or SIMD-0385 v1), enforcing exact wire-size limits (`<= 1,232 B` for
/// Legacy/v0, `<= 4,096 B` for v1) and Ed25519 signature verification over the signed message bytes.
pub fn parse_and_verify_signed_tx(
    tx_bytes: &[u8],
    lookup_tables: &[AddressLookupTableAccount],
) -> Result<ParsedSignedTx, RailError> {
    if tx_bytes.is_empty() {
        return Err(RailError::Protocol("empty transaction bytes".to_string()));
    }

    if tx_bytes[0] == SIMD0385_TX_V1_VERSION_BYTE {
        parse_v1_tx_inner(tx_bytes, true).map(|(p, _, _)| p)
    } else {
        parse_legacy_or_v0_tx_inner(tx_bytes, lookup_tables, true).map(|(p, _, _)| p)
    }
}

fn parse_v1_tx_inner(
    tx_bytes: &[u8],
    verify_payer_sig: bool,
) -> Result<(ParsedSignedTx, Vec<u8>, usize), RailError> {
    if tx_bytes.len() > MAX_V1_TX_BYTES {
        return Err(RailError::Protocol(format!(
            "SIMD-0385 v1 wire size {} exceeds {} byte limit",
            tx_bytes.len(),
            MAX_V1_TX_BYTES
        )));
    }
    if tx_bytes.len() < 42 {
        return Err(RailError::Protocol("v1 transaction truncated".to_string()));
    }

    let num_req_sigs = tx_bytes[1] as usize;
    let num_ro_signed = tx_bytes[2] as usize;
    let num_ro_unsigned = tx_bytes[3] as usize;
    if num_req_sigs == 0 || num_req_sigs > 12 || num_ro_signed >= num_req_sigs {
        return Err(RailError::Protocol(
            "v1 transaction invalid LegacyHeader signer counts".to_string(),
        ));
    }

    let config_mask = u32::from_le_bytes(tx_bytes[4..8].try_into().expect("4B"));
    let recent_blockhash: [u8; 32] = tx_bytes[8..40].try_into().expect("32B");
    let num_instructions = tx_bytes[40] as usize;
    let num_addresses = tx_bytes[41] as usize;
    if num_instructions > 64 || num_addresses > 64 || num_addresses < num_req_sigs + num_ro_unsigned
    {
        return Err(RailError::Protocol(
            "v1 transaction violates SIMD-0385 account/instruction count bounds".to_string(),
        ));
    }

    let mut cur = 42usize;
    let addr_bytes_len = num_addresses * 32;
    if cur + addr_bytes_len > tx_bytes.len() {
        return Err(RailError::Protocol("v1 addresses truncated".to_string()));
    }
    let mut addresses = Vec::with_capacity(num_addresses);
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..num_addresses {
        let arr: [u8; 32] = tx_bytes[cur..cur + 32].try_into().expect("32B");
        if !seen.insert(arr) {
            return Err(RailError::Protocol(
                "v1 transaction contains duplicate addresses".to_string(),
            ));
        }
        addresses.push(SolanaPubkey::new(arr));
        cur += 32;
    }

    let num_cfg = config_mask.count_ones() as usize;
    if cur + num_cfg * 4 > tx_bytes.len() {
        return Err(RailError::Protocol("v1 ConfigValues truncated".to_string()));
    }
    let mut raw_cfg = Vec::with_capacity(num_cfg);
    for _ in 0..num_cfg {
        raw_cfg.push(tx_bytes[cur..cur + 4].try_into().expect("4B"));
        cur += 4;
    }
    let v1_config = TxV1Config::decode(config_mask, &raw_cfg)?;

    if cur + num_instructions * 4 > tx_bytes.len() {
        return Err(RailError::Protocol(
            "v1 InstructionHeaders truncated".to_string(),
        ));
    }
    let mut ix_headers = Vec::with_capacity(num_instructions);
    for _ in 0..num_instructions {
        let prog_idx = tx_bytes[cur] as usize;
        let n_accs = tx_bytes[cur + 1] as usize;
        let n_data = u16::from_le_bytes(tx_bytes[cur + 2..cur + 4].try_into().expect("2B")) as usize;
        if prog_idx >= num_addresses {
            return Err(RailError::Protocol(
                "v1 instruction program index out of bounds".to_string(),
            ));
        }
        ix_headers.push((prog_idx, n_accs, n_data));
        cur += 4;
    }

    let mut instructions = Vec::with_capacity(num_instructions);
    for (prog_idx, n_accs, n_data) in ix_headers {
        if cur + n_accs + n_data > tx_bytes.len() {
            return Err(RailError::Protocol(
                "v1 InstructionPayloads truncated".to_string(),
            ));
        }
        let mut accounts = Vec::with_capacity(n_accs);
        for &acc_idx_u8 in &tx_bytes[cur..cur + n_accs] {
            let idx = acc_idx_u8 as usize;
            if idx >= num_addresses {
                return Err(RailError::Protocol(
                    "v1 instruction account index out of bounds".to_string(),
                ));
            }
            let is_signer = idx < num_req_sigs;
            let is_writable = if is_signer {
                idx < (num_req_sigs - num_ro_signed)
            } else {
                idx < (num_addresses - num_ro_unsigned)
            };
            accounts.push(SolanaAccountMeta {
                pubkey: addresses[idx],
                is_signer,
                is_writable,
            });
        }
        cur += n_accs;
        let data = tx_bytes[cur..cur + n_data].to_vec();
        cur += n_data;
        instructions.push(SolanaInstruction {
            program_id: addresses[prog_idx],
            accounts,
            data,
        });
    }

    let signable_end = cur;
    let sig_bytes_len = num_req_sigs * 64;
    if signable_end + sig_bytes_len != tx_bytes.len() {
        return Err(RailError::Protocol(format!(
            "v1 signature tail length mismatch: expected {} bytes total, got {}",
            signable_end + sig_bytes_len,
            tx_bytes.len()
        )));
    }

    let signable = &tx_bytes[..signable_end];
    let signers: Vec<SolanaPubkey> = addresses.iter().take(num_req_sigs).copied().collect();
    let mut signatures = Vec::with_capacity(num_req_sigs);
    for (i, signer_pk) in signers.iter().enumerate() {
        let sig_arr: [u8; 64] = tx_bytes[cur..cur + 64].try_into().expect("64B");
        cur += 64;
        if verify_payer_sig || i > 0 {
            let vk = VerifyingKey::from_bytes(&signer_pk.to_bytes())
                .map_err(|e| RailError::Crypto(format!("invalid v1 signer pubkey: {e}")))?;
            vk.verify(signable, &Ed25519Signature::from_bytes(&sig_arr))
                .map_err(|e| {
                    RailError::Crypto(format!("v1 Ed25519 signature verification failed: {e}"))
                })?;
        }
        signatures.push(sig_arr);
    }

    Ok((
        ParsedSignedTx {
            version: SolanaTxWireVersion::V1,
            wire_len: tx_bytes.len(),
            signers,
            signatures,
            recent_blockhash,
            instructions,
            alt_lookup_count: 0,
            v1_config: Some(v1_config),
        },
        signable.to_vec(),
        signable_end,
    ))
}

fn parse_legacy_or_v0_tx_inner(
    tx_bytes: &[u8],
    lookup_tables: &[AddressLookupTableAccount],
    verify_payer_sig: bool,
) -> Result<(ParsedSignedTx, Vec<u8>, usize), RailError> {
    if tx_bytes.len() > MAX_LEGACY_OR_V0_TX_BYTES {
        return Err(RailError::Protocol(format!(
            "Solana Legacy/v0 transaction wire size {} bytes exceeds hard {} byte MTU",
            tx_bytes.len(),
            MAX_LEGACY_OR_V0_TX_BYTES
        )));
    }

    let mut s = tx_bytes;
    let sig_count = decode_short_u16(&mut s)?;
    let slot0_offset = tx_bytes.len() - s.len();
    if sig_count == 0 || sig_count > 12 || s.len() < sig_count * 64 + 4 {
        return Err(RailError::Protocol(
            "invalid Legacy/v0 signature array".to_string(),
        ));
    }
    let mut signatures = Vec::with_capacity(sig_count);
    for _ in 0..sig_count {
        let arr: [u8; 64] = s[..64].try_into().expect("64B");
        signatures.push(arr);
        s = &s[64..];
    }

    let msg_bytes = s;
    let (version, is_v0) = if (s[0] & 0x80) != 0 {
        if s[0] != V0_MESSAGE_VERSION_PREFIX {
            return Err(RailError::Protocol(format!(
                "unsupported versioned message prefix 0x{:02x}",
                s[0]
            )));
        }
        s = &s[1..];
        (SolanaTxWireVersion::V0, true)
    } else {
        (SolanaTxWireVersion::Legacy, false)
    };

    if s.len() < 3 {
        return Err(RailError::Protocol("truncated message header".to_string()));
    }
    let num_req_sigs = s[0] as usize;
    let num_ro_signed = s[1] as usize;
    let num_ro_unsigned = s[2] as usize;
    s = &s[3..];
    if num_req_sigs != sig_count || num_ro_signed >= num_req_sigs {
        return Err(RailError::Protocol(
            "message header signature counts mismatch".to_string(),
        ));
    }

    let num_static_keys = decode_short_u16(&mut s)?;
    if s.len() < num_static_keys * 32 + 32 || num_static_keys < num_req_sigs + num_ro_unsigned {
        return Err(RailError::Protocol(
            "truncated static account keys".to_string(),
        ));
    }
    let mut static_keys = Vec::with_capacity(num_static_keys);
    for _ in 0..num_static_keys {
        let arr: [u8; 32] = s[..32].try_into().expect("32B");
        static_keys.push(SolanaPubkey::new(arr));
        s = &s[32..];
    }

    let recent_blockhash: [u8; 32] = s[..32].try_into().expect("32B");
    s = &s[32..];

    // Verify Ed25519 signatures over exact serialized message bytes.
    let signers: Vec<SolanaPubkey> = static_keys.iter().take(num_req_sigs).copied().collect();
    for (i, sig_arr) in signatures.iter().enumerate() {
        if verify_payer_sig || i > 0 {
            let vk = VerifyingKey::from_bytes(&static_keys[i].to_bytes())
                .map_err(|e| RailError::Crypto(format!("invalid signer pubkey: {e}")))?;
            vk.verify(msg_bytes, &Ed25519Signature::from_bytes(sig_arr))
                .map_err(|e| {
                    RailError::Crypto(format!(
                        "Legacy/v0 Ed25519 signature verification failed: {e}"
                    ))
                })?;
        }
    }

    let num_ixs = decode_short_u16(&mut s)?;
    let mut raw_ixs = Vec::with_capacity(num_ixs);
    for _ in 0..num_ixs {
        if s.is_empty() {
            return Err(RailError::Protocol("truncated instruction".to_string()));
        }
        let prog_idx = s[0] as usize;
        s = &s[1..];
        if prog_idx >= num_static_keys {
            return Err(RailError::Protocol(
                "instruction program_id_index must index static_account_keys".to_string(),
            ));
        }
        let acc_len = decode_short_u16(&mut s)?;
        if s.len() < acc_len {
            return Err(RailError::Protocol(
                "truncated instruction account indices".to_string(),
            ));
        }
        let acc_idxs = s[..acc_len].to_vec();
        s = &s[acc_len..];
        let data_len = decode_short_u16(&mut s)?;
        if s.len() < data_len {
            return Err(RailError::Protocol(
                "truncated instruction data".to_string(),
            ));
        }
        let data = s[..data_len].to_vec();
        s = &s[data_len..];
        raw_ixs.push((prog_idx, acc_idxs, data));
    }

    let mut loaded_writable = Vec::new();
    let mut loaded_readonly = Vec::new();
    let mut alt_lookup_count = 0usize;

    if is_v0 {
        alt_lookup_count = decode_short_u16(&mut s)?;
        for _ in 0..alt_lookup_count {
            if s.len() < 32 {
                return Err(RailError::Protocol("truncated ALT lookup key".to_string()));
            }
            let alt_key = SolanaPubkey::new(s[..32].try_into().expect("32B"));
            s = &s[32..];
            let w_len = decode_short_u16(&mut s)?;
            if s.len() < w_len {
                return Err(RailError::Protocol(
                    "truncated ALT writable indexes".to_string(),
                ));
            }
            let w_idxs = s[..w_len].to_vec();
            s = &s[w_len..];
            let r_len = decode_short_u16(&mut s)?;
            if s.len() < r_len {
                return Err(RailError::Protocol(
                    "truncated ALT readonly indexes".to_string(),
                ));
            }
            let r_idxs = s[..r_len].to_vec();
            s = &s[r_len..];

            let table = lookup_tables
                .iter()
                .find(|t| t.key == alt_key)
                .ok_or_else(|| {
                    RailError::Protocol(format!("missing ALT account {} for v0 resolution", alt_key))
                })?;
            for idx in w_idxs {
                let pk = *table.addresses.get(idx as usize).ok_or_else(|| {
                    RailError::Protocol(format!("ALT {} writable index {idx} out of bounds", alt_key))
                })?;
                loaded_writable.push(pk);
            }
            for idx in r_idxs {
                let pk = *table.addresses.get(idx as usize).ok_or_else(|| {
                    RailError::Protocol(format!("ALT {} readonly index {idx} out of bounds", alt_key))
                })?;
                loaded_readonly.push(pk);
            }
        }
    }

    if !s.is_empty() {
        return Err(RailError::Protocol(format!(
            "unexpected {} trailing bytes in Legacy/v0 transaction",
            s.len()
        )));
    }

    let mut all_keys = static_keys.clone();
    let dynamic_writable_start = all_keys.len();
    all_keys.extend_from_slice(&loaded_writable);
    let dynamic_readonly_start = all_keys.len();
    all_keys.extend_from_slice(&loaded_readonly);

    let mut instructions = Vec::with_capacity(raw_ixs.len());
    for (prog_idx, acc_idxs, data) in raw_ixs {
        let mut accounts = Vec::with_capacity(acc_idxs.len());
        for idx_u8 in acc_idxs {
            let idx = idx_u8 as usize;
            if idx >= all_keys.len() {
                return Err(RailError::Protocol(
                    "instruction account index out of bounds".to_string(),
                ));
            }
            let (is_signer, is_writable) = if idx < num_static_keys {
                let is_signer = idx < num_req_sigs;
                let is_writable = if is_signer {
                    idx < (num_req_sigs - num_ro_signed)
                } else {
                    idx < (num_static_keys - num_ro_unsigned)
                };
                (is_signer, is_writable)
            } else if idx < dynamic_readonly_start {
                debug_assert!(idx >= dynamic_writable_start);
                (false, true)
            } else {
                (false, false)
            };
            accounts.push(SolanaAccountMeta {
                pubkey: all_keys[idx],
                is_signer,
                is_writable,
            });
        }
        instructions.push(SolanaInstruction {
            program_id: static_keys[prog_idx],
            accounts,
            data,
        });
    }

    Ok((
        ParsedSignedTx {
            version,
            wire_len: tx_bytes.len(),
            signers,
            signatures,
            recent_blockhash,
            instructions,
            alt_lookup_count,
            v1_config: None,
        },
        msg_bytes.to_vec(),
        slot0_offset,
    ))
}

fn decode_short_u16(slice: &mut &[u8]) -> Result<usize, RailError> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for _ in 0..3 {
        if slice.is_empty() {
            return Err(RailError::Protocol("truncated short_u16".to_string()));
        }
        let b = slice[0];
        *slice = &slice[1..];
        val |= ((b & 0x7F) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(RailError::Protocol("invalid short_u16".to_string()))
}

fn encode_short_u16(mut val: usize, out: &mut Vec<u8>) -> Result<(), RailError> {
    if val > u16::MAX as usize {
        return Err(RailError::Protocol("short_u16 overflow".to_string()));
    }
    loop {
        let mut elem = (val & 0x7F) as u8;
        val >>= 7;
        if val == 0 {
            out.push(elem);
            break;
        }
        elem |= 0x80;
        out.push(elem);
    }
    Ok(())
}

/// Returns the native SOL pseudo-mint pubkey (`11111111111111111111111111111112`).
pub fn sol_mint_pubkey() -> SolanaPubkey {
    SolanaPubkey::from_base58(PRIVACY_CASH_SOL_MINT_STR).expect("static SOL mint")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PRIVACY_CASH_DEVNET_PROGRAM_ID;

    #[test]
    fn pda_derivation_matches_live_verified_devnet_privacy_cash_addresses() {
        // Verified directly against live Solana Devnet RPC accounts owned by
        // `ATZj4jZ4FFzkvAcvk27DW9GRkgSbFnHo49fKKPQXU7VS` (on-chain `bump=254` for `merkle_tree`,
        // `bump=255` for `global_config`). Note: the comment in upstream `initialize_devnet.ts:40`
        // was from an older deployment prior to `ATZj4jZ4...`.
        let devnet_prog =
            SolanaPubkey::from_base58(PRIVACY_CASH_DEVNET_PROGRAM_ID).expect("devnet prog");
        let (tree_pda, tree_bump) = derive_sol_tree_pda(&devnet_prog).expect("tree pda");
        let (tree_token_pda, tree_token_bump) =
            derive_tree_token_pda(&devnet_prog).expect("tree token pda");
        let (gc_pda, gc_bump) = derive_global_config_pda(&devnet_prog).expect("global config pda");

        assert_eq!(
            tree_pda.to_base58(),
            "44TbLQTVgskGPCJRM7YhP4mAZRv17jbrEYGV2d3vDk3G"
        );
        assert_eq!(tree_bump, 254);
        assert!(!tree_pda.is_on_curve());

        assert_eq!(
            tree_token_pda.to_base58(),
            "2vh8hWQN6GgvXM2nzguevGtjuHYoYR2MYnMKG59c1yUw"
        );
        assert_eq!(tree_token_bump, 255);
        assert!(!tree_token_pda.is_on_curve());

        assert_eq!(
            gc_pda.to_base58(),
            "7961oMPmSAizEmiLYKDEyJLcCnfiwjMJY6P5jJHbweeG"
        );
        assert_eq!(gc_bump, 255);
        assert!(!gc_pda.is_on_curve());
    }

    #[test]
    fn ext_data_hash_matches_official_groth16_test_endianness_vector() {
        // Exact official vector from `anchor/programs/zkcash/tests/unit/groth16_test.rs:278-287`.
        let computed_hash: [u8; 32] = [
            114, 47, 77, 7, 112, 57, 94, 210, 93, 75, 192, 50, 183, 228, 5, 111, 228, 58, 178, 60,
            144, 169, 10, 46, 109, 93, 171, 65, 192, 33, 201, 204,
        ];
        let expected_proof_be: [u8; 32] = [
            11, 55, 231, 244, 188, 228, 220, 198, 76, 201, 146, 182, 54, 172, 217, 111, 206, 54,
            67, 149, 75, 218, 137, 24, 194, 214, 99, 32, 71, 77, 47, 110,
        ];

        let fr = Fr::from_le_bytes_mod_order(&computed_hash);
        assert_eq!(fr_to_be_bytes(&fr), expected_proof_be);
    }

    #[test]
    fn check_public_amount_enforces_exact_onchain_utils_rs_rules() {
        // Positive deposit: public_amount = ext_amount - fee
        let dep_fr = compute_public_amount_fr(100, 10).expect("deposit");
        assert!(check_public_amount(100, 10, &fr_to_be_bytes(&dep_fr)));

        // Negative withdrawal: public_amount = -(abs(ext_amount) + fee) mod Fr
        let wd_fr = compute_public_amount_fr(-100, 10).expect("withdraw");
        assert!(check_public_amount(-100, 10, &fr_to_be_bytes(&wd_fr)));

        // Critical verified finding (`utils.rs:111`): ext_amount == 0 is ALWAYS rejected!
        assert!(compute_public_amount_fr(0, 0).is_err());
        assert!(!check_public_amount(0, 0, &[0u8; 32]));
        assert!(compute_public_amount_fr(100, 100).is_err());
        assert!(compute_public_amount_fr(i64::MIN, 0).is_err());

        // Micro-withdrawal (-1, fee) IS accepted on-chain.
        let micro_fr = compute_public_amount_fr(-1, 2_000_000).expect("micro");
        assert!(check_public_amount(-1, 2_000_000, &fr_to_be_bytes(&micro_fr)));
    }

    #[test]
    fn transact_instruction_roundtrip_and_anchor_event_log_parsing() {
        let proof = OnChainProof {
            proof_a: [1u8; 64],
            proof_b: [2u8; 128],
            proof_c: [3u8; 64],
            root: [4u8; 32],
            public_amount: [5u8; 32],
            ext_data_hash: [6u8; 32],
            input_nullifiers: [[7u8; 32], [8u8; 32]],
            output_commitments: [[9u8; 32], [10u8; 32]],
        };
        let ext = ExtDataMinified {
            ext_amount: -10_000_000_000,
            fee: 41_144_005,
        };
        let ix_data = serialize_transact_ix_data(&proof, ext, b"enc-out-1", b"enc-out-2", false)
            .expect("serialize");
        let parsed = parse_transact_ix_data(&ix_data)
            .expect("parse")
            .expect("matched transact");
        assert!(!parsed.is_spl);
        assert_eq!(parsed.proof, proof);
        assert_eq!(parsed.ext_data, ext);
        assert_eq!(parsed.encrypted_output1, b"enc-out-1");
        assert_eq!(parsed.encrypted_output2, b"enc-out-2");

        // Test Anchor `CommitmentData` event decoding from `Program data:` log.
        #[derive(BorshSerialize)]
        struct EmitSol {
            index: u64,
            commitment: [u8; 32],
            encrypted_output: Vec<u8>,
        }
        let mut raw = anchor_event_discriminator("CommitmentData").to_vec();
        EmitSol {
            index: 42,
            commitment: [0xABu8; 32],
            encrypted_output: b"cipher42".to_vec(),
        }
        .serialize(&mut raw)
        .expect("borsh");
        let logs = vec![
            "Program 9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD invoke [1]".to_string(),
            format!("Program data: {}", BASE64.encode(&raw)),
            "Program 9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD success".to_string(),
        ];
        let events = parse_commitment_events_from_logs(&logs).expect("events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].index, 42);
        assert_eq!(events[0].commitment, [0xABu8; 32]);
        assert_eq!(events[0].encrypted_output, b"cipher42");
        assert!(events[0].mint_address.is_none());
    }

    #[test]
    fn alt_roundtrip_v0_sol_and_spl_deposits_fit_under_1232_bytes_and_v1_validates() {
        use crate::assets::{resolve_asset_by_symbol, PRIVACY_CASH_SOL_MINT_STR};
        use crate::encryption::encrypt_utxo_v2;
        use crate::utxo::PrivacyCashKeyBundle;
        use crate::{PRIVACY_CASH_MAINNET_ALT, PRIVACY_CASH_MAINNET_PROGRAM_ID};
        use zk_wallet_core::{NetworkKind, ShieldedVaultKeys};

        let prog = SolanaPubkey::from_base58(PRIVACY_CASH_MAINNET_PROGRAM_ID).expect("prog");
        let alt_key = SolanaPubkey::from_base58(PRIVACY_CASH_MAINNET_ALT).expect("alt");
        let fee_recipient =
            SolanaPubkey::from_base58(PRIVACY_CASH_HOSTED_FEE_RECIPIENT).expect("fee");
        let usdc_mint = resolve_asset_by_symbol("USDC")
            .expect("usdc")
            .mint_pubkey(NetworkKind::Mainnet);

        let (sol_tree, _) = derive_sol_tree_pda(&prog).expect("sol tree");
        let (usdc_tree, _) = derive_spl_tree_pda(&prog, &usdc_mint).expect("usdc tree");
        let (tree_token, _) = derive_tree_token_pda(&prog).expect("tree token");
        let (global_config, _) = derive_global_config_pda(&prog).expect("gc");
        let usdc_tree_ata = derive_associated_token_address(&global_config, &usdc_mint).expect("ata");
        let usdc_fee_ata = derive_associated_token_address(&fee_recipient, &usdc_mint).expect("fata");

        // Build an ALT mirroring Privacy Cash's Mainnet ALT (`create_alt_mainnet.ts:196-216`).
        let alt = AddressLookupTableAccount {
            key: alt_key,
            deactivation_slot: u64::MAX,
            last_extended_slot: 350_000_000,
            last_extended_slot_start_index: 0,
            authority: Some(fee_recipient),
            addresses: vec![
                prog,
                sol_tree,
                usdc_tree,
                tree_token,
                global_config,
                fee_recipient,
                SolanaPubkey::from_base58(SYSTEM_PROGRAM_ID_STR).expect("sys"),
                SolanaPubkey::from_base58(COMPUTE_BUDGET_PROGRAM_ID_STR).expect("cb"),
                SolanaPubkey::from_base58(SPL_TOKEN_PROGRAM_ID_STR).expect("tok"),
                SolanaPubkey::from_base58(SPL_ASSOCIATED_TOKEN_PROGRAM_ID_STR).expect("atap"),
                usdc_mint,
                usdc_tree_ata,
                usdc_fee_ata,
            ],
        };

        // Verify exact 56-byte header + N*32B binary roundtrip.
        let alt_raw = alt.to_account_data().expect("alt serialize");
        assert_eq!(alt_raw.len(), LOOKUP_TABLE_META_SIZE + alt.addresses.len() * 32);
        let alt_decoded =
            AddressLookupTableAccount::from_account_data(alt_key, &alt_raw).expect("alt decode");
        assert_eq!(alt_decoded, alt);

        let keys = PrivacyCashKeyBundle::derive_from_vault_keys(
            &ShieldedVaultKeys::derive_from_mnemonic(
                &ShieldedVaultKeys::generate_24_word_mnemonic().expect("m"),
            )
            .expect("vk"),
        )
        .expect("pc");

        // Use worst-case 128-bit blinding (max 39 decimal digits) and large amount/index!
        let max_128_blinding = Fr::from_be_bytes_mod_order(&[0xFFu8; 16]);
        let sol_mint = SolanaPubkey::from_base58(PRIVACY_CASH_SOL_MINT_STR).expect("sol");
        let sol_out0 = ShieldedUtxo {
            amount: 999_999_999_999,
            blinding: max_128_blinding,
            pubkey: keys.utxo_keypair_v2().pubkey_fr(),
            leaf_index: 12_345_678,
            mint: sol_mint,
            version: crate::utxo::UtxoKeyVersion::V2,
        };
        let sol_out1 = ShieldedUtxo {
            amount: 0,
            blinding: max_128_blinding,
            pubkey: keys.utxo_keypair_v2().pubkey_fr(),
            leaf_index: 12_345_679,
            mint: sol_mint,
            version: crate::utxo::UtxoKeyVersion::V2,
        };
        let sol_enc1 = encrypt_utxo_v2(&keys, &sol_out0).expect("sol enc1");
        let sol_enc2 = encrypt_utxo_v2(&keys, &sol_out1).expect("sol enc2");

        let usdc_out0 = ShieldedUtxo {
            amount: 999_999_999_999,
            blinding: max_128_blinding,
            pubkey: keys.utxo_keypair_v2().pubkey_fr(),
            leaf_index: 12_345_678,
            mint: usdc_mint,
            version: crate::utxo::UtxoKeyVersion::V2,
        };
        let usdc_out1 = ShieldedUtxo {
            amount: 0,
            blinding: max_128_blinding,
            pubkey: keys.utxo_keypair_v2().pubkey_fr(),
            leaf_index: 12_345_679,
            mint: usdc_mint,
            version: crate::utxo::UtxoKeyVersion::V2,
        };
        let usdc_enc1 = encrypt_utxo_v2(&keys, &usdc_out0).expect("usdc enc1");
        let usdc_enc2 = encrypt_utxo_v2(&keys, &usdc_out1).expect("usdc enc2");

        let proof = OnChainProof {
            proof_a: [1u8; 64],
            proof_b: [2u8; 128],
            proof_c: [3u8; 64],
            root: [4u8; 32],
            public_amount: [5u8; 32],
            ext_data_hash: [6u8; 32],
            input_nullifiers: [[7u8; 32], [8u8; 32]],
            output_commitments: [[9u8; 32], [10u8; 32]],
        };

        let payer = SigningKey::from_bytes(&[0x33u8; 32]);
        let payer_pk = SolanaPubkey::new(payer.verifying_key().to_bytes());
        let payer_usdc_ata = derive_associated_token_address(&payer_pk, &usdc_mint).expect("pata");
        let bh = [0x99u8; 32];
        let cu_ix = build_compute_unit_limit_ix(400_000);

        let sol_ix = build_sol_transact_instruction(
            &prog,
            &proof,
            ExtDataMinified {
                ext_amount: 10_000_000_000,
                fee: 0,
            },
            &sol_enc1,
            &sol_enc2,
            &fee_recipient,
            &fee_recipient,
            &payer_pk,
        )
        .expect("sol ix");

        let spl_ix = build_spl_transact_instruction(
            &prog,
            &usdc_mint,
            &proof,
            ExtDataMinified {
                ext_amount: 1_000_000_000,
                fee: 0,
            },
            &usdc_enc1,
            &usdc_enc2,
            &payer_pk,
            &payer_usdc_ata,
            &fee_recipient,
            &usdc_fee_ata,
            &usdc_fee_ata,
        )
        .expect("spl ix");

        // 1. Uncompressed Legacy & no-ALT v0 MUST be rejected for exceeding Solana's 1,232B MTU!
        assert!(compile_and_sign_legacy_tx(&payer, &bh, &[cu_ix.clone(), sol_ix.clone()]).is_err());
        assert!(compile_and_sign_legacy_tx(&payer, &bh, &[cu_ix.clone(), spl_ix.clone()]).is_err());
        assert!(
            compile_and_sign_v0_tx(&payer, &bh, &[cu_ix.clone(), spl_ix.clone()], &[]).is_err()
        );

        // 2. Versioned v0 + ALT MUST fit strictly <= 1,232 bytes for BOTH SOL and SPL deposits!
        let (sol_v0_tx, _) = compile_and_sign_v0_tx(
            &payer,
            &bh,
            &[cu_ix.clone(), sol_ix.clone()],
            std::slice::from_ref(&alt),
        )
        .expect("SOL v0+ALT deposit must fit <= 1232 B");
        assert!(
            sol_v0_tx.len() <= MAX_LEGACY_OR_V0_TX_BYTES,
            "SOL v0+ALT deposit {} B > 1232 B",
            sol_v0_tx.len()
        );
        let sol_parsed = parse_and_verify_signed_tx(&sol_v0_tx, std::slice::from_ref(&alt))
            .expect("verify sol v0");
        assert_eq!(sol_parsed.version, SolanaTxWireVersion::V0);
        assert_eq!(sol_parsed.alt_lookup_count, 1);
        assert_eq!(sol_parsed.instructions[1], sol_ix);

        let (spl_v0_tx, _) = compile_and_sign_v0_tx(
            &payer,
            &bh,
            &[cu_ix.clone(), spl_ix.clone()],
            std::slice::from_ref(&alt),
        )
        .expect("SPL v0+ALT deposit must fit <= 1232 B");
        assert!(
            spl_v0_tx.len() <= MAX_LEGACY_OR_V0_TX_BYTES,
            "SPL v0+ALT deposit {} B > 1232 B",
            spl_v0_tx.len()
        );
        let spl_parsed = parse_and_verify_signed_tx(&spl_v0_tx, std::slice::from_ref(&alt))
            .expect("verify spl v0");
        assert_eq!(spl_parsed.version, SolanaTxWireVersion::V0);
        assert_eq!(spl_parsed.alt_lookup_count, 1);
        assert_eq!(spl_parsed.instructions[1], spl_ix);

        // 3. SIMD-0385 Transaction v1 (0x81, <= 4096 B) works cleanly WITHOUT any ALT!
        let v1_cfg = TxV1Config::privacy_cash_default();
        let (spl_v1_tx, _) =
            compile_and_sign_v1_tx(&payer, &bh, &[cu_ix, spl_ix.clone()], v1_cfg)
                .expect("SPL v1 deposit must fit <= 4096 B");
        assert_eq!(spl_v1_tx[0], SIMD0385_TX_V1_VERSION_BYTE);
        assert!(spl_v1_tx.len() <= MAX_V1_TX_BYTES);
        let v1_parsed = parse_and_verify_signed_tx(&spl_v1_tx, &[]).expect("verify spl v1");
        assert_eq!(v1_parsed.version, SolanaTxWireVersion::V1);
        assert_eq!(v1_parsed.v1_config, Some(v1_cfg));
        assert_eq!(v1_parsed.instructions.len(), 1); // ComputeBudgetProgram no-op stripped!
        assert_eq!(v1_parsed.instructions[0], spl_ix);

        println!(
            "VERIFIED WIRE SIZES (128-bit blinding worst-case): SOL v0+ALT={} B, SPL v0+ALT={} B (MTU 1232 B), SPL v1(no ALT)={} B (MTU 4096 B)",
            sol_v0_tx.len(),
            spl_v0_tx.len(),
            spl_v1_tx.len()
        );

        // 4. Tampering 1 byte in either v0 or v1 MUST fail Ed25519 signature verification!
        let mut tampered_v0 = spl_v0_tx.clone();
        let v0_mid = tampered_v0.len() / 2;
        tampered_v0[v0_mid] ^= 0x01;
        assert!(parse_and_verify_signed_tx(&tampered_v0, &[alt]).is_err());

        let mut tampered_v1 = spl_v1_tx.clone();
        let v1_mid = tampered_v1.len() / 2;
        tampered_v1[v1_mid] ^= 0x01;
        assert!(parse_and_verify_signed_tx(&tampered_v1, &[]).is_err());
    }
}
