//! Local native multi-threaded Rust Groth16 prover (`transaction2.wasm` / `transaction2.zkey`).
//!
//! Security guarantee: private witness inputs (spending keys, note amounts, blinding factors,
//! Merkle paths) NEVER leave the local device — zero remote provers.

pub mod artifacts;
pub mod prover;
pub mod witness;
pub mod zkey;

pub use artifacts::{
    sha256_file_hex, verify_circuit_artifacts, CircuitArtifactInspection, CircuitArtifactManager,
    CircuitArtifactManifest, CircuitArtifactSource, CircuitArtifactSpec, CircuitArtifactState,
    StagedArtifactFile, EXPECTED_WASM_APPROX_BYTES, EXPECTED_ZKEY_APPROX_BYTES,
    OFFICIAL_PRIVACY_CASH_WASM_URL, OFFICIAL_PRIVACY_CASH_ZKEY_URL, PRIVACY_CASH_WASM_EXACT_BYTES,
    PRIVACY_CASH_WASM_FILENAME, PRIVACY_CASH_WASM_SHA256, PRIVACY_CASH_ZKEY_EXACT_BYTES,
    PRIVACY_CASH_ZKEY_FILENAME, PRIVACY_CASH_ZKEY_SHA256,
};
pub use prover::{
    encode_proof_bundle, verify_solana_proof_bundle, CircomReduction, NativePrivacyCashProver,
};
pub use witness::CircomWasmWitnessCalculator;
pub use zkey::{
    decode_g1_be, decode_g2_eip197_be, encode_g1_be, encode_g2_eip197_be, fr_from_be_strict,
    fr_to_be, parse_snarkjs_zkey, privacy_cash_onchain_verifying_key, verify_vk_matches_onchain,
    ParsedZkey, ONCHAIN_VK_NR_PUBINPUTS,
};

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors returned by local artifact verification, witness generation, and Groth16 proving.
#[derive(Debug, Error)]
pub enum ProverError {
    #[error("circuit artifact missing at path: {0}")]
    MissingArtifact(PathBuf),

    #[error("SHA-256 integrity mismatch for {artifact}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        artifact: String,
        expected: String,
        actual: String,
    },

    #[error("byte size mismatch for {artifact}: expected exact {expected} bytes, got {actual}")]
    SizeMismatch {
        artifact: String,
        expected: u64,
        actual: u64,
    },

    #[error("I/O error reading circuit artifact: {0}")]
    Io(String),

    #[error("invalid witness input: {0}")]
    InvalidWitnessInput(String),

    #[error("Circom WASM witness calculation failed: {0}")]
    Witness(String),

    #[error("SnarkJS zkey parsing failed: {0}")]
    ZkeyParse(String),

    #[error("zkey verifying key does not match Privacy Cash on-chain VERIFYING_KEY")]
    VerifyingKeyMismatch,

    #[error("Groth16 proving failed: {0}")]
    ProvingFailed(String),

    #[error("generated proof failed mandatory local on-chain VK pairing self-check")]
    SelfVerificationFailed,

    #[error("invalid proof byte encoding: {0}")]
    InvalidProofFormat(String),
}

/// Proof bytes returned by the local BN254 Groth16 prover (64B G1 A, 128B G2 B, 64B G1 C,
/// plus 7 big-endian 32-byte BN254 public inputs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Groth16ProofBundle {
    pub proof_a: Vec<u8>,
    pub proof_b: Vec<u8>,
    pub proof_c: Vec<u8>,
    pub public_inputs: Vec<[u8; 32]>,
}

/// Trait implemented by the local multi-threaded Rust Groth16 prover.
///
/// Witness payloads are passed inside `Zeroizing<Vec<u8>>` so private inputs are wiped from RAM
/// immediately after proving.
pub trait LocalGroth16Prover: Send + Sync {
    fn verify_artifacts(&self) -> Result<(), ProverError>;

    fn prove_transact_2in2out(
        &self,
        witness_json: Zeroizing<Vec<u8>>,
    ) -> Result<Groth16ProofBundle, ProverError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;

    /// Official Privacy Cash proof vector from
    /// `Privacy-Cash/privacy-cash/anchor/programs/zkcash/tests/unit/groth16_test.rs:12-61`.
    const OFFICIAL_PROOF_A: [u8; 64] = [
        33, 176, 101, 34, 69, 225, 121, 7, 75, 118, 155, 230, 240, 148, 177, 70, 99, 90, 162, 126,
        87, 113, 101, 157, 129, 98, 119, 140, 178, 220, 223, 122, 42, 93, 51, 152, 119, 241, 116,
        56, 93, 200, 108, 194, 135, 57, 47, 7, 74, 149, 72, 215, 103, 26, 163, 253, 6, 50, 9, 231,
        148, 41, 211, 13,
    ];
    const OFFICIAL_PROOF_B: [u8; 128] = [
        28, 69, 92, 80, 191, 61, 65, 166, 65, 16, 144, 119, 255, 160, 145, 2, 30, 88, 182, 169, 63,
        180, 68, 166, 105, 176, 38, 156, 166, 97, 222, 156, 5, 234, 80, 151, 207, 227, 105, 13, 16,
        198, 227, 11, 68, 95, 221, 154, 8, 182, 177, 87, 153, 67, 253, 4, 156, 48, 177, 155, 30,
        88, 178, 98, 32, 167, 163, 62, 173, 34, 110, 201, 42, 191, 119, 199, 125, 58, 227, 36, 66,
        55, 152, 156, 185, 137, 154, 2, 41, 216, 225, 156, 81, 200, 80, 251, 41, 67, 206, 85, 6,
        214, 224, 15, 88, 73, 79, 202, 181, 35, 139, 77, 253, 193, 117, 165, 85, 234, 148, 18, 251,
        156, 15, 11, 131, 100, 88, 217,
    ];
    const OFFICIAL_PROOF_C: [u8; 64] = [
        9, 98, 181, 114, 139, 22, 71, 4, 210, 99, 210, 2, 209, 196, 194, 133, 94, 114, 55, 225, 10,
        171, 202, 249, 174, 228, 199, 10, 100, 115, 119, 40, 36, 73, 23, 170, 47, 236, 126, 81, 98,
        255, 93, 225, 55, 13, 14, 63, 18, 66, 64, 204, 154, 139, 54, 91, 85, 62, 65, 20, 120, 78,
        45, 195,
    ];
    const OFFICIAL_PUBLIC_INPUTS: [[u8; 32]; 7] = [
        [
            35, 32, 33, 165, 51, 76, 83, 64, 62, 43, 144, 45, 80, 2, 148, 32, 201, 8, 9, 187, 65,
            43, 198, 110, 43, 70, 151, 29, 126, 19, 55, 86,
        ],
        [
            48, 100, 78, 114, 225, 49, 160, 41, 184, 80, 69, 182, 129, 129, 88, 93, 40, 51, 232,
            72, 121, 185, 112, 145, 67, 225, 245, 147, 180, 101, 54, 1,
        ],
        [
            10, 72, 121, 237, 87, 62, 14, 224, 3, 149, 108, 134, 203, 123, 20, 155, 22, 150, 213,
            175, 200, 250, 183, 227, 27, 146, 56, 232, 215, 174, 24, 211,
        ],
        [
            47, 33, 196, 198, 7, 143, 191, 249, 108, 187, 250, 115, 104, 59, 79, 209, 49, 53, 243,
            59, 169, 49, 63, 242, 187, 239, 231, 229, 241, 202, 230, 214,
        ],
        [
            25, 194, 167, 199, 121, 112, 72, 102, 77, 28, 9, 25, 134, 178, 128, 76, 206, 219, 227,
            88, 58, 76, 27, 133, 168, 194, 12, 187, 16, 146, 229, 117,
        ],
        [
            15, 228, 113, 58, 51, 201, 233, 28, 56, 160, 107, 159, 70, 46, 119, 72, 70, 108, 196,
            189, 71, 204, 89, 173, 136, 147, 174, 215, 106, 61, 35, 201,
        ],
        [
            13, 107, 132, 53, 242, 134, 45, 10, 102, 33, 59, 68, 61, 13, 210, 252, 230, 78, 219,
            201, 232, 238, 149, 197, 58, 64, 125, 223, 202, 1, 185, 194,
        ],
    ];

    #[test]
    fn verifies_matching_and_rejects_tampered_circuit_artifacts() {
        let dir = std::env::temp_dir().join(format!("zk-prover-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let wasm = dir.join("transaction2.wasm");
        let zkey = dir.join("transaction2.zkey");

        {
            let mut f = File::create(&wasm).expect("create wasm");
            f.write_all(b"dummy-wasm-bytes").expect("write wasm");
        }
        {
            let mut f = File::create(&zkey).expect("create zkey");
            f.write_all(b"dummy-zkey-bytes").expect("write zkey");
        }

        let wasm_hash = sha256_file_hex(&wasm).expect("wasm hash");
        let zkey_hash = sha256_file_hex(&zkey).expect("zkey hash");

        let manifest = CircuitArtifactManifest {
            wasm_path: wasm.clone(),
            wasm_sha256_hex: wasm_hash,
            zkey_path: zkey.clone(),
            zkey_sha256_hex: zkey_hash,
        };
        assert!(verify_circuit_artifacts(&manifest).is_ok());

        let mut tampered = manifest;
        tampered.zkey_sha256_hex = "00".repeat(32);
        assert!(matches!(
            verify_circuit_artifacts(&tampered),
            Err(ProverError::ChecksumMismatch { artifact, .. }) if artifact == "transaction2.zkey"
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn official_privacy_cash_groth16_vector_verifies_and_rejects_tampering() {
        let bundle = Groth16ProofBundle {
            proof_a: OFFICIAL_PROOF_A.to_vec(),
            proof_b: OFFICIAL_PROOF_B.to_vec(),
            proof_c: OFFICIAL_PROOF_C.to_vec(),
            public_inputs: OFFICIAL_PUBLIC_INPUTS.to_vec(),
        };
        assert!(
            verify_solana_proof_bundle(&bundle).expect("verify official vector"),
            "official Privacy Cash proof vector must verify against pinned on-chain VK"
        );

        // Adversarial: flip 1 bit in public input -> must fail pairing verification.
        let mut tampered = bundle.clone();
        tampered.public_inputs[1][31] ^= 1;
        assert!(
            !verify_solana_proof_bundle(&tampered).expect("verify tampered"),
            "tampered public input must fail pairing verification"
        );

        // Adversarial: public input >= Fr::MODULUS -> must fail strictly.
        let mut overflow_input = bundle;
        overflow_input.public_inputs[0] = [0xFFu8; 32];
        assert!(verify_solana_proof_bundle(&overflow_input).is_err());
    }
}
