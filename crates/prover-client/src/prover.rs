//! Native multi-threaded Rust BN254 Groth16 prover (`ark-groth16` + `CircomReduction`).
//!
//! Security guarantees:
//! - Witness calculation (`wasmi`) and Groth16 proving (`ark-groth16` + `rayon`) run 100% locally.
//! - Private witness inputs never leave local memory and are wiped with `Zeroizing`.
//! - Every generated proof is locally pairing-verified against Privacy Cash's exact on-chain
//!   `VERIFYING_KEY` before returning.

use crate::artifacts::{verify_circuit_artifacts, CircuitArtifactManifest};
use crate::witness::CircomWasmWitnessCalculator;
use crate::zkey::{
    decode_g1_be, decode_g2_eip197_be, encode_g1_be, encode_g2_eip197_be, fr_from_be_strict,
    fr_to_be, parse_snarkjs_zkey, privacy_cash_onchain_verifying_key, verify_vk_matches_onchain,
    ParsedZkey, ONCHAIN_VK_NR_PUBINPUTS,
};
use crate::{Groth16ProofBundle, LocalGroth16Prover, ProverError};
use ark_bn254::{Bn254, Fr};
use ark_ec::AffineRepr;
use ark_ff::{PrimeField, UniformRand, Zero};
use ark_groth16::r1cs_to_qap::{evaluate_constraint, R1CSToQAP};
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_relations::r1cs::{ConstraintMatrices, ConstraintSystemRef, Result as R1CSResult, SynthesisError};
use rand::rngs::OsRng;
use rayon::prelude::*;
use std::fs::File;
use std::io::BufReader;
use zeroize::Zeroizing;

/// Circom / SnarkJS-compatible R1CS-to-QAP reduction matching SnarkJS `.zkey` Lagrange-shifted `H` points.
pub struct CircomReduction;

impl R1CSToQAP for CircomReduction {
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        _cs: ConstraintSystemRef<F>,
        _t: &F,
    ) -> R1CSResult<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize)> {
        // Prover-only reduction for pre-built SnarkJS `.zkey` artifacts.
        Err(SynthesisError::Unsatisfiable)
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &ConstraintMatrices<F>,
        _num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> R1CSResult<Vec<F>> {
        // SnarkJS `.zkey` section 4 already includes the public-input constraints, so
        // `domain_size` is the next power of two >= `num_constraints`.
        let domain =
            Radix2EvaluationDomain::<F>::new(num_constraints).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let domain_size = domain.size();

        // Evaluate A(w), B(w), and C(w) = A(w) * B(w) in parallel across all constraints.
        let mut a = vec![F::zero(); domain_size];
        let mut b = vec![F::zero(); domain_size];
        let mut c = vec![F::zero(); domain_size];

        a[..num_constraints]
            .par_iter_mut()
            .zip(b[..num_constraints].par_iter_mut())
            .zip(c[..num_constraints].par_iter_mut())
            .enumerate()
            .for_each(|(i, ((a_i, b_i), c_i))| {
                let av = evaluate_constraint(&matrices.a[i], full_assignment);
                let bv = evaluate_constraint(&matrices.b[i], full_assignment);
                *a_i = av;
                *b_i = bv;
                *c_i = av * bv;
            });

        // Transform evaluations over domain N into monomial coefficients via iFFT.
        domain.ifft_in_place(&mut a);
        domain.ifft_in_place(&mut b);
        domain.ifft_in_place(&mut c);

        // Shift polynomial coefficients by the primitive 2N-th root of unity (SnarkJS odd-coset trick),
        // then evaluate on the shifted coset via FFT.
        let root_of_unity_2n = Radix2EvaluationDomain::<F>::new(2 * domain_size)
            .ok_or(SynthesisError::PolynomialDegreeTooLarge)?
            .group_gen;
        distribute_powers_parallel(&mut a, root_of_unity_2n);
        distribute_powers_parallel(&mut b, root_of_unity_2n);
        distribute_powers_parallel(&mut c, root_of_unity_2n);

        domain.fft_in_place(&mut a);
        domain.fft_in_place(&mut b);
        domain.fft_in_place(&mut c);

        // Compute H evaluations on the odd coset: h[i] = a[i] * b[i] - c[i].
        // SnarkJS `.zkey` section 9 stores H query points pre-transformed into the odd-coset
        // Lagrange basis (including the 1/Z(w_2n * w_n^i) = -1/2 factor), so `h` is passed
        // directly to the H MSM without an inverse FFT.
        a.par_iter_mut()
            .zip(b.par_iter())
            .zip(c.par_iter())
            .for_each(|((a_i, b_i), c_i)| {
                *a_i = (*a_i) * (*b_i) - (*c_i);
            });

        Ok(a)
    }

    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        _max_power: usize,
        _t: F,
        _zt: F,
        _delta_inverse: F,
    ) -> R1CSResult<Vec<F>> {
        Err(SynthesisError::Unsatisfiable)
    }
}

fn distribute_powers_parallel<F: PrimeField>(coeffs: &mut [F], g: F) {
    let chunk_size = (coeffs.len() / rayon::current_num_threads().max(1)).max(256);
    coeffs
        .par_chunks_mut(chunk_size)
        .enumerate()
        .for_each(|(chunk_idx, chunk)| {
            let start = (chunk_idx * chunk_size) as u64;
            let mut pow = g.pow([start]);
            for c in chunk.iter_mut() {
                *c *= pow;
                pow *= g;
            }
        });
}

/// Native multi-threaded Rust Groth16 prover for Privacy Cash `transaction2`.
pub struct NativePrivacyCashProver {
    manifest: CircuitArtifactManifest,
    witness_calc: CircomWasmWitnessCalculator,
    zkey: ParsedZkey,
    pvk: PreparedVerifyingKey<Bn254>,
}

impl NativePrivacyCashProver {
    /// Verifies SHA-256 checksums of `transaction2.wasm` and `transaction2.zkey`,
    /// loads both into memory, and cross-checks the `.zkey` verifying key against
    /// Privacy Cash's deployed on-chain `VERIFYING_KEY`.
    pub fn load_verified(manifest: CircuitArtifactManifest) -> Result<Self, ProverError> {
        verify_circuit_artifacts(&manifest)?;

        let wasm_bytes =
            std::fs::read(&manifest.wasm_path).map_err(|e| ProverError::Io(e.to_string()))?;
        let witness_calc = CircomWasmWitnessCalculator::from_wasm_bytes(&wasm_bytes)?;

        let zkey_file = File::open(&manifest.zkey_path).map_err(|e| ProverError::Io(e.to_string()))?;
        let mut reader = BufReader::new(zkey_file);
        let zkey = parse_snarkjs_zkey(&mut reader)?;

        verify_vk_matches_onchain(&zkey.proving_key.vk)?;
        let pvk = prepare_verifying_key(&zkey.proving_key.vk);

        Ok(Self {
            manifest,
            witness_calc,
            zkey,
            pvk,
        })
    }

    /// Returns the verified artifact manifest bound to this prover instance.
    pub fn manifest(&self) -> &CircuitArtifactManifest {
        &self.manifest
    }

    /// Returns circuit metadata (`n_vars`, `n_public`, `num_constraints`, `domain_size`).
    pub fn circuit_dimensions(&self) -> (usize, usize, usize, usize) {
        (
            self.zkey.matrices.num_instance_variables + self.zkey.matrices.num_witness_variables,
            self.zkey.num_inputs - 1,
            self.zkey.num_constraints,
            self.zkey.domain_size,
        )
    }

    /// Generates a verified Groth16 proof directly from JSON circuit inputs.
    pub fn prove_from_json(&self, witness_json: &[u8]) -> Result<Groth16ProofBundle, ProverError> {
        let mut full_assignment = self.witness_calc.calculate_witness_fr_from_json(witness_json)?;
        let expected_vars =
            self.zkey.matrices.num_instance_variables + self.zkey.matrices.num_witness_variables;
        if full_assignment.len() != expected_vars {
            return Err(ProverError::Witness(format!(
                "witness length mismatch: wasm produced {}, zkey expects {expected_vars}",
                full_assignment.len()
            )));
        }

        // Sample cryptographic blinding factors r, s from OS CSPRNG for zero-knowledge.
        let mut rng = OsRng;
        let r = Fr::rand(&mut rng);
        let s = Fr::rand(&mut rng);

        let proof_res = Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
            &self.zkey.proving_key,
            r,
            s,
            &self.zkey.matrices,
            self.zkey.num_inputs,
            self.zkey.num_constraints,
            &full_assignment,
        );

        let public_fr: Vec<Fr> = full_assignment[1..self.zkey.num_inputs].to_vec();

        // Wipe private witness scalars from RAM immediately after proving.
        for elem in full_assignment.iter_mut() {
            *elem = Fr::zero();
        }
        drop(full_assignment);

        let proof = proof_res.map_err(|e| ProverError::ProvingFailed(e.to_string()))?;

        // Mandatory local BN254 pairing self-check against on-chain VERIFYING_KEY before returning.
        let valid = Groth16::<Bn254>::verify_proof(&self.pvk, &proof, &public_fr)
            .map_err(|e| ProverError::ProvingFailed(format!("local pairing check failed: {e}")))?;
        if !valid {
            return Err(ProverError::SelfVerificationFailed);
        }

        let bundle = encode_proof_bundle(&proof, &public_fr);
        Ok(bundle)
    }
}

impl LocalGroth16Prover for NativePrivacyCashProver {
    fn verify_artifacts(&self) -> Result<(), ProverError> {
        verify_circuit_artifacts(&self.manifest)
    }

    fn prove_transact_2in2out(
        &self,
        witness_json: Zeroizing<Vec<u8>>,
    ) -> Result<Groth16ProofBundle, ProverError> {
        self.prove_from_json(&witness_json)
    }
}

/// Encodes an Arkworks BN254 Groth16 proof + 7 public inputs into Privacy Cash's exact
/// Solana on-chain wire layout:
/// - `proof_a`: 64B big-endian non-negated G1 (`zkcash::utils::verify_proof` negates on-chain)
/// - `proof_b`: 128B big-endian EIP-197 G2 (`[x.c1, x.c0, y.c1, y.c0]`)
/// - `proof_c`: 64B big-endian G1
/// - `public_inputs`: 7 × 32B big-endian BN254 `Fr` scalars
pub fn encode_proof_bundle(proof: &Proof<Bn254>, public_fr: &[Fr]) -> Groth16ProofBundle {
    Groth16ProofBundle {
        proof_a: encode_g1_be(&proof.a).to_vec(),
        proof_b: encode_g2_eip197_be(&proof.b).to_vec(),
        proof_c: encode_g1_be(&proof.c).to_vec(),
        public_inputs: public_fr.iter().map(fr_to_be).collect(),
    }
}

/// Verifies a Solana-wire-encoded `Groth16ProofBundle` locally against Privacy Cash's exact
/// deployed on-chain `VERIFYING_KEY` (mirrors `zkcash::utils::verify_proof` semantics).
pub fn verify_solana_proof_bundle(bundle: &Groth16ProofBundle) -> Result<bool, ProverError> {
    if bundle.proof_a.len() != 64 || bundle.proof_b.len() != 128 || bundle.proof_c.len() != 64 {
        return Err(ProverError::InvalidProofFormat(
            "proof_a/proof_b/proof_c must be 64/128/64 bytes".to_string(),
        ));
    }
    if bundle.public_inputs.len() != ONCHAIN_VK_NR_PUBINPUTS {
        return Err(ProverError::InvalidProofFormat(format!(
            "expected {ONCHAIN_VK_NR_PUBINPUTS} public inputs, got {}",
            bundle.public_inputs.len()
        )));
    }

    let a_bytes: [u8; 64] = bundle.proof_a.as_slice().try_into().expect("64B");
    let b_bytes: [u8; 128] = bundle.proof_b.as_slice().try_into().expect("128B");
    let c_bytes: [u8; 64] = bundle.proof_c.as_slice().try_into().expect("64B");

    let a = decode_g1_be(&a_bytes)?;
    let b = decode_g2_eip197_be(&b_bytes)?;
    let c = decode_g1_be(&c_bytes)?;
    if a.is_zero() || b.is_zero() || c.is_zero() {
        return Ok(false);
    }

    let mut public_fr = Vec::with_capacity(ONCHAIN_VK_NR_PUBINPUTS);
    for inp in &bundle.public_inputs {
        public_fr.push(fr_from_be_strict(inp)?);
    }

    let vk = privacy_cash_onchain_verifying_key()?;
    let pvk = prepare_verifying_key(&vk);
    let proof = Proof { a, b, c };
    Groth16::<Bn254>::verify_proof(&pvk, &proof, &public_fr)
        .map_err(|e| ProverError::ProvingFailed(e.to_string()))
}
