//! 100% Local Rust Poseidon Merkle Tree (height 26, 100-root ring buffer) & local Merkle proof generator.
//!
//! Eliminates `privacy-cash-sdk` Leak #2 (`GET /merkle/proofv2?commitments=...` timing link):
//! every Merkle root and 26-sibling inclusion proof is computed locally in native Rust using
//! `light-poseidon` Circom BN254 parameters matching Privacy Cash's deployed on-chain
//! `anchor/programs/zkcash/src/merkle_tree.rs` byte-for-byte.

use crate::{RailError, PRIVACY_CASH_MERKLE_HEIGHT};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use light_poseidon::parameters::bn254_x5;
use light_poseidon::{Poseidon, PoseidonBytesHasher, PoseidonHasher, PoseidonParameters};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

/// Verified on-chain root history ring buffer size (`lib.rs:82`).
pub const PRIVACY_CASH_ROOT_HISTORY_SIZE: usize = 100;

/// Maximum supported Circom BN254 Poseidon input arity (`1..=12` -> widths `2..=13`).
const MAX_CIRCOM_POSEIDON_INPUTS: usize = 12;

/// Dedicated stack size used strictly for one-time `bn254_x5::get_poseidon_parameters::<Fr>`
/// initialization so callers on constrained 1 MiB Windows threads never hit `STATUS_STACK_OVERFLOW`
/// from unoptimized debug monomorphizations of `light-poseidon`'s 43k-line parameter table.
const POSEIDON_INIT_THREAD_STACK_BYTES: usize = 4 * 1024 * 1024;

static CIRCOM_POSEIDON_PARAMS: [OnceLock<PoseidonParameters<Fr>>; MAX_CIRCOM_POSEIDON_INPUTS] =
    [const { OnceLock::new() }; MAX_CIRCOM_POSEIDON_INPUTS];

fn cached_circom_poseidon_hasher(nr_inputs: usize) -> Result<Poseidon<Fr>, RailError> {
    if nr_inputs == 0 || nr_inputs > MAX_CIRCOM_POSEIDON_INPUTS {
        return Err(RailError::Crypto(format!(
            "poseidon init({nr_inputs}) failed: supported input arity is 1..={MAX_CIRCOM_POSEIDON_INPUTS}"
        )));
    }
    let slot = &CIRCOM_POSEIDON_PARAMS[nr_inputs - 1];
    let params = match slot.get() {
        Some(cached) => cached,
        None => {
            let width = u8::try_from(nr_inputs + 1)
                .map_err(|_| RailError::Crypto(format!("poseidon width overflow for {nr_inputs}")))?;
            let built = std::thread::Builder::new()
                .name(format!("poseidon-init-t{width}"))
                .stack_size(POSEIDON_INIT_THREAD_STACK_BYTES)
                .spawn(move || bn254_x5::get_poseidon_parameters::<Fr>(width))
                .map_err(|e| RailError::Crypto(format!("poseidon init thread spawn failed: {e}")))?
                .join()
                .map_err(|_| RailError::Crypto("poseidon init thread panicked".to_string()))?
                .map_err(|e| {
                    RailError::Crypto(format!("poseidon init({nr_inputs}) failed: {e}"))
                })?;
            let _ = slot.set(built);
            slot.get().expect("poseidon params slot initialized")
        }
    };

    Ok(Poseidon::<Fr>::new(PoseidonParameters::new(
        params.ark.clone(),
        params.mds.clone(),
        params.full_rounds,
        params.partial_rounds,
        params.width,
        params.alpha,
    )))
}

/// Computes Circom-compatible BN254 Poseidon hash over `Fr` inputs (`1..=12` inputs).
pub fn poseidon_hash_fr(inputs: &[Fr]) -> Result<Fr, RailError> {
    let mut hasher = cached_circom_poseidon_hasher(inputs.len())?;
    hasher
        .hash(inputs)
        .map_err(|e| RailError::Crypto(format!("poseidon hash failed: {e}")))
}

/// Computes Circom-compatible BN254 Poseidon hash over big-endian 32-byte slices,
/// matching `light_hasher::Poseidon::hashv` on Solana.
pub fn poseidon_hash_bytes_be(inputs: &[&[u8]]) -> Result<[u8; 32], RailError> {
    let mut hasher = cached_circom_poseidon_hasher(inputs.len())?;
    hasher
        .hash_bytes_be(inputs)
        .map_err(|e| RailError::Crypto(format!("poseidon hash_bytes_be failed: {e}")))
}

/// Encodes a BN254 `Fr` element as canonical 32-byte big-endian bytes.
pub fn fr_to_be_bytes(v: &Fr) -> [u8; 32] {
    let mut out = [0u8; 32];
    let be = v.into_bigint().to_bytes_be();
    let offset = 32usize.saturating_sub(be.len());
    out[offset..].copy_from_slice(&be);
    out
}

/// Decodes a canonical 32-byte big-endian BN254 `Fr` element (modular reduction).
pub fn fr_from_be_bytes(bytes: &[u8; 32]) -> Fr {
    Fr::from_be_bytes_mod_order(bytes)
}

/// Converts a 32-byte big-endian BN254 field element into a base-10 decimal string for Circom JSON.
pub fn be_bytes_to_decimal(bytes: &[u8; 32]) -> String {
    BigUint::from_bytes_be(bytes).to_str_radix(10)
}

/// Converts a BN254 `Fr` element into its canonical base-10 decimal string for Circom JSON.
pub fn fr_to_decimal(v: &Fr) -> String {
    be_bytes_to_decimal(&fr_to_be_bytes(v))
}

/// Locally computed height-26 Merkle inclusion proof (zero network requests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMerkleProof {
    pub leaf_index: u64,
    pub path_elements: Vec<[u8; 32]>,
    pub path_indices: Vec<u8>,
    pub root: [u8; 32],
}

impl LocalMerkleProof {
    /// Returns a zero-filled dummy Merkle proof for zero-amount dummy circuit inputs
    /// (`deposit.ts:112`, where `transaction.circom:83-86` disables the root check).
    pub fn dummy(height: usize, current_root: [u8; 32]) -> Self {
        Self {
            leaf_index: 0,
            path_elements: vec![[0u8; 32]; height],
            path_indices: vec![0u8; height],
            root: current_root,
        }
    }

    /// Formats `path_elements` as base-10 decimal strings for Circom `inPathElements`.
    pub fn path_elements_decimal(&self) -> Vec<String> {
        self.path_elements
            .iter()
            .map(be_bytes_to_decimal)
            .collect()
    }
}

/// Local sparse-layer Poseidon Merkle tree matching Privacy Cash's deployed on-chain tree.
///
/// Stores only populated nodes at each level (`layers[0..=height]` as sparse `HashMap<u64, [u8; 32]>`),
/// enabling:
/// - O(height) incremental sequential append
/// - O(height) zero-trust bootstrap from an on-chain `MerkleTreeAccount` left-frontier (`from_frontier`)
/// - O(height) 100% local Merkle inclusion proof generation for any leaf in `frontier_base_index..next_index`
/// - Exact 100-root history ring buffer tracking
#[derive(Debug, Clone)]
pub struct LocalPoseidonMerkleTree {
    height: usize,
    capacity: u64,
    zeros: Vec<[u8; 32]>,
    layers: Vec<HashMap<u64, [u8; 32]>>,
    subtrees: Vec<[u8; 32]>,
    frontier_base_index: u64,
    next_index: u64,
    root: [u8; 32],
    root_history: Vec<[u8; 32]>,
    root_index: usize,
}

impl LocalPoseidonMerkleTree {
    /// Creates an empty height-26 Privacy Cash Poseidon Merkle tree (`next_index = 0`).
    pub fn new_privacy_cash() -> Result<Self, RailError> {
        Self::with_height(
            PRIVACY_CASH_MERKLE_HEIGHT as usize,
            PRIVACY_CASH_ROOT_HISTORY_SIZE,
        )
    }

    /// Computes canonical Poseidon zero hashes `zeros[0..=height]` where `zeros[0] = [0u8; 32]`.
    fn compute_zeros(height: usize) -> Result<Vec<[u8; 32]>, RailError> {
        let mut zeros = Vec::with_capacity(height + 1);
        zeros.push([0u8; 32]);
        for level in 1..=height {
            let prev = zeros[level - 1];
            let next = poseidon_hash_bytes_be(&[&prev, &prev])?;
            zeros.push(next);
        }
        Ok(zeros)
    }

    /// Creates an empty Poseidon Merkle tree with custom height & root history ring size.
    pub fn with_height(height: usize, root_history_size: usize) -> Result<Self, RailError> {
        if height == 0 || height > 32 {
            return Err(RailError::Crypto(format!(
                "invalid merkle tree height {height}"
            )));
        }
        if root_history_size == 0 {
            return Err(RailError::Crypto(
                "root_history_size must be > 0".to_string(),
            ));
        }

        let zeros = Self::compute_zeros(height)?;
        let initial_root = zeros[height];
        let subtrees = zeros[0..height].to_vec();
        let mut root_history = vec![[0u8; 32]; root_history_size];
        root_history[0] = initial_root;

        Ok(Self {
            height,
            capacity: 1u64 << height,
            zeros,
            layers: vec![HashMap::new(); height + 1],
            subtrees,
            frontier_base_index: 0,
            next_index: 0,
            root: initial_root,
            root_history,
            root_index: 0,
        })
    }

    /// Zero-trust constructor initializing a sparse height-26 Privacy Cash Merkle tree directly
    /// from an on-chain `MerkleTreeAccount` left-frontier (`next_index`, `subtrees`, `root`).
    ///
    /// Independently recomputes the Poseidon root from `(base_index, subtrees, zeros)` and fails
    /// closed with `RailError::MerkleRootMismatch` if the recomputed root differs by even 1 bit.
    pub fn from_privacy_cash_frontier(
        base_index: u64,
        subtrees: &[[u8; 32]; PRIVACY_CASH_MERKLE_HEIGHT as usize],
        expected_root: [u8; 32],
    ) -> Result<Self, RailError> {
        Self::from_frontier(
            PRIVACY_CASH_MERKLE_HEIGHT as usize,
            PRIVACY_CASH_ROOT_HISTORY_SIZE,
            base_index,
            subtrees,
            expected_root,
        )
    }

    /// Zero-trust constructor initializing a sparse Poseidon Merkle tree directly from a verified
    /// on-chain left-frontier `(base_index, subtrees, expected_root)`.
    ///
    /// - Populates every filled left-frontier node where bit `level` of `base_index` is `1` at
    ///   `(level, (base_index >> level) - 1) -> subtrees[level]`.
    /// - Independently recomputes the Poseidon root from `(base_index, subtrees, zeros)` and
    ///   rejects any mismatch or wrong `subtrees.len()` fail-closed with `RailError::MerkleRootMismatch`.
    /// - Supports O(height) `append` and exact local `proof` / `merkle_proof` for all leaves
    ///   `>= base_index`, while explicitly rejecting proof requests for `leaf_index < base_index`.
    pub fn from_frontier(
        height: usize,
        root_history_size: usize,
        base_index: u64,
        subtrees: &[[u8; 32]],
        expected_root: [u8; 32],
    ) -> Result<Self, RailError> {
        if height == 0 || height > 32 {
            return Err(RailError::Crypto(format!(
                "invalid merkle tree height {height}"
            )));
        }
        if root_history_size == 0 {
            return Err(RailError::Crypto(
                "root_history_size must be > 0".to_string(),
            ));
        }
        let capacity = 1u64 << height;
        if base_index >= capacity {
            return Err(RailError::Crypto(format!(
                "frontier base_index {base_index} reaches or exceeds tree capacity {capacity}"
            )));
        }
        if subtrees.len() != height {
            return Err(RailError::MerkleRootMismatch {
                rail_id: "frontier".to_string(),
                local_root_hex: format!("invalid_subtrees_len_{}_expected_{height}", subtrees.len()),
                onchain_root_hex: hex::encode(expected_root),
                local_next_index: base_index,
                onchain_next_index: base_index,
            });
        }

        let zeros = Self::compute_zeros(height)?;
        let mut layers = vec![HashMap::new(); height + 1];

        // Populate filled left-frontier nodes and independently recompute the exact Poseidon root.
        // Canonicalize inactive (`bit == 0`) subtree slots to `zeros[level]` so unverified bytes
        // from inactive on-chain slots are never retained (Red-Team LOW-2).
        let mut canonical_subtrees = zeros[0..height].to_vec();
        let mut current = zeros[0];
        for level in 0..height {
            let shifted = base_index >> level;
            if (shifted & 1) == 1 {
                let left_node = subtrees[level];
                let node_idx = shifted - 1;
                layers[level].insert(node_idx, left_node);
                canonical_subtrees[level] = left_node;
                current = poseidon_hash_bytes_be(&[&left_node, &current])?;
            } else {
                current = poseidon_hash_bytes_be(&[&current, &zeros[level]])?;
            }
        }

        if current != expected_root {
            return Err(RailError::MerkleRootMismatch {
                rail_id: "frontier".to_string(),
                local_root_hex: hex::encode(current),
                onchain_root_hex: hex::encode(expected_root),
                local_next_index: base_index,
                onchain_next_index: base_index,
            });
        }

        layers[height].insert(0, current);
        let mut root_history = vec![[0u8; 32]; root_history_size];
        root_history[0] = current;

        Ok(Self {
            height,
            capacity,
            zeros,
            layers,
            subtrees: canonical_subtrees,
            frontier_base_index: base_index,
            next_index: base_index,
            root: current,
            root_history,
            root_index: 0,
        })
    }

    pub fn height(&self) -> usize {
        self.height
    }

    pub fn frontier_base_index(&self) -> u64 {
        self.frontier_base_index
    }

    pub fn next_index(&self) -> u64 {
        self.next_index
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn root_index(&self) -> usize {
        self.root_index
    }

    pub fn zero_bytes(&self) -> &[[u8; 32]] {
        &self.zeros
    }

    /// Returns the current filled-subtree frontier array (`len == height`), matching Privacy Cash's
    /// on-chain `MerkleTreeAccount.subtrees` semantics.
    pub fn subtrees(&self) -> Vec<[u8; 32]> {
        self.subtrees.clone()
    }

    pub fn leaf_at(&self, index: u64) -> Option<[u8; 32]> {
        if index < self.frontier_base_index || index >= self.next_index {
            return None;
        }
        self.layers[0].get(&index).copied()
    }

    /// Returns whether `candidate` is present in the recent root history ring buffer
    /// (mirrors `merkle_tree.rs:79-105`).
    pub fn is_known_root(&self, candidate: &[u8; 32]) -> bool {
        if *candidate == [0u8; 32] {
            return false;
        }
        self.root_history.iter().any(|r| r == candidate)
    }

    /// Appends one leaf sequentially, updating only the O(height) path to the root.
    /// Returns the assigned `leaf_index`.
    pub fn append(&mut self, leaf: [u8; 32]) -> Result<u64, RailError> {
        let leaf_idx = self.next_index;
        if leaf_idx >= self.capacity {
            return Err(RailError::Crypto("Merkle tree capacity reached".to_string()));
        }

        let mut idx = leaf_idx;
        let mut current = leaf;
        let mut updates: Vec<(usize, u64, [u8; 32])> = Vec::with_capacity(self.height + 1);
        let mut subtree_updates: Vec<(usize, [u8; 32])> = Vec::new();
        updates.push((0, idx, current));

        for level in 0..self.height {
            let (left, right) = if idx.is_multiple_of(2) {
                subtree_updates.push((level, current));
                let right = self.layers[level]
                    .get(&(idx + 1))
                    .copied()
                    .unwrap_or(self.zeros[level]);
                (current, right)
            } else {
                let left = self.layers[level]
                    .get(&(idx - 1))
                    .copied()
                    .ok_or_else(|| {
                        RailError::Internal(format!(
                            "missing left sibling at level {level}, index {} while appending leaf {leaf_idx} (frontier_base={})",
                            idx - 1,
                            self.frontier_base_index
                        ))
                    })?;
                (left, current)
            };

            current = poseidon_hash_bytes_be(&[&left, &right])?;
            let parent_idx = idx / 2;
            updates.push((level + 1, parent_idx, current));
            idx = parent_idx;
        }

        // Commit state atomically only after all Poseidon hashes succeed.
        for (level, node_idx, hash) in updates {
            self.layers[level].insert(node_idx, hash);
        }
        for (level, subtree_hash) in subtree_updates {
            self.subtrees[level] = subtree_hash;
        }

        self.next_index = leaf_idx + 1;
        self.root = current;
        self.root_index = (self.root_index + 1) % self.root_history.len();
        self.root_history[self.root_index] = current;

        Ok(leaf_idx)
    }

    /// Appends a sequential batch of leaves, returning the new `next_index`.
    pub fn append_batch(&mut self, leaves: &[[u8; 32]]) -> Result<u64, RailError> {
        for &leaf in leaves {
            self.append(leaf)?;
        }
        Ok(self.next_index())
    }

    /// Alias for [`Self::merkle_proof`]: generates a 100% local Merkle inclusion proof for
    /// `leaf_index` in `frontier_base_index..next_index`.
    pub fn proof(&self, leaf_index: u64) -> Result<LocalMerkleProof, RailError> {
        self.merkle_proof(leaf_index)
    }

    /// Generates a 100% local Merkle inclusion proof for `leaf_index` against the current root.
    ///
    /// Fails closed if `leaf_index < frontier_base_index` or `leaf_index >= next_index` (never
    /// synthesizes dummy/zero siblings for pre-frontier leaves!).
    pub fn merkle_proof(&self, leaf_index: u64) -> Result<LocalMerkleProof, RailError> {
        if leaf_index < self.frontier_base_index {
            return Err(RailError::Crypto(format!(
                "leaf_index {leaf_index} is before frontier_base_index {} (cannot prove pre-frontier leaf without full historical sync)",
                self.frontier_base_index
            )));
        }
        let count = self.next_index;
        if leaf_index >= count {
            return Err(RailError::Crypto(format!(
                "leaf_index {leaf_index} out of bounds (tree has {count} leaves)"
            )));
        }

        let mut path_elements = Vec::with_capacity(self.height);
        let mut path_indices = Vec::with_capacity(self.height);
        let mut idx = leaf_index;

        for level in 0..self.height {
            let is_right_child = (idx & 1) == 1;
            path_indices.push(u8::from(is_right_child));
            let sibling_idx = idx ^ 1;
            let sibling = if is_right_child {
                // Left sibling MUST exist in sparse layers (either populated by frontier or
                // appended >= frontier_base_index); fail closed if ever missing.
                self.layers[level]
                    .get(&sibling_idx)
                    .copied()
                    .ok_or_else(|| {
                        RailError::Internal(format!(
                            "missing left sibling at level {level}, index {sibling_idx} for leaf {leaf_index}"
                        ))
                    })?
            } else {
                self.layers[level]
                    .get(&sibling_idx)
                    .copied()
                    .unwrap_or(self.zeros[level])
            };
            path_elements.push(sibling);
            idx >>= 1;
        }

        Ok(LocalMerkleProof {
            leaf_index,
            path_elements,
            path_indices,
            root: self.root,
        })
    }

    /// Verifies a `LocalMerkleProof` for `leaf` against `expected_root`.
    pub fn verify_proof(
        leaf: &[u8; 32],
        proof: &LocalMerkleProof,
        expected_root: &[u8; 32],
    ) -> Result<bool, RailError> {
        if proof.path_elements.len() != proof.path_indices.len() {
            return Ok(false);
        }
        let mut current = *leaf;
        for (sibling, &bit) in proof.path_elements.iter().zip(proof.path_indices.iter()) {
            let (left, right) = if bit == 0 {
                (&current, sibling)
            } else {
                (sibling, &current)
            };
            current = poseidon_hash_bytes_be(&[left, right])?;
        }
        Ok(&current == expected_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact official Privacy Cash on-chain `light_hasher::Poseidon` height-26 test vectors
    /// from `Privacy-Cash/privacy-cash/anchor/programs/zkcash/tests/unit/merkle_tree_test.rs:51-90`.
    const OFFICIAL_EMPTY_ROOT: [u8; 32] = [
        18, 12, 88, 241, 67, 212, 145, 233, 89, 2, 247, 245, 39, 119, 120, 162, 224, 173, 81, 104,
        246, 173, 215, 86, 105, 147, 38, 48, 206, 97, 21, 24,
    ];
    const OFFICIAL_ROOT_AFTER_ALL_ONES: [u8; 32] = [
        12, 153, 158, 15, 38, 45, 179, 85, 251, 119, 180, 90, 10, 154, 190, 24, 8, 111, 79, 137,
        115, 214, 55, 24, 182, 136, 247, 221, 213, 247, 36, 149,
    ];
    const OFFICIAL_ROOTS_0_TO_9: [[u8; 32]; 10] = [
        [
            18, 12, 88, 241, 67, 212, 145, 233, 89, 2, 247, 245, 39, 119, 120, 162, 224, 173, 81,
            104, 246, 173, 215, 86, 105, 147, 38, 48, 206, 97, 21, 24,
        ],
        [
            34, 198, 39, 19, 222, 148, 140, 13, 41, 87, 36, 157, 11, 149, 48, 178, 247, 144, 167,
            174, 165, 20, 241, 169, 90, 74, 26, 96, 228, 176, 141, 210,
        ],
        [
            42, 86, 176, 201, 214, 30, 138, 115, 93, 82, 88, 125, 173, 77, 151, 183, 132, 181, 203,
            27, 82, 155, 156, 51, 26, 177, 242, 18, 43, 228, 20, 210,
        ],
        [
            25, 20, 85, 197, 190, 131, 125, 28, 137, 87, 101, 244, 143, 213, 2, 201, 101, 79, 146,
            67, 66, 129, 214, 217, 227, 63, 27, 92, 132, 189, 186, 14,
        ],
        [
            28, 47, 32, 165, 230, 34, 188, 126, 148, 11, 182, 146, 88, 218, 122, 8, 142, 158, 78,
            54, 196, 61, 234, 218, 80, 96, 39, 126, 164, 92, 94, 159,
        ],
        [
            47, 246, 84, 37, 196, 163, 6, 66, 83, 175, 126, 234, 43, 5, 107, 121, 179, 216, 156,
            102, 131, 178, 240, 237, 19, 18, 174, 253, 120, 179, 128, 80,
        ],
        [
            43, 187, 197, 213, 112, 109, 56, 137, 237, 118, 229, 182, 92, 190, 227, 186, 53, 121,
            108, 201, 155, 165, 33, 131, 206, 39, 50, 172, 50, 106, 17, 159,
        ],
        [
            13, 25, 28, 98, 81, 156, 228, 146, 151, 182, 71, 138, 128, 176, 211, 192, 91, 132, 197,
            167, 184, 222, 54, 254, 106, 0, 248, 97, 154, 56, 138, 171,
        ],
        [
            44, 188, 169, 160, 44, 86, 135, 122, 142, 60, 181, 145, 41, 216, 86, 217, 133, 236,
            255, 61, 50, 248, 84, 47, 102, 197, 91, 172, 248, 223, 84, 156,
        ],
        [
            46, 138, 129, 105, 53, 181, 43, 61, 4, 221, 147, 51, 54, 37, 17, 158, 36, 14, 63, 65,
            213, 120, 101, 80, 176, 23, 13, 137, 148, 65, 71, 244,
        ],
    ];

    #[test]
    fn matches_all_11_official_privacy_cash_onchain_merkle_vectors_and_verifies_local_proofs() {
        let mut tree1 = LocalPoseidonMerkleTree::new_privacy_cash().expect("init");
        assert_eq!(tree1.root(), OFFICIAL_EMPTY_ROOT);
        tree1.append([1u8; 32]).expect("append [1;32]");
        assert_eq!(tree1.root(), OFFICIAL_ROOT_AFTER_ALL_ONES);

        let mut tree = LocalPoseidonMerkleTree::new_privacy_cash().expect("init");
        assert_eq!(tree.root(), OFFICIAL_EMPTY_ROOT);
        let mut leaves = Vec::new();
        for i in 0u8..10 {
            let mut leaf = [0u8; 32];
            leaf[0] = i;
            let idx = tree.append(leaf).expect("append");
            assert_eq!(idx, i as u64);
            assert_eq!(tree.root(), OFFICIAL_ROOTS_0_TO_9[i as usize]);
            leaves.push(leaf);
        }

        // Verify 100% local Merkle inclusion proof for every single leaf against final root.
        let final_root = tree.root();
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.merkle_proof(i as u64).expect("local proof");
            assert_eq!(proof.path_elements.len(), 26);
            assert!(
                LocalPoseidonMerkleTree::verify_proof(leaf, &proof, &final_root)
                    .expect("verify"),
                "local Merkle proof must verify for leaf {i}"
            );
            // Tampering any sibling must fail verification.
            let mut bad_proof = proof;
            bad_proof.path_elements[0][31] ^= 1;
            assert!(
                !LocalPoseidonMerkleTree::verify_proof(leaf, &bad_proof, &final_root)
                    .expect("verify tampered")
            );
        }
    }

    #[test]
    fn frontier_tree_matches_full_tree_byte_for_byte_across_all_boundaries_and_rejects_tampering() {
        // Build a full height-26 tree with M = 115 leaves and capture (root, subtrees) at every
        // required boundary base in {0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 63, 64, 65, 100}.
        const TOTAL_LEAVES: usize = 115;
        const BOUNDARIES: &[u64] = &[0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 63, 64, 65, 100];

        let mut leaves = Vec::with_capacity(TOTAL_LEAVES);
        for i in 0..TOTAL_LEAVES {
            let mut leaf = [0u8; 32];
            // Keep MSB 0 so every leaf is strictly canonical < BN254 Fr modulus.
            leaf[24..32].copy_from_slice(&((i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_be_bytes());
            leaf[16..24].copy_from_slice(&(i as u64).to_be_bytes());
            leaves.push(leaf);
        }

        let mut full_tree = LocalPoseidonMerkleTree::new_privacy_cash().expect("full init");
        let mut snapshots: Vec<(u64, [[u8; 32]; 26], [u8; 32])> = Vec::new();
        if BOUNDARIES.contains(&0) {
            let subs: [[u8; 32]; 26] = full_tree.subtrees().try_into().expect("26 subtrees");
            snapshots.push((0, subs, full_tree.root()));
        }
        for (i, &leaf) in leaves.iter().enumerate() {
            let idx = full_tree.append(leaf).expect("append full");
            assert_eq!(idx, i as u64);
            let next = full_tree.next_index();
            if BOUNDARIES.contains(&next) {
                let subs: [[u8; 32]; 26] = full_tree.subtrees().try_into().expect("26 subtrees");
                snapshots.push((next, subs, full_tree.root()));
            }
        }
        assert_eq!(snapshots.len(), BOUNDARIES.len());

        let full_final_root = full_tree.root();
        let full_proofs: Vec<LocalMerkleProof> = (0..TOTAL_LEAVES as u64)
            .map(|i| full_tree.proof(i).expect("full proof"))
            .collect();

        for (base, subtrees, expected_root) in snapshots {
            let mut frontier_tree =
                LocalPoseidonMerkleTree::from_privacy_cash_frontier(base, &subtrees, expected_root)
                    .expect("valid frontier init");
            assert_eq!(frontier_tree.frontier_base_index(), base);
            assert_eq!(frontier_tree.next_index(), base);
            assert_eq!(frontier_tree.root(), expected_root);

            // Append all remaining leaves `base..TOTAL_LEAVES`.
            for (offset, &leaf) in leaves[base as usize..].iter().enumerate() {
                let assigned = frontier_tree.append(leaf).expect("frontier append");
                assert_eq!(assigned, base + offset as u64);
            }

            // 1. Final root MUST match the full genesis tree byte-for-byte!
            assert_eq!(
                frontier_tree.root(),
                full_final_root,
                "frontier tree initialized at base={base} diverged from full tree root"
            );
            assert_eq!(frontier_tree.next_index(), TOTAL_LEAVES as u64);

            // 2. Every single proof for `i in base..TOTAL_LEAVES` MUST match all 26 path_elements
            //    and path_indices byte-for-byte and verify locally!
            for i in base..(TOTAL_LEAVES as u64) {
                let fp = frontier_tree.proof(i).expect("frontier proof");
                assert_eq!(
                    fp, full_proofs[i as usize],
                    "proof mismatch at base={base}, leaf={i}"
                );
                assert!(
                    LocalPoseidonMerkleTree::verify_proof(
                        &leaves[i as usize],
                        &fp,
                        &full_final_root
                    )
                    .expect("verify frontier proof"),
                    "frontier proof failed local verification at base={base}, leaf={i}"
                );
            }

            // 3. Requesting proof for ANY pre-frontier leaf `< base` MUST fail closed!
            if base > 0 {
                assert!(
                    frontier_tree.proof(0).is_err(),
                    "pre-frontier proof(0) MUST fail closed for base={base}"
                );
                assert!(
                    frontier_tree.proof(base - 1).is_err(),
                    "pre-frontier proof(base - 1) MUST fail closed for base={base}"
                );
                assert!(
                    frontier_tree.leaf_at(base - 1).is_none(),
                    "pre-frontier leaf_at(base - 1) must be None for base={base}"
                );
            }

            // 4. Flipping ANY bit of `expected_root` MUST fail closed with MerkleRootMismatch!
            let mut bad_root = expected_root;
            bad_root[31] ^= 0x01;
            let err_root =
                LocalPoseidonMerkleTree::from_privacy_cash_frontier(base, &subtrees, bad_root)
                    .expect_err("tampered expected_root must fail closed");
            assert!(
                matches!(err_root, RailError::MerkleRootMismatch { .. }),
                "expected MerkleRootMismatch for tampered root, got {err_root:?}"
            );

            // 5. Flipping ANY bit of any active `subtrees[level]` (where bit `level` of `base` == 1)
            //    MUST fail closed with MerkleRootMismatch!
            for level in 0..26 {
                if ((base >> level) & 1) == 1 {
                    let mut bad_subtrees = subtrees;
                    bad_subtrees[level][31] ^= 0x01;
                    let err_sub = LocalPoseidonMerkleTree::from_privacy_cash_frontier(
                        base,
                        &bad_subtrees,
                        expected_root,
                    )
                    .expect_err("tampered active subtree must fail closed");
                    assert!(
                        matches!(err_sub, RailError::MerkleRootMismatch { .. }),
                        "expected MerkleRootMismatch for tampered subtree level {level} at base={base}, got {err_sub:?}"
                    );
                }
            }

            // 6. Wrong `subtrees.len()` MUST fail closed with MerkleRootMismatch!
            let err_len = LocalPoseidonMerkleTree::from_frontier(
                26,
                PRIVACY_CASH_ROOT_HISTORY_SIZE,
                base,
                &subtrees[..25],
                expected_root,
            )
            .expect_err("wrong subtrees.len() must fail closed");
            assert!(
                matches!(err_len, RailError::MerkleRootMismatch { .. }),
                "expected MerkleRootMismatch for short subtrees, got {err_len:?}"
            );
        }
    }
}
