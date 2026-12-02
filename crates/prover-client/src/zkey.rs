//! Pure-Rust SnarkJS `.zkey` v1 binary parser for BN254 Groth16 circuits,
//! plus byte-for-byte pinned Privacy Cash on-chain `VERIFYING_KEY` cross-validation.

use crate::ProverError;
use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInt, BigInteger, Field, PrimeField};
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_relations::r1cs::ConstraintMatrices;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};

/// Exact on-chain Privacy Cash Groth16 Verifying Key copied directly from
/// `Privacy-Cash/privacy-cash/anchor/programs/zkcash/src/utils.rs:16-79`.
pub const ONCHAIN_VK_NR_PUBINPUTS: usize = 7;

pub const ONCHAIN_VK_ALPHA_G1: [u8; 64] = [
    45, 77, 154, 167, 227, 2, 217, 223, 65, 116, 157, 85, 7, 148, 157, 5, 219, 234, 51, 251, 177,
    108, 100, 59, 34, 245, 153, 162, 190, 109, 242, 226, 20, 190, 221, 80, 60, 55, 206, 176, 97,
    216, 236, 96, 32, 159, 227, 69, 206, 137, 131, 10, 25, 35, 3, 1, 240, 118, 202, 255, 0, 77, 25,
    38,
];

pub const ONCHAIN_VK_BETA_G2: [u8; 128] = [
    9, 103, 3, 47, 203, 247, 118, 209, 175, 201, 133, 248, 136, 119, 241, 130, 211, 132, 128, 166,
    83, 242, 222, 202, 169, 121, 76, 188, 59, 243, 6, 12, 14, 24, 120, 71, 173, 76, 121, 131, 116,
    208, 214, 115, 43, 245, 1, 132, 125, 214, 139, 192, 224, 113, 36, 30, 2, 19, 188, 127, 193, 61,
    183, 171, 48, 76, 251, 209, 224, 138, 112, 74, 153, 245, 232, 71, 217, 63, 140, 60, 170, 253,
    222, 196, 107, 122, 13, 55, 157, 166, 154, 77, 17, 35, 70, 167, 23, 57, 193, 177, 164, 87, 168,
    199, 49, 49, 35, 210, 77, 47, 145, 146, 248, 150, 183, 198, 62, 234, 5, 169, 213, 127, 6, 84,
    122, 208, 206, 200,
];

pub const ONCHAIN_VK_GAMMA_G2: [u8; 128] = [
    25, 142, 147, 147, 146, 13, 72, 58, 114, 96, 191, 183, 49, 251, 93, 37, 241, 170, 73, 51, 53,
    169, 231, 18, 151, 228, 133, 183, 174, 243, 18, 194, 24, 0, 222, 239, 18, 31, 30, 118, 66, 106,
    0, 102, 94, 92, 68, 121, 103, 67, 34, 212, 247, 94, 218, 221, 70, 222, 189, 92, 217, 146, 246,
    237, 9, 6, 137, 208, 88, 95, 240, 117, 236, 158, 153, 173, 105, 12, 51, 149, 188, 75, 49, 51,
    112, 179, 142, 243, 85, 172, 218, 220, 209, 34, 151, 91, 18, 200, 94, 165, 219, 140, 109, 235,
    74, 171, 113, 128, 141, 203, 64, 143, 227, 209, 231, 105, 12, 67, 211, 123, 76, 230, 204, 1,
    102, 250, 125, 170,
];

pub const ONCHAIN_VK_DELTA_G2: [u8; 128] = [
    25, 252, 204, 73, 0, 218, 132, 40, 192, 175, 106, 179, 247, 34, 6, 163, 111, 68, 46, 211, 76,
    146, 16, 158, 28, 23, 146, 254, 157, 94, 7, 92, 34, 128, 9, 143, 49, 11, 128, 172, 203, 141,
    109, 166, 180, 82, 110, 179, 223, 71, 56, 138, 77, 154, 73, 160, 146, 198, 203, 125, 196, 135,
    167, 56, 21, 152, 106, 224, 184, 3, 47, 85, 250, 118, 220, 185, 175, 242, 111, 30, 40, 24, 69,
    173, 252, 13, 109, 1, 241, 162, 122, 76, 24, 38, 72, 88, 45, 118, 91, 197, 236, 236, 152, 29,
    29, 233, 108, 250, 155, 255, 230, 156, 182, 159, 1, 3, 41, 60, 40, 136, 181, 220, 23, 150, 130,
    211, 23, 83,
];

pub const ONCHAIN_VK_IC: [[u8; 64]; 8] = [
    [
        35, 121, 23, 162, 32, 101, 247, 115, 177, 199, 50, 158, 3, 60, 188, 95, 91, 29, 121, 210,
        53, 155, 245, 226, 203, 245, 186, 167, 39, 32, 160, 202, 22, 22, 168, 160, 125, 45, 56, 45,
        132, 214, 20, 198, 76, 81, 2, 150, 0, 61, 86, 130, 105, 170, 141, 244, 13, 180, 81, 79, 18,
        166, 129, 129,
    ],
    [
        13, 148, 63, 234, 185, 42, 3, 159, 127, 24, 240, 200, 72, 24, 176, 7, 181, 215, 212, 52,
        13, 160, 172, 182, 177, 22, 235, 4, 173, 229, 25, 108, 46, 61, 233, 184, 181, 152, 132,
        103, 252, 100, 229, 144, 217, 36, 39, 254, 67, 237, 70, 214, 192, 231, 140, 86, 113, 40,
        11, 88, 12, 150, 157, 226,
    ],
    [
        26, 105, 150, 204, 178, 202, 26, 62, 39, 178, 179, 225, 133, 140, 138, 40, 60, 187, 99, 57,
        237, 7, 203, 159, 251, 103, 46, 207, 219, 186, 19, 64, 0, 42, 73, 5, 76, 48, 115, 80, 96,
        29, 197, 213, 228, 240, 7, 144, 140, 3, 127, 89, 87, 247, 98, 153, 174, 81, 7, 158, 183,
        80, 139, 147,
    ],
    [
        6, 249, 88, 104, 56, 74, 144, 136, 129, 176, 70, 216, 18, 147, 78, 141, 24, 93, 95, 242,
        68, 49, 215, 152, 246, 110, 151, 241, 228, 59, 230, 187, 29, 56, 186, 210, 200, 190, 93,
        64, 110, 0, 55, 105, 166, 104, 208, 46, 82, 81, 146, 136, 179, 99, 104, 232, 99, 248, 162,
        137, 21, 217, 220, 77,
    ],
    [
        34, 163, 170, 91, 254, 215, 220, 175, 71, 67, 56, 43, 178, 48, 92, 7, 170, 124, 201, 232,
        207, 202, 134, 80, 123, 31, 26, 236, 76, 175, 186, 155, 46, 253, 236, 170, 12, 248, 30,
        127, 51, 136, 100, 51, 34, 7, 218, 21, 133, 51, 148, 235, 92, 210, 117, 134, 121, 78, 166,
        90, 10, 194, 193, 148,
    ],
    [
        36, 180, 82, 206, 231, 195, 86, 41, 106, 145, 21, 107, 234, 233, 139, 225, 54, 131, 165,
        186, 77, 127, 180, 146, 240, 188, 64, 37, 52, 96, 13, 163, 24, 163, 180, 194, 36, 190, 184,
        250, 134, 211, 189, 81, 228, 125, 4, 21, 20, 20, 255, 26, 142, 105, 230, 174, 244, 121,
        184, 65, 9, 40, 77, 148,
    ],
    [
        11, 24, 12, 201, 201, 217, 179, 163, 6, 167, 37, 40, 172, 236, 81, 246, 31, 38, 112, 17,
        100, 163, 111, 57, 31, 198, 231, 63, 224, 178, 38, 76, 12, 154, 160, 41, 58, 177, 5, 197,
        223, 113, 12, 75, 237, 239, 9, 40, 178, 44, 222, 130, 125, 221, 142, 241, 213, 58, 131,
        242, 120, 108, 213, 163,
    ],
    [
        1, 83, 134, 187, 30, 49, 61, 118, 206, 110, 225, 192, 155, 101, 155, 204, 202, 49, 229, 41,
        148, 232, 24, 47, 85, 47, 108, 99, 113, 12, 209, 88, 41, 144, 185, 30, 176, 46, 190, 244,
        148, 151, 142, 64, 45, 22, 16, 17, 48, 122, 183, 81, 187, 18, 142, 10, 230, 78, 6, 42, 245,
        140, 166, 121,
    ],
];

/// Parsed SnarkJS `.zkey` proving key + R1CS constraint matrices ready for `ark-groth16`.
pub struct ParsedZkey {
    pub proving_key: ProvingKey<Bn254>,
    pub matrices: ConstraintMatrices<Fr>,
    pub num_inputs: usize,
    pub num_constraints: usize,
    pub domain_size: usize,
}

/// Reconstructs the exact on-chain Privacy Cash `VerifyingKey<Bn254>` from pinned constants.
pub fn privacy_cash_onchain_verifying_key() -> Result<VerifyingKey<Bn254>, ProverError> {
    let alpha_g1 = decode_g1_be(&ONCHAIN_VK_ALPHA_G1)?;
    let beta_g2 = decode_g2_eip197_be(&ONCHAIN_VK_BETA_G2)?;
    let gamma_g2 = decode_g2_eip197_be(&ONCHAIN_VK_GAMMA_G2)?;
    let delta_g2 = decode_g2_eip197_be(&ONCHAIN_VK_DELTA_G2)?;
    let mut gamma_abc_g1 = Vec::with_capacity(ONCHAIN_VK_IC.len());
    for ic in &ONCHAIN_VK_IC {
        gamma_abc_g1.push(decode_g1_be(ic)?);
    }
    Ok(VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1,
    })
}

/// Verifies that a parsed `.zkey`'s `VerifyingKey` matches Privacy Cash's deployed on-chain
/// `VERIFYING_KEY` byte-for-byte.
pub fn verify_vk_matches_onchain(vk: &VerifyingKey<Bn254>) -> Result<(), ProverError> {
    let expected = privacy_cash_onchain_verifying_key()?;
    if vk != &expected {
        return Err(ProverError::VerifyingKeyMismatch);
    }
    Ok(())
}

/// Parses a SnarkJS `.zkey` v1 binary stream directly into an Arkworks `ProvingKey<Bn254>`
/// and R1CS `ConstraintMatrices<Fr>`.
pub fn parse_snarkjs_zkey<R: Read + Seek>(reader: &mut R) -> Result<ParsedZkey, ProverError> {
    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .map_err(|e| ProverError::ZkeyParse(format!("read magic: {e}")))?;
    if &magic != b"zkey" {
        return Err(ProverError::ZkeyParse("invalid zkey magic bytes".to_string()));
    }

    let version = read_u32_le(reader)?;
    if version != 1 {
        return Err(ProverError::ZkeyParse(format!(
            "unsupported zkey version {version} (expected 1)"
        )));
    }
    let num_sections = read_u32_le(reader)?;

    let mut sections: HashMap<u32, (u64, u64)> = HashMap::new();
    for _ in 0..num_sections {
        let sec_id = read_u32_le(reader)?;
        let sec_len = read_u64_le(reader)?;
        let pos = reader
            .stream_position()
            .map_err(|e| ProverError::ZkeyParse(format!("stream_position: {e}")))?;
        sections.insert(sec_id, (pos, sec_len));
        reader
            .seek(SeekFrom::Current(i64::try_from(sec_len).map_err(|_| {
                ProverError::ZkeyParse("section length exceeds i64".to_string())
            })?))
            .map_err(|e| ProverError::ZkeyParse(format!("seek section {sec_id}: {e}")))?;
    }

    // Section 1: Prover type (1 = Groth16)
    seek_section(reader, &sections, 1)?;
    let prover_type = read_u32_le(reader)?;
    if prover_type != 1 {
        return Err(ProverError::ZkeyParse(format!(
            "unsupported prover type {prover_type} (expected 1 = Groth16)"
        )));
    }

    // Section 2: Groth16 header
    seek_section(reader, &sections, 2)?;
    let n8q = read_u32_le(reader)?;
    if n8q != 32 {
        return Err(ProverError::ZkeyParse(format!(
            "unexpected Fq byte length n8q={n8q}"
        )));
    }
    let q_bytes = read_32(reader)?;
    if q_bytes != fq_modulus_le_bytes() {
        return Err(ProverError::ZkeyParse(
            "zkey base field q does not match BN254 Fq".to_string(),
        ));
    }

    let n8r = read_u32_le(reader)?;
    if n8r != 32 {
        return Err(ProverError::ZkeyParse(format!(
            "unexpected Fr byte length n8r={n8r}"
        )));
    }
    let r_bytes = read_32(reader)?;
    if r_bytes != fr_modulus_le_bytes() {
        return Err(ProverError::ZkeyParse(
            "zkey scalar field r does not match BN254 Fr".to_string(),
        ));
    }

    let n_vars = read_u32_le(reader)? as usize;
    let n_public = read_u32_le(reader)? as usize;
    let domain_size = read_u32_le(reader)? as usize;
    let num_inputs = n_public + 1;
    if !domain_size.is_power_of_two() || n_vars < num_inputs {
        return Err(ProverError::ZkeyParse(format!(
            "invalid zkey dimensions: n_vars={n_vars}, n_public={n_public}, domain_size={domain_size}"
        )));
    }

    let alpha_g1 = read_zkey_g1(reader)?;
    let beta_g1 = read_zkey_g1(reader)?;
    let beta_g2 = read_zkey_g2(reader)?;
    let gamma_g2 = read_zkey_g2(reader)?;
    let delta_g1 = read_zkey_g1(reader)?;
    let delta_g2 = read_zkey_g2(reader)?;

    // Section 3: IC points (n_public + 1 G1 affine points)
    let (_, ic_len) = seek_section(reader, &sections, 3)?;
    if ic_len != (num_inputs as u64) * 64 {
        return Err(ProverError::ZkeyParse(format!(
            "section 3 IC byte length mismatch: expected {}, got {ic_len}",
            num_inputs * 64
        )));
    }
    let mut gamma_abc_g1 = Vec::with_capacity(num_inputs);
    for _ in 0..num_inputs {
        gamma_abc_g1.push(read_zkey_g1(reader)?);
    }

    // Section 4: R1CS A and B matrix coefficients (stored as double-Montgomery Fr = val * R^2 mod r).
    seek_section(reader, &sections, 4)?;
    let n_coeffs = read_u32_le(reader)? as usize;
    let inv_r2 = bn254_fr_inv_r2();
    let mut raw_entries: Vec<(u32, usize, usize, Fr)> = Vec::with_capacity(n_coeffs);
    let mut max_constraint = 0usize;
    for _ in 0..n_coeffs {
        let m = read_u32_le(reader)?;
        let c = read_u32_le(reader)? as usize;
        let s = read_u32_le(reader)? as usize;
        if s >= n_vars {
            return Err(ProverError::ZkeyParse(format!(
                "coefficient wire index {s} >= n_vars ({n_vars})"
            )));
        }
        let val_bytes = read_32(reader)?;
        // SnarkJS stores section 4 coefficients multiplied by R^2 mod r.
        let val = Fr::from_le_bytes_mod_order(&val_bytes) * inv_r2;
        if c > max_constraint {
            max_constraint = c;
        }
        raw_entries.push((m, c, s, val));
    }

    let num_constraints = if raw_entries.is_empty() {
        0
    } else {
        max_constraint + 1
    };
    if num_constraints > domain_size {
        return Err(ProverError::ZkeyParse(format!(
            "num_constraints ({num_constraints}) exceeds domain_size ({domain_size})"
        )));
    }

    let mut a_rows: Vec<Vec<(Fr, usize)>> = vec![Vec::new(); num_constraints];
    let mut b_rows: Vec<Vec<(Fr, usize)>> = vec![Vec::new(); num_constraints];
    let mut a_num_non_zero = 0usize;
    let mut b_num_non_zero = 0usize;
    for (m, c, s, val) in raw_entries {
        match m {
            0 => {
                a_rows[c].push((val, s));
                a_num_non_zero += 1;
            }
            1 => {
                b_rows[c].push((val, s));
                b_num_non_zero += 1;
            }
            other => {
                return Err(ProverError::ZkeyParse(format!(
                    "unexpected R1CS matrix selector m={other} in section 4"
                )));
            }
        }
    }

    let matrices = ConstraintMatrices {
        num_instance_variables: num_inputs,
        num_witness_variables: n_vars - num_inputs,
        num_constraints,
        a_num_non_zero,
        b_num_non_zero,
        c_num_non_zero: 0,
        a: a_rows,
        b: b_rows,
        c: Vec::new(),
    };

    // Section 5: A query (n_vars G1 points)
    let (_, sec5_len) = seek_section(reader, &sections, 5)?;
    if sec5_len != (n_vars as u64) * 64 {
        return Err(ProverError::ZkeyParse("section 5 A query length mismatch".to_string()));
    }
    let a_query = read_zkey_g1_vec(reader, n_vars)?;

    // Section 6: B1 query (n_vars G1 points)
    let (_, sec6_len) = seek_section(reader, &sections, 6)?;
    if sec6_len != (n_vars as u64) * 64 {
        return Err(ProverError::ZkeyParse("section 6 B1 query length mismatch".to_string()));
    }
    let b_g1_query = read_zkey_g1_vec(reader, n_vars)?;

    // Section 7: B2 query (n_vars G2 points)
    let (_, sec7_len) = seek_section(reader, &sections, 7)?;
    if sec7_len != (n_vars as u64) * 128 {
        return Err(ProverError::ZkeyParse("section 7 B2 query length mismatch".to_string()));
    }
    let b_g2_query = read_zkey_g2_vec(reader, n_vars)?;

    // Section 8: C / L query (n_vars - num_inputs G1 points)
    let l_count = n_vars - num_inputs;
    let (_, sec8_len) = seek_section(reader, &sections, 8)?;
    if sec8_len != (l_count as u64) * 64 {
        return Err(ProverError::ZkeyParse("section 8 C/L query length mismatch".to_string()));
    }
    let l_query = read_zkey_g1_vec(reader, l_count)?;

    // Section 9: H query (domain_size G1 points)
    let (_, sec9_len) = seek_section(reader, &sections, 9)?;
    if sec9_len != (domain_size as u64) * 64 {
        return Err(ProverError::ZkeyParse("section 9 H query length mismatch".to_string()));
    }
    let h_query = read_zkey_g1_vec(reader, domain_size)?;

    let vk = VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1,
    };

    let proving_key = ProvingKey {
        vk,
        beta_g1,
        delta_g1,
        a_query,
        b_g1_query,
        b_g2_query,
        h_query,
        l_query,
    };

    Ok(ParsedZkey {
        proving_key,
        matrices,
        num_inputs,
        num_constraints,
        domain_size,
    })
}

fn seek_section<R: Seek>(
    reader: &mut R,
    sections: &HashMap<u32, (u64, u64)>,
    id: u32,
) -> Result<(u64, u64), ProverError> {
    let &(pos, len) = sections
        .get(&id)
        .ok_or_else(|| ProverError::ZkeyParse(format!("missing zkey section {id}")))?;
    reader
        .seek(SeekFrom::Start(pos))
        .map_err(|e| ProverError::ZkeyParse(format!("seek section {id}: {e}")))?;
    Ok((pos, len))
}

fn read_u32_le<R: Read>(reader: &mut R) -> Result<u32, ProverError> {
    let mut b = [0u8; 4];
    reader
        .read_exact(&mut b)
        .map_err(|e| ProverError::ZkeyParse(format!("read u32: {e}")))?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_le<R: Read>(reader: &mut R) -> Result<u64, ProverError> {
    let mut b = [0u8; 8];
    reader
        .read_exact(&mut b)
        .map_err(|e| ProverError::ZkeyParse(format!("read u64: {e}")))?;
    Ok(u64::from_le_bytes(b))
}

fn read_32<R: Read>(reader: &mut R) -> Result<[u8; 32], ProverError> {
    let mut b = [0u8; 32];
    reader
        .read_exact(&mut b)
        .map_err(|e| ProverError::ZkeyParse(format!("read 32 bytes: {e}")))?;
    Ok(b)
}

/// Converts a 32-byte little-endian Montgomery-encoded BN254 `Fq` coordinate from `.zkey`.
fn fq_from_zkey_mont_le(bytes: &[u8; 32]) -> Result<Fq, ProverError> {
    let limbs = [
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
    ];
    let raw = BigInt::new(limbs);
    if raw >= Fq::MODULUS {
        return Err(ProverError::ZkeyParse(
            "Fq Montgomery limb exceeds BN254 Fq modulus".to_string(),
        ));
    }
    // `Fq` internally stores Montgomery representation `a * R mod q` with R = 2^256,
    // matching SnarkJS `.zkey` G1/G2 point encoding directly.
    Ok(Fq::new_unchecked(raw))
}

fn read_zkey_g1<R: Read>(reader: &mut R) -> Result<G1Affine, ProverError> {
    let mut buf = [0u8; 64];
    reader
        .read_exact(&mut buf)
        .map_err(|e| ProverError::ZkeyParse(format!("read G1: {e}")))?;
    decode_zkey_g1_bytes(&buf)
}

fn decode_zkey_g1_bytes(buf: &[u8; 64]) -> Result<G1Affine, ProverError> {
    if buf.iter().all(|&b| b == 0) {
        return Ok(G1Affine::zero());
    }
    let x = fq_from_zkey_mont_le(buf[0..32].try_into().expect("32B"))?;
    let y = fq_from_zkey_mont_le(buf[32..64].try_into().expect("32B"))?;
    let pt = G1Affine::new_unchecked(x, y);
    if !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ProverError::ZkeyParse(
            "invalid G1 point in zkey (not on BN254 curve/subgroup)".to_string(),
        ));
    }
    Ok(pt)
}

fn read_zkey_g2<R: Read>(reader: &mut R) -> Result<G2Affine, ProverError> {
    let mut buf = [0u8; 128];
    reader
        .read_exact(&mut buf)
        .map_err(|e| ProverError::ZkeyParse(format!("read G2: {e}")))?;
    decode_zkey_g2_bytes(&buf)
}

fn decode_zkey_g2_bytes(buf: &[u8; 128]) -> Result<G2Affine, ProverError> {
    if buf.iter().all(|&b| b == 0) {
        return Ok(G2Affine::zero());
    }
    let x_c0 = fq_from_zkey_mont_le(buf[0..32].try_into().expect("32B"))?;
    let x_c1 = fq_from_zkey_mont_le(buf[32..64].try_into().expect("32B"))?;
    let y_c0 = fq_from_zkey_mont_le(buf[64..96].try_into().expect("32B"))?;
    let y_c1 = fq_from_zkey_mont_le(buf[96..128].try_into().expect("32B"))?;
    let pt = G2Affine::new_unchecked(Fq2::new(x_c0, x_c1), Fq2::new(y_c0, y_c1));
    if !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ProverError::ZkeyParse(
            "invalid G2 point in zkey (not on BN254 curve/subgroup)".to_string(),
        ));
    }
    Ok(pt)
}

fn read_zkey_g1_vec<R: Read>(reader: &mut R, count: usize) -> Result<Vec<G1Affine>, ProverError> {
    use rayon::prelude::*;
    let mut raw = vec![0u8; count * 64];
    reader
        .read_exact(&mut raw)
        .map_err(|e| ProverError::ZkeyParse(format!("read G1 vector: {e}")))?;
    raw.par_chunks_exact(64)
        .map(|chunk| decode_zkey_g1_bytes(chunk.try_into().expect("64B")))
        .collect()
}

fn read_zkey_g2_vec<R: Read>(reader: &mut R, count: usize) -> Result<Vec<G2Affine>, ProverError> {
    use rayon::prelude::*;
    let mut raw = vec![0u8; count * 128];
    reader
        .read_exact(&mut raw)
        .map_err(|e| ProverError::ZkeyParse(format!("read G2 vector: {e}")))?;
    raw.par_chunks_exact(128)
        .map(|chunk| decode_zkey_g2_bytes(chunk.try_into().expect("128B")))
        .collect()
}

/// Decodes a standard 64-byte big-endian BN254 G1 point (`[x_be(32), y_be(32)]`).
pub fn decode_g1_be(bytes: &[u8; 64]) -> Result<G1Affine, ProverError> {
    if bytes.iter().all(|&b| b == 0) {
        return Ok(G1Affine::zero());
    }
    let x = fq_from_be_strict(bytes[0..32].try_into().expect("32B"))?;
    let y = fq_from_be_strict(bytes[32..64].try_into().expect("32B"))?;
    let pt = G1Affine::new_unchecked(x, y);
    if !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ProverError::InvalidProofFormat(
            "G1 point not on BN254 curve".to_string(),
        ));
    }
    Ok(pt)
}

/// Decodes a 128-byte big-endian EIP-197 / Solana `alt_bn128` G2 point
/// (`[x.c1_be(32), x.c0_be(32), y.c1_be(32), y.c0_be(32)]`).
pub fn decode_g2_eip197_be(bytes: &[u8; 128]) -> Result<G2Affine, ProverError> {
    if bytes.iter().all(|&b| b == 0) {
        return Ok(G2Affine::zero());
    }
    let x_c1 = fq_from_be_strict(bytes[0..32].try_into().expect("32B"))?;
    let x_c0 = fq_from_be_strict(bytes[32..64].try_into().expect("32B"))?;
    let y_c1 = fq_from_be_strict(bytes[64..96].try_into().expect("32B"))?;
    let y_c0 = fq_from_be_strict(bytes[96..128].try_into().expect("32B"))?;
    let pt = G2Affine::new_unchecked(Fq2::new(x_c0, x_c1), Fq2::new(y_c0, y_c1));
    if !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ProverError::InvalidProofFormat(
            "G2 point not on BN254 curve/subgroup".to_string(),
        ));
    }
    Ok(pt)
}

/// Encodes a BN254 G1 affine point as 64-byte big-endian `[x_be(32), y_be(32)]`.
pub fn encode_g1_be(pt: &G1Affine) -> [u8; 64] {
    let mut out = [0u8; 64];
    if pt.is_zero() {
        return out;
    }
    out[0..32].copy_from_slice(&fq_to_be(&pt.x));
    out[32..64].copy_from_slice(&fq_to_be(&pt.y));
    out
}

/// Encodes a BN254 G2 affine point in EIP-197 / Solana `alt_bn128` big-endian layout
/// `[x.c1_be(32), x.c0_be(32), y.c1_be(32), y.c0_be(32)]`.
pub fn encode_g2_eip197_be(pt: &G2Affine) -> [u8; 128] {
    let mut out = [0u8; 128];
    if pt.is_zero() {
        return out;
    }
    out[0..32].copy_from_slice(&fq_to_be(&pt.x.c1));
    out[32..64].copy_from_slice(&fq_to_be(&pt.x.c0));
    out[64..96].copy_from_slice(&fq_to_be(&pt.y.c1));
    out[96..128].copy_from_slice(&fq_to_be(&pt.y.c0));
    out
}

pub fn fr_to_be(v: &Fr) -> [u8; 32] {
    let mut out = [0u8; 32];
    let be = v.into_bigint().to_bytes_be();
    let offset = 32usize.saturating_sub(be.len());
    out[offset..].copy_from_slice(&be);
    out
}

pub fn fr_from_be_strict(bytes: &[u8; 32]) -> Result<Fr, ProverError> {
    let mut le = *bytes;
    le.reverse();
    let limbs = [
        u64::from_le_bytes(le[0..8].try_into().expect("8B")),
        u64::from_le_bytes(le[8..16].try_into().expect("8B")),
        u64::from_le_bytes(le[16..24].try_into().expect("8B")),
        u64::from_le_bytes(le[24..32].try_into().expect("8B")),
    ];
    Fr::from_bigint(BigInt::new(limbs))
        .ok_or_else(|| ProverError::InvalidProofFormat("scalar >= BN254 Fr modulus".to_string()))
}

fn fq_from_be_strict(bytes: &[u8; 32]) -> Result<Fq, ProverError> {
    let mut le = *bytes;
    le.reverse();
    let limbs = [
        u64::from_le_bytes(le[0..8].try_into().expect("8B")),
        u64::from_le_bytes(le[8..16].try_into().expect("8B")),
        u64::from_le_bytes(le[16..24].try_into().expect("8B")),
        u64::from_le_bytes(le[24..32].try_into().expect("8B")),
    ];
    Fq::from_bigint(BigInt::new(limbs))
        .ok_or_else(|| ProverError::InvalidProofFormat("coordinate >= BN254 Fq modulus".to_string()))
}

fn fq_to_be(v: &Fq) -> [u8; 32] {
    let mut out = [0u8; 32];
    let be = v.into_bigint().to_bytes_be();
    let offset = 32usize.saturating_sub(be.len());
    out[offset..].copy_from_slice(&be);
    out
}

fn fq_modulus_le_bytes() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in Fq::MODULUS.0.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

fn fr_modulus_le_bytes() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in Fr::MODULUS.0.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// Computes `R^{-2} mod r` where `R = 2^256 mod r` for decoding SnarkJS `.zkey` section 4 coeffs.
fn bn254_fr_inv_r2() -> Fr {
    // 2^256 = (1 << 256) in big-endian is 33 bytes: [1, 0, ..., 0].
    let mut two_256 = [0u8; 33];
    two_256[0] = 1;
    let r = Fr::from_be_bytes_mod_order(&two_256);
    (r * r).inverse().expect("R^2 is non-zero in BN254 Fr")
}
