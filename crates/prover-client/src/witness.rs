//! Pure-Rust Circom 2 WASM witness calculator backed by `wasmi` (zero C/LLVM/Wasmer deps).
//!
//! Executes Privacy Cash's official `transaction2.wasm` locally inside RAM and wipes all
//! witness-input buffers on drop via `zeroize`.

use crate::ProverError;
use ark_bn254::Fr;
use ark_ff::{BigInt, PrimeField};
use num_bigint::{BigInt as NumBigInt, Sign};
use num_traits::Num;
use serde_json::Value;
use std::collections::BTreeMap;
use wasmi::{Caller, Engine, Linker, Module, Store};
use zeroize::Zeroizing;

#[derive(Default)]
struct CircomHostState {
    last_exception: Option<i32>,
}

/// Compiled reusable Circom 2 WASM witness calculator (thread-safe `Send + Sync`).
pub struct CircomWasmWitnessCalculator {
    engine: Engine,
    module: Module,
}

impl CircomWasmWitnessCalculator {
    /// Compiles a verified Circom 2 `.wasm` binary into a reusable `wasmi::Module`.
    pub fn from_wasm_bytes(wasm_bytes: &[u8]) -> Result<Self, ProverError> {
        let engine = Engine::default();
        let module = Module::new(&engine, wasm_bytes)
            .map_err(|e| ProverError::Witness(format!("failed to compile circom wasm: {e}")))?;
        Ok(Self { engine, module })
    }

    /// Computes the full BN254 `Fr` witness vector from a JSON-encoded Circom input map.
    ///
    /// Matches Circom 2's `witness_calculator.js` semantics exactly:
    /// - Qualifies nested objects/arrays into flat FNV-1a hashed signal names.
    /// - Normalizes integers modulo the BN254 scalar field `Fr::MODULUS`.
    /// - Enforces Circom's runtime sanity checks (`init(1)`) and exact signal count match.
    pub fn calculate_witness_from_json(
        &self,
        witness_json: &[u8],
    ) -> Result<Zeroizing<Vec<[u64; 4]>>, ProverError> {
        let root_val: Value = serde_json::from_slice(witness_json)
            .map_err(|e| ProverError::InvalidWitnessInput(format!("invalid JSON: {e}")))?;

        let mut qualified: BTreeMap<String, Vec<NumBigInt>> = BTreeMap::new();
        qualify_json_inputs("", &root_val, &mut qualified)?;

        self.calculate_witness_from_signals(&qualified)
    }

    /// Computes the full witness vector as `Vec<Fr>` directly from JSON input bytes.
    pub fn calculate_witness_fr_from_json(
        &self,
        witness_json: &[u8],
    ) -> Result<Vec<Fr>, ProverError> {
        let limbs = self.calculate_witness_from_json(witness_json)?;
        let mut out = Vec::with_capacity(limbs.len());
        for word in limbs.iter() {
            let fr = Fr::from_bigint(BigInt::new(*word)).ok_or_else(|| {
                ProverError::Witness("witness field element exceeded BN254 Fr modulus".to_string())
            })?;
            out.push(fr);
        }
        Ok(out)
    }

    fn calculate_witness_from_signals(
        &self,
        signals: &BTreeMap<String, Vec<NumBigInt>>,
    ) -> Result<Zeroizing<Vec<[u64; 4]>>, ProverError> {
        let mut store = Store::new(&self.engine, CircomHostState::default());
        let mut linker: Linker<CircomHostState> = Linker::new(&self.engine);

        linker
            .func_wrap(
                "runtime",
                "exceptionHandler",
                |mut caller: Caller<'_, CircomHostState>, code: i32| {
                    caller.data_mut().last_exception = Some(code);
                },
            )
            .map_err(|e| ProverError::Witness(format!("linker exceptionHandler: {e}")))?;
        linker
            .func_wrap("runtime", "printErrorMessage", || {})
            .map_err(|e| ProverError::Witness(format!("linker printErrorMessage: {e}")))?;
        linker
            .func_wrap("runtime", "writeBufferMessage", || {})
            .map_err(|e| ProverError::Witness(format!("linker writeBufferMessage: {e}")))?;
        linker
            .func_wrap("runtime", "showSharedRWMemory", || {})
            .map_err(|e| ProverError::Witness(format!("linker showSharedRWMemory: {e}")))?;

        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| ProverError::Witness(format!("wasm instantiate failed: {e}")))?
            .start(&mut store)
            .map_err(|e| ProverError::Witness(format!("wasm start failed: {e}")))?;

        let fn_get_version = instance
            .get_typed_func::<(), i32>(&store, "getVersion")
            .map_err(|e| ProverError::Witness(format!("missing getVersion export: {e}")))?;
        let fn_get_n32 = instance
            .get_typed_func::<(), i32>(&store, "getFieldNumLen32")
            .map_err(|e| ProverError::Witness(format!("missing getFieldNumLen32 export: {e}")))?;
        let fn_get_raw_prime = instance
            .get_typed_func::<(), ()>(&store, "getRawPrime")
            .map_err(|e| ProverError::Witness(format!("missing getRawPrime export: {e}")))?;
        let fn_get_witness_size = instance
            .get_typed_func::<(), i32>(&store, "getWitnessSize")
            .map_err(|e| ProverError::Witness(format!("missing getWitnessSize export: {e}")))?;
        let fn_get_input_size = instance
            .get_typed_func::<(), i32>(&store, "getInputSize")
            .map_err(|e| ProverError::Witness(format!("missing getInputSize export: {e}")))?;
        let fn_init = instance
            .get_typed_func::<i32, ()>(&store, "init")
            .map_err(|e| ProverError::Witness(format!("missing init export: {e}")))?;
        let fn_get_input_signal_size = instance
            .get_typed_func::<(i32, i32), i32>(&store, "getInputSignalSize")
            .map_err(|e| {
                ProverError::Witness(format!("missing getInputSignalSize export: {e}"))
            })?;
        let fn_write_shared_rw = instance
            .get_typed_func::<(i32, i32), ()>(&store, "writeSharedRWMemory")
            .map_err(|e| {
                ProverError::Witness(format!("missing writeSharedRWMemory export: {e}"))
            })?;
        let fn_read_shared_rw = instance
            .get_typed_func::<i32, i32>(&store, "readSharedRWMemory")
            .map_err(|e| ProverError::Witness(format!("missing readSharedRWMemory export: {e}")))?;
        let fn_set_input_signal = instance
            .get_typed_func::<(i32, i32, i32), ()>(&store, "setInputSignal")
            .map_err(|e| ProverError::Witness(format!("missing setInputSignal export: {e}")))?;
        let fn_get_witness = instance
            .get_typed_func::<i32, ()>(&store, "getWitness")
            .map_err(|e| ProverError::Witness(format!("missing getWitness export: {e}")))?;

        let version = fn_get_version
            .call(&mut store, ())
            .map_err(|e| ProverError::Witness(format!("getVersion failed: {e}")))?;
        if version != 2 {
            return Err(ProverError::Witness(format!(
                "unsupported circom wasm version {version} (expected 2)"
            )));
        }

        let n32 = fn_get_n32
            .call(&mut store, ())
            .map_err(|e| ProverError::Witness(format!("getFieldNumLen32 failed: {e}")))?;
        if n32 != 8 {
            return Err(ProverError::Witness(format!(
                "unexpected BN254 field word length n32={n32} (expected 8)"
            )));
        }

        // Read prime modulus from WASM and confirm it matches BN254 Fr::MODULUS.
        fn_get_raw_prime
            .call(&mut store, ())
            .map_err(|e| ProverError::Witness(format!("getRawPrime failed: {e}")))?;
        let mut prime_le_bytes = [0u8; 32];
        for j in 0..8 {
            let word = fn_read_shared_rw
                .call(&mut store, j)
                .map_err(|e| ProverError::Witness(format!("readSharedRWMemory prime: {e}")))?
                as u32;
            let start = (j as usize) * 4;
            prime_le_bytes[start..start + 4].copy_from_slice(&word.to_le_bytes());
        }
        let wasm_prime = NumBigInt::from_bytes_le(Sign::Plus, &prime_le_bytes);
        let bn254_prime = bn254_fr_modulus_bigint();
        if wasm_prime != bn254_prime {
            return Err(ProverError::Witness(
                "wasm circuit prime does not match BN254 Fr modulus".to_string(),
            ));
        }

        let witness_size = fn_get_witness_size
            .call(&mut store, ())
            .map_err(|e| ProverError::Witness(format!("getWitnessSize failed: {e}")))?;
        if witness_size <= 0 {
            return Err(ProverError::Witness("invalid witness size".to_string()));
        }
        let expected_input_size = fn_get_input_size
            .call(&mut store, ())
            .map_err(|e| ProverError::Witness(format!("getInputSize failed: {e}")))?;

        // Enable Circom's built-in constraint sanity checks (sanityCheck = 1).
        fn_init
            .call(&mut store, 1)
            .map_err(|e| ProverError::Witness(format!("circom init(1) failed: {e}")))?;
        check_host_exception(&store)?;

        let mut input_counter = 0i32;
        for (name, values) in signals {
            let (h_msb, h_lsb) = fnv1a_64_split(name);
            let sig_size = fn_get_input_signal_size
                .call(&mut store, (h_msb as i32, h_lsb as i32))
                .map_err(|e| {
                    ProverError::Witness(format!("getInputSignalSize({name}) failed: {e}"))
                })?;
            if sig_size < 0 {
                return Err(ProverError::InvalidWitnessInput(format!(
                    "circuit input signal not found: {name}"
                )));
            }
            if values.len() != sig_size as usize {
                return Err(ProverError::InvalidWitnessInput(format!(
                    "input signal '{name}' length mismatch: expected {sig_size}, got {}",
                    values.len()
                )));
            }

            for (idx, val) in values.iter().enumerate() {
                let normalized = normalize_mod_prime(val, &bn254_prime);
                let words = bigint_to_8_u32_le(&normalized)?;
                for (j, word) in words.iter().enumerate() {
                    fn_write_shared_rw
                        .call(&mut store, (j as i32, *word as i32))
                        .map_err(|e| {
                            ProverError::Witness(format!("writeSharedRWMemory failed: {e}"))
                        })?;
                }
                fn_set_input_signal
                    .call(&mut store, (h_msb as i32, h_lsb as i32, idx as i32))
                    .map_err(|e| {
                        ProverError::Witness(format!(
                            "setInputSignal({name}[{idx}]) trapped: {e}"
                        ))
                    })?;
                check_host_exception(&store)?;
                input_counter += 1;
            }
        }

        if input_counter != expected_input_size {
            return Err(ProverError::InvalidWitnessInput(format!(
                "incomplete circuit inputs: supplied {input_counter}, expected {expected_input_size}"
            )));
        }

        let mut witness = Zeroizing::new(Vec::with_capacity(witness_size as usize));
        for i in 0..witness_size {
            fn_get_witness
                .call(&mut store, i)
                .map_err(|e| ProverError::Witness(format!("getWitness({i}) failed: {e}")))?;
            check_host_exception(&store)?;

            let mut limbs = [0u64; 4];
            for (limb_idx, slot) in limbs.iter_mut().enumerate() {
                let lo = fn_read_shared_rw
                    .call(&mut store, (limb_idx * 2) as i32)
                    .map_err(|e| ProverError::Witness(format!("readSharedRWMemory lo: {e}")))?
                    as u32;
                let hi = fn_read_shared_rw
                    .call(&mut store, (limb_idx * 2 + 1) as i32)
                    .map_err(|e| ProverError::Witness(format!("readSharedRWMemory hi: {e}")))?
                    as u32;
                *slot = (lo as u64) | ((hi as u64) << 32);
            }
            witness.push(limbs);
        }

        Ok(witness)
    }
}

fn check_host_exception(store: &Store<CircomHostState>) -> Result<(), ProverError> {
    if let Some(code) = store.data().last_exception {
        let msg = match code {
            1 => "Signal not found",
            2 => "Too many signals set",
            3 => "Signal already set",
            4 => "Circom circuit Assert Failed (constraints unsatisfied)",
            5 => "Not enough memory",
            6 => "Input signal array access exceeds size",
            _ => "Unknown Circom runtime exception",
        };
        return Err(ProverError::Witness(format!(
            "circom runtime exception code {code}: {msg}"
        )));
    }
    Ok(())
}

/// FNV-1a 64-bit hash matching Circom's `witness_calculator.js::fnvHash`.
pub(crate) fn fnv1a_64_split(name: &str) -> (u32, u32) {
    let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
    for byte in name.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    ((hash >> 32) as u32, (hash & 0xFFFF_FFFF) as u32)
}

fn bn254_fr_modulus_bigint() -> NumBigInt {
    let mut bytes = [0u8; 32];
    for (i, limb) in Fr::MODULUS.0.iter().enumerate() {
        bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    NumBigInt::from_bytes_le(Sign::Plus, &bytes)
}

fn normalize_mod_prime(val: &NumBigInt, prime: &NumBigInt) -> NumBigInt {
    let mut r = val % prime;
    if r.sign() == Sign::Minus {
        r += prime;
    }
    r
}

fn bigint_to_8_u32_le(val: &NumBigInt) -> Result<[u32; 8], ProverError> {
    let (_, bytes_le) = val.to_bytes_le();
    if bytes_le.len() > 32 {
        return Err(ProverError::InvalidWitnessInput(
            "normalized field element exceeds 32 bytes".to_string(),
        ));
    }
    let mut buf = [0u8; 32];
    buf[..bytes_le.len()].copy_from_slice(&bytes_le);
    let mut words = [0u32; 8];
    for i in 0..8 {
        words[i] = u32::from_le_bytes([
            buf[i * 4],
            buf[i * 4 + 1],
            buf[i * 4 + 2],
            buf[i * 4 + 3],
        ]);
    }
    Ok(words)
}

fn parse_scalar_json(val: &Value) -> Result<NumBigInt, ProverError> {
    match val {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(NumBigInt::from(u))
            } else if let Some(i) = n.as_i64() {
                Ok(NumBigInt::from(i))
            } else {
                Err(ProverError::InvalidWitnessInput(format!(
                    "floating-point number not allowed in circuit witness: {n}"
                )))
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex_str) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                NumBigInt::from_str_radix(hex_str, 16).map_err(|e| {
                    ProverError::InvalidWitnessInput(format!("invalid hex scalar '{trimmed}': {e}"))
                })
            } else {
                NumBigInt::from_str_radix(trimmed, 10).map_err(|e| {
                    ProverError::InvalidWitnessInput(format!(
                        "invalid decimal scalar '{trimmed}': {e}"
                    ))
                })
            }
        }
        _ => Err(ProverError::InvalidWitnessInput(
            "expected integer or numeric string scalar in witness JSON".to_string(),
        )),
    }
}

fn flatten_scalar_array(val: &Value, out: &mut Vec<NumBigInt>) -> Result<(), ProverError> {
    match val {
        Value::Array(items) => {
            for item in items {
                flatten_scalar_array(item, out)?;
            }
            Ok(())
        }
        _ => {
            out.push(parse_scalar_json(val)?);
            Ok(())
        }
    }
}

fn qualify_json_inputs(
    prefix: &str,
    val: &Value,
    out: &mut BTreeMap<String, Vec<NumBigInt>>,
) -> Result<(), ProverError> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next_prefix = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                qualify_json_inputs(&next_prefix, v, out)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            if items.iter().any(|x| x.is_object()) {
                for (i, item) in items.iter().enumerate() {
                    let next_prefix = format!("{prefix}[{i}]");
                    qualify_json_inputs(&next_prefix, item, out)?;
                }
                Ok(())
            } else {
                let mut flat = Vec::new();
                flatten_scalar_array(val, &mut flat)?;
                out.insert(prefix.to_string(), flat);
                Ok(())
            }
        }
        _ => {
            if prefix.is_empty() {
                return Err(ProverError::InvalidWitnessInput(
                    "witness JSON root must be an object".to_string(),
                ));
            }
            out.insert(prefix.to_string(), vec![parse_scalar_json(val)?]);
            Ok(())
        }
    }
}
