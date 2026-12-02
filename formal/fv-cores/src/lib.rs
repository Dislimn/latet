//! Zero-dependency Stage-2 Formal Verification mount (`AGENTS.md` §4).
//!
//! References the **exact 4 production pure-Rust core source files** directly via `#[path = ...]`
//! (zero copies, zero hand-rewritten shadow models) so both `Kani` (`cargo kani`) and
//! `Charon -> Aeneas -> Lean 4` verify the live production code byte-for-byte.

#![forbid(unsafe_code)]

#[path = "../../../crates/wallet-core/src/policy.rs"]
pub mod policy;

#[path = "../../../crates/privacy-rails/src/gross_up.rs"]
pub mod gross_up;

#[path = "../../../crates/privacy-rails/src/utxo_select.rs"]
pub mod utxo_select;

#[path = "../../../crates/wallet-core/src/clean_sweep_plan.rs"]
pub mod clean_sweep_plan;

#[cfg(kani)]
mod kani_proofs;
