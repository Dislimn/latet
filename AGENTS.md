# Project Instructions — ZK Full-Privacy Solana Wallet OS

These instructions are **always active** for every conversation and milestone in this repository (`ZK`). Read `HANDOFF.md`, `docs/ARCHITECTURE.md`, `docs/VERIFICATION_LOG.md`, and `docs/ROADMAP.md` before making architectural changes.

---

## Core Mandate (Non-Negotiable Priority Order)

1. **Security & 100% Verification First** — Never cut corners, never guess, never ship unverified assumptions or mock security.
2. **Full Zero-Leak Privacy** — Protect on-chain graph, amounts, rent lifecycle, timing, SDK/RPC metadata, network/IP timing, and endpoint key isolation by default.
3. **100% Solana L1 (Privacy Cash Native)** — Stay strictly on **Solana L1** (zero other blockchains, zero bridges, zero external MPC committees). We are **NOT** building or deploying our own custom on-chain privacy pool; we focus 100% on making **Privacy Cash** (`9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD` Mainnet / `ATZj4jZ4FFzkvAcvk27DW9GRkgSbFnHo49fKKPQXU7VS` Devnet) leak-free, fast, and seamless via a native Rust client.
4. **Seamless Everyday Solana UX** — Built for **everything on Solana** (holding, payments, stealth receiving, DeFi, swaps, staking, NFTs, DAOs, dApps, and trading terminals) with Phantom-like ease and ~400ms everyday responsiveness.

---

## 1. Strict 100% Research & Verification Discipline

* **Verify everything before proposing or coding:** Never guess Solana runtime behavior, Privacy Cash instruction layouts, crate APIs, SDK methods, Windows APIs, or cryptographic parameters. Always verify against primary source code, official specs, live RPC/compiler output, or passing tests.
* **Zero unverified claims:** Never label code, cryptography, or privacy guarantees as "verified," "safe," or "untraceable" unless backed by passing tests, reproducible checks, or primary evidence logged in `docs/VERIFICATION_LOG.md`.
* **Explicitly expose every trust assumption:** Always document external trust boundaries transparently (e.g., Privacy Cash's mutable Squads upgrade authority, uncapped admin fee config, 4-person trusted setup, OHTTP Relay/Gateway non-collusion, OS DPAPI/Keychain, hardware wallet firmware). Never hide limitations.
* **Preserve verified context across sessions & compactions:** Never silently contradict verified decisions in `docs/VERIFICATION_LOG.md` or `docs/ARCHITECTURE.md` unless backed by stronger primary evidence and user approval. At the end of each milestone, update `docs/ROADMAP.md` checkboxes and `HANDOFF.md`, then create a clean `git commit`.

---

## 2. Privacy Cash Native Rust Client Rules (Eliminating Verified SDK Leaks)

Our native Rust client (`crates/privacy-rails` + `crates/prover-client`) must **NEVER** replicate the 4 verified privacy leaks in `privacy-cash-sdk`:

1. **No `/utxos/indices` leak:** Sync the public `(index, commitment, encrypted_output)` stream sequentially into local SQLite and track leaf indices locally.
2. **No `/merkle/proofv2?commitments=...` leak:** Maintain the Poseidon Merkle tree (height 26) and compute all Merkle paths **100% locally in Rust**.
3. **No per-user nullifier RPC clustering:** Track spent nullifiers locally from the public on-chain `transact` event/account stream — never batch only the user's own nullifier PDAs into `getMultipleAccountsInfo`.
4. **No odd-amount fingerprinting:** Always **gross-up** shielded inputs on public withdrawals so the public `ext_amount` is an exact clean round denomination (e.g., `1`, `5`, `10 SOL`) and fees absorb into encrypted shielded change.
5. **Local Rust Proving & Open Relayers:** Generate Groth16 proofs locally in native multi-threaded Rust against SHA-256-verified `transaction2.wasm` / `transaction2.zkey`. Support both Privacy Cash's hosted relayer (`api3.privacycash.org`) and independent/custom relayers (no on-chain relayer whitelist exists in `lib.rs`).

---

## 3. Zero-Leak Key, Cold-Storage, On-Chain & Desktop OPSEC Rules

* **100% Self-Custodial — Zero Backdoors:** Never introduce custodial recovery keys, remote provers, or telemetry/logging of secrets, mnemonics, viewing keys, note commitments, or raw Ghost Keys.
* **Split Zero-OpenSSL Storage (`crates/wallet-core`):**
  * Store public on-chain sync caches in plain fast SQLite (`rusqlite` `bundled`, avoiding fragile Windows MSVC OpenSSL `bundled-sqlcipher` builds).
  * Store all secrets (Master Mnemonic, shielded spending/viewing/nullifier keys, Ghost keys) in a compact pure-Rust encrypted vault (`XChaCha20-Poly1305` + `Argon2id`) wrapped with OS Keychain / Windows DPAPI (`CryptProtectData`), with `zeroize` in RAM.
* **Ledger Cold-Storage Tier (`KeyProvider` / `Signer` Trait):**
  * Mitigate Privacy Cash's contract trust boundaries by supporting privately funded fresh hardened Ledger Solana accounts (`m/44'/501'/i'/0'`) for large long-term savings (zero smart-contract risk, true hardware malware protection).
  * Enforce automatic guardrails: clean round-chunk entry from pool, never mix public/KYC deposits into privately funded Ledger addresses, re-shield before spending.
* **Ghost Compartment Isolation:**
  * Every Ghost Wallet uses an independent random Ed25519 keypair with zero derivation link to Master Vault, Ledger, or other Ghosts.
  * Never reuse a retired Ghost Wallet; enforce per-ghost funding caps, exported-key risk badges, and explicit warnings against importing multiple Ghosts into the same logged-in trading terminal account.
  * **Zero-Key Chrome Bridge (`apps/browser-bridge` + `apps/native-host`):** Must hold **zero private keys**, enforce **strict per-origin (per-website) Ghost binding**, and communicate exclusively via **Chrome Native Messaging (`connectNative`)** + OS named pipe / Unix domain socket (**zero open localhost TCP ports**).
* **Mandatory Solana On-Chain Anti-Leak Checks:**
  * **Stealth Receive:** Fresh one-time standard Solana addresses for external senders/CEXs; respect Privacy Cash's `~0.00192 SOL` self-funding nullifier-rent floor (never top up dust from another user wallet); use a 1-tx atomic flash-sponsor relayer for `0 SOL` USDC/USDT/SPL stealth receives.
  * **Clean Sweep & Burn (SPL + Token-2022):** Burn unwanted spam/dust tokens, run `harvestWithheldTokensToMint` on Token-2022 transfer-fee accounts, empty confidential balances, safely detect & skip non-zero frozen scam ATAs (warning the user without aborting the sweep), sweep 100% of remaining funds + reclaimed rent into Privacy Cash leaving exact `0 SOL` (or abandon sub-dust `≤ ~0.00192 SOL` in place — never sweep dust to another user wallet), and retire the Ghost permanently.
  * **Pre-Warming:** Keep background pre-warming **opt-in and user-budgeted** so users never silently burn Privacy Cash's `0.35% + 0.006 SOL` fee on idle wallets.
* **Network & Windows Endpoint OPSEC:**
  * **Hybrid Network Privacy (`crates/net-privacy`):** Default **RFC 9458 OHTTP** (`ohttp` + `bhttp` + `rust-hpke`) via independent Relay → stateless Gateway (clean IP avoiding Cloudflare Tor blocks) + randomized decoy polling; plus **Maximum Privacy Mode** via embedded **`arti-client` (Tor)** with per-compartment **`IsolationToken`**.
  * **Anti-Screen-Capture:** Enable Tauri v2 `window.set_content_protected(true)`.
  * **Leak-Proof Windows Clipboard:** Set Win32 clipboard privacy formats (`ExcludeClipboardContentFromMonitorProcessing = 1`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`) before writing any copied Ghost Key, plus 30-second auto-wipe.

---

## 4. Formal Verification Policy — Vertical-Slice Pure Cores (`proptest` → `Kani` + `Lean 4`)

Because we are **not** deploying a custom on-chain pool, we apply formal verification surgically to the **4 critical pure-logic wallet cores** using a verified **2-stage Vertical-Slice workflow** (see `docs/VERIFICATION_LOG.md`):

1. **Stage 1 — Native Windows MSVC (Milestones 1.1–1.3, Zero Friction):**
   * Keep these 4 modules strictly isolated as small, **100% pure, zero-I/O, zero-async, zero-`unsafe` safe-Rust** modules (no `tokio`, no `ark-ff`, no OS/network calls) backed by **`proptest`** randomized property tests and adversarial unit tests:
     * **Milestone 1.1 (`crates/wallet-core`):** `policy.rs` — Ghost retirement immutability, per-ghost funding caps, Master Vault non-export, per-origin bridge binding, and Ledger cold-storage anti-mix / re-shield guardrails.
     * **Milestone 1.2 (`crates/privacy-rails`):** `gross_up.rs` & `utxo_select.rs` — overflow-free exact round-denomination gross-up math and 2-in/2-out UTXO balance conservation.
     * **Milestone 1.3 (`crates/wallet-core`):** `clean_sweep_plan.rs` — SPL/Token-2022/frozen-ATA classification, exact `0 SOL` sweep or sub-dust abandonment, and strict no-cross-wallet-rent invariants.
2. **Stage 2 — Formal Proofs on Stabilized Cores (WSL2 / Linux CI):**
   * Because `Charon + Aeneas` and `Kani` require Linux/WSL2 (not native Windows PowerShell), run formal checks on stabilized cores in **WSL2 or Linux CI**: first **`Kani`** (automated bit-precise panic/overflow/bounded verification), then **`Charon → Aeneas → Lean 4`** for unbounded mathematical theorems.
   * Any Lean 4 files added to the repo must pass `lake build` with **zero `sorry`**, **zero `admit`**, and **zero undocumented axioms**.

---

## 5. Mandatory Verification Gates Before Marking Any Task Done

Never mark implementation work complete until every applicable gate passes with verified real output:

1. **Rust Workspace (Windows MSVC `x86_64-pc-windows-msvc`):** `cargo check --all-targets`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` pass with zero errors and zero warnings.
2. **Adversarial & Security Tests:** Every vault, key-handling, fee/gross-up, sync, or transaction-building change includes negative/adversarial tests (e.g., wrong password, tampered ciphertext, zeroized secret buffers, zero derivation link between Master & Ghosts, retired-ghost spend rejection, frozen-ATA & Token-2022 Clean Sweep cases, dust-floor abandonment, exact round-denomination gross-up math).
3. **Solana On-Chain Traces (Milestones 1.2+):** Verify transaction flows on LiteSVM / Devnet and inspect the full account list & balance deltas to confirm **zero unintended address links or rent leaks**.
4. **No Silent Failures or Placeholders:** Never leave `todo!()`, `unimplemented!()`, `unwrap()` on untrusted input, mock cryptography, or skipped security checks in production paths.
