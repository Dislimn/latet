# Security Policy — LATET (Full-Privacy Solana Wallet OS)

LATET is a 100% self-custodial, open-source (MIT), zero-fee Solana L1 privacy wallet OS built in Rust + Tauri v2. Security and zero-leak privacy are non-negotiable engineering priorities.

---

## 1. Security Architecture Summary

- **100% Self-Custodial & Zero Telemetry:** Private keys, mnemonics, shielded spending/viewing/nullifier keys, Ghost Compartment keys, and Mullvad WireGuard keys never leave the local machine. LATET collects zero analytics, zero telemetry, zero remote proving payloads, and charges **0% wallet or swap fees**.
- **Split Zero-OpenSSL Storage (`crates/wallet-core`):**
  - All secrets are encrypted in a compact pure-Rust vault (`XChaCha20-Poly1305` + `Argon2id` + OS Keychain / Windows DPAPI `CryptProtectData`, with `zeroize` in RAM).
  - Public on-chain Merkle commitments and spent nullifiers are cached in plain local SQLite (`rusqlite` `bundled`).
  - Zero OpenSSL, `native-tls`, `aws-lc`, `schannel`, or SQLCipher dependencies across the entire dependency graph.
- **Native Rust Privacy Cash Client (`crates/privacy-rails` + `crates/prover-client`):**
  - Eliminates all 4 verified metadata leaks in the official JS SDK: local sequential SQLite commitment/nullifier sync, 100% local Rust Poseidon Merkle proofs (height 26), zero `/utxos/indices` or `/merkle/proofv2` calls, zero per-user `getMultipleAccounts` nullifier clustering, and exact round-denomination gross-up withdrawals.
  - Local multi-threaded Rust Groth16 proving (`ark-groth16` + `wasmi`, ~608ms warm prove on Windows MSVC) against SHA-256-pinned official Circom artifacts (`transaction2.wasm` + `transaction2.zkey`) verified against Privacy Cash's deployed on-chain BN254 verifying key.
- **Fail-Closed Network Anonymization (`crates/net-privacy`):**
  - Zero WebView `fetch()`, XHR, WebSocket, or `sendBeacon` calls (`connect-src 'none'` CSP); zero open desktop localhost TCP ports.
  - Embedded **`arti-client` (Rust Tor)** with strict per-compartment `IsolationToken` circuit isolation and remote-only DNS.
  - Embedded pure-Rust userspace **Mullvad VPN (`gotatun` + `maybenot` DAITA + `smoltcp`)** with fail-closed kill-switch and composable `Mullvad (+DAITA) → Arti Tor` routing.
  - Optional Plan A Split-Plane RFC 9458 **OHTTP** with RFC 9292 fixed-size BHTTP padding (`4 KiB`/`8 KiB`) and optional CSPRNG broadcast jitter.
  - 0%-fee **Private Solana Swaps** via Jupiter Swap API V2 (`https://api.jup.ag/swap/v2/*`) routed strictly over ephemeral Tor circuits using disposable burner Ghosts, strict pre-sign `v0` wire transaction inspection, zero auto-retries on state-mutating writes, and fail-safe automatic Clean-Sweep & Retire.
- **Desktop Endpoint OPSEC:**
  - Native OS anti-screen-capture (`window.set_content_protected(true)`).
  - Win32 private clipboard flags (`ExcludeClipboardContentFromMonitorProcessing = 1`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`) + 30-second auto-wipe for copied Ghost private keys and Mullvad account numbers.
  - Secret-safe panic hook redacting panic payloads and stack values.

---

## 2. Formally Verified Stage-2 Rust Cores (Kani + Lean 4)

Four security-critical pure-logic modules are isolated as zero-I/O, zero-async, zero-`unsafe` safe-Rust cores and formally verified via both bit-precise model checking and unbounded mathematical theorem proving (`.github/workflows/formal-verify.yml`):

| Pure Core Module | Invariants Proven | Verification Status |
| :--- | :--- | :--- |
| `crates/wallet-core/src/policy.rs` | Ghost retirement immutability, per-ghost funding caps, Master Vault non-export, per-origin bridge binding, Ledger cold-storage anti-mix & re-shield guardrails | **Kani** + **Charon → Aeneas → Lean 4** |
| `crates/privacy-rails/src/gross_up.rs` | Overflow-free exact round-denomination gross-up fee arithmetic & fee-cap safety | **Kani** + **Charon → Aeneas → Lean 4** |
| `crates/privacy-rails/src/utxo_select.rs` | 2-in/2-out UTXO coin selection balance conservation & non-negative change | **Kani** + **Charon → Aeneas → Lean 4** |
| `crates/wallet-core/src/clean_sweep_plan.rs` | SPL / Token-2022 / frozen-ATA classification, exact `0 SOL` sweep or sub-dust abandonment, strict zero cross-wallet rent funding | **Kani** + **Charon → Aeneas → Lean 4** |

- **Kani:** 24/24 harnesses, 15,877 CBMC checks, 0 failures, 0 `kani::assume`.
- **Lean 4:** 37/37 theorems (`3,629/3,629` lake jobs), 0 `sorry`, 0 `admit`, 0 custom axioms (`[propext, Classical.choice, Quot.sound]` only), byte-for-byte live-Rust extraction parity.

---

## 3. Explicit Trust Assumptions & Limitations

LATET documents every external trust boundary transparently — never rely on hidden guarantees:

1. **Privacy Cash On-Chain Program (`9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD` Mainnet):**
   - Controlled by a mutable Squads multisig upgrade authority.
   - Has an admin-configurable fee schedule (mitigated client-side via strict `max_allowed_fee_bps` caps before signing/proving).
   - Uses a 4-party Groth16 trusted setup ceremony.
   - **Recommended Mitigation:** Keep large long-term savings in LATET's **Ledger Cold Vault** tier (privately funded fresh hardened `m/44'/501'/i'/0'` hardware accounts — zero smart-contract risk, true hardware key isolation), and treat Privacy Cash as your everyday liquid shielded pool.
2. **Network Privacy Operators:**
   - In **Plan A Split-Plane** mode, OHTTP privacy relies on non-collusion between the independent OHTTP Relay operator and the stateless OHTTP Gateway operator.
   - In **Embedded Arti Tor** / **Mullvad → Arti Tor** mode, anonymity relies on Tor's 3-hop circuit diversity (and Mullvad's no-logs WireGuard infrastructure when enabled).
   - Jupiter Swap API V2 requests route strictly over fresh ephemeral Tor circuits using disposable burner Ghosts, so Jupiter never learns your IP, Master Vault, or Ledger addresses — however, Jupiter's router/RFQ makers do observe the burner Ghost's public swap transaction on Solana L1.
3. **Host OS & Hardware Boundaries:**
   - Vault encryption keys are additionally wrapped with Windows DPAPI / OS Keychain, trusting the local OS user session not to be compromised by root/kernel malware.
   - Hardware Cold Vault transactions rely on the Ledger device's firmware and secure element (`INS 0x06` Versioned v0 signing, OLED verification).
4. **Independent External Audit Status:**
   - All crates have passed internal fresh-context Red-Team audits, extensive adversarial unit/E2E suites, and Stage-2 Kani + Lean 4 verification on the 4 pure cores. A focused independent third-party cryptography & desktop security audit is still recommended prior to custody of large mainnet funds.

---

## 4. Reporting a Vulnerability

If you discover a security or privacy vulnerability in LATET:

1. **Do NOT open a public GitHub issue** with exploit details or proof-of-concept payloads.
2. Use GitHub **Private Vulnerability Reporting** (Security Advisories) on the repository to report the issue confidentially.
3. Include affected crate/file paths, reproduction steps, threat model impact (key leakage, on-chain address linking, network deanonymization, fund loss), and any suggested mitigation.
4. We will acknowledge reports promptly, validate fixes with regression tests, and credit reporters (or keep anonymous upon request) upon coordinated disclosure.
