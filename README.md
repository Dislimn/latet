# LATET — Full-Privacy Solana Wallet OS

> *"He who lives unseen, lives well."*

**LATET** is an open-source (MIT), 100% self-custodial, **0%-fee** desktop privacy wallet OS built strictly on **Solana L1** in Rust + Tauri v2.

It combines a leak-free native Rust **Privacy Cash** client, **0%-fee Private Solana Swaps** (Jupiter Swap API V2 over Tor via disposable burner Ghosts), **Ledger Hardware Cold Vault** storage, isolated **Ghost Compartments**, embedded **Arti Tor**, and userspace **Mullvad VPN (`gotatun` + DAITA)** into an everyday desktop wallet with zero telemetry and zero OpenSSL dependencies.

---

## Key Capabilities

- **100% Solana L1 — Privacy Cash Native:** No bridges, no secondary chains, no external MPC committees, and no custom unaudited pool. Eliminates all 4 verified metadata leaks of `privacy-cash-sdk` via local sequential SQLite commitment/nullifier sync, 100% local Rust Poseidon Merkle trees (height 26), zero `/utxos/indices` or `/merkle/proofv2` or `getMultipleAccounts` calls, and exact round-denomination gross-up withdrawals.
- **0%-Fee Private Solana Swaps (`Jupiter Swap API V2` Over Tor + Burner Ghosts):**
  - Strictly **0% LATET fee** (zero `referralAccount`, `referralFee`, `feeAccount`, or `platformFeeBps`).
  - Routes `https://api.jup.ag/swap/v2/*` exclusively over fresh ephemeral Tor circuits (`ArtiTorTransport` or `Mullvad → Arti Tor`) — zero WebView `fetch()`, zero clearnet fallback, zero Plane 1 OHTTP leakage.
  - Supports **Private Wallet → Private Wallet** (unshield clean round chunk → disposable `Swap Burner` Ghost → strict pre-sign `v0` tx inspection → zero-retry execute → authoritative on-chain confirmation → fail-safe automatic **Clean-Sweep & Retire** back into Shielded Vault), **Private Wallet → New Fresh Ghost / Existing Ghost / Custom Address**, and **Active Ghost → Private Wallet / Same Ghost**.
- **Sub-Second Local Rust Groth16 Proving:** Compiles and proves Privacy Cash's 2-in/2-out Circom circuit natively in multi-threaded Rust (`ark-groth16` + `wasmi`, **~608ms warm prove** on Windows MSVC) against SHA-256-verified `transaction2.wasm` & `transaction2.zkey`.
- **Zero-Trust On-Chain Frontier Sync:** Fresh wallets bootstrap directly from Privacy Cash's on-chain `MerkleTreeAccount` frontier in ~0.16s after cryptographically verifying `recomputed_root == onchain_tree.root`; imported recovery phrases automatically run full historical genesis sync.
- **Embedded Network Privacy (`Arti Tor` + `Mullvad gotatun / DAITA` + Optional Plan A OHTTP):**
  - 1-click embedded **`arti-client` (Rust Tor)** with per-compartment `IsolationToken` isolation and remote-only DNS.
  - Embedded pure-Rust userspace **Mullvad VPN (`gotatun` + `maybenot` DAITA + `smoltcp`)** with zero Windows kernel drivers, zero admin privileges, fail-closed kill-switch, and `Mullvad (+DAITA) → Arti Tor` mode.
  - Optional Plan A Split-Plane RFC 9458 **OHTTP** with RFC 9292 fixed-size BHTTP padding (`4 KiB`/`8 KiB`) and CSPRNG broadcast jitter.
- **Ghost Compartments & Clean Sweep & Burn:** Independent `OsRng` Ed25519 keypairs with zero derivation link to Master Vault or Ledger; 1-click SPL + Token-2022 Clean Sweep & Burn (burns dust, harvests withheld transfer fees, skips frozen scam ATAs safely, reclaims rent back into Privacy Cash leaving exact `0 SOL` or abandoning sub-dust in place, and permanently retires the Ghost).
- **Ledger Hardware Cold Vault:** Fresh hardened `m/44'/501'/i'/0'` accounts funded in clean round whole-SOL chunks from Privacy Cash with enforced anti-mix & Versioned `v0` re-shield guardrails (`INS 0x04`/`0x05`/`0x06` over USB HID).
- **Formally Verified Pure Cores (24 Kani + 37 Lean 4):** All 4 critical pure-logic cores (`policy.rs`, `gross_up.rs`, `utxo_select.rs`, `clean_sweep_plan.rs`) are verified with **24/24 Kani** harnesses (`15,877` CBMC checks, 0 failures) and **37/37 Lean 4** theorems (`0 sorry`, `0 admit`, `0 custom axioms`).

---

## Repository Layout

```text
├── apps/
│   ├── desktop/                 # Rust + Tauri v2 desktop app (Sovereign Vault UI + IPC)
│   ├── native-host/             # Zero-TCP Chrome Native Messaging host (Owner-only Named Pipe)
│   └── browser-bridge/          # Optional zero-key Chrome Wallet Standard extension (paused by default)
├── crates/
│   ├── wallet-core/             # XChaCha20-Poly1305 + Argon2id + DPAPI vault, policy.rs, clean_sweep_plan.rs, Ledger HID
│   ├── privacy-rails/           # Leak-free native Rust Privacy Cash client, Poseidon Merkle tree, gross_up.rs, utxo_select.rs
│   ├── prover-client/           # Local multi-threaded Rust Groth16 prover + SHA-256 circuit manager
│   └── net-privacy/             # Embedded Arti Tor, userspace Mullvad gotatun/DAITA/smoltcp, OHTTP, Jupiter Swap V2 client
├── services/
│   ├── privacy-gateway/         # Optional stateless .onion OHTTP Gateway server
│   └── ohttp-relay/             # Optional independent stateless RFC 9458 OHTTP Relay server
├── formal/                      # Kani harnesses, Charon/Aeneas extraction & Lean 4 proofs
├── scripts/                     # Deterministic icon generator, circuit stager & reproducible Windows installer build
└── docs/                        # Architecture, Roadmap, Verification Log & Plan A Infra guide
```

---

## Building & Running from Source (Windows 10/11 MSVC)

### Prerequisites
- **Rust** (`stable` `x86_64-pc-windows-msvc`) + Visual Studio Build Tools (C++ workload)
- **Node.js** 20+ (`npm`)
- **Zero OpenSSL required** (the entire workspace compiles with pure-Rust cryptography & `rustls` + `ring`)

### Run in Development Mode
```powershell
# 1. Verify Rust workspace & tests
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test --workspace

# 2. Install Desktop UI dependencies & launch Tauri dev window
Push-Location apps\desktop; npm.cmd install; npm.cmd run tauri dev; Pop-Location
```

### Build Reproducible Windows Installers (`.exe` NSIS + `.msi`)
The release script stages & SHA-256-verifies Privacy Cash's Circom circuits (`transaction2.wasm` + `transaction2.zkey`), runs static/unit gates, compiles path-remapped reproducible binaries (`/DEBUG:NONE`, `/BREPRO`, zero leaked local paths), bundles both NSIS and WiX MSI installers, and emits `release-artifacts/SHA256SUMS.txt`:

```powershell
# Unsigned reproducible build:
.\scripts\build-windows-release.ps1

# Authenticode code-signed build (via Windows cert store thumbprint or ephemeral PFX):
$env:ZK_CODESIGN_THUMBPRINT = "<40-char-sha1-or-64-char-sha256>"
.\scripts\build-windows-release.ps1 -Sign
```

Outputs are written to `release-artifacts/`:
- `LATET_0.1.0_x64-setup.exe` (per-user NSIS installer with bundled verified circuits)
- `LATET_0.1.0_x64_en-US.msi` (WiX MSI installer with HKLM scope isolation)
- `zk-desktop.exe` (verified zero leaked builder paths)
- `SHA256SUMS.txt`

---

## Transparent Trust Boundaries

| Boundary | Assumption | LATET Mitigation |
| :--- | :--- | :--- |
| **Privacy Cash On-Chain Contract** | Mutable Squads upgrade authority, admin fee config, 4-party Groth16 trusted setup | Keep large long-term savings on privately funded **Ledger Cold Vault** accounts (zero contract risk); strict client-side `max_allowed_fee_bps` guardrails; custom/independent relayer support |
| **Jupiter Swap API V2** | Sees the disposable burner Ghost's swap request & transaction | Routed strictly over fresh ephemeral Tor circuits (`0%` LATET fee); pre-sign `v0` wire tx verification (burner signer only, slippage & price-impact caps); automatic Clean-Sweep & Retire breaks links |
| **Network Privacy** | Tor exit/guard diversity (or Relay ≠ Gateway non-collusion in OHTTP mode) | Embedded Arti Tor per-compartment `IsolationToken`; optional userspace `Mullvad (+DAITA) → Arti Tor` with fail-closed kill-switch; zero clearnet fallback |
| **Endpoint & Hardware** | Local OS user session (DPAPI/Keychain) and Ledger device firmware | Pure-Rust Argon2id + XChaCha20-Poly1305 vault, `zeroize` in RAM, native anti-screen-capture, Win32 private clipboard flags + 30s wipe, Ledger OLED address verification |

See [SECURITY.md](SECURITY.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [docs/VERIFICATION_LOG.md](docs/VERIFICATION_LOG.md) for complete technical verification evidence.

---

## License

MIT open source — see [LICENSE](LICENSE).
