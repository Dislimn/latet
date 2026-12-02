# Technical Architecture — ZK Full-Privacy Solana Wallet OS

**Last Updated:** November 30, 2026 (Phase 1 Verified + Phase 2 Plan A Split-Plane Network & In-App Mullvad Spec Locked — Privacy Cash Native, 100% Solana L1)  
**Target Chain:** 100% Solana L1 (Agave v4.2+, native `alt_bn128` syscalls, Privacy Cash `9fhQBbum...` Mainnet / `ATZj4jZ4...` Devnet)

---

## 1. High-Level System Architecture

```mermaid
flowchart TD
    subgraph Desktop["Desktop App Core (Rust + Tauri v2)"]
        UI["Minimal Unified Balance UI<br/>(Shielded Vault + Ledger Cold Tier + Ghost Wallets + Receive)"]
        KeyMgr["KeyProvider & Split Storage<br/>(OS DPAPI/Keychain + XChaCha20 Vault | Public SQLite Merkle Cache)"]
        Sync["Local Private Sync Engine<br/>(Sequential Event Sync + Local Poseidon Merkle Tree + Local Nullifiers)"]
        Prover["Native Multi-Threaded Rust Groth16 Prover<br/>(Privacy Cash transaction2.wasm / .zkey — Secrets NEVER Leave Device)"]
        Rail["Pluggable PrivacyRail Trait<br/>(Primary: Native Rust Privacy Cash Client | Optional: Other Audited L1 Rails)"]
        Net["Hybrid Privacy Transport<br/>(Default: RFC 9458 OHTTP + Decoys | Max-Privacy: Embedded Arti Tor)"]
    end

    Ledger["Hardware Cold Wallet (Ledger USB HID)<br/>(Fresh Hardened Accounts — Zero Smart-Contract Risk)"]
    Bridge["Optional Thin Chrome Companion<br/>(ZERO Private Keys — Chrome Native Messaging IPC, Per-Origin Binding)"]
    Terminals["Any Terminal Accepting Private Keys<br/>(Axiom, Padre/Terminal, Photon, Trojan)"]
    Dapps["Wallet-Standard Solana dApps<br/>(Jupiter, Raydium, Drift, Kamino, Tensor, Pump.fun)"]
    Relayer["Non-Custodial Relayers<br/>(Privacy Cash api3.privacycash.org / Independent Relayers / Atomic SPL Flash-Sponsor)"]

    subgraph SolanaL1["100% Solana L1"]
        Pool["Privacy Cash Shielded Pool (9fhQBbum...)<br/>(SOL, USDC, USDT, ORE, stORE, ZEC, jlWSOL, jlUSDC)"]
        Ghost["Isolated Ghost Compartments<br/>(dApps, DeFi, NFTs, Payments, Trading)"]
        ColdAddr["Privately Funded Fresh Ledger Addresses"]
    end

    UI <--> KeyMgr
    UI <--> Sync
    KeyMgr <--> Ledger
    KeyMgr --> Prover
    Sync --> Prover
    Prover --> Rail
    Rail --> Net
    Bridge <-->|"Chrome Native Messaging (Zero Open TCP Ports)"| Desktop
    Dapps <--> Bridge
    Desktop -->|"Copy Disposable Ghost Key (Win+V Blocked, 30s Wipe)"| Terminals

    Net --> Relayer
    Relayer --> Pool
    Pool -->|"Exact Round Chunk (Gross-Up)"| Ghost
    Pool -->|"Exact Round Chunk (Gross-Up)"| ColdAddr
    ColdAddr -->|"Re-Shield Before Spending"| Pool
    Ghost -->|"Clean Sweep & Burn (SPL + Token-2022, Zero Rent Leak)"| Pool
```

---

## 2. Key Hierarchy & Isolation Model

Strict cryptographic separation guarantees that compromising *any* dApp, trading terminal, or browser tab can **never** expose the user's Master Vault or link other wallets. `crates/wallet-core` abstracts signing behind a pluggable `KeyProvider` / `Signer` trait supporting both local software vaults and hardware wallets (**Ledger** via USB HID):

```text
Cold Savings Tier (Optional — Hardware Wallet / Ledger on Solana L1)
 └── Fresh Hardened Ledger Accounts (m/44'/501'/i'/0')
      • Privately funded in clean round chunks from the Shielded Pool (zero on-chain link in)
      • Zero smart-contract risk & hardware-enforced malware protection while cold
      • Guardrail enforced by Desktop App: never mix public/KYC deposits; re-shield before spending

Everyday Master Mnemonic (Encrypted in OS TPM / DPAPI / Keychain — NEVER Exported)
 ├── Shielded Vault Root (Local native Rust sync & proving — ZERO server UTXO/Merkle queries)
 │    ├── Spending Key (Signs ZK spend proofs locally in Rust)
 │    ├── Viewing Key (X25519 — decrypts UTXO notes & balances locally)
 │    └── Nullifier Key (Derives unique spent-note nullifiers)
 ├── Stealth Receive Derivation (Fresh one-time standard addresses for external senders; meta-address for compatible wallets)
 └── Isolated Ghost Compartments (Independent random Ed25519 keypairs — NO public derivation link!)
      ├── Ghost #1 ("jupiter.ag" — strictly bound to one dApp origin in Chrome Bridge)
      ├── Ghost #2 ("DeFi / NFTs" — isolated Wallet Standard compartment)
      └── Ghost #3 ("Trading Terminal" — disposable key with funding cap & risk badge if exported)
```

* **Critical Rule:** Ghost keypairs are generated independently (or derived via hardened secret derivation stored encrypted locally) so knowing a Ghost private key reveals **nothing** about the Master Mnemonic, Ledger cold accounts, or any other Ghost Wallet.
* **Phase 1 Cold Storage Rule:** Because Phase 1's third-party rail (Privacy Cash) carries a mutable upgrade authority and 4-person trusted setup, large long-term savings should sit on privately funded **fresh Ledger accounts** (zero smart-contract risk), reserving the Phase 1 Shielded Vault for working/everyday balances until Phase 2's immutable Lean 4-verified pool launches.

---

## 3. Core User Flows (100% Solana L1 — Everyday On-Chain Life)

### A. Zero-Leak Stealth Receiving
1. **External senders (CEXs, Phantom/Solflare users, dApps):** User clicks **Receive** to generate a fresh **one-time standard Solana address** (reusable Stealth Meta-Addresses are offered only for compatible wallet-to-wallet sends).
2. **SOL Auto-Shield:** When incoming SOL exceeds the Phase 1 self-funding dust floor (`tx_fee + 2 × NullifierAccount rent ≈ 0.00192 SOL`), the background daemon auto-shields it directly into the Master Vault's shielded UTXO pubkey (leaving `0 SOL` behind). Smaller dust amounts warn the user and are **never** topped up from another user wallet.
3. **0-SOL USDC / SPL Auto-Shield:** Because Privacy Cash's `transact_spl` requires the stealth signer to pay `~0.001907 SOL` in nullifier rent *before* closing the empty ATA (`0.00203928 SOL` rent), 0-SOL SPL stealth receives use a **1-tx atomic flash-sponsor relayer** (Ix1: sponsor `0.00190704 SOL` → Ix2: `transact_spl` shields USDC → Ix3: `CloseAccount` refunds `0.00203928 SOL` to relayer, leaving `0 SOL` & `0 ATAs`). Unsupported SPL tokens (outside Privacy Cash's 9-asset allowlist) stay compartmentalized or swap on the isolated receive address first.
4. Senders can never see the user's Vault balance or other incoming payments.

### B. Private Local Sync & Gross-Up Withdrawals (Zero SDK Metadata Leaks)
To eliminate the metadata leaks verified inside `privacy-cash-sdk` (see [VERIFICATION_LOG.md](VERIFICATION_LOG.md)):
1. **Local Merkle Tree & Nullifier Sync:** The Rust desktop daemon downloads the public commitment/nullifier stream sequentially into local SQLite, decrypts notes locally, checks spent status locally, and computes all Merkle paths **100% locally in Rust** — never calling `/utxos/indices`, `/merkle/proofv2?commitments=...`, or per-user `getMultipleAccountsInfo` batches.
2. **Exact Round-Denomination Gross-Up:** When withdrawing to a Ghost Wallet, payment recipient, or Ledger cold address, the wallet **grosses up** the shielded input spend so the public `ext_amount` is an exact clean denomination (e.g., `10.000000000 SOL`) and all percentage/rent fees are absorbed by encrypted shielded change.

### C. Background Pre-Warming & UTXO Maintenance (Opt-In / Budgeted)
1. **Opt-In Pre-Warming:** Because Privacy Cash charges `0.35% + 0.006 SOL` per withdrawal, background pre-warming is **opt-in and user-budgeted** (default OFF or max 1 small ready compartment) so users never silently burn fees on idle wallets.
2. **2-in / 2-out UTXO Consolidation:** Privacy Cash's `transact` circuit takes 2 inputs per proof, and deployed `anchor/programs/zkcash/src/utils.rs:111` rejects `ext_amount == 0` (`InvalidPublicAmountData`). By default, the wallet **opportunistically consolidates** fragmented notes during real deposits (`ext_amount > 0`) to avoid unusual 1-lamport Solscan fingerprints. Optional standalone permissionless-relayer micro-merges (`ext_amount = -1`) strictly require an already-rent-exempt recipient (e.g., the relayer's funded `fee_recipient_account` or existing SPL `fee_recipient_ata`)—never a fresh 0-lamport address.

### D. General dApp, DeFi, NFT & Trading Ghost Compartment Flow
1. **Fund:** Pull a pre-warmed Ghost Wallet or fund a fresh one in an exact clean round chunk via relayer. Zero on-chain link to Master Vault.
2. **Use Freely Across Solana:**
   - **Wallet-Standard dApps (Jupiter, Raydium, Drift, Kamino, Tensor, Pump.fun, DAOs):** Connect via our optional zero-key Chrome bridge with **strict per-origin (per-website) Ghost binding** so different websites cannot correlate addresses.
   - **Embedded-Key Terminals (Axiom, Padre/Terminal, Photon, Trojan):** Export only the disposable Ghost Key (enforcing funding caps, 30s clipboard wipe, risk badge, and an explicit warning not to import multiple Ghost Wallets into the same logged-in terminal account).
3. **Skim or Retire ("Clean Sweep & Burn"):**
   - Inspects all SPL (`Tokenkeg...`) and **Token-2022 (`TokenzQd...`)** accounts: burns unwanted spam/dust tokens, runs `harvestWithheldTokensToMint` on Token-2022 transfer-fee accounts, empties any confidential balances, and **detects & skips frozen non-zero scam ATAs** (warning the user of trapped `0.002039 SOL` rent rather than failing the sweep).
   - Closes all closeable ATAs into the Ghost Wallet itself, then sweeps `balance - exact_tx_fee - 2 × nullifier_rent` into the shielded pool leaving **exact `0 SOL`** behind (or abandons in place if total balance `≤ ~0.00192 SOL` — never sweeping dust to another user wallet).
   - Permanently archives/locks the retired Ghost Wallet. **On Solscan:** the trail ends dead inside the deep shared shielded pool.

### E. Supported Assets & Optional Shielded Yield (Native Privacy Cash Assets)
1. Privacy Cash natively supports **SOL, USDC, USDT, ORE, stORE, ZEC**, plus Jupiter Lend yield-bearing tokens **`jlWSOL`** and **`jlUSDC`**—allowing users who want passive shielded yield to hold `jlWSOL`/`jlUSDC` directly inside Privacy Cash without deploying a custom pool.
2. **Anti-Fingerprint Rule:** Always withdraw clean round amounts to public Ghost Wallets or Ledger addresses, keeping odd balances/decimals encrypted inside the shielded vault as change.

---

## 4. Network & Desktop OPSEC Layer

Academic research (*"Time Tells All: Deanonymization of Blockchain RPC Users with Zero Transaction Fee"*, Wang et al.) proves passive network observers can achieve **>95% deanonymization** across Ethereum, Bitcoin, and **Solana** by correlating home IP TCP timing with block confirmation timestamps. Because live checks confirmed major Solana RPCs (`mainnet.helius-rpc.com`) and Privacy Cash (`api3.privacycash.org`) sit behind Cloudflare (which blocks/challenges Tor exit IPs), the Desktop App uses a **verified hybrid network & OPSEC architecture**:
* **Local Native Proving:** Rust Groth16 prover runs locally on-device (no remote prover ever sees private inputs).
* **Hybrid Network Privacy (`crates/net-privacy`):**
  * **Default Everyday Mode — RFC 9458 OHTTP + Randomized Decoy Polling:** Uses Rust `ohttp` + `bhttp` (`rust-hpke`) routing `Desktop App → Independent OHTTP Relay (Fastly / Cloudflare / community ohttp-relay) → Stateless OHTTP Gateway (clean server IP) → Solana RPC / Relayer`. Adds only ~50–150ms overhead and avoids Cloudflare Tor blocks. *(Trust assumption: non-collusion between the independent Relay and Gateway.)*
  * **Maximum Privacy / Self-Sovereign Mode — Embedded `arti` (Tor):** Uses `arti-client` with per-compartment **`IsolationToken`** routed to a `.onion` OHTTP Gateway (eliminating relay+gateway IP collusion) or user-configured Tor-friendly RPC.
* **Split Zero-OpenSSL Encrypted Storage (`crates/wallet-core`):**
  * **Public Merkle/UTXO Cache:** Plain fast SQLite (`rusqlite` `bundled`, zero OpenSSL MSVC friction) storing strictly public on-chain commitments & nullifiers.
  * **Encrypted Secret Vault:** Compact pure-Rust encrypted vault (`XChaCha20-Poly1305` + `Argon2id`) wrapped by OS Keychain / Windows DPAPI (`CryptProtectData`) with `zeroize` in RAM—zero unencrypted private metadata on disk.
* **Endpoint Hardening (Tauri v2):**
  * **Anti-Screen-Capture:** Native Tauri v2 `window.set_content_protected(true)` (`SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on Windows / `NSWindowSharingNone` on macOS).
  * **Leak-Proof Windows Clipboard:** Sets Win32 privacy formats (`ExcludeClipboardContentFromMonitorProcessing = 1`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`) via `clipboard-win`/Win32 before copying any Ghost Key, plus 30-second auto-wipe.
  * **Zero-Port Browser Bridge IPC (`apps/browser-bridge`):** Uses **Chrome Native Messaging (`chrome.runtime.connectNative`)** locked to our exact Extension ID (`allowed_origins`) forwarding via OS named pipe / Unix domain socket to the Tauri desktop app—**zero open localhost TCP ports**.
  * **Reproducible Signed Binaries:** No silent Chrome Web Store auto-updates for key-holding code.

---

## 5. Trust Boundaries & Verification Discipline

Because we are **not** deploying a custom on-chain pool and instead build natively on **Privacy Cash** (`9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD`), we document every external trust assumption transparently (full evidence in [VERIFICATION_LOG.md](VERIFICATION_LOG.md)):

1. **Privacy Cash Program Trust Boundaries:**
   - Audited by HashCloak, Veridise, Accretion, Sherlock, Kriko, and Zigtur (partial Lean 4 extraction in `hashcloak/Verified-Privacy-Cash`).
   - **Exposed risks:** Mutable Squads upgrade authority (`AWexibGx...`), uncapped on-chain `withdrawal_fee_rate <= 10000`, `max_deposit_amount = 0` deposit freeze, and a 4-person Groth16 trusted setup.
   - **Wallet-level mitigation:** Keep large long-term savings on privately funded **fresh Ledger Solana accounts** (zero smart-contract risk), treat Privacy Cash as the working/everyday shielded balance & privacy transit layer, and support independent/custom relayers alongside `api3.privacycash.org` (possible because `lib.rs` has no relayer whitelist).
2. **Wallet Core Verification (Vertical-Slice Pure Cores → `proptest` → `Kani` + `Lean 4`):**
   - Enforce strict Rust workspace gates (`cargo check --all-targets`, `cargo clippy --all-targets -- -D warnings`, `cargo test`), adversarial security tests, and live LiteSVM/Devnet balance-delta trace verification confirming zero unintended address links.
   - Isolate the **4 critical accounting & anti-leak logic cores** as tiny, 100% pure, zero-I/O, zero-`unsafe` safe-Rust modules (`wallet-core::policy`, `privacy-rails::gross_up`, `privacy-rails::utxo_select`, `wallet-core::clean_sweep_plan`) backed immediately by `proptest` on Windows MSVC, and formally verified slice-by-slice in **WSL2 / Linux CI** via **`Kani`** (bit-precise overflow/panic checks) + **`Charon → Aeneas → Lean 4`** (unbounded theorems, `0 sorry`).

---

## 6. Target Monorepo Layout (`<repo-root>`)

```text
ZK/
├── README.md
├── HANDOFF.md
├── Cargo.toml                   # Rust workspace root
├── docs/
│   ├── ARCHITECTURE.md
│   ├── RESEARCH_AND_VERIFICATION.md
│   ├── ROADMAP.md
│   └── VERIFICATION_LOG.md
├── apps/
│   ├── desktop/                 # Rust + Tauri v2 desktop wallet OS (UI + background daemon)
│   ├── native-host/             # Tiny Chrome Native Messaging host shim (zero open TCP ports)
│   └── browser-bridge/          # Optional tiny zero-key Chrome Wallet Standard extension
└── crates/
    ├── wallet-core/             # KeyProvider (Local + Ledger), XChaCha20 vault, Ghost manager, Clean Sweep
    ├── privacy-rails/           # PrivacyRail trait + leak-free native Rust Privacy Cash client & local Merkle sync
    ├── prover-client/           # Local native multi-threaded Rust Groth16 prover (transaction2.wasm/.zkey)
    └── net-privacy/             # Hybrid RFC 9458 OHTTP + embedded Arti (Tor) + Phase 2 Mullvad gotatun/DAITA
```

---

## 7. Phase 2 Network Architecture — Plan A Split-Plane + Built-In Mullvad Layer (Locked Spec)

Phase 2 upgrades Section 4's hybrid network transport into a strict **two-plane layered architecture** (`Milestones 2.2 & 2.4`), eliminating the Relay+Gateway correlation surface on all user-identifying traffic while preserving fast public chain sync:

### Layered Traffic Flow
```text
[Plane 1 — Global Public Reads ONLY (0 user addresses, 0 tx sigs)]
Wallet ─▶ Mullvad WireGuard (+DAITA) ─▶ Independent OHTTP Relay ─▶ Stateless Gateway ─▶ Public Commitment Stream / Prices / Blockhashes

[Plane 2 — EVERY Address-Touching Read & Write (per-compartment IsolationToken)]
Wallet ─▶ Mullvad WireGuard (+DAITA) ─▶ Pre-Warmed Arti Tor (6-hop .onion) ─▶ Stateless .onion Gateway ─▶ Solana RPC / Privacy Cash Relayer
```

### Non-Negotiable Plan A Split-Plane & Mullvad Rules
1. **Strict Plane Separation (`Milestone 2.2`):** Any network request naming **any user address, tx signature, or ZK proof** — including **personal reads** (Ledger Cold balances, Ghost balances/ATAs, Stealth Receive polling, instant tx confirmation) AND **all writes** — MUST route through **pre-warmed `Arti Tor (6-hop .onion) → Stateless .onion Gateway`** with per-compartment **`IsolationToken`**, NEVER over plain OHTTP. Plain OHTTP is restricted exclusively to global public reads containing zero user-identifying fields.
2. **Zero Direct WebView Network Calls:** `apps/desktop/src/` MUST never invoke `fetch()` directly for prices, charts, Jupiter quotes, Solscan lookups, or circuit artifacts; all external network I/O routes exclusively through Rust `crates/net-privacy`.
3. **Timing & Packet-Size Resistance:** Fixed-size BHTTP payload padding (`4 KB` / `8 KB` blocks) + optional randomized broadcast delay (`2–15s` jitter) + Mullvad **DAITA** anti-AI traffic-analysis WireGuard padding + background decoy polling.
4. **Power-User Escape Hatch:** Users can always configure their **own self-hosted Solana RPC or `.onion` node**, bypassing all hosted third-party relays/gateways.
5. **In-App Pure-Rust Mullvad VPN (`Milestone 2.4`, 100% Solana L1 — Zero Multi-Chain Bloat):**
   - Embeds Mullvad's audited pure-Rust **`gotatun`** (MPL-2.0, with **DAITA** + **Multihop**) + **`smoltcp`** userspace networking inside `crates/net-privacy` (zero Windows drivers / zero admin privileges for wallet traffic), plus an optional **`Wintun`** system-wide toggle to protect Chrome dApps & trading terminals.
   - Stores anonymous 16-digit Mullvad account numbers & auto-rotated WireGuard keys strictly inside the `XChaCha20-Poly1305 + DPAPI` `.vault` (never plaintext on disk).
   - **1-Click Private Top-Up:** Keeps the wallet strictly 100% Solana L1 (zero Monero wallet, zero XMR sync, zero non-Solana derivation): withdraws a clean round `USDC`/`SOL` chunk from Shielded Vault → disposable `Mullvad Pay` burner Ghost → over `Arti Tor` to an A-rated no-KYC fixed-rate exact-output swap API (Trocador A-rated filter / Exolix / NEAR Intents 1Click) paying Mullvad's exact one-time atomic XMR invoice (refund strictly to that burner Ghost), sweeps change back into Shielded Vault & permanently retires the burner Ghost — alongside **16-digit Mullvad Voucher Redeem** and **Bring-Your-Own 16-digit Account**.
   - **Zero-Bypass CAPTCHA Discipline:** Query `api.mullvad.net` over `Arti Tor` first; display native image CAPTCHAs over Tor; if a full JS browser CAPTCHA is required during 1-time account creation, open a sandboxed, zero-IPC, ephemeral `incognito` Tauri child WebView routed through an ephemeral Tor loopback proxy (torn down on close) or accept a 16-digit number created via Mullvad's `.onion` site in Tor Browser. Never automate or bypass CAPTCHAs.
   - **Minimal UI Footprint:** Quiet single row inside the top-right **`Protected ▾`** dropdown (`VPN Tunnel · Mullvad · [On/Off] · [Top Up]` + optional `System-Wide (Chrome)` toggle, zero extra sidebar tab).
