# Verified Ecosystem Research & Threat Model (November 2026)

All facts, dates, metrics, and limitations below were independently verified via live web research on **November 28, 2026**.

---

## 1. Solana Network Capabilities Enabling This Stack (2026)
- **Solana v1 Transaction Format (SIMD-0296 & SIMD-0385):** Verified in `solana-improvement-documents` (`0296-larger-transactions.md`, `0385-transaction-v1.md`, `status: Activated`; Mainnet live at Epoch 1099+ following Epoch 1035 / Sept 15, 2026 activation). Expands max transaction size from 1,232 bytes to **4,096 bytes**, moves priority fees/compute budget to the `TransactionConfigMask` header, removes Address Lookup Tables (ALTs), and supports up to **64 inline addresses** and **64 instructions** (`VersionByte = 129`, trailing signatures). RPC callers must pass `maxSupportedTransactionVersion: 1`. *(Caveat: legacy hardware wallet parsers such as older Ledger Solana app versions reject v1 wire format until updated; standard v0/legacy transactions remain Ledger-compatible today.)*
- **Native `alt_bn128` Syscalls:** Live on Solana mainnet; `groth16-solana` verification consumes ~78k–110k CU (1–8 public inputs) inside standard Solana compute budgets.
- **Reclaimable / Compressed Nullifiers:** Permanent nullifier PDAs (as in Privacy Cash) impose a ~0.006 SOL rent tax per transaction; reclaimable nullifier PDAs batched into a nullifier tree (as in `helius-labs/privacy-rings` via Forester `close_nullifier_pdas`) eliminate permanent per-tx PDA rent while keeping L1 verification.

---

## 2. Verified 2026 Competitive Landscape on Solana

*(Updated from primary source code & live Mainnet RPC checks — see [VERIFICATION_LOG.md](VERIFICATION_LOG.md).)*

| Protocol / Wallet | Status (Nov 2026) | Core Tech | Hides Sender & Receiver? | Trading / dApp Support | Lean 4 Verification | Verified Trust Assumptions & Key Gaps |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Helius Solana Privacy Rings (`Zolana`)** | Mainnet **Nov 10, 2026** (`ring1GaL...`, also live on Devnet) | Apache 2.0 (`helius-labs/privacy-rings`), UTXO Groth16 (`gnark`), v1 txs, reclaimable nullifier PDAs, in-circuit Ed25519, SOL + any SPL/Token-2022 | **Default Ring: No** (hides asset/amount only; withdrawals still reveal sender). **Policy Rings (`AnonymousRingEddsa`): Yes** via relayers | Protocol/SDK layer + `ZK Swap` CPI; Jupiter/Solflare/Squads integrations rolling out | Audited (Certora, OtterSec, ZK Security); broader multi-party trusted setup | **Mutable upgrade authority** (`CuZ42Bso...`); 2-of-5 `pause_tree` & 1-of-N `set_ring_activation` freeze powers; Policy Rings require **ring auditor key** encryption; full multi-shape keyset up to 5.4 GB. |
| **Solflare Private Mode** | Mainnet **Nov 15, 2026** | Built on Helius Default Ring | **No** (balances & amounts only) | Hold & P2P send only (no swaps/dApps/hardware wallets yet) | Inherits Helius Ring audits | Not unlinkable; no general dApp/trading support. |
| **Privacy Cash** (`privacycash.org`) | Live Mainnet (`9fhQBbum...`) & Devnet (`ATZj4jZ4...`) — #1 Solana shielded pool TVL | Open-source Anchor ZK pool (`Privacy-Cash/privacy-cash`), Circom Groth16 (`16.5 MB` zkey), 2-in/2-out arbitrary UTXOs (deployed `utils.rs:111` enforces `ext_amount != 0`; opportunistic consolidation on deposits + optional permissionless rent-exempt micro-merge `ext_amount = -1`), permissionless on-chain relayer slot, 9 tokens (SOL, USDC, USDT, ORE, stORE, legacy stORE, ZEC, `jlUSDC`, `jlWSOL`) | **Yes** | Web dApp + open-source TS SDK (`v1.3.3`) + ephemeral-wallet Jupiter swaps | **Partial Lean 4** (`hashcloak/Verified-Privacy-Cash`); audited by HashCloak, Veridise, Accretion, Sherlock, Kriko, Zigtur | Live Solana TVL **~\$1.57M** (DefiLlama); **mutable Squads upgrade authority** (`AWexibGx...`); `update_global_config` allows up to **100% withdrawal fee** & `max_deposit_amount = 0` deposit freeze (used Nov 4–7, 2026); **4-person trusted setup**; permanent nullifier PDA rent (~0.006 SOL flat + 0.35%); user-paid deposits (`payerKey: signer`); hosted relayer screens via CipherOwl. |
| **Hushwallet** (`hush.so`) | Live 2026 | Browser extension powered by **Zenrock dMPC** + shielded **JitoSOL** yield pools + burner/dApp wallets + Jupiter swaps + NEAR Intents Zcash bridge | **Yes** (via Zenrock dMPC pool + burners) | Browser extension, dApp isolation, Jupiter swaps | None | Relies on external **Zenrock dMPC committee** (not pure Solana L1 ZK); Chrome MV3 extension limits & proxy trust assumptions; no Proof of Innocence or Lean 4 verification. |
| **Umbra Privacy** | Live 2026 | **Arcium MPC** network (garbled-circuit MPC) + ZKPs | **Yes** | Wallet + private swaps + DeFi + confidential vesting (Streamflow) | None | Relies on external **Arcium MPC committee** rather than pure Solana L1 cryptography. |
| **Elusiv** | **Defunct / Sunset** | Legacy Solana ZK shielded pool | N/A | Discontinued | None | Officially sunset; final withdrawal window closed Jan 1, 2025. |

---

## 3. Verified Trading Terminal Mechanics (Axiom, Padre/Terminal, Photon)
- **Wallet-Standard DEXs (Jupiter, Raydium, Orca, Meteora, Drift, Pump.fun):** Connect via standard Solana Wallet Standard (`signTransaction` / `signAndSendTransaction`). Supported cleanly via our thin zero-key Chrome Companion Bridge.
- **High-Speed Embedded-Key Terminals:**
  - **Axiom:** Uses **Turnkey** AWS Nitro Enclaves (up to 25 wallets per account, exportable/importable keys, ~500ms execution).
  - **Padre** *(now operating under Terminal / pump.fun)* & **Photon:** Use fast internal encrypted trading keys with export/import support.
  - **Key Insight:** Users can import a **disposable Ghost Wallet private key** into any of these terminals with zero terminal integration required, keeping the Master Vault 100% isolated.
  - **Security Warning:** Fake "Padre/Axiom mobile apps" and phishing domains specifically target "Import Private Key" prompts — enforcing strict per-ghost funding caps and never exporting Master Vault keys protects users from catastrophic loss.

---

## 4. Verified Privacy & Cryptography Reality Checks

### Why You Cannot Escape the "Crowd" (Anonymity Set Law)
- On a public ledger like Solana, conservation of SOL means **no cryptography alone** (not FHE/Inco, not Stealth Addresses, not Arcium MPC, not MagicBlock TEEs) can unlink `Wallet A → Ghost Wallet B` if only 1 person uses the system.
- **FHE / Token-2022 Confidential Balances:** Hide amounts/balances immediately, but leave the wallet graph visible and expose amounts when exiting to public SOL.
- **Stealth Addresses:** Hide the recipient's identity from external observers knowing their handle, but do NOT hide `Sender → Stealth Address` when funding yourself.
- **Monero Ring Signatures:** Only work without a pool because the *entire* Monero chain is mandatory encrypted UTXOs.
- **Solution:** Share an existing deep shielded pool in Phase 1 (Privacy Cash — hundreds of millions in historical volume, tens of thousands of wallets) and solve Phase 2 TVL organically with **JitoSOL staking yield (~4.8%–6.0% APY)** inside the shielded vault (proven on EVM by 0xbow Privacy Pools v2 + Aave ERC-4626 shares).

### Complete Deanonymization Matrix (All 7 Leak Vectors)
1. **Fee Payer / Gas Link:** Blocked via mandatory non-custodial relayers paying gas & Jito tips from the shielded note.
2. **Amount Correlation:** Blocked via clean round denominations + keeping yield/profit dust encrypted inside the Vault.
3. **Timing Correlation:** Blocked via background pre-warming of aged Ghost Wallets + anonymity-set health indicators.
4. **Solana ATA Rent Reclaim Leak:** Blocked via automated Clean Sweep & Burn routing reclaimed rent strictly back into the shielded pool.
5. **RPC / IP Traffic Correlation ("Time Tells All" — >95% accuracy):** Blocked via local Rust proving + embedded Arti (Tor) / OHTTP RPC transport.
6. **Micro-Cap Token Fingerprinting:** Cannot be solved cryptographically — mitigated via UX privacy risk warnings & order splitting.
7. **Cold-Start / Small Anonymity Set:** Solved via Phase 1 existing liquidity integration → Phase 2 yield-bearing JitoSOL vault TVL growth.

---

## 5. Verified Lean 4 Tooling Landscape (2026)
- **`Rust → Charon → Aeneas → Lean 4`:** Proven on Solana privacy code via `hashcloak/Verified-Privacy-Cash` and backed by Solana Foundation's `solana-foundation/leanprover-solanalib`. **Chosen for Phase 2 mainnet production.**
- **`Clean` (zkSecurity) / `zkLean` (Galois):** Native Lean 4 frameworks for formally verifying ZK circuit soundness & completeness. **Chosen for Phase 2 ZK circuits.**
- **`aeyakovenko/lean-svm`:** Direct `Lean 4 → Solana sBPF (.so)` compiler (zero LLVM/Rust/C runtime, supports SPL Token & Token-2022 CPIs, competitive CU benchmarks). Explicitly marked **experimental and unaudited — not for mainnet user funds yet**. **Tracked as Phase 3+ R&D.**
- **Critical Remember:** Solana only stores raw compiled sBPF `.so` bytecode on-chain (proofs are erased at compile time). User trust requires the 3-part chain: **Lean 4 proofs passing cleanly + Solana Verifiable Build matching on-chain hash + burned upgrade authority**.

---

## 6. Realistic Phase 1 vs. Phase 2 Cost Breakdown
- **Phase 1 (Desktop Wallet OS plugged into existing audited Solana shielded liquidity):**
  - On-chain pool deployment & audit cost: **\$0** (uses existing audited pool).
  - Primary cost: Engineering time + focused wallet/extension security audit (**< \$5k–\$15k** cash floor if DIY-built).
  - Strong Day-1 anonymity from tens of thousands of existing deposits.
- **Phase 2 (Own Lean 4-Verified, Yield-Bearing Privacy Pool):**
  - Solana deployment + RPC/relayer infra: **~\$500–\$2,000** + \$100–\$500/mo.
  - Engineering + Lean 4 proofs: **\$0 (DIY, 3–6 months)** or **\$60k–\$200k+** (hired specialists).
  - Independent Solana + ZK security audit: **\$25k–\$100k+**.
  - Crypto regulatory legal review: **\$5k–\$20k**.
  - Launching Phase 2 *after* Phase 1 lets existing wallet users migrate directly into the yield-bearing pool, solving the cold-start crowd problem immediately.
