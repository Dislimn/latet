<div align="center">

<br />

<img src="apps/desktop/src/assets/latet-bust.png" alt="LATET" width="124" />

<h1>LATET</h1>

<p><em>"He who lives unseen, lives well."</em></p>

<p>
  <strong>Full-privacy Solana L1 desktop wallet in Rust.</strong><br />
  100% self-custodial · 0% wallet &amp; swap fees · Zero telemetry.
</p>

<p>
  <a href="https://github.com/Dislimn/latet/releases/tag/v0.1.0">
    <img src="https://img.shields.io/badge/release-v0.1.0-c9a96e?style=flat-square&labelColor=141418" alt="Release v0.1.0" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-6ea894?style=flat-square&labelColor=141418" alt="MIT License" />
  </a>
  <img src="https://img.shields.io/badge/Solana_L1-Privacy_Cash-c9a96e?style=flat-square&labelColor=141418" alt="Solana L1 Privacy Cash Native" />
  <img src="https://img.shields.io/badge/fees-0%25-6ea894?style=flat-square&labelColor=141418" alt="0% Wallet & Swap Fees" />
  <a href="docs/VERIFICATION_LOG.md">
    <img src="https://img.shields.io/badge/verified-24_Kani_%C2%B7_37_Lean_4-6ea894?style=flat-square&labelColor=141418" alt="24 Kani + 37 Lean 4 Proofs" />
  </a>
  <img src="https://img.shields.io/badge/crypto-Zero_OpenSSL-8a8880?style=flat-square&labelColor=141418" alt="Zero OpenSSL" />
</p>

<p>
  <a href="https://github.com/Dislimn/latet/releases/tag/v0.1.0"><strong>Download for Windows</strong></a>
  &nbsp;·&nbsp;
  <a href="#what-latet-does">Features</a>
  &nbsp;·&nbsp;
  <a href="#interface">Interface</a>
  &nbsp;·&nbsp;
  <a href="#security--trust-boundaries">Security</a>
  &nbsp;·&nbsp;
  <a href="#build-from-source">Build From Source</a>
</p>

</div>

<br />

https://github.com/user-attachments/assets/68828cbb-f635-495d-9fa9-c6052bd69ced

<br />

## What LATET Does

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Leak-Free Solana L1 Privacy</strong><br />
      Native Rust client for <strong>Privacy Cash</strong> with local Poseidon Merkle trees, ~0.6s local Groth16 proving, exact round-chunk exits, and zero SDK metadata leaks.
    </td>
    <td width="50%" valign="top">
      <strong>0%-Fee Private Swaps</strong><br />
      Swap <code>SOL ↔ USDC / USDT / jWSOL</code> via Jupiter Swap V2 over ephemeral Tor circuits using disposable burner Ghosts that auto Clean-Sweep back to <code>0 SOL</code>.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Built-In Arti Tor + Mullvad VPN</strong><br />
      1-click embedded Rust Tor with per-wallet circuit isolation, plus driverless userspace Mullvad VPN (<code>gotatun</code> + DAITA anti-tracking + fail-closed kill-switch).
    </td>
    <td width="50%" valign="top">
      <strong>Disposable Ghost Compartments</strong><br />
      Independent random Ed25519 wallets with zero derivation link to your Master Vault. 1-click SPL &amp; Token-2022 Clean Sweep burns spam dust, reclaims rent, and retires the Ghost.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Ledger Hardware Cold Vault</strong><br />
      Store long-term savings offline on privately funded hardened Ledger accounts (<code>m/44'/501'/i'/0'</code>) with anti-mix guardrails and zero smart-contract exposure.
    </td>
    <td width="50%" valign="top">
      <strong>Formally Verified &amp; Hardened</strong><br />
      <strong>24 Kani</strong> harnesses + <strong>37 Lean 4</strong> theorems (<code>0 sorry</code>) on core privacy logic. Pure-Rust <code>XChaCha20-Poly1305</code> + <code>Argon2id</code> + DPAPI vault, screen-capture lock, and private clipboard wipe.
    </td>
  </tr>
</table>

<br />

## Interface

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/assets/preview-wallet.png" alt="LATET — Private Balance, Holdings & Zero-Link Custody Split" width="100%" /><br />
      <sub><strong>Private Balance &amp; Custody Split</strong><br />Shielded Pool, Ledger Cold Vault &amp; isolated Ghosts in one view.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/assets/preview-swap.png" alt="LATET — 0%-Fee Private Swaps via Jupiter V2 over Ephemeral Tor" width="100%" /><br />
      <sub><strong>0%-Fee Private Swaps</strong><br />Jupiter V2 over ephemeral Tor via disposable burner Ghosts.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/assets/preview-security.png" alt="LATET — 1-Click Arti Tor & Endpoint Guards" width="100%" /><br />
      <sub><strong>1-Click Arti Tor &amp; Endpoint Guards</strong><br />Isolated circuits, send-delay jitter, capture lock &amp; 30s clipboard wipe.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/assets/preview-vpn.png" alt="LATET — Built-In Driverless Mullvad VPN with DAITA" width="100%" /><br />
      <sub><strong>Driverless Mullvad VPN + DAITA</strong><br />Userspace WireGuard (<code>gotatun</code>) with anti-tracking decoys &amp; VPN → Tor mode.</sub>
    </td>
  </tr>
</table>

<br />

## Quick Install (Windows 10 / 11)

1. Download **`LATET_0.1.0_x64-setup.exe`** (recommended, per-user, no admin required) or **`LATET_0.1.0_x64_en-US.msi`** from the [v0.1.0 Release](https://github.com/Dislimn/latet/releases/tag/v0.1.0).
2. Verify the download against `SHA256SUMS.txt`:
   ```powershell
   Get-FileHash .\LATET_0.1.0_x64-setup.exe -Algorithm SHA256
   ```
3. Run the installer. Circom circuits (`transaction2.wasm` / `transaction2.zkey`) are bundled and SHA-256 verified offline — zero first-run circuit downloads.

> **Note:** `v0.1.0` is an unsigned, community-auditable open-source beta. Windows SmartScreen will prompt on first run (*More info → Run anyway*), or you can build reproducibly from source below.

<br />

## Security & Trust Boundaries

LATET exposes every external trust boundary plainly — no black boxes, no hidden relays, no third-party telemetry:

| Boundary | External Assumption | LATET Safeguard |
| :--- | :--- | :--- |
| **Privacy Cash Contract** | Mutable Squads upgrade authority, admin fee config, 4-party Groth16 trusted setup | Hold large savings offline in **Ledger Cold Vault** (zero contract risk); strict client-side fee caps; custom relayer support |
| **Jupiter Swap V2** | Sees the disposable burner Ghost's swap request & transaction | Routed strictly over fresh ephemeral Tor circuits (**0%** LATET fee); pre-sign `v0` tx verification; automatic Clean-Sweep & Retire |
| **Network Privacy** | Tor guard/exit diversity (or Relay ≠ Gateway non-collusion in OHTTP mode) | Embedded Arti Tor per-compartment `IsolationToken`; optional userspace `Mullvad (+DAITA) → Tor` with fail-closed kill-switch |
| **Local Device & Hardware** | Local OS user session (DPAPI) and Ledger device firmware | Pure-Rust Argon2id + XChaCha20-Poly1305 vault, `zeroize` in RAM, anti-screen-capture, private clipboard flags + 30s auto-wipe |

Deep dives: [SECURITY.md](SECURITY.md) · [Architecture](docs/ARCHITECTURE.md) · [Verification Log](docs/VERIFICATION_LOG.md)

<br />

## Build From Source

Requires **Rust** (`stable` `x86_64-pc-windows-msvc`), **Visual Studio C++ Build Tools**, and **Node.js 20+**. Zero OpenSSL required.

<details>
<summary><strong>Development &amp; Test Commands</strong></summary>

```powershell
# Verify Rust workspace & full test suite
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test --workspace

# Run Tauri v2 desktop app in dev mode
Push-Location apps\desktop; npm.cmd install; npm.cmd run tauri dev; Pop-Location
```

</details>

<details>
<summary><strong>Reproducible Windows Installer Build (.exe + .msi + SHA256SUMS)</strong></summary>

```powershell
# Stages SHA-256-verified circuits, builds path-remapped binaries (/DEBUG:NONE, /BREPRO),
# bundles NSIS + MSI installers, and emits release-artifacts/SHA256SUMS.txt
.\scripts\build-windows-release.ps1

# Optional Authenticode code-signed release:
$env:ZK_CODESIGN_THUMBPRINT = "<40-char-sha1-or-64-char-sha256>"
.\scripts\build-windows-release.ps1 -Sign
```

</details>

<details>
<summary><strong>Repository Layout</strong></summary>

```text
├── apps/
│   ├── desktop/            # Rust + Tauri v2 desktop app (Sovereign Vault UI + IPC)
│   ├── native-host/        # Zero-TCP Chrome Native Messaging host (Owner-only Named Pipe)
│   └── browser-bridge/     # Optional zero-key Chrome Wallet Standard extension (paused by default)
├── crates/
│   ├── wallet-core/        # XChaCha20-Poly1305 + Argon2id + DPAPI vault, policy.rs, clean_sweep_plan.rs, Ledger HID
│   ├── privacy-rails/      # Leak-free native Rust Privacy Cash client, Poseidon Merkle tree, gross_up.rs, utxo_select.rs
│   ├── prover-client/      # Local multi-threaded Rust Groth16 prover + SHA-256 circuit manager
│   └── net-privacy/        # Embedded Arti Tor, userspace Mullvad gotatun/DAITA/smoltcp, OHTTP, Jupiter Swap V2 client
├── services/
│   ├── privacy-gateway/    # Optional stateless .onion OHTTP Gateway server
│   └── ohttp-relay/        # Optional independent stateless RFC 9458 OHTTP Relay server
├── formal/                 # 24 Kani harnesses, Charon/Aeneas extraction & 37 Lean 4 proofs
├── scripts/                # Deterministic icon generator, circuit stager & reproducible Windows build
└── docs/                   # Architecture, Roadmap, Verification Log & visual showcase assets
```

</details>

<br />

---

<p align="center">
  MIT License · <a href="LICENSE">LICENSE</a> · <a href="SECURITY.md">SECURITY.md</a>
</p>
