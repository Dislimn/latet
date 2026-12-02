# Bundled Privacy Cash Circuit Artifacts (Gitignored)

Production Windows installers (`NSIS .exe` and `MSI`) bundle the pinned, SHA-256-verified Privacy Cash Circom artifacts into `<install_dir>/circuits/` via `apps/desktop/src-tauri/tauri.release.conf.json`:

| Artifact | Exact Size (Bytes) | Pinned SHA-256 |
| --- | ---: | --- |
| `transaction2.wasm` | `3,208,099` | `a277631b7616c2c0bfd78a1648b069972ac6020e5509ae8f9bfc8772bdc70ec1` |
| `transaction2.zkey` | `16,461,496` | `4aa7aa5c1c28ed1f00fee84f49c1686f53210fd999ef7c8db6cfcd298af4e693` |

Upstream source commit: `Privacy-Cash/privacy-cash-sdk@769e2b5e99f4c590d516054d829b80263f0e56c7`.

## How to Stage Locally

Run the fail-closed staging script from the repository root (PowerShell 5.1+):

```powershell
# Download from the pinned commit and verify exact byte size + SHA-256 before moving into place:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\stage-release-circuits.ps1

# Or stage offline / air-gapped from a pre-verified local directory:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\stage-release-circuits.ps1 -LocalSourceDir "$env:APPDATA\org.zkwallet.desktop\circuits"
```

These ~20 MB binary files are intentionally `.gitignore`d and must never be committed to Git. Normal `tauri dev` and `cargo test` runs do not require staged circuits here.
