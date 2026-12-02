<#
.SYNOPSIS
    Builds reproducible Windows NSIS (.exe) and MSI (.msi) installers for LATET
    with bundled SHA-256-verified Privacy Cash Groth16 circuits and optional
    Authenticode code signing.

.DESCRIPTION
    1. If -Sign is requested, validates Microsoft-signed signtool.exe (Windows Kits
       first) and signing credentials upfront (fail-closed). For PFX credentials,
       imports non-exportably in-process via SecureString into Cert:\CurrentUser\My
       (ZERO /p password on any command line!) and cleans up in finally.
    2. Stages & verifies transaction2.wasm + transaction2.zkey via stage-release-circuits.ps1.
    3. Runs pre-release static gates: cargo clippy -D warnings, Milestone 2.6a unit tests,
       and apps/desktop tsc --noEmit.
    4. Builds production Tauri v2 NSIS + MSI bundles with deterministic path-remapped
       CARGO_ENCODED_RUSTFLAGS (/DEBUG:NONE, /BREPRO, zero builder local paths) and—when
       -Sign is set—drives Authenticode signing INSIDE tauri build via a zero-secret
       signCommand overlay so zk-desktop.exe, NSIS uninstall.exe, .exe, and .msi are ALL
       signed and byte-identical.
    5. Scans release-artifacts/zk-desktop.exe for leaked builder paths (fail-closed),
       verifies signatures + RFC 3161 timestamps (`signtool verify /pa /tw`), re-verifies
       staged circuits, and emits reproducible release-artifacts/SHA256SUMS.txt.
#>
[CmdletBinding()]
param(
    [string]$LocalSourceDir = "",
    [switch]$Sign,
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$CircuitsDir = Join-Path $RepoRoot "apps\desktop\src-tauri\resources\circuits"
$DesktopDir = Join-Path $RepoRoot "apps\desktop"
$ReleaseDir = Join-Path $RepoRoot "release-artifacts"
$TargetReleaseDir = Join-Path $RepoRoot "target\release"

$PinnedCircuits = @(
    @{
        Name           = "transaction2.wasm"
        ExpectedBytes  = [int64]3208099
        ExpectedSha256 = "a277631b7616c2c0bfd78a1648b069972ac6020e5509ae8f9bfc8772bdc70ec1"
    },
    @{
        Name           = "transaction2.zkey"
        ExpectedBytes  = [int64]16461496
        ExpectedSha256 = "4aa7aa5c1c28ed1f00fee84f49c1686f53210fd999ef7c8db6cfcd298af4e693"
    }
)

function Assert-SafeLocalFileNoReparse {
    param(
        [Parameter(Mandatory = $true)][string]$PathValue,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        throw "FAIL-CLOSED: $Label must not be empty."
    }
    if ($PathValue -match '[\x00-\x1F\x7F]') {
        throw "FAIL-CLOSED: $Label contains forbidden control characters."
    }
    if ($PathValue.StartsWith("\\") -or $PathValue.StartsWith("//") -or $PathValue.StartsWith("\??\")) {
        throw "FAIL-CLOSED: $Label forbids UNC/SMB/NT device paths."
    }
    if ($PathValue -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "FAIL-CLOSED: $Label forbids parent directory traversal ('..')."
    }
    $full = [System.IO.Path]::GetFullPath($PathValue)
    if ($full -notmatch '^[A-Za-z]:\\') {
        throw "FAIL-CLOSED: $Label must be a local drive-letter path."
    }
    $root = [System.IO.Path]::GetPathRoot($full)
    $drive = New-Object System.IO.DriveInfo($root.Substring(0, 1))
    if ($drive.DriveType -eq [System.IO.DriveType]::Network) {
        throw "FAIL-CLOSED: $Label forbids mapped network drives."
    }
    $remainder = $full.TrimEnd('\', '/').Substring($root.Length)
    $cur = $root.TrimEnd('\')
    foreach ($seg in ($remainder -split '[\\/]+')) {
        if ([string]::IsNullOrEmpty($seg)) { continue }
        $cur = "$cur\$seg"
        if (Test-Path -LiteralPath $cur) {
            $attrs = [System.IO.File]::GetAttributes($cur)
            if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "FAIL-CLOSED: $Label forbids symlinks/junctions: $cur"
            }
        }
    }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "FAIL-CLOSED: $Label file does not exist: $full"
    }
    return $full
}

function Test-MicrosoftSignedBinary {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return $false
    }
    $attrs = [System.IO.File]::GetAttributes($FilePath)
    if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $false
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction SilentlyContinue
    if ($null -eq $sig -or $sig.Status -ne "Valid" -or $null -eq $sig.SignerCertificate) {
        return $false
    }
    return ($sig.SignerCertificate.Subject -match 'CN=Microsoft')
}

function Find-SignTool {
    # Prefer trusted Windows 10/11 SDK location FIRST (defeating PATH hijacking — Red-Team MEDIUM-3)
    $kitsRoot = "C:\Program Files (x86)\Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kitsRoot -PathType Container) {
        $candidates = @(Get-ChildItem -LiteralPath $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending)
        foreach ($cand in $candidates) {
            if (Test-MicrosoftSignedBinary -FilePath $cand.FullName) {
                return $cand.FullName
            }
        }
    }
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and (Test-MicrosoftSignedBinary -FilePath $cmd.Source)) {
        return $cmd.Source
    }
    return $null
}

function Invoke-NativeChecked {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string[]]$ArgList,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Exe @ArgList
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevPref
    }
    if ($code -ne 0) {
        throw "FAIL-CLOSED: $Label failed with exit code $code"
    }
}

function Assert-StagedCircuitsValid {
    foreach ($c in $PinnedCircuits) {
        $p = Join-Path $CircuitsDir $c.Name
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            throw "FAIL-CLOSED: Missing staged circuit $p"
        }
        $attrs = [System.IO.File]::GetAttributes($p)
        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "FAIL-CLOSED: Staged circuit must not be a symlink/reparse point: $p"
        }
        $len = (Get-Item -LiteralPath $p).Length
        $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($len -ne $c.ExpectedBytes -or $hash -ne $c.ExpectedSha256) {
            throw "FAIL-CLOSED: Circuit verification failed for $($c.Name) (size=$len, sha256=$hash)"
        }
    }
}

function Assert-NoLeakedBuilderPaths {
    param(
        [Parameter(Mandatory = $true)][string]$BinaryPath,
        [Parameter(Mandatory = $true)][string[]]$ForbiddenSubstrings
    )
    $bytes = [System.IO.File]::ReadAllBytes($BinaryPath)
    $asciiText = [System.Text.Encoding]::ASCII.GetString($bytes)
    $utf16Text = [System.Text.Encoding]::Unicode.GetString($bytes)
    foreach ($needle in $ForbiddenSubstrings) {
        if ([string]::IsNullOrWhiteSpace($needle)) { continue }
        if ($asciiText.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $utf16Text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "FAIL-CLOSED: Release binary $BinaryPath leaks local builder path token '$needle'"
        }
    }
}

function Import-EphemeralPfxToUserStore {
    param(
        [Parameter(Mandatory = $true)][string]$PfxPath,
        [AllowEmptyString()][AllowNull()][string]$PlainPassword
    )
    # Import non-exportably via SecureString into Cert:\CurrentUser\My so NO password ever
    # appears on signtool.exe's process command line (Red-Team HIGH-1).
    $secure = New-Object System.Security.SecureString
    try {
        if (-not [string]::IsNullOrEmpty($PlainPassword)) {
            foreach ($ch in $PlainPassword.ToCharArray()) {
                $secure.AppendChar($ch)
            }
        }
        $secure.MakeReadOnly()
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet -bor
                 [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
        $cert.Import($PfxPath, $secure, $flags)
        $thumb = $cert.Thumbprint
        if ([string]::IsNullOrWhiteSpace($thumb)) {
            $cert.Reset()
            throw "FAIL-CLOSED: Imported PFX certificate had an empty thumbprint."
        }

        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store(
            [System.Security.Cryptography.X509Certificates.StoreName]::My,
            [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
        )
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        try {
            $existing = $store.Certificates.Find(
                [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
                $thumb,
                $false
            )
            $addedByUs = ($existing.Count -eq 0)
            if ($addedByUs) {
                $store.Add($cert)
            }
        }
        finally {
            $store.Close()
        }
        return @{
            Thumbprint = $thumb
            Cert       = $cert
            AddedByUs  = $addedByUs
        }
    }
    finally {
        $secure.Dispose()
    }
}

function Remove-EphemeralCertFromUserStore {
    param([hashtable]$Imported)
    if ($null -eq $Imported) { return }
    try {
        if ($Imported.AddedByUs -and -not [string]::IsNullOrWhiteSpace($Imported.Thumbprint)) {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store(
                [System.Security.Cryptography.X509Certificates.StoreName]::My,
                [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
            )
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            try {
                $matches = $store.Certificates.Find(
                    [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
                    $Imported.Thumbprint,
                    $false
                )
                foreach ($m in $matches) {
                    $store.Remove($m)
                }
            }
            finally {
                $store.Close()
            }
        }
    }
    finally {
        if ($null -ne $Imported.Cert) {
            $Imported.Cert.Reset()
        }
    }
}

function Resolve-SigningContext {
    if ($TimestampUrl -notmatch '^https?://[A-Za-z0-9.\-:]+(/[A-Za-z0-9._~:/?#\[\]@!$&''()*+,;=%-]*)?$') {
        throw "FAIL-CLOSED: Invalid RFC 3161 TimestampUrl: $TimestampUrl"
    }

    $signtool = Find-SignTool
    if ([string]::IsNullOrWhiteSpace($signtool)) {
        throw "FAIL-CLOSED: -Sign requested, but no Microsoft-signed signtool.exe was found in Windows 10 SDK or PATH."
    }

    $thumb = $env:ZK_CODESIGN_THUMBPRINT
    $pfxPath = $env:ZK_CODESIGN_PFX_PATH
    $pfxPass = $env:ZK_CODESIGN_PFX_PASSWORD

    $hasThumb = -not [string]::IsNullOrWhiteSpace($thumb)
    $hasPfx = -not [string]::IsNullOrWhiteSpace($pfxPath)

    if (-not $hasThumb -and -not $hasPfx) {
        throw "FAIL-CLOSED: -Sign requested without signing credentials. Set ZK_CODESIGN_THUMBPRINT or ZK_CODESIGN_PFX_PATH."
    }
    if ($hasThumb -and $hasPfx) {
        throw "FAIL-CLOSED: Ambiguous signing credentials — set EITHER ZK_CODESIGN_THUMBPRINT OR ZK_CODESIGN_PFX_PATH, not both."
    }

    if ($hasThumb) {
        $cleanThumb = $thumb.Trim()
        if ($cleanThumb -notmatch '^[0-9A-Fa-f]{40}$' -and $cleanThumb -notmatch '^[0-9A-Fa-f]{64}$') {
            throw "FAIL-CLOSED: ZK_CODESIGN_THUMBPRINT must be a 40-char SHA-1 or 64-char SHA-256 hex string."
        }
        return @{
            SignTool     = $signtool
            Mode         = "thumbprint"
            Thumbprint   = $cleanThumb
            Timestamp    = $TimestampUrl
            ImportedCert = $null
        }
    }

    $safePfx = Assert-SafeLocalFileNoReparse -PathValue $pfxPath.Trim() -Label "ZK_CODESIGN_PFX_PATH"
    $imported = Import-EphemeralPfxToUserStore -PfxPath $safePfx -PlainPassword $pfxPass
    return @{
        SignTool     = $signtool
        Mode         = "pfx-ephemeral-store"
        Thumbprint   = $imported.Thumbprint
        Timestamp    = $TimestampUrl
        ImportedCert = $imported
    }
}

$SigningContext = $null
$SignOverlayPath = $null

try {
    if ($Sign) {
        $SigningContext = Resolve-SigningContext
        Write-Host "[OK] Signing configuration validated ($($SigningContext.Mode) via Microsoft-signed $($SigningContext.SignTool))"

        # Write a zero-secret Tauri overlay JSON driving signCommand INSIDE tauri build so
        # zk-desktop.exe, NSIS uninstall.exe, NSIS .exe, and WiX .msi are ALL signed before
        # packaging and remain byte-identical with SHA256SUMS.txt (Red-Team CRITICAL-1).
        $SignOverlayPath = Join-Path $env:TEMP ("latet-sign-overlay-" + [Guid]::NewGuid().ToString("N") + ".json")
        $overlayObj = @{
            bundle = @{
                windows = @{
                    signCommand = @{
                        cmd  = $SigningContext.SignTool
                        args = @(
                            "sign",
                            "/fd", "SHA256",
                            "/tr", $SigningContext.Timestamp,
                            "/td", "SHA256",
                            "/sha1", $SigningContext.Thumbprint,
                            "%1"
                        )
                    }
                }
            }
        }
        $utf8NoBomOverlay = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($SignOverlayPath, ($overlayObj | ConvertTo-Json -Depth 6), $utf8NoBomOverlay)
    }

    # 1. Stage and verify pinned Privacy Cash circuits (fail-closed on any hash/size mismatch)
    Write-Host "`n=== Step 1/5: Stage & verify Privacy Cash circuits ==="
    $stageScript = Join-Path $PSScriptRoot "stage-release-circuits.ps1"
    if ([string]::IsNullOrWhiteSpace($LocalSourceDir)) {
        & $stageScript
    }
    else {
        & $stageScript -LocalSourceDir $LocalSourceDir
    }
    Assert-StagedCircuitsValid

    # 2. Pre-release static & unit verification gates (Red-Team INFO-3)
    Write-Host "`n=== Step 2/5: Pre-release clippy, Milestone 2.6a tests & TypeScript verification ==="
    Push-Location $RepoRoot
    try {
        Invoke-NativeChecked -Exe "cargo" -ArgList @("clippy", "--all-targets", "--", "-D", "warnings") -Label "cargo clippy"
        Invoke-NativeChecked -Exe "cargo" -ArgList @("test", "-p", "zk-desktop", "--lib", "milestone_2_6a_tests") -Label "milestone_2_6a_tests"
    }
    finally {
        Pop-Location
    }

    Push-Location $DesktopDir
    try {
        Invoke-NativeChecked -Exe "npx.cmd" -ArgList @("tsc", "--noEmit") -Label "TypeScript type check"
    }
    finally {
        Pop-Location
    }

    # 3. Clean stale release DLL/installers so bundling is deterministic (Red-Team HIGH-3)
    $staleDll = Join-Path $TargetReleaseDir "zk_desktop_lib.dll"
    if (Test-Path -LiteralPath $staleDll) {
        Remove-Item -LiteralPath $staleDll -Force
    }
    $nsisDir = Join-Path $TargetReleaseDir "bundle\nsis"
    $msiDir = Join-Path $TargetReleaseDir "bundle\msi"
    if (Test-Path -LiteralPath $nsisDir) {
        Get-ChildItem -LiteralPath $nsisDir -Filter "*.exe" -ErrorAction SilentlyContinue | Remove-Item -Force
    }
    if (Test-Path -LiteralPath $msiDir) {
        Get-ChildItem -LiteralPath $msiDir -Filter "*.msi" -ErrorAction SilentlyContinue | Remove-Item -Force
    }

    # 4. Run production Tauri v2 build with path-remapped reproducible flags & optional in-bundler signing (Red-Team MEDIUM-1, CRITICAL-1)
    Write-Host "`n=== Step 3/5: Build production Windows installers (NSIS .exe + MSI) ==="
    $cargoCmd = Get-Command "cargo.exe" -ErrorAction Stop
    $cargoBinDir = Split-Path -Parent $cargoCmd.Source
    $cargoHomeDir = if (-not [string]::IsNullOrWhiteSpace($env:CARGO_HOME)) {
        $env:CARGO_HOME.TrimEnd('\', '/')
    }
    else {
        Join-Path $env:USERPROFILE ".cargo"
    }
    $userProfileDir = $env:USERPROFILE.TrimEnd('\', '/')
    $repoRootClean = $RepoRoot.TrimEnd('\', '/')

    $encodedFlagsList = @(
        "--remap-path-prefix=$cargoHomeDir=/cargo",
        "--remap-path-prefix=$repoRootClean=/latet",
        "--remap-path-prefix=$userProfileDir=/user",
        "-C", "link-arg=/DEBUG:NONE",
        "-C", "link-arg=/BREPRO"
    )
    $unitSep = [string][char]0x1F
    $encodedRustflags = $encodedFlagsList -join $unitSep

    $prevPath = $env:PATH
    $prevRustflags = $env:RUSTFLAGS
    $prevEncodedRustflags = $env:CARGO_ENCODED_RUSTFLAGS
    $env:PATH = "$cargoBinDir;$prevPath"
    $env:RUSTFLAGS = $null
    $env:CARGO_ENCODED_RUSTFLAGS = $encodedRustflags

    $tauriArgs = @("--prefix", "apps/desktop", "run", "tauri", "--", "build", "--config", "src-tauri/tauri.release.conf.json")
    if ($null -ne $SignOverlayPath) {
        $tauriArgs += @("--config", $SignOverlayPath)
    }

    Push-Location $RepoRoot
    try {
        Invoke-NativeChecked -Exe "npm.cmd" -ArgList $tauriArgs -Label "tauri build"
    }
    finally {
        $env:PATH = $prevPath
        $env:RUSTFLAGS = $prevRustflags
        $env:CARGO_ENCODED_RUSTFLAGS = $prevEncodedRustflags
        Pop-Location
    }

    # 5. Collect outputs, verify zero builder path leaks, verify signatures (+ RFC 3161 timestamps), and emit SHA256SUMS.txt
    Write-Host "`n=== Step 4/5: Collect release artifacts & verify binary hygiene / signatures ==="
    $desktopExe = Join-Path $TargetReleaseDir "zk-desktop.exe"
    if (-not (Test-Path -LiteralPath $desktopExe -PathType Leaf)) {
        throw "FAIL-CLOSED: Expected release executable missing: $desktopExe"
    }
    if (Test-Path -LiteralPath $staleDll) {
        throw "FAIL-CLOSED: Unexpected unused zk_desktop_lib.dll generated in target\release"
    }

    $nsisInstallers = @(Get-ChildItem -LiteralPath $nsisDir -Filter "*.exe" -ErrorAction SilentlyContinue | Sort-Object Name)
    $msiInstallers = @(Get-ChildItem -LiteralPath $msiDir -Filter "*.msi" -ErrorAction SilentlyContinue | Sort-Object Name)

    if ($nsisInstallers.Count -ne 1) {
        throw "FAIL-CLOSED: Expected exactly 1 NSIS .exe installer in $nsisDir, found $($nsisInstallers.Count)"
    }
    if ($msiInstallers.Count -ne 1) {
        throw "FAIL-CLOSED: Expected exactly 1 MSI installer in $msiDir, found $($msiInstallers.Count)"
    }

    if (-not (Test-Path -LiteralPath $ReleaseDir -PathType Container)) {
        [System.IO.Directory]::CreateDirectory($ReleaseDir) | Out-Null
    }
    Get-ChildItem -LiteralPath $ReleaseDir -ErrorAction SilentlyContinue | Where-Object {
        $_.Extension -in @(".exe", ".msi") -or $_.Name -eq "SHA256SUMS.txt"
    } | Remove-Item -Force

    $outNsis = Join-Path $ReleaseDir $nsisInstallers[0].Name
    $outMsi = Join-Path $ReleaseDir $msiInstallers[0].Name
    $outExe = Join-Path $ReleaseDir "zk-desktop.exe"

    Copy-Item -LiteralPath $nsisInstallers[0].FullName -Destination $outNsis -Force
    Copy-Item -LiteralPath $msiInstallers[0].FullName -Destination $outMsi -Force
    Copy-Item -LiteralPath $desktopExe -Destination $outExe -Force

    # Verify ZERO local builder username / home path / PDB path leaks in release binary (Red-Team MEDIUM-1)
    Assert-NoLeakedBuilderPaths -BinaryPath $outExe -ForbiddenSubstrings @(
        $userProfileDir,
        $repoRootClean,
        "C:\Users\$($env:USERNAME)",
        "zk_desktop.pdb"
    )
    Write-Host "[OK] Verified zero local builder paths or PDB references in release zk-desktop.exe"

    if ($Sign) {
        foreach ($signedFile in @($outExe, $outNsis, $outMsi)) {
            Invoke-NativeChecked -Exe $SigningContext.SignTool -ArgList @("verify", "/pa", "/tw", $signedFile) -Label "signtool verify $(Split-Path -Leaf $signedFile)"
        }
        Write-Host "[OK] Verified Authenticode + RFC 3161 timestamp signatures on zk-desktop.exe, NSIS .exe, and MSI"
    }
    else {
        Write-Host "[INFO] Unsigned build complete (pass -Sign with ZK_CODESIGN_THUMBPRINT or ZK_CODESIGN_PFX_PATH to Authenticode-sign)."
    }

    Write-Host "`n=== Step 5/5: Re-verify staged circuits & emit reproducible release-artifacts/SHA256SUMS.txt ==="
    Assert-StagedCircuitsValid

    $hashTargets = @(
        @{ Path = $outNsis; Label = (Split-Path -Leaf $outNsis) },
        @{ Path = $outMsi;  Label = (Split-Path -Leaf $outMsi) },
        @{ Path = $outExe;  Label = "zk-desktop.exe" },
        @{ Path = (Join-Path $CircuitsDir "transaction2.wasm"); Label = "circuits/transaction2.wasm" },
        @{ Path = (Join-Path $CircuitsDir "transaction2.zkey"); Label = "circuits/transaction2.zkey" }
    )

    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($t in $hashTargets) {
        $h = (Get-FileHash -LiteralPath $t.Path -Algorithm SHA256).Hash.ToLowerInvariant()
        $lines.Add("$h  $($t.Label)")
    }

    $sumsPath = Join-Path $ReleaseDir "SHA256SUMS.txt"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($sumsPath, (($lines -join "`n") + "`n"), $utf8NoBom)

    Write-Host "`n[DONE] Windows release artifacts ready in ${ReleaseDir}:"
    Get-Content -LiteralPath $sumsPath
}
finally {
    if ($null -ne $SignOverlayPath -and (Test-Path -LiteralPath $SignOverlayPath)) {
        Remove-Item -LiteralPath $SignOverlayPath -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $SigningContext -and $null -ne $SigningContext.ImportedCert) {
        Remove-EphemeralCertFromUserStore -Imported $SigningContext.ImportedCert
    }
}
