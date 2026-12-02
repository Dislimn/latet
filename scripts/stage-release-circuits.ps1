<#
.SYNOPSIS
    Stages and cryptographically verifies official Privacy Cash Groth16 circuits
    for reproducible Windows release installer bundling.

.DESCRIPTION
    Fail-closed staging helper for:
      - transaction2.wasm (3,208,099 bytes, SHA-256 a277631b...c70ec1)
      - transaction2.zkey (16,461,496 bytes, SHA-256 4aa7aa5c...af4e693)

    Pinned upstream commit:
      Privacy-Cash/privacy-cash-sdk@769e2b5e99f4c590d516054d829b80263f0e56c7

    Supports offline/air-gapped staging via -LocalSourceDir or direct HTTPS
    download (TLS 1.2+/1.3, redirects disabled, strict byte-cap streaming) into
    a unique temp file verified for exact byte length and SHA-256 BEFORE atomic
    Win32 MoveFileExW replacement. Rejects UNC/SMB paths, network drives, and
    directory/file symlinks or junctions across every path ancestor.
#>
[CmdletBinding()]
param(
    [string]$LocalSourceDir = "",
    [string]$DestinationDir = "",
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Enforce TLS 1.2+ while preserving TLS 1.3 on modern .NET / PowerShell 7+ (Red-Team LOW-3)
$tls = [Net.SecurityProtocolType]::Tls12
if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains "Tls13") {
    $tls = $tls -bor [Net.SecurityProtocolType]::Tls13
}
[Net.ServicePointManager]::SecurityProtocol = $tls

if (-not ("LatetWin32Fs" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class LatetWin32Fs {
    public const uint MOVEFILE_REPLACE_EXISTING = 0x1;
    public const uint MOVEFILE_WRITE_THROUGH = 0x8;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);
}
"@
}

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($DestinationDir)) {
    $DestinationDir = Join-Path $RepoRoot "apps\desktop\src-tauri\resources\circuits"
}

$Artifacts = @(
    @{
        Name           = "transaction2.wasm"
        ExpectedBytes  = [int64]3208099
        ExpectedSha256 = "a277631b7616c2c0bfd78a1648b069972ac6020e5509ae8f9bfc8772bdc70ec1"
        Url            = "https://raw.githubusercontent.com/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.wasm"
    },
    @{
        Name           = "transaction2.zkey"
        ExpectedBytes  = [int64]16461496
        ExpectedSha256 = "4aa7aa5c1c28ed1f00fee84f49c1686f53210fd999ef7c8db6cfcd298af4e693"
        Url            = "https://raw.githubusercontent.com/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.zkey"
    }
)

function Assert-NoNetworkOrReparseAncestors {
    param(
        [Parameter(Mandatory = $true)][string]$FullPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $root = [System.IO.Path]::GetPathRoot($FullPath)
    if ([string]::IsNullOrWhiteSpace($root) -or $root -notmatch '^[A-Za-z]:\\$') {
        throw "$Label must reside on a local drive letter: $FullPath"
    }
    $drive = New-Object System.IO.DriveInfo($root.Substring(0, 1))
    if ($drive.DriveType -eq [System.IO.DriveType]::Network) {
        throw "$Label forbids mapped network drives (SMB/UNC): $FullPath"
    }

    $trimmed = $FullPath.TrimEnd('\', '/')
    $remainder = $trimmed.Substring($root.Length)
    $cur = $root.TrimEnd('\')
    if (-not [string]::IsNullOrEmpty($remainder)) {
        foreach ($seg in ($remainder -split '[\\/]+')) {
            if ([string]::IsNullOrEmpty($seg)) { continue }
            $cur = "$cur\$seg"
            if (Test-Path -LiteralPath $cur) {
                $attrs = [System.IO.File]::GetAttributes($cur)
                if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "$Label forbids symlinks or NTFS junctions in path hierarchy: $cur"
                }
            }
        }
    }
}

function Resolve-SafeLocalPath {
    param(
        [Parameter(Mandatory = $true)][string]$PathValue,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        throw "$Label must not be empty."
    }
    if ($PathValue -match '[\x00-\x1F\x7F]') {
        throw "$Label contains forbidden control characters."
    }
    if ($PathValue.StartsWith("\\") -or $PathValue.StartsWith("//") -or $PathValue.StartsWith("\??\")) {
        throw "$Label forbids network UNC/SMB/NT device paths: $PathValue"
    }
    if ($PathValue -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "$Label forbids parent directory traversal ('..'): $PathValue"
    }
    $combined = if ([System.IO.Path]::IsPathRooted($PathValue)) {
        $PathValue
    }
    else {
        Join-Path (Get-Location).Path $PathValue
    }
    $full = [System.IO.Path]::GetFullPath($combined)
    if ($full -notmatch '^[A-Za-z]:\\') {
        throw "$Label must resolve to a local drive-letter path (e.g. C:\...): $full"
    }
    Assert-NoNetworkOrReparseAncestors -FullPath $full -Label $Label
    return $full
}

function Test-ArtifactExact {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][int64]$ExpectedBytes,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256
    )
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return @{ Valid = $false; Reason = "missing" }
    }
    $attrs = [System.IO.File]::GetAttributes($FilePath)
    if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return @{ Valid = $false; Reason = "reparse point / symlink is forbidden" }
    }
    if (($attrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
        return @{ Valid = $false; Reason = "path is a directory, not a regular file" }
    }
    $item = Get-Item -LiteralPath $FilePath -Force
    if ($item.Length -ne $ExpectedBytes) {
        return @{ Valid = $false; Reason = "byte size mismatch (expected $ExpectedBytes, got $($item.Length))" }
    }
    $actualHash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
        return @{ Valid = $false; Reason = "SHA-256 mismatch (expected $ExpectedSha256, got $actualHash)" }
    }
    return @{ Valid = $true; Hash = $actualHash; Length = $item.Length }
}

function Copy-BoundedFileToTemp {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$TempPath,
        [Parameter(Mandatory = $true)][int64]$ExpectedBytes
    )
    Assert-NoNetworkOrReparseAncestors -FullPath $SourcePath -Label "SourceArtifact"
    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
        throw "Local source artifact missing: $SourcePath"
    }
    $srcItem = Get-Item -LiteralPath $SourcePath -Force
    if (($srcItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to read symlink/reparse point: $SourcePath"
    }
    if ($srcItem.Length -ne $ExpectedBytes) {
        throw "Local source artifact size mismatch for ${SourcePath}: expected $ExpectedBytes bytes, got $($srcItem.Length) bytes"
    }

    $inStream = [System.IO.File]::OpenRead($SourcePath)
    try {
        $outStream = [System.IO.File]::Open($TempPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $buf = New-Object byte[] 65536
            [int64]$total = 0
            while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
                $total += $read
                if ($total -gt $ExpectedBytes) {
                    throw "Local source exceeded exact byte cap ($ExpectedBytes bytes): $SourcePath"
                }
                $outStream.Write($buf, 0, $read)
            }
            $outStream.Flush($true)
        }
        finally {
            $outStream.Dispose()
        }
    }
    finally {
        $inStream.Dispose()
    }
}

function Download-BoundedHttpsToTemp {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$TempPath,
        [Parameter(Mandatory = $true)][int64]$ExpectedBytes
    )
    $uri = [System.Uri]$Url
    if ($uri.Scheme -ne "https") {
        throw "Refusing non-HTTPS circuit download URL: $Url"
    }

    $req = [System.Net.HttpWebRequest]::Create($uri)
    $req.Method = "GET"
    $req.AllowAutoRedirect = $false
    $req.Timeout = 120000
    $req.ReadWriteTimeout = 120000
    $req.UserAgent = "LATET-Release-Stager/0.1"

    $resp = $req.GetResponse()
    try {
        $status = [int]$resp.StatusCode
        if ($status -ne 200) {
            throw "Unexpected HTTP status $status from $Url (redirects are forbidden)"
        }
        if ($resp.ContentLength -ge 0 -and $resp.ContentLength -ne $ExpectedBytes) {
            throw "Remote Content-Length mismatch for ${Url}: expected $ExpectedBytes bytes, got $($resp.ContentLength) bytes"
        }

        $respStream = $resp.GetResponseStream()
        try {
            $outStream = [System.IO.File]::Open($TempPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $buf = New-Object byte[] 65536
                [int64]$total = 0
                while (($read = $respStream.Read($buf, 0, $buf.Length)) -gt 0) {
                    $total += $read
                    if ($total -gt $ExpectedBytes) {
                        throw "Remote stream exceeded exact byte cap ($ExpectedBytes bytes) for $Url"
                    }
                    $outStream.Write($buf, 0, $read)
                }
                $outStream.Flush($true)
            }
            finally {
                $outStream.Dispose()
            }
        }
        finally {
            $respStream.Dispose()
        }
    }
    finally {
        $resp.Dispose()
    }
}

function Move-FileAtomicReplace {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestPath
    )
    $flags = [LatetWin32Fs]::MOVEFILE_REPLACE_EXISTING -bor [LatetWin32Fs]::MOVEFILE_WRITE_THROUGH
    $ok = [LatetWin32Fs]::MoveFileExW($SourcePath, $DestPath, $flags)
    if (-not $ok) {
        $winErr = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "FAIL-CLOSED: Win32 MoveFileExW failed (error $winErr) replacing $DestPath"
    }
}

$DestinationDir = Resolve-SafeLocalPath -PathValue $DestinationDir -Label "DestinationDir"
if (-not [string]::IsNullOrWhiteSpace($LocalSourceDir)) {
    $LocalSourceDir = Resolve-SafeLocalPath -PathValue $LocalSourceDir -Label "LocalSourceDir"
    if (-not (Test-Path -LiteralPath $LocalSourceDir -PathType Container)) {
        throw "LocalSourceDir does not exist: $LocalSourceDir"
    }
}

if (-not (Test-Path -LiteralPath $DestinationDir -PathType Container)) {
    [System.IO.Directory]::CreateDirectory($DestinationDir) | Out-Null
}
Assert-NoNetworkOrReparseAncestors -FullPath $DestinationDir -Label "DestinationDir"

foreach ($art in $Artifacts) {
    $name = $art.Name
    $expectedBytes = $art.ExpectedBytes
    $expectedSha = $art.ExpectedSha256
    $destPath = Join-Path $DestinationDir $name

    if (Test-Path -LiteralPath $destPath) {
        $destAttrs = [System.IO.File]::GetAttributes($destPath)
        if (($destAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "FAIL-CLOSED: Destination path is a symlink/reparse point: $destPath"
        }
        if (($destAttrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
            throw "FAIL-CLOSED: Destination path is a directory, not a regular file: $destPath"
        }
    }

    if (-not $Force -and (Test-Path -LiteralPath $destPath)) {
        $check = Test-ArtifactExact -FilePath $destPath -ExpectedBytes $expectedBytes -ExpectedSha256 $expectedSha
        if ($check.Valid) {
            Write-Host "[OK] Verified existing $name ($($check.Length) bytes, sha256=$($check.Hash))"
            continue
        }
        throw "FAIL-CLOSED: Existing staged $destPath failed integrity check ($($check.Reason)). Remove it or re-run with -Force."
    }

    $tmpName = ".${name}.$([Guid]::NewGuid().ToString('N')).tmp"
    $tmpPath = Join-Path $DestinationDir $tmpName

    try {
        if (-not [string]::IsNullOrWhiteSpace($LocalSourceDir)) {
            $srcPath = Join-Path $LocalSourceDir $name
            Write-Host "[STAGE] Copying $name offline from $srcPath ..."
            Copy-BoundedFileToTemp -SourcePath $srcPath -TempPath $tmpPath -ExpectedBytes $expectedBytes
        }
        else {
            Write-Host "[STAGE] Downloading pinned $name from $($art.Url) ..."
            Download-BoundedHttpsToTemp -Url $art.Url -TempPath $tmpPath -ExpectedBytes $expectedBytes
        }

        $verifyTmp = Test-ArtifactExact -FilePath $tmpPath -ExpectedBytes $expectedBytes -ExpectedSha256 $expectedSha
        if (-not $verifyTmp.Valid) {
            throw "FAIL-CLOSED: Staged $name failed integrity verification: $($verifyTmp.Reason)"
        }

        Move-FileAtomicReplace -SourcePath $tmpPath -DestPath $destPath

        $verifyFinal = Test-ArtifactExact -FilePath $destPath -ExpectedBytes $expectedBytes -ExpectedSha256 $expectedSha
        if (-not $verifyFinal.Valid) {
            Remove-Item -LiteralPath $destPath -Force -ErrorAction SilentlyContinue
            throw "FAIL-CLOSED: Final $destPath failed post-move verification: $($verifyFinal.Reason)"
        }
        Write-Host "[OK] Staged & verified $name ($($verifyFinal.Length) bytes, sha256=$($verifyFinal.Hash))"
    }
    finally {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "[DONE] All Privacy Cash Groth16 circuits verified in $DestinationDir"
