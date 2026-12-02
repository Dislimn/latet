$ErrorActionPreference = "SilentlyContinue"

function Emit-Stop {
    param(
        [Parameter(Mandatory = $true)][string]$Decision,
        [string]$Reason = ""
    )
    if ($Reason -ne "") {
        @{ decision = $Decision; reason = $Reason } | ConvertTo-Json -Compress
    } else {
        @{ decision = $Decision } | ConvertTo-Json -Compress
    }
    exit 0
}

function Strip-LeanCommentsAndStrings {
    param([string]$Text)
    $s = [regex]::Replace($Text, '(?s)/-.*?-/', ' ')
    $s = [regex]::Replace($s, '"(?:\\.|[^"\\])*"', '""')
    $s = [regex]::Replace($s, '(?m)--.*$', '')
    return $s
}

function Strip-RustCommentsAndStrings {
    param([string]$Text)
    $s = [regex]::Replace($Text, '(?s)/\*.*?\*/', ' ')
    $s = [regex]::Replace($s, '"(?:\\.|[^"\\])*"', '""')
    $s = [regex]::Replace($s, '(?m)//.*$', '')
    return $s
}

$raw = [Console]::In.ReadToEnd()
if ([string]::IsNullOrWhiteSpace($raw)) {
    Emit-Stop -Decision "allow"
}

try {
    $payload = $raw | ConvertFrom-Json
} catch {
    Emit-Stop -Decision "allow"
}

# Only gate normal turn completion, and prevent infinite continuation loops
if ($payload.terminationReason -and ($payload.terminationReason -ne "NO_TOOL_CALL")) {
    Emit-Stop -Decision "allow"
}
if ($payload.continuationActive -eq $true) {
    Emit-Stop -Decision "allow"
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$failures = @()

# Detect changed files when git is initialized so pure docs/Q&A turns stay instant
$hasGit = (Get-Command git -ErrorAction SilentlyContinue) -and (Test-Path (Join-Path $repoRoot ".git"))
$changedFiles = @()
if ($hasGit) {
    $statusLines = & git -C $repoRoot status --porcelain 2>$null
    foreach ($line in $statusLines) {
        if ($line.Length -ge 4) {
            $changedFiles += $line.Substring(3).Trim()
        }
    }

    # Gate 1: Never leave secret files staged in git
    $staged = & git -C $repoRoot diff --cached --name-only 2>$null
    foreach ($f in $staged) {
        if ($f -match '(?i)(^|[\\/])(\.env($|\.(?!example$).*$)|.*\.(key|pem|sqlite|sqlite3|db)$|(keypairs|secrets)[\\/])') {
            $failures += "Secret file '$f' is staged in git. Unstage it before finishing."
        }
    }
}

# Gate 2: Zero sorry / admit in all Lean 4 files (excluding .lake/)
$leanFiles = Get-ChildItem -Path $repoRoot -Filter "*.lean" -Recurse -File 2>$null |
    Where-Object { $_.FullName -notmatch '[\\/]\.lake[\\/]' }
$leanOffenders = @()
foreach ($lf in $leanFiles) {
    $content = Get-Content -Path $lf.FullName -Raw 2>$null
    if ($null -ne $content) {
        $clean = Strip-LeanCommentsAndStrings -Text $content
        if ($clean -match '\b(sorry|admit)\b') {
            $leanOffenders += $lf.FullName.Substring($repoRoot.Length).TrimStart('\', '/')
        }
    }
}
if ($leanOffenders.Count -gt 0) {
    $failures += "Lean 4 files contain forbidden sorry/admit: " + ($leanOffenders -join ", ")
}

# Gate 3: Zero todo!() / unimplemented!() in on-chain programs/
$programsDir = Join-Path $repoRoot "programs"
if (Test-Path $programsDir) {
    $rustOffenders = @()
    $rustFiles = Get-ChildItem -Path $programsDir -Filter "*.rs" -Recurse -File 2>$null |
        Where-Object { $_.FullName -notmatch '[\\/]target[\\/]' }
    foreach ($rf in $rustFiles) {
        $content = Get-Content -Path $rf.FullName -Raw 2>$null
        if ($null -ne $content) {
            $clean = Strip-RustCommentsAndStrings -Text $content
            if ($clean -match '\b(todo|unimplemented)\s*!\s*\(') {
                $rustOffenders += $rf.FullName.Substring($repoRoot.Length).TrimStart('\', '/')
            }
        }
    }
    if ($rustOffenders.Count -gt 0) {
        $failures += "Production Solana program files contain todo!()/unimplemented!(): " + ($rustOffenders -join ", ")
    }
}

# Gate 4: Lean 4 kernel build (only if a Lake project exists and Lean files exist/changed)
$lakeProjects = @(Get-ChildItem -Path $repoRoot -Recurse -File 2>$null |
    Where-Object { ($_.Name -eq "lakefile.lean" -or $_.Name -eq "lakefile.toml") -and $_.FullName -notmatch '[\\/]\.lake[\\/]' })
$leanChanged = (-not $hasGit) -or (@($changedFiles | Where-Object { $_ -match '(?i)(\.lean$|lakefile\.(lean|toml)$)' }).Count -gt 0)
if ($lakeProjects.Count -gt 0 -and $leanChanged -and (Get-Command lake -ErrorAction SilentlyContinue)) {
    foreach ($lp in $lakeProjects) {
        $projDir = $lp.DirectoryName
        Push-Location $projDir
        $out = & lake build 2>&1 | Out-String
        $code = $LASTEXITCODE
        Pop-Location
        if ($code -ne 0) {
            $rel = $projDir.Substring($repoRoot.Length).TrimStart('\', '/')
            if ($rel -eq "") { $rel = "." }
            $snippet = ($out.Trim() -split "`n" | Select-Object -Last 12) -join "`n"
            $failures += "Lean 'lake build' failed in '$rel':`n$snippet"
        }
    }
}

# Gate 5: Rust check + clippy (-D warnings) + fast lib tests (only if Cargo.toml exists and Rust files exist/changed)
$cargoToml = Join-Path $repoRoot "Cargo.toml"
$rustChanged = (-not $hasGit) -or (@($changedFiles | Where-Object { $_ -match '(?i)(\.rs$|Cargo\.toml$)' }).Count -gt 0)
if ((Test-Path $cargoToml) -and $rustChanged -and (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Push-Location $repoRoot
    $clippyOut = & cargo clippy --all-targets -- -D warnings 2>&1 | Out-String
    $clippyCode = $LASTEXITCODE
    if ($clippyCode -ne 0) {
        $snippet = ($clippyOut.Trim() -split "`n" | Select-Object -Last 15) -join "`n"
        $failures += "Rust 'cargo clippy --all-targets -- -D warnings' failed:`n$snippet"
    } else {
        $testOut = & cargo test --lib 2>&1 | Out-String
        $testCode = $LASTEXITCODE
        if ($testCode -ne 0) {
            $snippet = ($testOut.Trim() -split "`n" | Select-Object -Last 15) -join "`n"
            $failures += "Rust 'cargo test --lib' failed:`n$snippet"
        }
    }
    Pop-Location
}

if ($failures.Count -gt 0) {
    $msg = "HARD VERIFICATION GATE FAILED - fix these before finishing:`n- " + ($failures -join "`n- ")
    Emit-Stop -Decision "continue" -Reason $msg
}

Emit-Stop -Decision "allow"
