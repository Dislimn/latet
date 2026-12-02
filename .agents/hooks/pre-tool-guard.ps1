$ErrorActionPreference = "SilentlyContinue"

function Emit-Result {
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
    Emit-Result -Decision "allow"
}

try {
    $payload = $raw | ConvertFrom-Json
} catch {
    Emit-Result -Decision "allow"
}

$cmd = ""
if ($payload.toolCall -and $payload.toolCall.args -and $payload.toolCall.args.CommandLine) {
    $cmd = [string]$payload.toolCall.args.CommandLine
}
if ([string]::IsNullOrWhiteSpace($cmd)) {
    Emit-Result -Decision "allow"
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path

# 1. Always force explicit user confirmation for high-risk Solana deploys, authority changes, or mainnet commands
$highRiskPattern = '(?i)(\bsolana\s+program\s+(deploy|close|set-upgrade-authority|write-buffer)\b|\banchor\s+deploy\b|\bmainnet-beta\b|mainnet\.helius-rpc\.com)'
if ($cmd -match $highRiskPattern) {
    Emit-Result -Decision "force_ask" -Reason "High-risk Solana deployment, authority change, or mainnet command detected. Explicit user confirmation is required."
}

# 2. Hard-block adding or committing secret files
if ($cmd -match '(?i)\bgit\s+(add|commit)\b') {
    $secretArgPattern = '(?i)(^|\s|["''\\/])(\.env($|[\s"'']|\.(?!example($|[\s"'']))[^\s"'']+)|[^\s"'']+\.(key|pem|sqlite|sqlite3|db)($|[\s"''])|(keypairs|secrets)[\\/])'
    if ($cmd -match $secretArgPattern) {
        Emit-Result -Decision "deny" -Reason "HARD SECURITY BLOCK: Never stage or commit secret files (.env, *.key, *.pem, *.db, *.sqlite, keypairs/, secrets/)."
    }

    if ((Get-Command git -ErrorAction SilentlyContinue) -and (Test-Path (Join-Path $repoRoot ".git"))) {
        $staged = & git -C $repoRoot diff --cached --name-only 2>$null
        foreach ($f in $staged) {
            if ($f -match '(?i)(^|[\\/])(\.env($|\.(?!example$).*$)|.*\.(key|pem|sqlite|sqlite3|db)$|(keypairs|secrets)[\\/])') {
                Emit-Result -Decision "deny" -Reason "HARD SECURITY BLOCK: Secret file '$f' is staged in git. Unstage it immediately."
            }
        }
    }
}

# 3. Hard-block git commit if Lean files contain sorry/admit or production programs/ contain todo!()/unimplemented!()
if ($cmd -match '(?i)\bgit\s+commit\b') {
    $leanOffenders = @()
    $leanFiles = Get-ChildItem -Path $repoRoot -Filter "*.lean" -Recurse -File 2>$null |
        Where-Object { $_.FullName -notmatch '[\\/]\.lake[\\/]' }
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
        Emit-Result -Decision "deny" -Reason ("HARD LEAN GATE: Cannot commit with sorry/admit in: " + ($leanOffenders -join ", "))
    }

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
            Emit-Result -Decision "deny" -Reason ("HARD RUST GATE: Cannot commit todo!()/unimplemented!() in production program files: " + ($rustOffenders -join ", "))
        }
    }
}

Emit-Result -Decision "allow"
