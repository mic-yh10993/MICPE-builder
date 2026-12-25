<#
.SYNOPSIS
  MICPE-builder Office pre-init capture, Step 0 (capture-only).

.DESCRIPTION
  Runs on a fresh windows-latest runner, in parallel with the build job.
  It does NOT touch the PE image and publishes nothing. It replicates the
  builder's Office staging + registry/service seeds on C: (the PE layout
  with X: replaced by C:), then records what first initialization adds
  on top of that builder-equivalent state:

    B0  pristine-runner baseline (registry whitelist + file roots)
    B1  after staging + seeding (= what Build-MICPE.ps1 /
        config/Edit-MICPEHives.ps1 already bake into the PE)
    P1  services up, before license install
    P2  after ospp.vbs /inslic for every staged .xrm-ms license
    P3  after /dstatus
    P4  after WINWORD first open (bounded, force-killed on timeout)
    P5  after one sppsvc/osppsvc restart + final /dstatus

  Only /inslic and /dstatus are ever passed to ospp.vbs. No product key
  is installed and no activation is attempted; the expected licensing
  state is grace/notification, exactly as in PLAN.md section 0.

  The artifact is a diff report only. Token-store binaries
  (tokens.dat / data.dat / cache.dat) and Normal.dotm are recorded by
  size/hash/mtime and are NEVER copied into the output directory: the
  runner's SPP physical store carries the runner's own activation
  binding and must not enter any distribution path (PLAN.md 2/3.2).

  Exit codes: 0 = capture valid (Office may still be unhealthy; that is
  a finding recorded in verdict.txt, not a capture failure).
  Non-zero = capture invalid (hash mismatch, pre-existing Office
  contamination, staging incomplete, snapshot failure, cleaning
  assertion failure). The workflow job is continue-on-error, so either
  way the build/publish path is unaffected.
#>
[CmdletBinding()]
param(
    [string]$OutDir = 'office-capture-out',
    # Pinned exactly as Build-MICPE.ps1 pins them (repair-208).
    [string]$OfficeSha256 = '8a5ec5d7d8b77303029769f2f9e043b5f6c98e0cdd7cf5d6b56dc8e2ef6301f7',
    [string]$ReleaseTag = 'micpe-office-2016-slim',
    [string]$AssetName = 'office2016-slim.7z',
    [int]$InslicTimeoutSeconds = 60,
    [int]$DstatusTimeoutSeconds = 120,
    [int]$WordTimeoutSeconds = 90,
    # Pure-function self test (scrub/rewrite/diff/verdict). Runs anywhere,
    # touches nothing. Used for local static validation of this script.
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$script:LogFile = $null
$script:Verdict = [System.Collections.Generic.List[string]]::new()

function Log([string]$Msg) {
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Msg
    Write-Host $line
    if ($script:LogFile) { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 }
}
function Verdict([string]$Line) {
    $script:Verdict.Add($Line)
    Log "VERDICT $Line"
}

# ---------------------------------------------------------------- scrubbing
# Every text file that reaches the artifact passes Scrub-Text first, then
# Assert-Clean. Registry values that contain identity material are not
# scrubbed into the import candidate; they are dropped and listed by
# key/name/reason only (see ConvertTo-CleanedDiff).
function Get-IdentityTokens {
    $tokens = @()
    if ($env:USERNAME) { $tokens += $env:USERNAME }
    if ($env:COMPUTERNAME) { $tokens += $env:COMPUTERNAME }
    if ($env:USERPROFILE) { $tokens += $env:USERPROFILE }
    return @($tokens | Where-Object { $_ -and $_.Length -ge 3 } | Select-Object -Unique)
}
function Scrub-Text([string]$Text) {
    if ($null -eq $Text) { return $Text }
    $out = $Text
    foreach ($t in Get-IdentityTokens) {
        $out = $out -replace [regex]::Escape($t), '<redacted-identity>'
    }
    # User profile paths in any form (also catches other accounts).
    $out = $out -replace '(?i)[A-Z]:\\Users\\[^\\\s"'']+', '<redacted-profile>'
    # Windows SIDs.
    $out = $out -replace 'S-1-5-21-[0-9-]+', '<redacted-sid>'
    # Full 5x5 product-key shape.
    $out = $out -replace '\b[A-Z0-9]{5}(-[A-Z0-9]{5}){4}\b', '<redacted-key>'
    # ospp.vbs prints the last 5 chars of any installed key; drop the value.
    $out = $out -replace '(?im)(Last 5 characters of installed product key:\s*)\S+', '$1<redacted>'
    return $out
}
function Get-ForbiddenPatterns {
    $patterns = [ordered]@{
        'DigitalProductId' = '(?i)DigitalProductId'
        'user-profile-path' = '(?i)[A-Z]:\\Users\\'
        'product-key-shape' = '\b[A-Z0-9]{5}(-[A-Z0-9]{5}){4}\b'
        'windows-sid' = 'S-1-5-21-[0-9-]+'
    }
    foreach ($t in Get-IdentityTokens) {
        $patterns["identity:$t"] = [regex]::Escape($t)
    }
    return $patterns
}
# Returns list of "file :: pattern-name" hits; never returns matched text.
function Find-Forbidden([string]$Dir) {
    $hits = @()
    $patterns = Get-ForbiddenPatterns
    foreach ($f in Get-ChildItem -LiteralPath $Dir -Recurse -File) {
        $raw = [IO.File]::ReadAllText($f.FullName)
        # .reg hex(2)/hex(7) values hide text as UTF-16LE byte lists;
        # decode every hex blob and scan the decoded form too.
        $decoded = ConvertFrom-RegHexBlobs $raw
        foreach ($name in $patterns.Keys) {
            if ($raw -match $patterns[$name] -or $decoded -match $patterns[$name]) {
                $hits += "$($f.Name) :: $name"
            }
        }
    }
    return $hits
}
function ConvertFrom-RegHexBlobs([string]$Text) {
    $sb = [Text.StringBuilder]::new()
    foreach ($m in [regex]::Matches($Text, '(?is)hex(?:\([0-9a-f]+\))?:([0-9a-f,\s\\]+)')) {
        $bytes = @($m.Groups[1].Value -split '[,\s\\]+' | Where-Object { $_ -match '^[0-9a-fA-F]{2}$' } |
            ForEach-Object { [Convert]::ToByte($_, 16) })
        if ($bytes.Count -gt 0) {
            [void]$sb.AppendLine([Text.Encoding]::Unicode.GetString([byte[]]$bytes))
            [void]$sb.AppendLine([Text.Encoding]::ASCII.GetString([byte[]]$bytes))
        }
    }
    return $sb.ToString()
}

# ------------------------------------------------------- path C: -> X: map
# Only the builder's own Office roots are rewritten. Any other absolute
# C:\ path in a captured value is kept verbatim and flagged for review;
# blanket drive rewriting would silently invent PE paths.
$script:RewritePrefixes = @(
    'C:\Program Files\Office2016',
    'C:\Program Files (x86)\Common Files\Microsoft Shared',
    'C:\Program Files\Common Files\Microsoft Shared',
    'C:\ProgramData\Microsoft\OfficeSoftwareProtectionPlatform',
    'C:\ProgramData\Microsoft\Office'
)
function Rewrite-OfficePath([string]$Value) {
    $out = $Value
    foreach ($p in $script:RewritePrefixes) {
        $out = $out -replace [regex]::Escape($p), ('X:' + $p.Substring(2))
    }
    return $out
}

# ------------------------------------------------------------- bounded exec
function Invoke-Bounded {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory)][int]$TimeoutSeconds,
        [string]$LogPath
    )
    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FilePath
    foreach ($a in $Arguments) { [void]$psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $timedOut = -not $proc.WaitForExit($TimeoutSeconds * 1000)
    if ($timedOut) {
        try { $proc.Kill($true) } catch { try { $proc.Kill() } catch { } }
        [void]$proc.WaitForExit(10000)
    }
    $stdout = if ($stdoutTask.Wait(10000)) { $stdoutTask.Result } else { '(stdout pipe held open after exit; truncated)' }
    $stderr = if ($stderrTask.Wait(10000)) { $stderrTask.Result } else { '(stderr pipe held open after exit; truncated)' }
    if ($LogPath) {
        Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value @(
            "=== $FilePath $($Arguments -join ' ') timeout=$timedOut exit=$(if ($timedOut) { 'TIMEOUT' } else { $proc.ExitCode }) ===",
            $stdout, $stderr)
    }
    return [pscustomobject]@{
        TimedOut = $timedOut
        ExitCode = if ($timedOut) { $null } else { $proc.ExitCode }
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

# -------------------------------------------------------- registry snapshot
# Whitelist (PLAN.md 3.1) + watchlist parents. Classes is handled by
# filtered reg-export diff (Get-ClassesFilteredMap), not recursion:
# the full Classes tree is ~100k keys and only Office-referencing
# entries can ever be import candidates.
$script:RegWhitelist = @(
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\Microsoft\Office' },
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\WOW6432Node\Microsoft\Office' },
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform' },
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\WOW6432Node\Microsoft\OfficeSoftwareProtectionPlatform' },
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform' },
    @{ Hive = 'HKLM'; Path = 'SYSTEM\CurrentControlSet\Services\sppsvc' },
    @{ Hive = 'HKLM'; Path = 'SYSTEM\CurrentControlSet\Services\osppsvc' },
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths' },
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths' },
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' },
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' },
    @{ Hive = 'HKLM'; Path = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts' },
    @{ Hive = 'HKCU'; Path = 'Software\Microsoft\Office' },
    @{ Hive = 'HKCU'; Path = 'Software\WOW6432Node\Microsoft\Office' }
)
function ConvertTo-CanonicalValue($Raw, [string]$Kind) {
    switch ($Kind) {
        'Binary' {
            $bytes = [byte[]]$Raw
            if ($bytes.Length -gt 65536) {
                $sha = [Security.Cryptography.SHA256]::HashData($bytes)
                return "sha256:$([Convert]::ToHexString($sha).ToLowerInvariant());len=$($bytes.Length);TRUNCATED"
            }
            return [Convert]::ToBase64String($bytes)
        }
        'MultiString' { return (@($Raw) -join "`n") }
        default { return [string]$Raw }
    }
}
function Get-RegistrySnapshot {
    $map = @{}
    foreach ($entry in $script:RegWhitelist) {
        $base = if ($entry.Hive -eq 'HKLM') {
            [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        } else {
            [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64')
        }
        try {
            $stack = [System.Collections.Generic.Stack[string]]::new()
            $stack.Push($entry.Path)
            while ($stack.Count -gt 0) {
                $rel = $stack.Pop()
                $key = $base.OpenSubKey($rel, $false)
                if (-not $key) { continue }
                try {
                    $full = "$($entry.Hive)\$rel"
                    $map["$full|"] = [pscustomobject]@{ Key = $full; Name = ''; Kind = 'Key'; Value = '' }
                    foreach ($name in $key.GetValueNames()) {
                        $kind = $key.GetValueKind($name).ToString()
                        $raw = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
                        $map["$full|$name"] = [pscustomobject]@{
                            Key = $full; Name = $name; Kind = $kind
                            Value = ConvertTo-CanonicalValue $raw $kind
                        }
                    }
                    foreach ($sub in $key.GetSubKeyNames()) { $stack.Push("$rel\$sub") }
                } finally { $key.Dispose() }
            }
        } finally { $base.Dispose() }
    }
    return $map
}
function Compare-Maps([hashtable]$Before, [hashtable]$After) {
    $added = @(); $removed = @(); $changed = @()
    foreach ($k in $After.Keys) {
        if (-not $Before.ContainsKey($k)) { $added += $After[$k] }
        elseif ($Before[$k].Kind -ne $After[$k].Kind -or $Before[$k].Value -ne $After[$k].Value) {
            $changed += [pscustomobject]@{ Before = $Before[$k]; After = $After[$k] }
        }
    }
    foreach ($k in $Before.Keys) { if (-not $After.ContainsKey($k)) { $removed += $Before[$k] } }
    return [pscustomobject]@{ Added = $added; Removed = $removed; Changed = $changed }
}

# Classes: export both views to runner-local scratch (never artifact),
# parse streaming, keep only Office-referencing entries. An existing
# generic entry that gains an Office reference shows up as "added";
# that is acceptable for Step 0 triage and noted in the report.
$script:ClassesFilter = '(?i)Office2016|Office16|OfficeSoftwareProtectionPlatform|WINWORD|EXCEL\.EXE|POWERPNT|OSPP|\\MSO\.DLL|Microsoft\.Office|Word\.Document|Excel\.Sheet|PowerPoint\.Show'
function Get-ClassesFilteredMap([string]$ScratchDir, [string]$Tag) {
    $map = @{}
    foreach ($view in @('HKLM\SOFTWARE\Classes', 'HKLM\SOFTWARE\WOW6432Node\Classes')) {
        $file = Join-Path $ScratchDir "classes-$Tag-$($view -replace '[\\ ]','_').reg"
        $r = Invoke-Bounded -FilePath "$env:SystemRoot\System32\reg.exe" `
            -Arguments @('export', $view, $file, '/y') -TimeoutSeconds 300
        if ($r.TimedOut -or $r.ExitCode -ne 0) { throw "reg export $view failed (timeout=$($r.TimedOut) exit=$($r.ExitCode))" }
        $currentKey = $null
        $pending = $null
        foreach ($line in [IO.File]::ReadLines($file, [Text.Encoding]::Unicode)) {
            if ($null -ne $pending) {
                $pending += $line.Trim()
                if ($line.TrimEnd().EndsWith('\')) { $pending = $pending.TrimEnd('\'); continue }
                $line = $pending; $pending = $null
            } elseif ($line.TrimEnd().EndsWith('\') -and $line -match '=hex') {
                $pending = $line.TrimEnd().TrimEnd('\'); continue
            }
            if ($line -match '^\[(.+)\]$') { $currentKey = $Matches[1]; continue }
            if (-not $currentKey -or $line -notmatch '=') { continue }
            if ("$currentKey $line" -match $script:ClassesFilter) {
                $name = ($line -split '=', 2)[0].Trim('"')
                if ($line.StartsWith('@=')) { $name = '' }
                $map["$currentKey|$name"] = [pscustomobject]@{
                    Key = $currentKey; Name = $name; Kind = 'RegExportLine'; Value = $line
                }
            }
        }
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
    return $map
}

# ------------------------------------------------------------ file snapshot
# Roots mirror the builder layout on C: plus the stores and the user
# profile Office trees. data.dat is metadata-only (no hash): it is the
# runner's encrypted SPP physical store.
function Get-FileRoots {
    $pf = 'C:\Program Files'; $pf86 = 'C:\Program Files (x86)'
    return @(
        @{ Path = "$pf\Office2016"; Hash = $true },
        @{ Path = "$pf86\Common Files\Microsoft Shared\Office16"; Hash = $true },
        @{ Path = "$pf86\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform"; Hash = $true },
        @{ Path = "$pf\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform"; Hash = $true },
        @{ Path = 'C:\ProgramData\Microsoft\OfficeSoftwareProtectionPlatform'; Hash = $true },
        @{ Path = 'C:\ProgramData\Microsoft\Office'; Hash = $true },
        @{ Path = "$env:SystemRoot\System32\spp\store"; Hash = $true },
        @{ Path = "$env:APPDATA\Microsoft\Office"; Hash = $true },
        @{ Path = "$env:APPDATA\Microsoft\Templates"; Hash = $true },
        @{ Path = "$env:LOCALAPPDATA\Microsoft\Office"; Hash = $true }
    )
}
function Get-FileSnapshot {
    $map = @{}
    foreach ($root in Get-FileRoots) {
        if (-not (Test-Path -LiteralPath $root.Path)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $root.Path -Recurse -File -Force -ErrorAction SilentlyContinue) {
            $hash = ''; $hashError = ''
            $noHash = ($f.Name -eq 'data.dat')
            if ($root.Hash -and -not $noHash) {
                try { $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
                catch { $hashError = $_.Exception.GetType().Name }
            }
            $map[$f.FullName] = [pscustomobject]@{
                Key = $f.FullName; Name = $f.Name; Kind = 'File'
                Value = "size=$($f.Length);mtimeUtc=$($f.LastWriteTimeUtc.ToString('o'));sha256=$hash;hashError=$hashError"
                Size = $f.Length; Sha256 = $hash; MtimeUtc = $f.LastWriteTimeUtc.ToString('o')
            }
        }
    }
    return $map
}
function Get-StoreCensus([string]$Phase) {
    $stores = @(
        'C:\ProgramData\Microsoft\OfficeSoftwareProtectionPlatform\tokens.dat',
        'C:\ProgramData\Microsoft\OfficeSoftwareProtectionPlatform\cache\cache.dat',
        "$env:SystemRoot\System32\spp\store\2.0\tokens.dat",
        "$env:SystemRoot\System32\spp\store\2.0\data.dat"
    )
    $rows = @()
    foreach ($p in $stores) {
        if (Test-Path -LiteralPath $p) {
            $item = Get-Item -LiteralPath $p -Force
            $hash = ''
            if ($item.Name -ne 'data.dat') {
                try { $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() } catch { $hash = "ERROR:$($_.Exception.GetType().Name)" }
            }
            $rows += [pscustomobject]@{
                Phase = $Phase; Path = $p; Present = $true
                Size = $item.Length; MtimeUtc = $item.LastWriteTimeUtc.ToString('o'); Sha256 = $hash
            }
        } else {
            $rows += [pscustomobject]@{ Phase = $Phase; Path = $p; Present = $false; Size = 0; MtimeUtc = ''; Sha256 = '' }
        }
    }
    return $rows
}

# --------------------------------------------------------- service census
function Get-ServiceCensus([string]$Phase, [string]$LogPath) {
    $rows = @()
    foreach ($svc in @('sppsvc', 'osppsvc', 'CryptSvc', 'KeyIso', 'Winmgmt', 'ClipSVC', 'LicenseManager')) {
        $q = Invoke-Bounded -FilePath "$env:SystemRoot\System32\sc.exe" -Arguments @('queryex', $svc) -TimeoutSeconds 30
        $state = if ($q.StdOut -match 'STATE\s*:\s*\d+\s+(\S+)') { $Matches[1] } else { 'UNKNOWN' }
        $pidText = if ($q.StdOut -match 'PID\s*:\s*(\d+)') { $Matches[1] } else { '0' }
        $exitText = if ($q.StdOut -match 'WIN32_EXIT_CODE\s*:\s*(\d+)') { $Matches[1] } else { '' }
        $modules = ''
        if ([int]$pidText -gt 0) {
            try {
                $proc = Get-Process -Id ([int]$pidText) -ErrorAction Stop
                $modules = (@($proc.Modules | ForEach-Object { $_.ModuleName } |
                    Where-Object { $_ -match '(?i)ospp|spp|mso|clipc' }) -join ',')
                if (-not $modules) { $modules = '(none-matching)' }
            } catch { $modules = "MODULE-ENUM-FAILED:$($_.Exception.GetType().Name)" }
        }
        $rows += [pscustomobject]@{
            Phase = $Phase; Service = $svc; State = $state; Pid = $pidText
            Win32ExitCode = $exitText; Modules = $modules
        }
        if ($LogPath) {
            Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value @(
                "=== $Phase $svc queryex ===", $q.StdOut.Trim())
        }
    }
    return $rows
}
function Start-ServiceBounded([string]$Name, [int]$WaitSeconds = 30) {
    $r = Invoke-Bounded -FilePath "$env:SystemRoot\System32\sc.exe" -Arguments @('start', $Name) -TimeoutSeconds 30
    Log "sc start $Name exit=$($r.ExitCode) timeout=$($r.TimedOut)"
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    while ((Get-Date) -lt $deadline) {
        $q = Invoke-Bounded -FilePath "$env:SystemRoot\System32\sc.exe" -Arguments @('query', $Name) -TimeoutSeconds 15
        if ($q.StdOut -match 'RUNNING') { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}
function Restart-ServiceBounded([string]$Name) {
    $stop = Invoke-Bounded -FilePath "$env:SystemRoot\System32\sc.exe" -Arguments @('stop', $Name) -TimeoutSeconds 30
    Log "sc stop $Name exit=$($stop.ExitCode) timeout=$($stop.TimedOut) (refusal is recorded, not fatal)"
    Start-Sleep -Seconds 3
    return Start-ServiceBounded $Name 30
}

# ---------------------------------------------- cleaned diff + .reg output
$script:ForbiddenValueNames = '(?i)^(DigitalProductId|DigitalProductId4|ProductKey|ProductId)$'
function ConvertTo-CleanedDiff($Diff) {
    $kept = @(); $dropped = @(); $flagged = @()
    $candidates = @(@($Diff.Added) + @($Diff.Changed | ForEach-Object { $_.After }) | Where-Object { $_ })
    foreach ($e in $candidates) {
        if ($e.Kind -eq 'Key') { $kept += $e; continue }
        if ($e.Name -match $script:ForbiddenValueNames) {
            $dropped += "$($e.Key) :: $($e.Name) :: forbidden-value-name"; continue
        }
        $identityHit = $false
        foreach ($t in Get-IdentityTokens) { if ($e.Value -match [regex]::Escape($t)) { $identityHit = $true } }
        if ($identityHit -or $e.Value -match '(?i)[A-Z]:\\Users\\') {
            $dropped += "$($e.Key) :: $($e.Name) :: identity-or-profile-path"; continue
        }
        if ($e.Value -match '\b[A-Z0-9]{5}(-[A-Z0-9]{5}){4}\b') {
            $dropped += "$($e.Key) :: $($e.Name) :: product-key-shape"; continue
        }
        $rewritten = Rewrite-OfficePath $e.Value
        if ($rewritten -match '(?i)C:\\') {
            $flagged += "$($e.Key) :: $($e.Name) :: unrewritten-C-path-kept-verbatim"
        }
        $kept += [pscustomobject]@{ Key = $e.Key; Name = $e.Name; Kind = $e.Kind; Value = $rewritten }
    }
    return [pscustomobject]@{ Kept = $kept; Dropped = $dropped; Flagged = $flagged }
}
function ConvertTo-RegText($Entries) {
    $lines = @('Windows Registry Editor Version 5.00', '')
    $byKey = $Entries | Group-Object Key | Sort-Object Name
    foreach ($group in $byKey) {
        $regKey = $group.Name -replace '^HKLM\\', 'HKEY_LOCAL_MACHINE\' -replace '^HKCU\\', 'HKEY_CURRENT_USER\'
        $lines += "[$regKey]"
        foreach ($e in ($group.Group | Where-Object { $_.Kind -ne 'Key' } | Sort-Object Name)) {
            $namePart = if ($e.Name -eq '') { '@' } else { '"' + ($e.Name -replace '\\', '\\' -replace '"', '\"') + '"' }
            $valuePart = switch ($e.Kind) {
                # Registry DWord arrives as signed Int32;
                # mask to unsigned before formatting
                # (run 421: -2146893776 = 0x80090030 died
                # on the [uint32] cast).
                'DWord' { 'dword:{0:x8}' -f ([int64]$e.Value -band 0xFFFFFFFF) }
                'QWord' {
                    $bytes = [BitConverter]::GetBytes([int64]$e.Value)
                    'hex(b):' + (($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ',')
                }
                'ExpandString' {
                    $bytes = [Text.Encoding]::Unicode.GetBytes($e.Value + "`0")
                    'hex(2):' + (($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ',')
                }
                'MultiString' {
                    $bytes = [Text.Encoding]::Unicode.GetBytes((($e.Value -split "`n") -join "`0") + "`0`0")
                    'hex(7):' + (($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ',')
                }
                'Binary' {
                    if ($e.Value -match 'TRUNCATED') { '; TRUNCATED-BINARY see summary' }
                    else {
                        $bytes = [Convert]::FromBase64String($e.Value)
                        'hex:' + (($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ',')
                    }
                }
                default { '"' + ($e.Value -replace '\\', '\\' -replace '"', '\"') + '"' }
            }
            $lines += "$namePart=$valuePart"
        }
        $lines += ''
    }
    return ($lines -join "`r`n")
}
# Who answered the license install? Rules over census evidence only;
# ambiguous evidence stays "undetermined" for human judgement.
function Get-AnswerVerdict($StoreBefore, $StoreAfter, $SvcAfter, [bool]$DstatusOk) {
    $osppStore = 'C:\ProgramData\Microsoft\OfficeSoftwareProtectionPlatform\tokens.dat'
    $sppStore = "$env:SystemRoot\System32\spp\store\2.0\tokens.dat"
    $changed = {
        param($rowsB, $rowsA, $path)
        $b = $rowsB | Where-Object { $_.Path -eq $path } | Select-Object -First 1
        $a = $rowsA | Where-Object { $_.Path -eq $path } | Select-Object -First 1
        return ($b.Present -ne $a.Present) -or ($b.Size -ne $a.Size) -or
               ($b.Sha256 -and $a.Sha256 -and $b.Sha256 -ne $a.Sha256)
    }
    $osppChanged = & $changed $StoreBefore $StoreAfter $osppStore
    $sppChanged = & $changed $StoreBefore $StoreAfter $sppStore
    $osppSvc = $SvcAfter | Where-Object { $_.Service -eq 'osppsvc' } | Select-Object -First 1
    $sppSvc = $SvcAfter | Where-Object { $_.Service -eq 'sppsvc' } | Select-Object -First 1
    $answer = 'undetermined'
    if ($osppChanged -and $sppChanged) { $answer = 'both-stores-changed' }
    elseif ($osppChanged -and $osppSvc.State -eq 'RUNNING') { $answer = 'osppsvc' }
    elseif ($sppChanged -and $DstatusOk) { $answer = 'sppsvc' }
    return [pscustomobject]@{
        Answer = $answer; OsppStoreChanged = $osppChanged; SppStoreChanged = $sppChanged
        OsppsvcState = $osppSvc.State; OsppsvcModules = $osppSvc.Modules
        SppsvcState = $sppSvc.State; SppsvcModules = $sppSvc.Modules; DstatusOk = $DstatusOk
    }
}

# ------------------------------------------- builder-equivalent staging
# Mirrors Build-MICPE.ps1 Office block (repair-208 asset, repair-41
# MShared mirror, repair-54/208ar ospp32/ospp64, repair-55 licenses,
# repair-56/78 store dirs) with overlay root X:\ replaced by C:\.
# Deliberately NOT staged: gdiplus shim / oartgrfserver stub (PE-only
# loader fixes; the runner has the real SxS gdiplus) and HKCU FirstRun
# seeds (first-run generation is what P4 must observe).
function Invoke-OfficeStaging([string]$WorkDir) {
    $pf = 'C:\Program Files'; $pf86 = 'C:\Program Files (x86)'
    foreach ($pre in @("$pf\Office2016",
            "$pf86\Common Files\Microsoft Shared\Office16",
            "$pf86\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform",
            "$pf\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform")) {
        if ((Test-Path -LiteralPath $pre) -and
            (Get-ChildItem -LiteralPath $pre -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1)) {
            throw "capture invalid: pre-existing Office tree on runner: $pre"
        }
    }
    $archive = Join-Path $WorkDir $AssetName
    $headers = @{ 'User-Agent' = 'MICPE-builder' }
    if ($env:GITHUB_TOKEN) { $headers['Authorization'] = "Bearer $env:GITHUB_TOKEN" }
    $rel = $null
    foreach ($try in 1..4) {
        try {
            $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/mic-yh10993/MICPE-builder/releases/tags/$ReleaseTag" -Headers $headers
            break
        } catch {
            if ($try -eq 4) { throw }
            Log "release fetch try $try failed; retrying in 20s"
            Start-Sleep -Seconds 20
        }
    }
    $asset = $rel.assets | Where-Object { $_.name -eq $AssetName } | Select-Object -First 1
    if (-not $asset) { throw "$ReleaseTag release has no $AssetName asset" }
    Invoke-WebRequest -Uri $asset.browser_download_url -Headers $headers -OutFile $archive
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    Log "$AssetName SHA256: $hash ($((Get-Item $archive).Length) bytes)"
    if ($hash -ne $OfficeSha256) { throw "Office archive SHA256 mismatch: $hash vs $OfficeSha256" }

    $sevenZip = (Get-Command 7z -ErrorAction SilentlyContinue).Source
    if (-not $sevenZip) {
        # Same pinned official fallback as Build-MICPE.ps1.
        $installer = Join-Path $WorkDir '7z2606-x64.exe'
        Invoke-WebRequest -Uri 'https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe' -OutFile $installer
        $ih = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ih -ne '9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec') {
            throw "7-Zip installer SHA256 mismatch: $ih"
        }
        $p = Start-Process -FilePath $installer -ArgumentList '/S' -Wait -PassThru
        if ($p.ExitCode -ne 0) { throw "7-Zip silent install failed: $($p.ExitCode)" }
        $sevenZip = Join-Path $env:ProgramFiles '7-Zip\7z.exe'
    }
    $extract = Invoke-Bounded -FilePath $sevenZip -Arguments @('x', $archive, "-o$pf", '-y') -TimeoutSeconds 600
    if ($extract.TimedOut -or $extract.ExitCode -ne 0) { throw "7z extraction failed (timeout=$($extract.TimedOut) exit=$($extract.ExitCode))" }
    foreach ($exe in @('WINWORD.EXE', 'EXCEL.EXE', 'POWERPNT.EXE')) {
        if (-not (Test-Path "$pf\Office2016\Office16\$exe")) { throw "staging incomplete: $exe missing" }
    }
    if (Test-Path "$pf\Office2016\Office16\MSACCESS.EXE") { throw 'staging assertion failed: MSACCESS.EXE present' }

    # repair-41: whole MShared\Office16 tree -> Common Files (x86).
    $sharedSrc = "$pf\Office2016\MShared\Office16"
    $sharedDst = "$pf86\Common Files\Microsoft Shared\Office16"
    New-Item -ItemType Directory -Force -Path $sharedDst | Out-Null
    foreach ($f in Get-ChildItem -LiteralPath $sharedSrc -Recurse -File) {
        $relPath = $f.FullName.Substring($sharedSrc.Length).TrimStart('\')
        $dst = Join-Path $sharedDst $relPath
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
        Copy-Item -LiteralPath $f.FullName -Destination $dst -Force
    }
    # repair-54 ospp32 + repair-208ar ospp64, same 7-file set.
    $osppFiles = @('OSPPSVC.EXE', 'OSPPC.DLL', 'OSPPCEXT.DLL', 'OSPPOBJS.DLL',
        'OSPPWMI.DLL', 'OSPPWMI.MOF', 'osppobjs-spp-plugin-manifest-signed.xrm-ms')
    $osppDst = "$pf86\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform"
    $ospp64Dst = "$pf\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform"
    foreach ($pair in @(@("$pf\Office2016\MShared\ospp32", $osppDst), @("$pf\Office2016\MShared\ospp64", $ospp64Dst))) {
        New-Item -ItemType Directory -Force -Path $pair[1] | Out-Null
        foreach ($f in $osppFiles) {
            $src = Join-Path $pair[0] $f
            if (-not (Test-Path -LiteralPath $src)) { throw "staging incomplete: $f missing from $($pair[0])" }
            Copy-Item -LiteralPath $src -Destination (Join-Path $pair[1] $f) -Force
        }
    }
    # repair-55 licenses + repair-56/78 store dirs.
    $licSrc = "$pf\Office2016\data\Licenses"
    if (Test-Path -LiteralPath $licSrc) {
        New-Item -ItemType Directory -Force -Path "$osppDst\Licenses" | Out-Null
        Copy-Item -Path "$licSrc\*.xrm-ms" -Destination "$osppDst\Licenses" -Force
    }
    New-Item -ItemType Directory -Force -Path 'C:\ProgramData\Microsoft\OfficeSoftwareProtectionPlatform\cache' | Out-Null
    $licCount = @(Get-ChildItem "$osppDst\Licenses\*.xrm-ms" -ErrorAction SilentlyContinue).Count
    Log "staging done: Office2016 + MShared mirror + ospp32/ospp64 + $licCount license files"
    # prep-bg.cmd assumes OSPP.VBS in Office16; verify, else locate it.
    $osppVbs = "$pf\Office2016\Office16\OSPP.VBS"
    if (-not (Test-Path -LiteralPath $osppVbs)) {
        $found = Get-ChildItem "$pf\Office2016" -Recurse -Filter 'OSPP.VBS' -File | Select-Object -First 1
        if (-not $found) { throw 'staging incomplete: OSPP.VBS not found anywhere in Office2016' }
        Verdict "OSPPVBS-AT-UNEXPECTED-PATH=$($found.FullName) (prep-bg.cmd assumes $osppVbs)"
        $osppVbs = $found.FullName
    }
    return $osppVbs
}

# Builder-equivalent registry/service seeds (config/Edit-MICPEHives.ps1)
# with X: replaced by C:. sppsvc itself is the runner's native service
# (NetworkService, PPL) and is NOT modified; PE sppsvc is now also
# NetworkService (repair-208ba) but PPL-cleared, which the runner
# cannot replicate without weakening the runner -- recorded as a delta.
function Invoke-OfficeSeeding {
    $pf = 'C:\Program Files'; $pf86 = 'C:\Program Files (x86)'
    function Set-RegValue([string]$Hive, [string]$Path, [string]$Name, $Value, [string]$Kind) {
        $base = if ($Hive -eq 'HKLM') {
            [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        } else { [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64') }
        try {
            $key = $base.CreateSubKey($Path)
            try { $key.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]$Kind) }
            finally { $key.Dispose() }
        } finally { $base.Dispose() }
    }
    # repair-44 HKLM Office seeds (both views where the builder seeds both).
    $msoDll = "$pf86\Common Files\Microsoft Shared\Office16\MSO.DLL"
    $odf = "$pf86\Common Files\Microsoft Shared\Office16\Cultures\Office.odf"
    foreach ($view in @('SOFTWARE\Microsoft\Office\16.0', 'SOFTWARE\WOW6432Node\Microsoft\Office\16.0')) {
        Set-RegValue 'HKLM' "$view\Common\FilesPaths" 'mso.dll' $msoDll 'String'
        Set-RegValue 'HKLM' "$view\Common\FilesPaths" 'office.odf' $odf 'String'
        foreach ($lang in @('SKULanguage', 'UILanguage', 'InstallLanguage', 'HelpLanguage')) {
            Set-RegValue 'HKLM' "$view\Common\LanguageResources" $lang 2052 'DWord'
        }
        Set-RegValue 'HKLM' "$view\Registration\{90160000-0011-0000-0000-0000000FF1CE}" 'ProductName' 'Microsoft Office Professional Plus 2016' 'String'
    }
    Set-RegValue 'HKLM' 'SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\InstallRoot' 'Path' "$pf\Office2016\Office16\" 'String'
    # HKCU language only; FirstRun deliberately left unset (see header).
    foreach ($lang in @('UILanguage', 'SKULanguage', 'InstallLanguage', 'HelpLanguage')) {
        Set-RegValue 'HKCU' 'Software\Microsoft\Office\16.0\Common\LanguageResources' $lang 2052 'DWord'
    }
    # repair-57/208as/208at OSPP plugin registration, both views.
    $guid = '{ba38975c-7786-44bc-b924-147c77920328}'
    $moduleId = 'ba38975c-7786-44bc-b924-147c77920328'
    $manifest = "$pf86\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\osppobjs-spp-plugin-manifest-signed.xrm-ms"
    $pluginFile = "$pf86\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPOBJS.DLL"
    $objects = @(
        @('msft:spp/volume/services/kms/licenserenewal/1.0', 1), @('msft:rm/algorithm/hwid/4.0', 0),
        @('msft:rm/algorithm/phone/1.0', 1), @('msft:rm/algorithm/volume/1.0', 0),
        @('msft:rm/algorithm/pkey/2005', 0), @('msft:rm/algorithm/pkey/2009', 0),
        @('msft:rm/algorithm/pkey/detect', 1), @('msft:spp/statecollector/pkey', 1),
        @('msft:rm/algorithm/vmd/1.0', 0), @('msft:rm/algorithm/flags/1.0', 0),
        @('msft:spp/licenseacquisition/sequence/1.0', 0), @('msft:spp/licenseacquisition/payloadhandler/spc/1.0', 0),
        @('msft:spp/licenseacquisition/payloadhandler/rac/1.0', 0), @('msft:spp/licenseacquisition/payloadhandler/pkc/1.0', 0),
        @('msft:spp/licenseacquisition/payloadhandler/eul/1.0', 0), @('msft:spp/licenseacquisition/payloadhandler/pa/1.0', 0),
        @('msft:spp/TaskScheduler/1.0', 1)
    )
    foreach ($view in @('SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform',
            'SOFTWARE\WOW6432Node\Microsoft\OfficeSoftwareProtectionPlatform')) {
        Set-RegValue 'HKLM' $view 'InactivityShutdownDelay' 86400 'DWord'
        Set-RegValue 'HKLM' "$view\Plugins" 'ActivePlugins' ([string[]]@($guid)) 'MultiString'
        Set-RegValue 'HKLM' "$view\Plugins\$guid" 'ManifestFile' $manifest 'String'
        Set-RegValue 'HKLM' "$view\Plugins\$guid" 'PluginFile' $pluginFile 'String'
        Set-RegValue 'HKLM' "$view\Plugins\Modules\$moduleId" 'ManifestFile' $manifest 'String'
        Set-RegValue 'HKLM' "$view\Plugins\Modules\$moduleId" 'PluginFile' $pluginFile 'String'
        foreach ($obj in $objects) {
            $objPath = "$view\Plugins\Objects\" + ($obj[0] -replace '/', '\')
            Set-RegValue 'HKLM' $objPath 'IsService' ([int]$obj[1]) 'DWord'
            Set-RegValue 'HKLM' $objPath 'ModuleId' $moduleId 'String'
        }
    }
    # repair-208aq/208ar OSppProvider CLSID (WOW views + 64-bit view).
    $clsid = '{9E390D9E-7641-4819-BF38-8EEE08964681}'
    $prov32 = "$pf86\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.DLL"
    $prov64 = "$pf\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.DLL"
    foreach ($pair in @(
            @("SOFTWARE\WOW6432Node\Classes\CLSID\$clsid", $prov32),
            @("SOFTWARE\Classes\WOW6432Node\CLSID\$clsid", $prov32),
            @("SOFTWARE\Classes\CLSID\$clsid", $prov64))) {
        Set-RegValue 'HKLM' $pair[0] '' 'OSppProvider' 'String'
        Set-RegValue 'HKLM' "$($pair[0])\InprocServer32" '' $pair[1] 'String'
        Set-RegValue 'HKLM' "$($pair[0])\InprocServer32" 'ThreadingModel' 'Apartment' 'String'
    }
    # repair-54/56 osppsvc service: Start=2, Type=16, LocalSystem, RpcSs.
    $existing = Invoke-Bounded -FilePath "$env:SystemRoot\System32\sc.exe" -Arguments @('query', 'osppsvc') -TimeoutSeconds 15
    if ($existing.ExitCode -eq 0) { throw 'capture invalid: osppsvc already registered on runner' }
    $binPath = "`"$pf86\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPSVC.EXE`""
    $create = Invoke-Bounded -FilePath "$env:SystemRoot\System32\sc.exe" -Arguments @(
        'create', 'osppsvc', 'binPath=', $binPath, 'DisplayName=', 'Office Software Protection Platform',
        'start=', 'auto', 'type=', 'own', 'error=', 'normal', 'obj=', 'LocalSystem', 'depend=', 'RpcSs'
    ) -TimeoutSeconds 30
    if ($create.ExitCode -ne 0) { throw "sc create osppsvc failed: exit=$($create.ExitCode) $($create.StdOut) $($create.StdErr)" }
    Log 'seeding done: Office HKLM/HKCU-language + OSPP plugin + OSppProvider CLSID + osppsvc service'
}

function Write-ArtifactText([string]$Path, [string]$Content) {
    [IO.File]::WriteAllText($Path, (Scrub-Text $Content), [Text.UTF8Encoding]::new($false))
}
function Format-DiffSummary([string]$Title, $Diff, $Cleaned) {
    $lines = @(
        "== $Title ==",
        "added=$($Diff.Added.Count) removed=$($Diff.Removed.Count) changed=$($Diff.Changed.Count)",
        "cleaned-kept=$($Cleaned.Kept.Count) dropped=$($Cleaned.Dropped.Count) flagged=$($Cleaned.Flagged.Count)",
        '-- removed (key :: name) --'
    )
    $lines += @($Diff.Removed | ForEach-Object { "$($_.Key) :: $($_.Name)" } | Sort-Object)
    $lines += '-- changed (key :: name :: kind) --'
    $lines += @($Diff.Changed | ForEach-Object { "$($_.After.Key) :: $($_.After.Name) :: $($_.After.Kind)" } | Sort-Object)
    $lines += '-- dropped by cleaning (key :: name :: reason; values omitted) --'
    $lines += @($Cleaned.Dropped | Sort-Object)
    $lines += '-- flagged for review --'
    $lines += @($Cleaned.Flagged | Sort-Object)
    return ($lines -join "`n")
}

function Invoke-Capture {
    $out = [IO.Path]::GetFullPath($OutDir)
    $scratch = Join-Path $out '_scratch'
    $script:ScratchDir = $scratch
    New-Item -ItemType Directory -Force -Path $out, $scratch | Out-Null
    $script:LogFile = Join-Path $scratch 'capture-raw.log'
    $censusLog = Join-Path $scratch 'service-census-raw.txt'
    Log "office-capture Step 0 start; out=$out"
    Log "runner OS: $([Environment]::OSVersion.VersionString); PS $($PSVersionTable.PSVersion)"
    Verdict 'CAPTURE-MODE=step0-capture-only-no-pe-change-no-publish'

    # B0 pristine baseline.
    $regB0 = Get-RegistrySnapshot
    $fileB0 = Get-FileSnapshot
    $storeAll = @(Get-StoreCensus 'B0')
    $svcAll = @(Get-ServiceCensus 'B0' $censusLog)
    Log "B0 baseline: reg=$($regB0.Count) files=$($fileB0.Count) (classes baseline taken at B1; pre-existing entries cancel in B1->final diff)"

    # Builder-equivalent staging + seeding, then B1.
    $osppVbs = Invoke-OfficeStaging $scratch
    Invoke-OfficeSeeding
    $regB1 = Get-RegistrySnapshot
    $fileB1 = Get-FileSnapshot
    $classesB1 = Get-ClassesFilteredMap $scratch 'b1'
    $storeAll += Get-StoreCensus 'B1'
    Log "B1 builder-equivalent: reg=$($regB1.Count) files=$($fileB1.Count) classes-filtered=$($classesB1.Count)"

    # Services up in prep-bg order (bounded; failures are findings).
    [void](Start-ServiceBounded 'Winmgmt')
    [void](Start-ServiceBounded 'KeyIso')
    foreach ($mof in @(
            @{ Exe = "$env:SystemRoot\SysWOW64\wbem\mofcomp.exe"; Mof = 'C:\Program Files (x86)\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.MOF' },
            @{ Exe = "$env:SystemRoot\System32\wbem\mofcomp.exe"; Mof = 'C:\Program Files\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.MOF' })) {
        if ((Test-Path $mof.Exe) -and (Test-Path $mof.Mof)) {
            $r = Invoke-Bounded -FilePath $mof.Exe -Arguments @($mof.Mof) -TimeoutSeconds 60
            Log "mofcomp $($mof.Mof) exit=$($r.ExitCode) timeout=$($r.TimedOut)"
        }
    }
    [void](Start-ServiceBounded 'sppsvc')
    [void](Start-ServiceBounded 'osppsvc')
    [void](Start-ServiceBounded 'CryptSvc')
    [void](Start-ServiceBounded 'ClipSVC')
    [void](Start-ServiceBounded 'LicenseManager')
    Start-Sleep -Seconds 5
    $storeP1 = Get-StoreCensus 'P1-services-up'
    $storeAll += $storeP1
    $svcP1 = Get-ServiceCensus 'P1-services-up' $censusLog
    $svcAll += $svcP1

    # ospp.vbs: /dstatus (before), /inslic per license, /dstatus (after).
    # These are the only two verbs this script ever passes.
    $cscript = "$env:SystemRoot\System32\cscript.exe"
    $dstatusBefore = Invoke-Bounded -FilePath $cscript -Arguments @('//nologo', $osppVbs, '/dstatus') -TimeoutSeconds $DstatusTimeoutSeconds
    Write-ArtifactText (Join-Path $out 'dstatus-before-inslic.txt') $dstatusBefore.StdOut
    Log "dstatus-before exit=$($dstatusBefore.ExitCode) timeout=$($dstatusBefore.TimedOut)"

    $licDir = 'C:\Program Files (x86)\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\Licenses'
    $licenses = @(Get-ChildItem "$licDir\*.xrm-ms" -ErrorAction SilentlyContinue | Sort-Object Name)
    $inslicLog = [System.Collections.Generic.List[string]]::new()
    $inslicOk = 0
    foreach ($lic in $licenses) {
        $r = Invoke-Bounded -FilePath $cscript -Arguments @('//nologo', $osppVbs, "/inslic:$($lic.FullName)") -TimeoutSeconds $InslicTimeoutSeconds
        $inslicLog.Add("=== inslic $($lic.Name) exit=$($r.ExitCode) timeout=$($r.TimedOut) ===")
        $inslicLog.Add($r.StdOut); $inslicLog.Add($r.StdErr)
        if (-not $r.TimedOut -and $r.ExitCode -eq 0 -and $r.StdOut -notmatch 'ERROR CODE') { $inslicOk++ }
        Log "inslic $($lic.Name) exit=$($r.ExitCode) timeout=$($r.TimedOut)"
    }
    Write-ArtifactText (Join-Path $out 'inslic.log') ($inslicLog -join "`n")
    Verdict "INSLIC-TOTAL=$($licenses.Count) INSLIC-OK=$inslicOk"
    $storeP2 = Get-StoreCensus 'P2-after-inslic'
    $storeAll += $storeP2
    $svcP2 = Get-ServiceCensus 'P2-after-inslic' $censusLog
    $svcAll += $svcP2

    $dstatusAfter = Invoke-Bounded -FilePath $cscript -Arguments @('//nologo', $osppVbs, '/dstatus') -TimeoutSeconds $DstatusTimeoutSeconds
    Write-ArtifactText (Join-Path $out 'dstatus-after-inslic.txt') $dstatusAfter.StdOut
    $dstatusOk = (-not $dstatusAfter.TimedOut) -and ($dstatusAfter.StdOut -match '(?i)LICENSE STATUS|grace|notification') -and ($dstatusAfter.StdOut -notmatch 'ERROR CODE')
    Verdict "DSTATUS-AFTER-EXIT=$($dstatusAfter.ExitCode) DSTATUS-AFTER-TIMEOUT=$($dstatusAfter.TimedOut) DSTATUS-PARSED=$dstatusOk"
    $answer = Get-AnswerVerdict $storeP1 $storeP2 $svcP2 $dstatusOk
    Verdict ("ANSWERING-SERVICE=$($answer.Answer) osppStoreChanged=$($answer.OsppStoreChanged) " +
        "sppStoreChanged=$($answer.SppStoreChanged) osppsvc=$($answer.OsppsvcState)[$($answer.OsppsvcModules)] " +
        "sppsvc=$($answer.SppsvcState)[$($answer.SppsvcModules)]")

    # WINWORD first open, bounded. /q suppresses the splash; the point is
    # HKCU first-run + Normal.dotm generation, not UI judgement.
    $wordExe = 'C:\Program Files\Office2016\Office16\WINWORD.EXE'
    $normalDotm = Join-Path $env:APPDATA 'Microsoft\Templates\Normal.dotm'
    $wordLog = [System.Collections.Generic.List[string]]::new()
    $normalPreExisting = Test-Path $normalDotm
    $word = Start-Process -FilePath $wordExe -ArgumentList '/q' -PassThru
    $deadline = (Get-Date).AddSeconds($WordTimeoutSeconds)
    $wordExited = $false
    while ((Get-Date) -lt $deadline) {
        if ($word.HasExited) { $wordExited = $true; break }
        $title = ''
        try { $word.Refresh(); $title = $word.MainWindowTitle } catch { }
        $wordLog.Add("poll $(Get-Date -Format HH:mm:ss) pid=$($word.Id) title='$title' normalDotm=$(Test-Path $normalDotm)")
        if ((Test-Path $normalDotm) -and $title) { break }
        Start-Sleep -Seconds 3
    }
    if (-not $word.HasExited) {
        try { [void]$word.CloseMainWindow() } catch { }
        if (-not $word.WaitForExit(15000)) {
            try { $word.Kill($true) } catch { try { $word.Kill() } catch { } }
            [void]$word.WaitForExit(10000)
            $wordLog.Add('WINWORD force-killed after timeout/close grace')
        }
    }
    $wordExit = if ($word.HasExited) { $word.ExitCode } else { 'STILL-RUNNING' }
    $wordLog.Add("WINWORD selfExited=$wordExited exitCode=$wordExit normalDotmPresent=$(Test-Path $normalDotm)")
    if (Test-Path $normalDotm) {
        $nd = Get-Item $normalDotm
        $wordLog.Add("Normal.dotm size=$($nd.Length) sha256=$((Get-FileHash $normalDotm -Algorithm SHA256).Hash.ToLowerInvariant())")
    }
    Write-ArtifactText (Join-Path $out 'winword-first-open.log') ($wordLog -join "`n")
    Verdict "WINWORD-SELFEXITED=$wordExited WINWORD-EXIT=$wordExit NORMALDOTM-PREEXISTING=$normalPreExisting NORMALDOTM-AFTER=$(Test-Path $normalDotm)"
    $storeAll += Get-StoreCensus 'P4-after-winword'
    $svcAll += Get-ServiceCensus 'P4-after-winword' $censusLog

    # One restart of each licensing service (prep-bg repair-155/208ag
    # shape), then final dstatus. Refusals (PPL sppsvc) are findings.
    [void](Restart-ServiceBounded 'sppsvc')
    [void](Restart-ServiceBounded 'osppsvc')
    Start-Sleep -Seconds 5
    $dstatusFinal = Invoke-Bounded -FilePath $cscript -Arguments @('//nologo', $osppVbs, '/dstatus') -TimeoutSeconds $DstatusTimeoutSeconds
    Write-ArtifactText (Join-Path $out 'dstatus-after-restart.txt') $dstatusFinal.StdOut
    Verdict "DSTATUS-FINAL-EXIT=$($dstatusFinal.ExitCode) DSTATUS-FINAL-TIMEOUT=$($dstatusFinal.TimedOut)"
    $storeAll += Get-StoreCensus 'P5-after-restart'
    $svcAll += Get-ServiceCensus 'P5-after-restart' $censusLog

    # Final snapshots and diffs. B1->final is the Step 2 import
    # candidate set; B0->B1 audits the seed replication itself.
    $regFinal = Get-RegistrySnapshot
    $fileFinal = Get-FileSnapshot
    $classesFinal = Get-ClassesFilteredMap $scratch 'final'

    $regDiffInit = Compare-Maps $regB1 $regFinal
    $regCleaned = ConvertTo-CleanedDiff $regDiffInit
    Write-ArtifactText (Join-Path $out 'reg-diff-cleaned.reg') (ConvertTo-RegText $regCleaned.Kept)
    Write-ArtifactText (Join-Path $out 'reg-diff-summary.txt') (Format-DiffSummary 'registry B1->final (initialization)' $regDiffInit $regCleaned)

    $regDiffSeed = Compare-Maps $regB0 $regB1
    $seedCleaned = ConvertTo-CleanedDiff $regDiffSeed
    Write-ArtifactText (Join-Path $out 'reg-seed-replication-summary.txt') (Format-DiffSummary 'registry B0->B1 (builder seed replication)' $regDiffSeed $seedCleaned)

    $classesDiff = Compare-Maps $classesB1 $classesFinal
    $classesLines = @(
        "classes filtered B1->final: added=$($classesDiff.Added.Count) removed=$($classesDiff.Removed.Count) changed=$($classesDiff.Changed.Count)",
        'NOTE: filtered by Office-reference pattern; generic entries gaining an Office reference appear as added.'
    )
    $classesLines += @($classesDiff.Added | ForEach-Object { "ADDED $($_.Key) :: $($_.Name)" } | Sort-Object)
    $classesLines += @($classesDiff.Removed | ForEach-Object { "REMOVED $($_.Key) :: $($_.Name)" } | Sort-Object)
    $classesLines += @($classesDiff.Changed | ForEach-Object { "CHANGED $($_.After.Key) :: $($_.After.Name)" } | Sort-Object)
    Write-ArtifactText (Join-Path $out 'classes-filtered-diff.txt') ($classesLines -join "`n")

    $fileDiff = Compare-Maps $fileB1 $fileFinal
    $fileRows = @()
    foreach ($e in $fileDiff.Added) { $fileRows += [pscustomobject]@{ Change = 'added'; Path = $e.Key; Size = $e.Size; Sha256 = $e.Sha256; MtimeUtc = $e.MtimeUtc } }
    foreach ($e in $fileDiff.Removed) { $fileRows += [pscustomobject]@{ Change = 'removed'; Path = $e.Key; Size = $e.Size; Sha256 = $e.Sha256; MtimeUtc = $e.MtimeUtc } }
    foreach ($c in $fileDiff.Changed) { $fileRows += [pscustomobject]@{ Change = 'changed'; Path = $c.After.Key; Size = $c.After.Size; Sha256 = $c.After.Sha256; MtimeUtc = $c.After.MtimeUtc } }
    $fileCsv = ($fileRows | Sort-Object Change, Path | ConvertTo-Csv -NoTypeInformation) -join "`n"
    Write-ArtifactText (Join-Path $out 'file-diff.csv') $fileCsv
    $addedBytes = [int64](($fileDiff.Added | Measure-Object -Property Size -Sum).Sum)
    Verdict "FILE-DIFF added=$($fileDiff.Added.Count) removed=$($fileDiff.Removed.Count) changed=$($fileDiff.Changed.Count) addedBytes=$addedBytes"
    Verdict "REG-DIFF added=$($regDiffInit.Added.Count) removed=$($regDiffInit.Removed.Count) changed=$($regDiffInit.Changed.Count) kept=$($regCleaned.Kept.Count) dropped=$($regCleaned.Dropped.Count)"
    Verdict "CLASSES-DIFF added=$($classesDiff.Added.Count) removed=$($classesDiff.Removed.Count) changed=$($classesDiff.Changed.Count)"

    $storeCsv = ($storeAll | ConvertTo-Csv -NoTypeInformation) -join "`n"
    Write-ArtifactText (Join-Path $out 'store-census.csv') $storeCsv
    $svcCsv = ($svcAll | ConvertTo-Csv -NoTypeInformation) -join "`n"
    Write-ArtifactText (Join-Path $out 'service-census.csv') $svcCsv
    Write-ArtifactText (Join-Path $out 'service-census-detail.txt') ([IO.File]::ReadAllText($censusLog))
    Write-ArtifactText (Join-Path $out 'capture.log') ([IO.File]::ReadAllText($script:LogFile))

    # Volumes for PLAN.md 3.4 backfill.
    $regBytes = (Get-Item (Join-Path $out 'reg-diff-cleaned.reg')).Length
    Verdict "VOLUME cleanedRegBytes=$regBytes fileAddedBytes=$addedBytes"

    Write-ArtifactText (Join-Path $out 'verdict.txt') (($script:Verdict) -join "`n")
    if ($env:GITHUB_STEP_SUMMARY) {
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding UTF8 -Value @(
            '## Office capture (Step 0, capture-only)', '```', ($script:Verdict -join "`n"), '```')
    }

    # Cleaning gate over everything that will be uploaded. Scratch
    # (raw logs, archive, classes exports) is deleted first and is
    # never part of the artifact path in the workflow.
    Remove-Item -LiteralPath $scratch -Recurse -Force
    # Repair-208bj: capture.log already materialized above;
    # the raw log lived in scratch, so detach Log from the
    # deleted path (run 422 died on the final Log calls).
    $script:LogFile = $null
    $binaries = @(Get-ChildItem -LiteralPath $out -Recurse -File |
        Where-Object { $_.Name -in @('tokens.dat', 'data.dat', 'cache.dat', 'Normal.dotm') })
    if ($binaries.Count -gt 0) { throw "cleaning assertion failed: store/template binary in output: $($binaries.Name -join ',')" }
    $hits = Find-Forbidden $out
    if ($hits.Count -gt 0) {
        # Purge every other output file before throwing: the workflow
        # uploads this directory with if: always(), and the offending
        # material must not ride along.
        Get-ChildItem -LiteralPath $out -Recurse -File | Remove-Item -Force
        Write-ArtifactText (Join-Path $out 'cleaning-failure.txt') (
            "cleaning assertion failed; all other capture outputs purged. Offending file :: pattern (matched text omitted)`n" + ($hits -join "`n"))
        throw "cleaning assertion failed: $($hits -join '; ')"
    }
    Verdict 'CLEANING-ASSERTION=PASS'
    # verdict.txt was written before this line; append it scrubbed.
    Add-Content -LiteralPath (Join-Path $out 'verdict.txt') -Value 'CLEANING-ASSERTION=PASS' -Encoding UTF8
    Log 'office-capture Step 0 done: capture valid'
}

function Invoke-SelfTest {
    $fail = 0
    function Assert([bool]$Cond, [string]$Name) {
        if ($Cond) { Write-Host "SELFTEST PASS $Name" } else { Write-Host "SELFTEST FAIL $Name"; $script:fail++ }
    }
    $script:fail = 0
    Assert ((Scrub-Text 'path C:\Users\someone\AppData key ABCDE-FGHIJ-KLMNO-PQRST-UVWXY') -notmatch 'someone|ABCDE') 'scrub profile+key'
    Assert ((Rewrite-OfficePath 'C:\Program Files\Office2016\Office16\WINWORD.EXE') -eq 'X:\Program Files\Office2016\Office16\WINWORD.EXE') 'rewrite office root'
    Assert ((Rewrite-OfficePath 'C:\Windows\System32\foo.dll') -eq 'C:\Windows\System32\foo.dll') 'no blanket rewrite'
    $before = @{ 'HKLM\A|' = [pscustomobject]@{ Key = 'HKLM\A'; Name = ''; Kind = 'Key'; Value = '' } }
    $after = @{
        'HKLM\A|' = $before['HKLM\A|']
        'HKLM\A|Good' = [pscustomobject]@{ Key = 'HKLM\A'; Name = 'Good'; Kind = 'String'; Value = 'C:\Program Files\Office2016\x' }
        'HKLM\A|DigitalProductId' = [pscustomobject]@{ Key = 'HKLM\A'; Name = 'DigitalProductId'; Kind = 'Binary'; Value = 'AA==' }
        'HKCU\B|Recent' = [pscustomobject]@{ Key = 'HKCU\B'; Name = 'Recent'; Kind = 'String'; Value = 'C:\Users\someone\doc.docx' }
    }
    $cleaned = ConvertTo-CleanedDiff (Compare-Maps $before $after)
    Assert ($cleaned.Kept.Count -eq 1 -and $cleaned.Kept[0].Value -like 'X:\*') 'cleaned keeps rewritten only'
    Assert ($cleaned.Dropped.Count -eq 2) 'cleaned drops forbidden+profile'
    $regText = ConvertTo-RegText $cleaned.Kept
    $negDword = ConvertTo-RegText @([pscustomobject]@{ Key = 'HKLM\A'; Name = 'Neg'; Kind = 'DWord'; Value = '-2146893776' })
    Assert ($negDword -match 'dword:80090030') 'negative dword masks to unsigned'
    Assert ($regText -match 'HKEY_LOCAL_MACHINE\\A' -and $regText -match 'X:\\\\Program Files') 'reg text shape'
    $hex = ConvertFrom-RegHexBlobs 'hex(2):43,00,3a,00,5c,00,55,00,73,00,65,00,72,00,73,00,5c,00'
    Assert ($hex -match 'C:\\Users\\') 'reg hex decode for scan'
    $storeB = @(
        [pscustomobject]@{ Path = 'C:\ProgramData\Microsoft\OfficeSoftwareProtectionPlatform\tokens.dat'; Present = $false; Size = 0; Sha256 = '' },
        [pscustomobject]@{ Path = "$env:SystemRoot\System32\spp\store\2.0\tokens.dat"; Present = $true; Size = 10; Sha256 = 'aa' })
    $storeA = @(
        [pscustomobject]@{ Path = 'C:\ProgramData\Microsoft\OfficeSoftwareProtectionPlatform\tokens.dat'; Present = $true; Size = 99; Sha256 = 'bb' },
        [pscustomobject]@{ Path = "$env:SystemRoot\System32\spp\store\2.0\tokens.dat"; Present = $true; Size = 10; Sha256 = 'aa' })
    $svc = @(
        [pscustomobject]@{ Service = 'osppsvc'; State = 'RUNNING'; Modules = 'OSPPOBJS.DLL' },
        [pscustomobject]@{ Service = 'sppsvc'; State = 'RUNNING'; Modules = '' })
    Assert ((Get-AnswerVerdict $storeB $storeA $svc $true).Answer -eq 'osppsvc') 'answer verdict osppsvc'
    if ($script:fail -gt 0) { throw "selftest failures: $script:fail" }
    Write-Host 'SELFTEST ALL PASS'
}

if ($SelfTest) { Invoke-SelfTest; return }
try { Invoke-Capture }
finally {
    if ($script:ScratchDir -and (Test-Path -LiteralPath $script:ScratchDir)) {
        Remove-Item -LiteralPath $script:ScratchDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
