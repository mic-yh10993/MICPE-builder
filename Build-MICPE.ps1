[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WimBuilder2Dir,
    [Parameter(Mandatory)][string]$BaseBootWim,
    [Parameter(Mandatory)][string]$InstallWim,
    [Parameter(Mandatory)][string]$MediaDir,
    [string]$ShellTag = 'latest',
    [string]$ShellZipPath,
    [string]$OutDir,
    [switch]$DisableDwm
)
$ErrorActionPreference = 'Stop'
$EnableDwm = -not $DisableDwm
$root = $PSScriptRoot
$config = Join-Path $root 'config'
$out = if ($OutDir) { $OutDir } else { Join-Path $root 'out' }
New-Item -ItemType Directory -Force -Path $out | Out-Null
$logFile = Join-Path $out 'build.log'
function Log([string]$msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Write-Host $line
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
}
function Invoke-BuildTool {
    param([string]$Executable, [string[]]$Arguments)
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path -Leaf $Executable) failed with exit code $LASTEXITCODE" }
}
function Get-Sha256([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

$wimlib = Join-Path $WimBuilder2Dir 'bin\x64\wimlib-imagex.exe'
$oscdimg = Join-Path $WimBuilder2Dir 'bin\x64\oscdimg.exe'
if (-not (Test-Path $wimlib)) {
    $found = Get-ChildItem -Path $WimBuilder2Dir -Recurse -Filter 'wimlib-imagex.exe' -File | Select-Object -First 1
    if ($found) { $wimlib = $found.FullName }
}
if (-not (Test-Path $oscdimg)) {
    $found = Get-ChildItem -Path $WimBuilder2Dir -Recurse -Filter 'oscdimg.exe' -File | Select-Object -First 1
    if ($found) { $oscdimg = $found.FullName }
}
$pecmdExe = Get-ChildItem -Path $WimBuilder2Dir -Recurse -Filter 'Pecmd_x64.exe' -File | Select-Object -First 1
if (-not $pecmdExe) { $pecmdExe = Get-ChildItem -Path $WimBuilder2Dir -Recurse -Filter 'PECMD*.exe' -File | Select-Object -First 1 }
if (-not (Test-Path $wimlib)) { throw "wimlib-imagex not found under $WimBuilder2Dir" }
if (-not (Test-Path $oscdimg)) { throw "oscdimg not found under $WimBuilder2Dir" }
if (-not $pecmdExe) { throw "PECMD executable not found under $WimBuilder2Dir" }
Log "WimBuilder2: $WimBuilder2Dir"
Log "PECMD: $($pecmdExe.FullName)"
Log "EnableDwm: $EnableDwm"

$work = Join-Path $out 'work'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
$isoTree = Join-Path $work 'iso'
$overlay = Join-Path $work 'overlay'
$system32 = Join-Path $overlay 'Windows\System32'
$components = Join-Path $system32 'MICPE\MICPE-Shell'
$release = Join-Path $work 'release'
$wim = Join-Path $isoTree 'sources\boot.wim'
$iso = Join-Path $work 'MICPE.iso'
New-Item -ItemType Directory -Force -Path (Split-Path $wim), $components, $release | Out-Null

# --- MICPE-Shell: latest release by default, never fall back to a bundled old build ---
$shellZip = Join-Path $work 'MICPE-Shell.zip'
if ($ShellZipPath) {
    Copy-Item -LiteralPath $ShellZipPath -Destination $shellZip
    Log "MICPE-Shell zip (manual): $ShellZipPath"
} else {
    $api = if ($ShellTag -eq 'latest') { 'https://api.github.com/repos/mic-yh10993/MICPE-Shell/releases/latest' } else { "https://api.github.com/repos/mic-yh10993/MICPE-Shell/releases/tags/$ShellTag" }
    $headers = @{ 'User-Agent' = 'MICPE-builder' }
    if ($env:GITHUB_TOKEN) { $headers['Authorization'] = "Bearer $env:GITHUB_TOKEN" }
    $rel = Invoke-RestMethod -Uri $api -Headers $headers
    $asset = $rel.assets | Where-Object { $_.name -eq 'MICPE-Shell.zip' } | Select-Object -First 1
    if (-not $asset) { throw "MICPE-Shell release $($rel.tag_name) has no MICPE-Shell.zip asset" }
    Log "MICPE-Shell release: $($rel.tag_name) ($($rel.html_url))"
    Invoke-WebRequest -Uri $asset.browser_download_url -Headers $headers -OutFile $shellZip
    $hash = Get-Sha256 $shellZip
    Log "MICPE-Shell.zip SHA256: $hash"
    if ($asset.digest -and $asset.digest -match '^sha256:(.+)$') {
        if ($Matches[1].ToLowerInvariant() -ne $hash) { throw "MICPE-Shell.zip digest mismatch: $($asset.digest) vs $hash" }
        Log "MICPE-Shell.zip digest verified against release asset digest"
    }
    $script:ShellTagUsed = $rel.tag_name
    $script:ShellHashUsed = $hash
}
Expand-Archive -LiteralPath $shellZip -DestinationPath $release -Force
if (-not (Test-Path (Join-Path $release 'MICPE-Shell.exe'))) {
    $nested = Get-ChildItem -Path $release -Recurse -Filter 'MICPE-Shell.exe' -File | Select-Object -First 1
    if ($nested) { $release = $nested.DirectoryName }
}
foreach ($f in @('MICPE-Shell.exe', 'MICPE-ShellHook.dll', 'PECMD.ini')) {
    if (-not (Test-Path (Join-Path $release $f))) { throw "MICPE-Shell release is missing $f (single-exe + dll layout expected)" }
}
Copy-Item -LiteralPath (Join-Path $release 'MICPE-Shell.exe') -Destination $components
Copy-Item -LiteralPath (Join-Path $release 'MICPE-ShellHook.dll') -Destination $components
foreach ($f in @('LICENSE-APACHE', 'LICENSE-MIT', 'startnet.cmd', '说明文档.md')) {
    $p = Join-Path $release $f
    if (Test-Path $p) { Copy-Item -LiteralPath $p -Destination $components }
}

# --- Writable config locations inside the PE ---
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'ProgramData\MICPE-Shell') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $components 'config') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'Windows\Temp\MICPE-Local') | Out-Null

# --- PECMD integration: prefix + the shell release's full executable lines (links + SHEL) ---
Copy-Item -LiteralPath $pecmdExe.FullName -Destination (Join-Path $system32 'PECMD.exe')
Copy-Item -LiteralPath (Join-Path $config 'winpeshl.ini') -Destination $system32
Copy-Item -LiteralPath (Join-Path $config 'branding') -Destination (Join-Path $system32 'MICPE\Branding') -Recurse
$pecmd = @(Get-Content -LiteralPath (Join-Path $config 'PECMD-prefix.ini'))
$pecmd += ''
$shellPecmd = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $release 'PECMD.ini') |
    Where-Object { $_ -and -not $_.TrimStart().StartsWith(';') }
$pecmd += $shellPecmd
Set-Content -LiteralPath (Join-Path $system32 'PECMD.ini') -Value $pecmd -Encoding ASCII
Log "PECMD.ini lines: $($pecmd.Count) (prefix + shell release lines, SHEL included: $([bool]($pecmd -match '^SHEL ')))"

# --- Base / install WIM inspection ---
$basePaths = & $wimlib dir $BaseBootWim 1
if ($LASTEXITCODE -ne 0) { throw 'Could not read the base WIM directory.' }
$baseSet = @{}; foreach ($p in $basePaths) { $baseSet[$p.ToLowerInvariant()] = $true }
function Test-InBase([string]$wimPath) { $baseSet.ContainsKey($wimPath.Replace('/', '\').ToLowerInvariant()) }

$info = & $wimlib info $InstallWim
if ($LASTEXITCODE -ne 0) { throw 'Could not read install.wim info.' }
$images = @()
$idx = 0
foreach ($line in $info) {
    if ($line -match '^Index:\s*(\d+)') { $idx = [int]$Matches[1] }
    if ($idx -gt 0 -and $line -match '^Name:\s*(.*)$') { $images += [pscustomobject]@{ Index = $idx; Name = $Matches[1].Trim() }; $idx = 0 }
}
if ($images.Count -eq 0) { throw 'No images found in install.wim' }
Log "install.wim images: $(($images | ForEach-Object { "$($_.Index)=$($_.Name)" }) -join '; ')"
$pro = $images | Where-Object { $_.Name -match 'Professional|Pro|专业' } | Select-Object -First 1
$installIndex = if ($pro) { $pro.Index } else { $images[0].Index }
Log "install.wim index: $installIndex"

# comctl32 v6 stays in the base image's WinSxS (the shell exe embeds a v6
# manifest and activates it from SxS). Do not overwrite System32\comctl32.dll
# with the SxS copy: winlogon/logon components load the System32 copy.
$comctl = $basePaths | Where-Object { $_ -match 'common-controls.*6\.0.*\\comctl32\.dll$' } | Select-Object -First 1
if (-not $comctl) { throw 'comctl32 v6 not found in base boot.wim WinSxS' }
Log "comctl32 v6 in base WinSxS: $comctl (System32 copy left untouched)"

$want = [System.Collections.Generic.List[string]]::new()
if ($EnableDwm) {
    Get-Content -LiteralPath (Join-Path $config 'dwm-files.txt') |
        Where-Object { $_ -and -not $_.StartsWith('#') } |
        ForEach-Object { $want.Add("/Windows/System32/$_") }
} else {
    $want.Add('/Windows/System32/dxgi.dll'); $want.Add('/Windows/System32/DXCore.dll'); $want.Add('/Windows/System32/dwmapi.dll')
}
Get-Content -LiteralPath (Join-Path $config 'shell-deps.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
$sourcePaths = @($want | Select-Object -Unique | Where-Object { -not (Test-InBase $_) })
# wimlib extract fails hard on a missing path; keep only paths present in install.wim.
$installPaths = & $wimlib dir $InstallWim "$installIndex"
if ($LASTEXITCODE -ne 0) { throw 'Could not read the install WIM directory.' }
$installSet = @{}; foreach ($p in $installPaths) { $installSet[$p.ToLowerInvariant()] = $true }
$skipped = @($sourcePaths | Where-Object { -not $installSet.ContainsKey($_.Replace('/', '\').ToLowerInvariant()) })
if ($skipped.Count -gt 0) { Log "Skipped (not in install.wim index ${installIndex}): $($skipped -join ', ')" }
$sourcePaths = @($sourcePaths | Where-Object { $installSet.ContainsKey($_.Replace('/', '\').ToLowerInvariant()) })
Log "Extracting $($sourcePaths.Count) files from install.wim"
if ($sourcePaths.Count -gt 0) {
    Invoke-BuildTool $wimlib (@('extract', $InstallWim, "$installIndex") + $sourcePaths +
        @("--dest-dir=$overlay", '--no-acls', '--preserve-dir-structure', '--quiet'))
}

# --- Offline hive edits ---
$hiveFolder = Join-Path $system32 'config'
New-Item -ItemType Directory -Force -Path $hiveFolder | Out-Null
Invoke-BuildTool $wimlib @('extract', $BaseBootWim, '1', '/Windows/System32/config/SYSTEM',
    '/Windows/System32/config/SOFTWARE', '/Windows/System32/config/DEFAULT',
    "--dest-dir=$hiveFolder", '--no-acls', '--quiet')
$installHiveFolder = Join-Path $work 'install-hives'
New-Item -ItemType Directory -Force -Path $installHiveFolder | Out-Null
Invoke-BuildTool $wimlib @('extract', $InstallWim, "$installIndex", '/Windows/System32/config/SYSTEM',
    '/Windows/System32/config/SOFTWARE', "--dest-dir=$installHiveFolder", '--no-acls', '--quiet')
$mpc = Join-Path $WimBuilder2Dir 'Projects\WIN10XPE\01-Components\DWM\TransientObjects_MPCManager.reg'
& (Join-Path $config 'Edit-MICPEHives.ps1') -HiveFolder $hiveFolder -InstallHiveFolder $installHiveFolder -MpcRegistryFile $mpc -EnableDwm:$EnableDwm

# --- Hard-call aliases point at the single shell exe (it dispatches on argv0) ---
$shellExe = Join-Path $components 'MICPE-Shell.exe'
New-Item -ItemType HardLink -Path (Join-Path $overlay 'Windows\explorer.exe') -Target $shellExe | Out-Null
New-Item -ItemType HardLink -Path (Join-Path $system32 'explorer.exe') -Target $shellExe | Out-Null
New-Item -ItemType HardLink -Path (Join-Path $system32 'taskmgr.exe') -Target $shellExe | Out-Null

# --- Export, update, verify, assert ---
Invoke-BuildTool $wimlib @('export', $BaseBootWim, '1', $wim, 'MICPE', 'MICPE x64 zh-CN',
    '--boot', '--compress=LZX', '--check', '--quiet')
$wimCommands = @(
    'delete --force /Windows/explorer.exe'
    'delete --force /Windows/System32/explorer.exe'
    'delete --force /Windows/System32/taskmgr.exe'
    ('add --no-acls "{0}" /' -f $overlay)
)
$wimCommands | & $wimlib update $wim 1 --rebuild --check --quiet
if ($LASTEXITCODE -ne 0) { throw "wimlib update failed with exit code $LASTEXITCODE" }
Invoke-BuildTool $wimlib @('verify', $wim, '--quiet')

$finalPaths = & $wimlib dir $wim 1
$required = @(
    '\Windows\System32\MICPE\MICPE-Shell\MICPE-Shell.exe',
    '\Windows\System32\MICPE\MICPE-Shell\MICPE-ShellHook.dll',
    '\Windows\System32\PECMD.exe',
    '\Windows\System32\PECMD.ini',
    '\Windows\System32\winpeshl.ini',
    '\Windows\System32\comctl32.dll',
    '\Windows\System32\dwmapi.dll',
    '\Windows\System32\config\SYSTEM',
    '\Windows\System32\config\SOFTWARE',
    '\Windows\System32\config\DEFAULT',
    '\Windows\explorer.exe',
    '\Windows\System32\explorer.exe',
    '\Windows\System32\taskmgr.exe'
)
if ($EnableDwm) { $required += '\Windows\System32\dwm.exe' }
$missing = @($required | Where-Object { $finalPaths -notcontains $_ })
if ($missing.Count -gt 0) { throw "boot.wim assertion failed, missing: $($missing -join ', ')" }
Log "boot.wim file assertions passed ($($required.Count) paths)"
$pecmdFinal = Get-Content -LiteralPath (Join-Path $system32 'PECMD.ini') -Raw
if ($pecmdFinal -notmatch 'SHEL .*MICPE-Shell\.exe') { throw 'PECMD.ini assertion failed: SHEL MICPE-Shell.exe line missing' }
Log 'PECMD.ini SHEL assertion passed'

# --- ISO ---
foreach ($file in @('boot', 'efi', 'bootmgr', 'bootmgr.efi')) {
    Copy-Item -LiteralPath (Join-Path $MediaDir $file) -Destination $isoTree -Recurse
}
$legacy = Join-Path $isoTree 'boot\etfsboot.com'
$uefi = Join-Path $isoTree 'efi\microsoft\boot\efisys_noprompt.bin'
Invoke-BuildTool $oscdimg @("-bootdata:2#p0,e,b$legacy#pEF,e,b$uefi", '-h', '-lMICPE', '-m',
    '-u2', '-udfver102', $isoTree, $iso)
foreach ($f in @('boot\etfsboot.com', 'efi\microsoft\boot\efisys_noprompt.bin', 'sources\boot.wim', 'bootmgr', 'bootmgr.efi')) {
    if (-not (Test-Path (Join-Path $isoTree $f))) { throw "ISO tree assertion failed, missing: $f" }
}
Log "ISO tree assertions passed"

$publishedWim = Join-Path $out 'boot.wim'
$publishedIso = Join-Path $out 'MICPE.iso'
Copy-Item -LiteralPath $wim -Destination $publishedWim -Force
Copy-Item -LiteralPath $iso -Destination $publishedIso -Force
$sums = @()
foreach ($f in @($publishedIso, $publishedWim)) { $sums += '{0}  {1}' -f (Get-Sha256 $f), (Split-Path -Leaf $f) }
$sums | Set-Content -LiteralPath (Join-Path $out 'SHA256SUMS.txt') -Encoding ASCII
Log "boot.wim: $((Get-Item $publishedWim).Length) bytes"
Log "MICPE.iso: $((Get-Item $publishedIso).Length) bytes"
if ($script:ShellTagUsed) { Log "MICPE-Shell used: $($script:ShellTagUsed) sha256=$($script:ShellHashUsed)" }
Get-Item -LiteralPath $publishedIso, $publishedWim | Select-Object FullName, Length
