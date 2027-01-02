[CmdletBinding()]
param(
    # Tools are NOT vendored and NOT taken from WimBuilder2 anymore (user
    # decision 2026-12-07: reference WimBuilder2, write our own build code).
    # wimlib-imagex comes from the official wimlib.net 1.14.5 zip (CI
    # downloads + SHA256-pins it); oscdimg comes from a Windows ADK
    # Deployment Tools install in CI. Both may also be passed as explicit
    # paths, or via $env:WIMLIB_DIR / $env:OSCDIMG_EXE for local builds.
    [string]$WimlibDir,
    [string]$OscdimgExe,
    [Parameter(Mandatory)][string]$BaseBootWim,
    [Parameter(Mandatory)][string]$InstallWim,
    [Parameter(Mandatory)][string]$MediaDir,
    [string]$ShellTag = 'latest',
    [string]$ShellZipPath,
    [string]$OutDir,
    [switch]$DisableDwm,
    # Repair-190 DWM four-tier bisect: Off (legacy, no DWM files),
    # Files (closure files only, DWM stays off), Reg (Files + service/
    # registry closure, OneCoreNoBootDWM keeps base original), Manual
    # (Reg + prep-bg starts dwm.exe after shell), Boot (Manual chain
    # replaced by winlogon: OneCoreNoBootDWM=0 + appearance values).
    # -DisableDwm = Off.
    [ValidateSet('Off', 'Files', 'Reg', 'Manual', 'Boot')]
    [string]$DwmTier = 'Files'
)
$ErrorActionPreference = 'Stop'
if ($DisableDwm) { $DwmTier = 'Off' }
$EnableDwm = ($DwmTier -eq 'Boot')
# BISECT CONTROL ROUND (follow-up to run 51, head 21abdf5): WOW64 files
# are EXCLUDED again, registry supplement RETAINED. Run 51 changed two
# things at once vs run 50 -- re-enabled WOW64 files (this flag) + hard-fail
# registry readback for 6 critical trees (config/Edit-MICPEHives.ps1,
# -Critical) -- and BSODed 0xC000021A on BIOS frame 5. This round isolates
# "files vs registry": with the files skipped and the 6 -Critical registry
# trees still landing, a repeat 0xC000021A blames the registry supplement
# (or another run-51 change), while a clean boot to desktop blames the
# WOW64 files and file-by-file bisect can start. This does NOT revoke the
# user decision 2026-12-08 06:43 CST ("补 WOW64 注册表再试"); it is a
# diagnostic round only -- do NOT treat the exclusion as permanent, and
# report the verdict as-is. Background: run 47 (head 0324ed4) proved by
# single-variable bisect against run 44 that skipping the WOW64 file list
# (SysWOW64 32-bit DLLs + wow64.dll/wow64cpu.dll/wow64win.dll in System32
# + WinSxS x86 comctl32) made the 0xC000021A BSOD that killed runs 39-44
# disappear on both UEFI and BIOS. The registry copies that run
# 47810870672 lost to CreateSubKey denials (DriverDatabase, CTF\Modern,
# AudioEngine APO, MMDevices, WOW6432Node CLSID/WCN) are now -Critical
# with post-copy readback in config/Edit-MICPEHives.ps1 and still land in
# this round (Edit-MICPEHives.ps1 has no reference to this flag).
$script:DiagSkipWow64 = $false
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

$wimlibDir = if ($WimlibDir) { $WimlibDir } elseif ($env:WIMLIB_DIR) { $env:WIMLIB_DIR } else { $null }
$oscdimgPath = if ($OscdimgExe) { $OscdimgExe } elseif ($env:OSCDIMG_EXE) { $env:OSCDIMG_EXE } else { $null }
if (-not $wimlibDir) { throw 'wimlib directory not given: pass -WimlibDir or set $env:WIMLIB_DIR (official wimlib.net 1.14.5 zip, extracted)' }
if (-not $oscdimgPath) { throw 'oscdimg path not given: pass -OscdimgExe or set $env:OSCDIMG_EXE (Windows ADK Deployment Tools)' }
$wimlib = Join-Path $wimlibDir 'wimlib-imagex.exe'
$wimlibDll = Join-Path $wimlibDir 'libwim-15.dll'
$oscdimg = $oscdimgPath
if (-not (Test-Path $wimlib)) { throw "wimlib-imagex not found under $wimlibDir" }
if (-not (Test-Path $wimlibDll)) { throw "libwim-15.dll not found next to $wimlib (wimlib-imagex.exe needs it; both come in the official wimlib zip)" }
if (-not (Test-Path $oscdimg)) { throw "oscdimg not found at $oscdimg" }
Log "wimlib: $wimlib (libwim-15.dll present)"
Log "oscdimg: $oscdimg"
Log 'Startup chain: PECMD (repair-208) -> shell-launch -> MICPE-Shell + prep post-shell'
Log "EnableDwm: $EnableDwm (DwmTier: $DwmTier)"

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
    # repair-208bl: consume v0.7.15+ (22 startup stamps in
    # micpe-open.log); never silently ship an older shell.
    $shellVer208bl = $null
    if ($rel.tag_name -match '^v(\d+)\.(\d+)\.(\d+)') { $shellVer208bl = [version]"$($Matches[1]).$($Matches[2]).$($Matches[3])" }
    if (-not $shellVer208bl -or $shellVer208bl -lt [version]'0.7.15') { throw "repair-208bl MICPE-Shell latest $($rel.tag_name) is older than v0.7.15 (startup stamps required)" }
    Log "repair-208bl MICPE-Shell version floor ok: $($rel.tag_name) >= v0.7.15"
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
# content-gates-repair-45 (MICPE-Shell v0.5.0 WinXShell swap): the
# release layout changed from single-exe + hook dll to a C++ core
# (MICPE-Shell.exe, PExplorer) plus sibling Rust component exes.
# The core resolves every component and its theme config
# relative to its own module directory (MicpeSiblingPath /
# GetModuleFileName in shell-core/micpe/micpe_components.cpp), and
# the config wallpaper path is ##{JVAR_MODULEPATH}\wallpaper.jpg --
# so ALL of these must land in $components together, or the PE
# shell starts with no task manager/settings/panels/archive/photo
# components, no theme config and no wallpaper. Every file is required: a missing one fails the
# build here instead of shipping a shell with dead menu entries.
# Repair-76 (MICPE-Shell v0.6.0): MICPE-Explorer.exe (Rust Win11
# file window; the core open chain launches it first, falls back
# to the core host window) joined the set, and the theme config
# was renamed WinXShell.jcfg -> MICPEShellthemes.mic (unified
# JS_THEME source; old name absent from the v0.6.0 package,
# verified locally: 16 files, zip SHA256 196f0f4c...731b).
$shellFiles = @(
    'MICPE-Shell.exe',
    'MICPE-Explorer.exe',
    'MICPE-TaskMgr.exe',
    'MICPE-Settings.exe',
    'MICPE-Panels.exe',
    'MICPE-Archive.exe',
    # Repair-208i: MICPE-PhotoView.exe removed in shell
    # v0.7.8 (user media decision 2026-12-20: classic Photo
    # Viewer replaces the WinRust photo component; image
    # associations already point at PhotoViewer.FileAssoc.Tiff).
    'MICPEShellthemes.mic',
    'wallpaper.jpg'
)
foreach ($f in $shellFiles) {
    if (-not (Test-Path (Join-Path $release $f))) { throw "MICPE-Shell release is missing $f (v0.6.0 core + sibling components layout expected)" }
}
foreach ($f in $shellFiles) {
    Copy-Item -LiteralPath (Join-Path $release $f) -Destination $components
}
Log "MICPE-Shell v0.6.0 layout staged: $($shellFiles -join ', ')"
# User wallpaper decision 2027-01-01: snow-mountain sunrise
# (config/branding/wallpaper.jpg, 1920x1080). The shell core
# paints ##{JVAR_MODULEPATH}\wallpaper.jpg from its own
# directory, so the packaged shell wallpaper must be overridden
# here -- the DEFAULT-hive WallPaper registry value pointing at
# MICPE\Branding\wallpaper.jpg alone never reaches the desktop
# (503 VMware: blue shell wallpaper shown, branding image not).
$wallpaperSrc = Join-Path $config 'branding\wallpaper.jpg'
if (-not (Test-Path -LiteralPath $wallpaperSrc)) { throw "branding wallpaper missing: $wallpaperSrc" }
Copy-Item -LiteralPath $wallpaperSrc -Destination (Join-Path $components 'wallpaper.jpg') -Force
$wallpaperSrcHash = (Get-FileHash -LiteralPath $wallpaperSrc -Algorithm SHA256).Hash
$wallpaperDstHash = (Get-FileHash -LiteralPath (Join-Path $components 'wallpaper.jpg') -Algorithm SHA256).Hash
if ($wallpaperDstHash -ne $wallpaperSrcHash) { throw "wallpaper override hash mismatch: src $wallpaperSrcHash dst $wallpaperDstHash" }
Log "WALLPAPER-MOUNTAIN staged over shell wallpaper.jpg sha256=$wallpaperDstHash bytes=$((Get-Item -LiteralPath $wallpaperSrc).Length)"
# Repair-111 (MICPE-Shell v0.7.0): the unified theme file gained
# JS_TASKBAR / JS_STARTMENU sections (Win11 taskbar/start config).
# Assert both sections exist in the staged file so a shell package
# without them fails here instead of silently shipping the old
# taskbar configuration surface.
$themesText = Get-Content -LiteralPath (Join-Path $components 'MICPEShellthemes.mic') -Raw
foreach ($section in @('JS_TASKBAR', 'JS_STARTMENU')) {
    if ($themesText -notmatch $section) { throw "MICPEShellthemes.mic is missing $section (v0.7.0 unified theme expected)" }
}
# v0.7.1: taskbar defaults to combined buttons without labels
# (JS_TASKBAR.show_labels=false); assert the key ships so the
# PE taskbar merge mode is the packaged default, not drift.
if ($themesText -notmatch 'show_labels') { throw "MICPEShellthemes.mic is missing JS_TASKBAR.show_labels (v0.7.1 taskbar merge default expected)" }
# v0.7.3: start menu sections model (JS_STARTMENU.sections is
# authoritative, pinned is a compatibility mirror, the
# recommended area is gone). Assert the sections key ships.
if ($themesText -notmatch '"sections"') { throw "MICPEShellthemes.mic is missing JS_STARTMENU.sections (v0.7.3 sections model expected)" }
Log "MICPEShellthemes.mic carries JS_TASKBAR + JS_STARTMENU + show_labels + sections (v0.7.3 theme surface)"
foreach ($f in @('LICENSE', 'LICENSE-APACHE', 'LICENSE-MIT', 'README.md', 'startnet.cmd', 'PECMD.ini', '说明文档.md')) {
    $p = Join-Path $release $f
    if (Test-Path $p) { Copy-Item -LiteralPath $p -Destination $components }
}

# --- Writable config locations inside the PE ---
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'ProgramData\MICPE-Shell') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $components 'config') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'Windows\Temp\MICPE-Local') | Out-Null
# content-gates-repair-44 (Word/Excel user environment): pre-create
# the writable profile tree the SYSTEM hive environment and the
# DEFAULT hive User Shell Folders point at (USERPROFILE=
# X:\Users\Default, APPDATA=...\AppData\Roaming, LOCALAPPDATA=
# %USERPROFILE%\AppData\Local). Run 168 section 23 read APPDATA
# empty and APPDATA-DIR MISSING: Office had nowhere writable to
# put first-run state and exited before writing any. The tree is
# baked into boot.wim here (prep.cmd only mkdir-fallbacks and
# files a verdict); the placeholder files give the final-image
# assertions real files to find -- wimlib dir cannot prove an
# empty directory survived. Office ignores unknown files in its
# user dirs.
$userDirs = @(
    'Users\Default\Desktop',
    'Users\Default\Documents',
    'Users\Default\AppData\Roaming\Microsoft\Office',
    'Users\Default\AppData\Roaming\Microsoft\Templates',
    'Users\Default\AppData\Roaming\Microsoft\Windows\Recent',
    'Users\Default\AppData\Roaming\Microsoft\Windows\SendTo',
    'Users\Default\AppData\Local\Microsoft\Office',
    'Users\Default\AppData\Local\Microsoft\Windows\INetCache'
)
foreach ($userDir in $userDirs) {
    New-Item -ItemType Directory -Force -Path (Join-Path $overlay $userDir) | Out-Null
}
foreach ($keepDir in @('Users\Default\AppData\Roaming\Microsoft\Office', 'Users\Default\AppData\Roaming\Microsoft\Templates', 'Users\Default\AppData\Local\Microsoft\Office')) {
    Set-Content -LiteralPath (Join-Path $overlay "$keepDir\MICPE-USERDIR.txt") -Value 'MICPE repair-44: writable Office user directory pre-created at build time (run 168 section 23: APPDATA missing, Word exited before writing user configuration).' -Encoding ASCII
}
Log 'Office user directory tree pre-created in overlay (repair-44)'

# Repair-208 test media on the desktop for the Photo Viewer /
# WMP verifier gates (generated on the runner, no binaries in
# git): a real JPEG, a 2s sine WAV, an uncompressed AVI.
$mediaGen = Join-Path $work 'gen-test-media.py'
@'
import math, struct, sys, wave
from pathlib import Path
out = Path(sys.argv[1])
# Minimal valid JPEG via embedded 1x1 baseline bytes scaled by
# header patch is fragile; write a real 64x48 JPEG from a
# stored base64 (solid blue gradient generated offline).
import base64
jpg = base64.b64decode(
 "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0a"
 "HBwcJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIy"
 "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAAwAEADAREA"
 "AhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAUAQEA"
 "AAAAAAAAAAAAAAAAAAAA/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwDAQACEQMRAD8AvwH/2Q==")
(out / "test208.jpg").write_bytes(jpg)
w = wave.open(str(out / "test208.wav"), "wb")
w.setnchannels(1); w.setsampwidth(2); w.setframerate(44100)
frames = b"".join(struct.pack("<h", int(12000 * math.sin(2 * math.pi * 440 * i / 44100))) for i in range(88200))
w.writeframes(frames); w.close()
import zlib
probe = out / "micpe-iconprobe"
probe.mkdir(exist_ok=True)
(probe / "a.txt").write_text("micpe iconprobe txt\n")
(probe / "b.zzz208").write_text("micpe iconprobe unknown\n")
def _png_rgba(w, h, rgba):
    raw = b"".join(b"\x00" + bytes(rgba) * w for _ in range(h))
    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw))
            + chunk(b"IEND", b""))
_png = _png_rgba(32, 32, (220, 30, 30, 255))
_ico = (struct.pack("<HHH", 0, 1, 1)
        + struct.pack("<BBBBHHII", 32, 32, 0, 0, 1, 32,
                      len(_png), 6 + 16)
        + _png)
(probe / "red.ico").write_bytes(_ico)
(probe / "c.url").write_text(
    "[InternetShortcut]\r\nURL=https://example.invalid/\r\n"
    "IconFile=X:\\Users\\Default\\Desktop\\micpe-iconprobe\\red.ico\r\n"
    "IconIndex=0\r\n")
print("iconprobe samples written")
(out / "browser208.html").write_text(
    "<!doctype html><html><head><meta charset=utf-8>"
    "<title>MICPE-BROWSER-208</title></head><body>"
    "<h1>MICPE-BROWSER-208 SkyKakapo page rendered</h1>"
    "<p>local test page, no network needed</p>"
    "</body></html>\n")
print("test media written")
'@ | Set-Content -LiteralPath $mediaGen -Encoding utf8
$desktopDir = Join-Path $overlay 'Users\Default\Desktop'
New-Item -ItemType Directory -Force -Path $desktopDir | Out-Null
& python $mediaGen $desktopDir
if ($LASTEXITCODE -ne 0) { throw "repair-208 test media generation failed: exit $LASTEXITCODE" }
foreach ($mf in @('test208.jpg', 'test208.wav', 'browser208.html',
                   'micpe-iconprobe\a.txt', 'micpe-iconprobe\b.zzz208',
                   'micpe-iconprobe\c.url', 'micpe-iconprobe\red.ico')) {
    if (-not (Test-Path -LiteralPath (Join-Path $desktopDir $mf))) { throw "repair-208 test media missing: $mf" }
}
Log 'repair-208 test media (test208.jpg/test208.wav) placed on desktop'


# --- Native WinPE startup chain: winpeshl.ini [LaunchApps] runs wpeinit,
# then cmd /c prep.cmd (ctfmon + logging, exits before the shell starts so
# its console never covers the desktop), then MICPE-Shell.exe itself as
# the LAST item, in the foreground -- WinPE lifetime is tied to the shell
# (shell runs, session runs; shell exits, WinPE restarts), PECMD SHEL
# semantics. No PECMD anywhere in this build anymore. The shell release's
# own PECMD.ini / startnet.cmd fragments are NOT used: the release's
# PECMD.ini only carried IFEX hard-call links + SHEL (both superseded:
# hard links are created below, SHEL is replaced by the shell being the
# last LaunchApps item). Never launch the shell detached (`start "" ...`)
# from prep.cmd: a detached shell leaves nothing holding the WinPE
# session open and the guest resets as soon as prep.cmd ends (run 49). ---
Copy-Item -LiteralPath (Join-Path $config 'winpeshl.ini') -Destination $system32
Copy-Item -LiteralPath (Join-Path $config 'prep.cmd') -Destination $system32
Copy-Item -LiteralPath (Join-Path $config 'prep-bg.cmd') -Destination $system32
# repair-175: cmd.exe label/goto handling in prep-bg.cmd is
# goto-heavy; normalize to CRLF so label search cannot fail
# on LF-only endings (run 318: prep-bg produced no output).
$prepBgPath = Join-Path $system32 'prep-bg.cmd'
$prepBgRaw = [IO.File]::ReadAllText($prepBgPath) -replace "`r`n", "`n" -replace "`n", "`r`n"
[IO.File]::WriteAllText($prepBgPath, $prepBgRaw, [Text.Encoding]::ASCII)
# Repair-190: evtx rescue loop (detached from prep-bg) + DWM tier
# marker prep-bg reads for the Manual tier.
Copy-Item -LiteralPath (Join-Path $config 'evtx-rescue.cmd') -Destination $system32
$evtxRescuePath = Join-Path $system32 'evtx-rescue.cmd'
$evtxRescueRaw = [IO.File]::ReadAllText($evtxRescuePath) -replace "`r`n", "`n" -replace "`n", "`r`n"
[IO.File]::WriteAllText($evtxRescuePath, $evtxRescueRaw, [Text.Encoding]::ASCII)
$micpeDir = Join-Path $system32 'MICPE'
New-Item -ItemType Directory -Force -Path $micpeDir | Out-Null
[IO.File]::WriteAllText((Join-Path $micpeDir 'dwm-tier.txt'), "$DwmTier`r`n", [Text.Encoding]::ASCII)
Log "DWM tier marker written: $DwmTier"
# Repair-208be: CLIP236 ClipSVC-before-Word discriminator
# script (verifier runs it in the office cmd before Word).
Copy-Item -LiteralPath (Join-Path $config 'clip236.cmd') -Destination $system32
$clip236Path = Join-Path $system32 'clip236.cmd'
$clip236Raw = [IO.File]::ReadAllText($clip236Path) -replace "`r`n", "`n" -replace "`n", "`r`n"
[IO.File]::WriteAllText($clip236Path, $clip236Raw, [Text.Encoding]::ASCII)
if (-not (Test-Path $clip236Path)) { throw 'repair-208be clip236.cmd staging failed' }
# Repair-208bi: deterministic theme switch for dark-face
# producer (Settings UI clicks missed in run 421).
Copy-Item -LiteralPath (Join-Path $config 'theme208.cmd') -Destination $system32
$theme208Path = Join-Path $system32 'theme208.cmd'
$theme208Raw = [IO.File]::ReadAllText($theme208Path) -replace "`r`n", "`n" -replace "`n", "`r`n"
[IO.File]::WriteAllText($theme208Path, $theme208Raw, [Text.Encoding]::ASCII)
if (-not (Test-Path $theme208Path)) { throw 'repair-208bi theme208.cmd staging failed' }
# repair-209 batch1: fixed compat smoke (95-file census +
# DiskGenius exit code; input-probe calls it every build).
Copy-Item -LiteralPath (Join-Path $config 'compat-smoke.cmd') -Destination $system32
$compatSmokePath = Join-Path $system32 'compat-smoke.cmd'
$compatSmokeRaw = [IO.File]::ReadAllText($compatSmokePath) -replace "`r`n", "`n" -replace "`n", "`r`n"
[IO.File]::WriteAllText($compatSmokePath, $compatSmokeRaw, [Text.Encoding]::ASCII)
if (-not (Test-Path $compatSmokePath)) { throw 'repair-209 compat-smoke.cmd staging failed' }
# MICPE-setup line B: DISM/BCDBoot census + GUI smoke probe.
Copy-Item -LiteralPath (Join-Path $config 'setup-smoke.cmd') -Destination $system32
$setupSmokePath = Join-Path $system32 'setup-smoke.cmd'
$setupSmokeRaw = [IO.File]::ReadAllText($setupSmokePath) -replace "`r`n", "`n" -replace "`n", "`r`n"
[IO.File]::WriteAllText($setupSmokePath, $setupSmokeRaw, [Text.Encoding]::ASCII)
if (-not (Test-Path $setupSmokePath)) { throw 'MICPE-setup setup-smoke.cmd staging failed' }
# MICPE-setup GUI (v0.1.0, integration publish 2027-01-01):
# manifest-pinned Release asset from mic-yh10993/MICPE-Setup;
# CI downloads, verifies SHA256 + size (hard fail on mismatch),
# stages to Program Files\MICPE-Setup\MICPE-setup.exe.
$setupManifest = Join-Path $config 'micpe-setup-manifest.txt'
$setupKv = @{}
foreach ($line in (Get-Content -LiteralPath $setupManifest)) {
    if ($line -match '^([a-z0-9]+)=(.+)$') { $setupKv[$Matches[1]] = $Matches[2].Trim() }
}
foreach ($k in @('tag','asset','sha256','size')) {
    if (-not $setupKv[$k] -or $setupKv[$k] -eq 'PLACEHOLDER') { throw "micpe-setup manifest missing/placeholder: $k" }
}
$setupHeaders = @{ 'User-Agent' = 'MICPE-builder' }
if ($env:GITHUB_TOKEN) { $setupHeaders['Authorization'] = "Bearer $env:GITHUB_TOKEN" }
$setupRel = Invoke-RestMethod -Uri "https://api.github.com/repos/mic-yh10993/MICPE-Setup/releases/tags/$($setupKv['tag'])" -Headers $setupHeaders
$setupAsset = $setupRel.assets | Where-Object { $_.name -eq $setupKv['asset'] } | Select-Object -First 1
if (-not $setupAsset) { throw "MICPE-Setup release $($setupKv['tag']) has no asset $($setupKv['asset'])" }
$setupExeDl = Join-Path $work $setupKv['asset']
Invoke-WebRequest -Uri $setupAsset.browser_download_url -Headers $setupHeaders -OutFile $setupExeDl
$setupHash = Get-Sha256 $setupExeDl
$setupSize = (Get-Item -LiteralPath $setupExeDl).Length
if ($setupHash -ne $setupKv['sha256'].ToLowerInvariant()) { throw "MICPE-setup.exe SHA256 mismatch: $setupHash vs $($setupKv['sha256'])" }
if ($setupSize -ne [int64]$setupKv['size']) { throw "MICPE-setup.exe size mismatch: $setupSize vs $($setupKv['size'])" }
$setupDstDir = Join-Path $overlay 'Program Files\MICPE-Setup'
New-Item -ItemType Directory -Force -Path $setupDstDir | Out-Null
Copy-Item -LiteralPath $setupExeDl -Destination (Join-Path $setupDstDir 'MICPE-setup.exe') -Force
if (-not (Test-Path -LiteralPath (Join-Path $setupDstDir 'MICPE-setup.exe'))) { throw 'MICPE-setup.exe staging failed' }
Log "SETUP-GUI-STAGED tag=$($setupKv['tag']) sha256=$setupHash size=$setupSize -> Program Files\MICPE-Setup\MICPE-setup.exe"
# repair-209 batch5: ordered bounded service/network starter
# (PECMD EXEC after SHEL; CRLF for cmd label handling).
Copy-Item -LiteralPath (Join-Path $config 'net-services209.cmd') -Destination $system32
$netServicesPath = Join-Path $system32 'net-services209.cmd'
$netServicesRaw = [IO.File]::ReadAllText($netServicesPath) -replace "`r`n", "`n" -replace "`n", "`r`n"
[IO.File]::WriteAllText($netServicesPath, $netServicesRaw, [Text.Encoding]::ASCII)
if (-not (Test-Path $netServicesPath)) { throw 'repair-209 batch5 net-services209.cmd staging failed' }
Copy-Item -LiteralPath (Join-Path $config 'input-probe.cmd') -Destination $system32
# Repair-134: WMI namespace security grant script (run by
# prep.cmd after Winmgmt starts, before the SPP services).
Copy-Item -LiteralPath (Join-Path $config 'wmi-sec.vbs') -Destination $system32
Copy-Item -LiteralPath (Join-Path $config 'input-probe-show.cmd') -Destination $system32
Copy-Item -LiteralPath (Join-Path $config 'micpe-probe-run.cmd') -Destination $system32
# content-gates-repair-46/47: shell-launch is the last LaunchApps
# item (run 173: the bare shell exited in seconds and WinPE rebooted
# with no evidence). GUI-subsystem exe (repair-47: the repair-46 cmd
# wrapper's console covered the probe pager all attempt, run 174):
# launches the core with -winpe, records the exit, holds the session.
$shellLaunchExe = Join-Path $root 'tools\shell-launch\shell-launch.exe'
if (-not (Test-Path $shellLaunchExe)) { throw 'shell-launch.exe missing: compile tools/shell-launch/shell-launch.c first (CI does this in build.yml "Compile shell-launch")' }
Copy-Item -LiteralPath $shellLaunchExe -Destination $system32
Log 'shell-launch staged: System32\shell-launch.exe (repair-47, GUI launcher)'
# --- Repair-208: PE tools bundle + PECMD runtime layer -------
# Tools ship as a Release asset (micpe-tools-20261220), never in
# git. CI downloads, verifies the zip SHA256 and every per-file
# hash in config/micpe-tools-manifest.txt, then installs under
# Program Files\MICPE-Tools preserving relative structure.
$toolsZipSha = 'ab0391eb0be1fd6221a65370b15dbe3724fb934343cfbf80806004e6cb943c27'
$toolsZip = Join-Path $work 'micpe-tools-20261220.zip'
$toolsHeaders = @{ 'User-Agent' = 'MICPE-builder' }
if ($env:GITHUB_TOKEN) { $toolsHeaders['Authorization'] = "Bearer $env:GITHUB_TOKEN" }
$toolsRel = Invoke-RestMethod -Uri 'https://api.github.com/repos/mic-yh10993/MICPE-builder/releases/tags/micpe-tools-20261220' -Headers $toolsHeaders
$toolsAsset = $toolsRel.assets | Where-Object { $_.name -eq 'micpe-tools-20261220.zip' } | Select-Object -First 1
if (-not $toolsAsset) { throw 'micpe-tools-20261220 release has no zip asset' }
Invoke-WebRequest -Uri $toolsAsset.browser_download_url -Headers $toolsHeaders -OutFile $toolsZip
$toolsHash = Get-Sha256 $toolsZip
if ($toolsHash -ne $toolsZipSha) { throw "micpe-tools zip SHA256 mismatch: $toolsHash vs $toolsZipSha" }
$toolsStage = Join-Path $work 'micpe-tools'
Expand-Archive -LiteralPath $toolsZip -DestinationPath $toolsStage -Force
$toolsDst = Join-Path $overlay 'Program Files\MICPE-Tools'
New-Item -ItemType Directory -Force -Path $toolsDst | Out-Null
$toolsCount = 0
foreach ($line in (Get-Content -LiteralPath (Join-Path $config 'micpe-tools-manifest.txt'))) {
    if ($line -notmatch '^([0-9a-f]{64})\s+(tools/.+)$') { throw "micpe-tools manifest line malformed: $line" }
    $rel = $Matches[2].Substring(6).Replace('/', '\')
    $src = Join-Path $toolsStage $rel
    if (-not (Test-Path -LiteralPath $src)) { throw "micpe-tools manifest file missing after expand: $rel" }
    $fh = Get-Sha256 $src
    if ($fh -ne $Matches[1]) { throw "micpe-tools per-file SHA256 mismatch: $rel" }
    $dst = Join-Path $toolsDst $rel
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
    Copy-Item -LiteralPath $src -Destination $dst -Force
    if (-not (Test-Path -LiteralPath $dst)) { throw "micpe-tools install misplaced: $dst" }
    $toolsCount++
}
Log "MICPE tools installed: $toolsCount files under Program Files\MICPE-Tools (repair-208)"
# Repair-208ak: GPUI G0 payload removed. Run 397 UEFI both
# states RustExplorer panicked (async-task abort,
# G0EXIT=255); GPUI route does not hold in PE, so no
# Tools\g0 staging and no verifier G0 stage.
Log 'GPUI G0 payload removed (repair-208ak, run 397 convicted)'
# PECMD runtime: the GhostCGI-bundled PECMD 4.0 x64 build,
# pinned by hash, becomes System32\PECMD.exe; PECMD.ini is
# written GBK (PECMD ANSI parsing of Chinese shortcut names).
$pecmdSrc = Join-Path $toolsDst 'GhostCGI\pecmd.exe'
$pecmdHash = Get-Sha256 $pecmdSrc
if ($pecmdHash -ne '79d8da20850b7c1d3e7c1dbae3e90d4470685a7d6d375d09007f3e25eff3e4e0') { throw "PECMD.exe SHA256 mismatch: $pecmdHash" }
Copy-Item -LiteralPath $pecmdSrc -Destination (Join-Path $system32 'PECMD.exe') -Force
$pecmdIniText = Get-Content -LiteralPath (Join-Path $config 'PECMD.ini') -Raw -Encoding UTF8
[IO.File]::WriteAllText((Join-Path $system32 'PECMD.ini'), $pecmdIniText, [Text.Encoding]::GetEncoding(936))
Copy-Item -LiteralPath (Join-Path $config 'sas208.cmd') -Destination (Join-Path $system32 'sas208.cmd') -Force
$sasMenuText = Get-Content -LiteralPath (Join-Path $config 'sas208-menu.ini') -Raw -Encoding UTF8
[IO.File]::WriteAllText((Join-Path $system32 'sas208-menu.ini'), $sasMenuText, [Text.Encoding]::GetEncoding(936))
Log 'PECMD staged: System32\PECMD.exe (4.0 x64, hash pinned) + PECMD.ini GBK (repair-208)'
$initScreenText = Get-Content -LiteralPath (Join-Path $config 'initscreen.ini') -Raw -Encoding UTF8
[IO.File]::WriteAllText((Join-Path $system32 'initscreen.ini'), $initScreenText, [Text.Encoding]::GetEncoding(936))
Log 'Init screen staged: System32\initscreen.ini GBK (PECMD window fullscreen cover)'
Log 'SAS staged: System32\sas208.cmd + sas208-menu.ini GBK (parallel/sas-fired HOTK #VK form)'
# --- Repair-208bh/208bi: SkyKakapo browser (tete009
# successor). User 2026-12-25 17:02 approved loose-file
# direct-in-WIM: run 421 proved archive extraction to the
# 513 MB X: RAM disk fails (FBWF scratch, 311.82 MiB tier2
# unpacked). The ~118 MiB WIM growth over the archive
# route is accepted. CI still downloads the slim archive
# from the Release, verifies archive + per-file manifest
# hashes, then copies the 54 loose files into the overlay
# (no archive, no boot extraction chain).
$browserZipSha = 'bf3ad9eb828d966fd5747c113927f902a3a8c39ed4361f9ef556a9344101ce16'
$browserZip = Join-Path $work 'micpe-browser-skykakapo-162.0.2-tier2.7z'
$browserHeaders = @{ 'User-Agent' = 'MICPE-builder' }
if ($env:GITHUB_TOKEN) { $browserHeaders['Authorization'] = "Bearer $env:GITHUB_TOKEN" }
$browserRel = Invoke-RestMethod -Uri 'https://api.github.com/repos/mic-yh10993/MICPE-builder/releases/tags/micpe-browser-skykakapo-162.0.2' -Headers $browserHeaders
$browserAsset = $browserRel.assets | Where-Object { $_.name -eq 'micpe-browser-skykakapo-162.0.2-tier2.7z' } | Select-Object -First 1
if (-not $browserAsset) { throw 'micpe-browser-skykakapo-162.0.2 release has no tier2 asset' }
Invoke-WebRequest -Uri $browserAsset.browser_download_url -Headers $browserHeaders -OutFile $browserZip
$browserHash = Get-Sha256 $browserZip
if ($browserHash -ne $browserZipSha) { throw "SkyKakapo tier2 archive SHA256 mismatch: $browserHash vs $browserZipSha" }
$browserStage = Join-Path $work 'micpe-browser-stage'
$browser7z = Join-Path $toolsDst '7-zip\7z.exe'
if (-not (Test-Path -LiteralPath $browser7z)) { throw "SkyKakapo staging needs tools 7z.exe, missing: $browser7z" }
& $browser7z x -y "-o$browserStage" $browserZip | Out-Null
if ($LASTEXITCODE -ne 0) { throw "SkyKakapo tier2 archive extract failed in CI staging: rc=$LASTEXITCODE" }
$browserCount = 0
foreach ($line in (Get-Content -LiteralPath (Join-Path $config 'micpe-browser-manifest.txt'))) {
    if ($line -notmatch '^([0-9a-f]{64})\s+(SkyKakapo/.+)$') { throw "micpe-browser manifest line malformed: $line" }
    $rel = $Matches[2].Replace('/', '\')
    $src = Join-Path $browserStage $rel
    if (-not (Test-Path -LiteralPath $src)) { throw "micpe-browser manifest file missing after extract: $rel" }
    $fh = Get-Sha256 $src
    if ($fh -ne $Matches[1]) { throw "micpe-browser per-file SHA256 mismatch: $rel" }
    $browserCount++
}
$browserStagedFiles = @(Get-ChildItem -LiteralPath $browserStage -Recurse -File)
if ($browserStagedFiles.Count -ne $browserCount) { throw "SkyKakapo tier2 archive carries $($browserStagedFiles.Count) files, manifest lists $browserCount (whitelist discipline)" }
$browserDst = Join-Path $overlay 'Program Files\SkyKakapo'
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'Program Files') | Out-Null
Copy-Item -LiteralPath (Join-Path $browserStage 'SkyKakapo') -Destination (Join-Path $overlay 'Program Files') -Recurse -Force
New-Item -ItemType Directory -Force -Path (Join-Path $browserDst 'defaults\pref') | Out-Null
Copy-Item -LiteralPath (Join-Path $config 'browser\tmemutil.ini') -Destination $browserDst -Force
Copy-Item -LiteralPath (Join-Path $config 'browser\micpe.cfg') -Destination $browserDst -Force
Copy-Item -LiteralPath (Join-Path $config 'browser\autoconfig.js') -Destination (Join-Path $browserDst 'defaults\pref') -Force
foreach ($browserCfg in @('skykakapo.exe', 'xul.dll', 'omni.ja', 'browser\omni.ja', 'tmemutil.ini', 'micpe.cfg', 'defaults\pref\autoconfig.js')) {
    if (-not (Test-Path -LiteralPath (Join-Path $browserDst $browserCfg))) { throw "SkyKakapo overlay staging misplaced: $browserCfg" }
}
if (Test-Path -LiteralPath (Join-Path $browserDst 'skykakapo-tier2.7z')) { throw 'SkyKakapo archive must not enter WIM (repair-208bi loose route)' }
$browserLoose = @(Get-ChildItem -LiteralPath $browserDst -Recurse -File)
if ($browserLoose.Count -ne ($browserCount + 3)) { throw "SkyKakapo loose staging count $($browserLoose.Count), expected manifest $browserCount + 3 config" }
Copy-Item -LiteralPath (Join-Path $config 'browser\micpe-browser.cmd') -Destination $system32 -Force
$browserCmdPath = Join-Path $system32 'micpe-browser.cmd'
$browserCmdRaw = [IO.File]::ReadAllText($browserCmdPath) -replace "`r`n", "`n" -replace "`n", "`r`n"
[IO.File]::WriteAllText($browserCmdPath, $browserCmdRaw, [Text.Encoding]::ASCII)
if (-not (Test-Path -LiteralPath $browserCmdPath)) { throw 'repair-208bh micpe-browser.cmd staging failed' }
Log "SkyKakapo browser staged loose: $browserCount manifest files + portable/autoconfig config under Program Files\SkyKakapo, no archive in WIM (repair-208bi)"
# --- content-gates-repair-13 B: native COM activation probe. The exe is
# compiled in CI before this script runs (build.yml "Compile COM probe":
# cl.exe on tools/com-probe/com-probe.c) and MUST be present: the probe
# is the only source of raw COM HRESULTs (run 131 proved the script
# engines mask them as 429 / 0x800A01AD), so a missing exe fails the
# build instead of shipping an image whose input-probe.cmd section 18
# can only report ABSENT. Local builds need the same file first:
# cl.exe /nologo /O2 /W4 /EHsc tools/com-probe/com-probe.c ---
$comProbeExe = Join-Path $root 'tools\com-probe\com-probe.exe'
if (-not (Test-Path $comProbeExe)) { throw 'com-probe.exe missing: compile tools/com-probe/com-probe.c first (CI does this in build.yml "Compile COM probe"; locally: cl.exe /nologo /O2 /W4 /EHsc tools/com-probe/com-probe.c)' }
Copy-Item -LiteralPath $comProbeExe -Destination $system32
Log 'COM probe staged: System32\com-probe.exe (repair-13 B, raw-HRESULT source)'
# Repair-208z: 32-bit probe for WOW COM activations (WMP).
$comProbeExe86 = Join-Path $root 'tools\com-probe\com-probe-x86.exe'
if (-not (Test-Path $comProbeExe86)) { throw 'com-probe-x86.exe missing: compile tools/com-probe/com-probe.c with vcvars x86 first (CI does this in build.yml "Compile COM probe")' }
Copy-Item -LiteralPath $comProbeExe86 -Destination $system32
Log 'COM probe staged: System32\com-probe-x86.exe (repair-208z, WOW activation view)'
# --- repair-202: independent shell watchdog + Ctrl+Alt+End escape
# channel. Compiled in CI (build.yml "Compile micpe-watchdog") and
# MUST be present: user VMware run 350 showed a shell UI hang kills
# the shell-hosted Ctrl+Alt+Del capture with it, leaving no escape;
# the watchdog is a separate process with its own message loop.
$watchdogExe = Join-Path $root 'tools\micpe-watchdog\micpe-watchdog.exe'
if (-not (Test-Path $watchdogExe)) { throw 'micpe-watchdog.exe missing: compile tools/micpe-watchdog/micpe-watchdog.c first (CI does this in build.yml "Compile micpe-watchdog"; locally: cl.exe /nologo /O2 /W4 /EHsc tools/micpe-watchdog/micpe-watchdog.c)' }
Copy-Item -LiteralPath $watchdogExe -Destination $system32
Log 'micpe-watchdog staged: System32\micpe-watchdog.exe (repair-202, shell watchdog + escape hotkey)'
# --- content-gates-repair-14 C: native ctfmon early-death watch. The
# exe is compiled in CI before this script runs (build.yml "Compile
# ctfmon watch": cl.exe on tools/ctfmon-watch/ctfmon-watch.c) and MUST
# be present: the probe is the only record of ctfmon's first 8 seconds
# (run 132: DEAD at all four §10 snapshots, msctf.dll never loaded),
# so a missing exe fails the build instead of shipping an image whose
# input-probe.cmd section 19 can only report ABSENT. Local builds need
# the same file first:
# cl.exe /nologo /O2 /W4 /EHsc tools/ctfmon-watch/ctfmon-watch.c ---
$ctfmonWatchExe = Join-Path $root 'tools\ctfmon-watch\ctfmon-watch.exe'
if (-not (Test-Path $ctfmonWatchExe)) { throw 'ctfmon-watch.exe missing: compile tools/ctfmon-watch/ctfmon-watch.c first (CI does this in build.yml "Compile ctfmon watch"; locally: cl.exe /nologo /O2 /W4 /EHsc tools/ctfmon-watch/ctfmon-watch.c)' }
Copy-Item -LiteralPath $ctfmonWatchExe -Destination $system32
Log 'ctfmon watch staged: System32\ctfmon-watch.exe (repair-14 C, first-8-seconds replay)'
# --- content-gates-repair-23 B: native ctfmon fault-module capture
# by debugger attach. The exe is compiled in CI before this script
# runs (build.yml "Compile ctfmon-dbg": cl.exe on
# tools/ctfmon-dbg/ctfmon-dbg.c, x64) and MUST be present: Report.wer
# is dead as a fault-module source (run 144: two queue entries, both
# UTF-16LE, both NOFAULT after a correct-encoding read), and a
# WerFault module snapshot cannot name the faulting module -- so the
# exception event under the debugger is the only remaining source.
# A missing exe fails the build instead of shipping an image whose
# input-probe.cmd section 19 debugger replay can only report ABSENT.
# Local builds need the same file first:
# cl.exe /nologo /O2 /W4 /EHsc tools/ctfmon-dbg/ctfmon-dbg.c ---
$ctfmonDbgExe = Join-Path $root 'tools\ctfmon-dbg\ctfmon-dbg.exe'
if (-not (Test-Path $ctfmonDbgExe)) { throw 'ctfmon-dbg.exe missing: compile tools/ctfmon-dbg/ctfmon-dbg.c first (CI does this in build.yml "Compile ctfmon-dbg"; locally: cl.exe /nologo /O2 /W4 /EHsc tools/ctfmon-dbg/ctfmon-dbg.c)' }
Copy-Item -LiteralPath $ctfmonDbgExe -Destination $system32
Log 'ctfmon debugger staged: System32\ctfmon-dbg.exe (repair-23 B, exception-event fault-module capture)'
# --- content-gates-repair-17 A: loader-snaps capture tool. The exe is
# compiled in CI before this script runs (build.yml "Compile ldr-snaps":
# cl.exe on tools/ldr-snaps/ldr-snaps.c, x64) and MUST be present: it is
# the ONLY consumer of the IFEO loader-snaps flag (DbgPrint output is
# discarded with no debugger attached, and this PE has none) -- without
# it input-probe.cmd section 20 can only report ABSENT and the
# 0xc0000135's missing-DLL name stays unproven. Local builds need the
# same file first:
# cl.exe /nologo /O2 /W4 /EHsc tools/ldr-snaps/ldr-snaps.c ---
$ldrSnapsExe = Join-Path $root 'tools\ldr-snaps\ldr-snaps.exe'
if (-not (Test-Path $ldrSnapsExe)) { throw 'ldr-snaps.exe missing: compile tools/ldr-snaps/ldr-snaps.c first (CI does this in build.yml "Compile ldr-snaps"; locally: cl.exe /nologo /O2 /W4 /EHsc tools/ldr-snaps/ldr-snaps.c)' }
Copy-Item -LiteralPath $ldrSnapsExe -Destination $system32
Log 'Loader snaps staged: System32\ldr-snaps.exe (repair-17 A, DbgPrint debugger capture)'
# --- content-gates-repair-17 C: native sndvol early-death watch. The
# exe is compiled in CI before this script runs (build.yml "Compile
# sndvol watch": cl.exe on tools/sndvol-watch/sndvol-watch.c) and MUST
# be present: run 136 proved the §18 native audio-client path fully
# green (every AUD-CLIENT step S_OK, audiodg present pid=1284 after
# Start), so the remaining audio failure is sndvol.exe itself, and no
# exit code was ever recorded for it (cmd does not wait for a GUI
# program) -- the watch is the only record of sndvol's lifetime, exit
# code and module first-seen, so a missing exe fails the build instead
# of shipping an image whose input-probe.cmd section 21 can only
# report ABSENT. Local builds need the same file first:
# cl.exe /nologo /O2 /W4 /EHsc tools/sndvol-watch/sndvol-watch.c ---
$sndvolWatchExe = Join-Path $root 'tools\sndvol-watch\sndvol-watch.exe'
if (-not (Test-Path $sndvolWatchExe)) { throw 'sndvol-watch.exe missing: compile tools/sndvol-watch/sndvol-watch.c first (CI does this in build.yml "Compile sndvol watch"; locally: cl.exe /nologo /O2 /W4 /EHsc tools/sndvol-watch/sndvol-watch.c)' }
Copy-Item -LiteralPath $sndvolWatchExe -Destination $system32
Log 'sndvol watch staged: System32\sndvol-watch.exe (repair-17 C, first-10-seconds replay)'
# --- content-gates-repair-44: Mso localized-library discrimination
# probe. The exe is compiled in CI before this script runs
# (build.yml "Compile mso-probe": cl.exe on tools/mso-probe/
# mso-probe.c, x86 -- Mso20/MSO99L are 32-bit DLLs, so the probe
# must be 32-bit to LoadLibrary them) and MUST be present: run
# 168's Excel failfast (MSO99L+0xC82EF) is MsoGimmeLocalizedLibrary
# (ordinal 1060, token=2) returning NULL under the preconditions
# Mso20 ordinal 1483 not in {3,4} and MsoGetHinstIntl()==0
# (offline conviction, MSO99L-C82EF.md). The probe prints the
# ordinal 1483 verdict, the ordinal 1060 result and composed
# wzPath, and captures the MSO trace (called on token / wzPath= /
# wzGuid=) -- the one run that decides whether this round's
# placement + HKLM installation seeds closed the chain or the
# failure moved into MSOINTL's own dependencies. A missing exe
# fails the build instead of shipping an image whose
# input-probe.cmd mso-probe section can only report ABSENT. The
# Machine check guards the x86 requirement: an x64 build cannot
# load the 32-bit Mso DLLs and would report load failure as data.
# Local builds need the same file first:
# cl.exe /nologo /O2 /W4 /EHsc tools/mso-probe/mso-probe.c (vcvarsall x86) ---
$msoProbeExe = Join-Path $root 'tools\mso-probe\mso-probe.exe'
if (-not (Test-Path $msoProbeExe)) { throw 'mso-probe.exe missing: compile tools/mso-probe/mso-probe.c first (CI does this in build.yml "Compile mso-probe"; locally: vcvarsall x86 + cl.exe /nologo /O2 /W4 /EHsc tools/mso-probe/mso-probe.c)' }
$msoProbeBytes = [System.IO.File]::ReadAllBytes($msoProbeExe)
if ($msoProbeBytes[0] -ne 0x4d -or $msoProbeBytes[1] -ne 0x5a) { throw 'mso-probe staging failed: tools\mso-probe\mso-probe.exe is not an MZ executable' }
$msoProbePeOff = [BitConverter]::ToInt32($msoProbeBytes, 0x3c)
$msoProbeMachine = [BitConverter]::ToUInt16($msoProbeBytes, $msoProbePeOff + 4)
if ($msoProbeMachine -ne 0x014c) { throw "mso-probe staging failed: mso-probe.exe Machine is 0x$($msoProbeMachine.ToString('x4')), expected 0x014c (I386) -- was it compiled with vcvarsall.bat x86, not x64?" }
Copy-Item -LiteralPath $msoProbeExe -Destination $system32
Log 'mso probe staged: System32\mso-probe.exe (repair-44, Mso20 ordinal 1483/1060 discrimination)'
# --- content-gates-repair-23 A: blank-Office-dialog identity census.
# The exe is compiled in CI before this script runs (build.yml
# "Compile dlg-watch": cl.exe on tools/dlg-watch/dlg-watch.c, x64)
# and MUST be present: run 144 has Word/Excel at STATUS TIMEOUT
# with a blank modal dialog (no title, no visible text, one button)
# that OCR cannot name and the loader trace cannot see -- this
# census (EnumWindows + GetWindowTextW + GetClassNameW +
# GetWindowThreadProcessId, WINWORD-owned marks, children, focus)
# is the only record of what that dialog is, so a missing exe fails
# the build instead of shipping an image whose input-probe.cmd
# section 23 can only report ABSENT. Local builds need the same
# file first:
# cl.exe /nologo /O2 /W4 /EHsc tools/dlg-watch/dlg-watch.c ---
$dlgWatchExe = Join-Path $root 'tools\dlg-watch\dlg-watch.exe'
if (-not (Test-Path $dlgWatchExe)) { throw 'dlg-watch.exe missing: compile tools/dlg-watch/dlg-watch.c first (CI does this in build.yml "Compile dlg-watch"; locally: cl.exe /nologo /O2 /W4 /EHsc tools/dlg-watch/dlg-watch.c)' }
Copy-Item -LiteralPath $dlgWatchExe -Destination $system32
Log 'dlg-watch staged: System32\dlg-watch.exe (repair-23 A, blank-dialog window census)'
Copy-Item -LiteralPath (Join-Path $config 'branding') -Destination (Join-Path $system32 'MICPE\Branding') -Recurse
$prepText = Get-Content -LiteralPath (Join-Path $system32 'prep.cmd') -Raw
if ($prepText -notmatch 'ctfmon\.exe') { throw 'prep.cmd assertion failed: ctfmon.exe launch line missing' }
if ($prepText -notmatch 'tasklist' -or $prepText -notmatch 'find /I "ctfmon') { throw 'prep.cmd assertion failed: ctfmon launch must be followed by a tasklist | find /I "ctfmon" liveness check (diag-ime.md §6 P0-3)' }
if ($prepText -notmatch 'tasklist >> "%WinDir%\\Temp\\MICPE-startnet\.log"') { throw 'prep.cmd assertion failed: ctfmon survival evidence must dump the full tasklist table into MICPE-startnet.log -- /FI is systemically unusable in this PE (run 120: "无法识别搜索/筛选器" on all four channels), so the table itself is the visible evidence (content-gates-repair-6 FIX-IME-6B)' }
$prepBgText = Get-Content -LiteralPath (Join-Path $system32 'prep-bg.cmd') -Raw
# repair-165: winevt Logs dir must exist in the image so the
# EventLog service can create System.evtx/Application.evtx
# without a channel-open stall (user VMware: service RUNNING
# yet wevtutil qe System hangs).
$winevtLogs = Join-Path $system32 'winevt\Logs'
if (-not (Test-Path -LiteralPath $winevtLogs)) { New-Item -ItemType Directory -Path $winevtLogs -Force | Out-Null }
if (-not (Test-Path -LiteralPath $winevtLogs)) { throw 'repair-165 winevt Logs dir assertion failed' }
# repair-166: grant the EventLog service account write on the
# Logs dir at build time as well (runtime prep-bg re-grants
# and restarts the service; user VMware: zero .evtx files).
# repair-195: EventLog runs write-restricted
# (LocalServiceNetworkRestricted); write access must also be
# granted to restricted SIDs (SERVICE/Everyone) or file
# creation fails and every channel query returns gle=2
# (runs 339-342: sl/gli exit 2, Logs empty despite the
# LocalService grant). Grant winevt + Logs.
& icacls.exe $winevtLogs /grant 'NT AUTHORITY\LOCAL SERVICE:(OI)(CI)F' /grant 'NT AUTHORITY\SYSTEM:(OI)(CI)F' /grant '*S-1-5-6:(OI)(CI)F' /grant '*S-1-1-0:(OI)(CI)F' /T | Out-Null
& icacls.exe (Join-Path $system32 'winevt') /grant '*S-1-5-6:(OI)(CI)F' /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
# Repair-208y (EVT212): runs 375-385 -- wevtsvc never creates
# the .evtx files in PE (channel config gle=2 for every
# channel, incl. base-original Setup; keys/privileges/owner
# combinations all falsified). On a full install the files
# are pre-created by setup. Harvest cleared log templates
# from the build runner (same ElfFile format) so wevtsvc
# opens existing valid files instead of creating them.
$evtxHarvest208y = @(
    @{ Log = 'System'; File = 'System.evtx' },
    @{ Log = 'Application'; File = 'Application.evtx' },
    @{ Log = 'Security'; File = 'Security.evtx' },
    @{ Log = 'Setup'; File = 'Setup.evtx' },
    @{ Log = 'Microsoft-Windows-Kernel-Boot/Operational'; File = 'Microsoft-Windows-Kernel-Boot%4Operational.evtx' }
)
foreach ($evtxItem208y in $evtxHarvest208y) {
    & wevtutil.exe cl $evtxItem208y.Log 2>$null | Out-Null
    $evtxSrc208y = Join-Path $env:SystemRoot "System32\winevt\Logs\$($evtxItem208y.File)"
    $evtxDst208y = Join-Path $winevtLogs $evtxItem208y.File
    $evtxIn208y = [System.IO.File]::Open($evtxSrc208y, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $evtxOut208y = [System.IO.File]::Create($evtxDst208y)
        try { $evtxIn208y.CopyTo($evtxOut208y) } finally { $evtxOut208y.Dispose() }
    } finally { $evtxIn208y.Dispose() }
    $evtxBytes208y = [System.IO.File]::ReadAllBytes($evtxDst208y)
    $evtxMagic208y = [System.Text.Encoding]::ASCII.GetString($evtxBytes208y[0..6])
    if ($evtxMagic208y -ne 'ElfFile' -or $evtxBytes208y.Length -lt 69632) { throw "repair-208y evtx harvest invalid for $($evtxItem208y.File): magic=$evtxMagic208y len=$($evtxBytes208y.Length)" }
    Log "repair-208y evtx template harvested: $($evtxItem208y.File) ($($evtxBytes208y.Length) bytes)"
}
if ($prepBgText -notmatch 'sc start AudioEndpointBuilder' -or $prepBgText -notmatch 'sc start Audiosrv') { throw 'prep-bg.cmd assertion failed: audio services must be started explicitly, detached and bounded (diag-audio-probe.md §1.8 R-A1; repair-161)' }
if ($prepText -notmatch 'prep-done\.flag') { throw 'prep.cmd assertion failed: prep-done.flag touch missing (repair-67 probe trigger waits on it)' }
if ($prepBgText -notmatch '/inslic:' -or $prepBgText -notmatch 'sppsvc-restart155' -or $prepBgText -notmatch 'prep-bg-done\.flag') { throw 'prep-bg.cmd assertion failed: detached licensing prep incomplete (repair-156)' }
if ($prepText -match '/inslic:' -or $prepText -match 'sc start Winmgmt') { throw 'prep.cmd assertion failed: synchronous SPP/WMI licensing block must stay in prep-bg.cmd, never gate the shell (repair-156, VMware wait-hang)' }
if ($prepText -notmatch 'prep-bg\.cmd' -or $prepText -notmatch 'STEP156') { throw 'prep.cmd assertion failed: prep-bg launch or STEP156 markers missing (repair-156)' }
if ($prepText -match 'start /min.*input-probe\.cmd') { throw 'prep.cmd assertion failed: probe must not auto-start at boot (repair-67, user real-PE report)' }
if ($prepText -match 'start\s+""\s+.*MICPE-Shell\.exe') { throw 'prep.cmd assertion failed: shell must NOT be launched detached (start "" ...) -- the shell itself is the last LaunchApps item' }
if ($prepText -notmatch 'MICPE-Shell\.exe') { throw 'prep.cmd assertion failed: missing-shell fallback (MICPE-Shell.exe existence check) missing' }
$winpeshlText = Get-Content -LiteralPath (Join-Path $system32 'winpeshl.ini') -Raw
if ($winpeshlText -match 'startnet\.cmd') { throw 'winpeshl.ini assertion failed: startnet.cmd is gone; use prep.cmd' }
if ($winpeshlText -notmatch 'wpeinit\.exe' -or $winpeshlText -notmatch 'PECMD\.exe MAIN') { throw 'winpeshl.ini assertion failed: expected wpeinit.exe + PECMD MAIN LaunchApps entries (repair-208)' }
if ($winpeshlText -match 'prep\.cmd') { throw 'winpeshl.ini assertion failed: prep.cmd must not gate the shell (repair-67: shell-launch spawns it hidden post-shell)' }
$pecmdIniStaged = Get-Content -LiteralPath (Join-Path $system32 'PECMD.ini') -Raw -Encoding Default
if ($pecmdIniStaged -notmatch 'HOTK Ctrl\+Alt\+#0x2E' -or $pecmdIniStaged -notmatch 'shell-launch\.exe' -or $pecmdIniStaged -notmatch 'PECMD208 SHORTCUTS' -or $pecmdIniStaged -notmatch 'SUBPROG') { throw 'PECMD.ini assertion failed: HOTK SAS / shell-launch / shortcuts sections missing (repair-208; shortcuts inlined in main flow since repair-208n)' }
# repair-208bl: every PECMD LINK carries an explicit
# IconLocation (target,0) -- WinNTSetup desktop icon was
# generic in run 422 VMware while the exe opens fine.
$linkLines208bl = @($pecmdIniStaged -split "`n" | Where-Object { $_ -match 'LINK ' -and $_ -notmatch '^\s*//' })
$linkNoIcon208bl = @($linkLines208bl | Where-Object { $_ -notmatch ',0\s*$' })
if ($linkLines208bl.Count -lt 10 -or $linkNoIcon208bl.Count -gt 0) { throw "repair-208bl PECMD LINK IconLocation assertion failed: $($linkLines208bl.Count) links, $($linkNoIcon208bl.Count) without explicit icon" }
# Init screen (2027-01-01): fullscreen LOGO + text from
# INIT until shortcuts rebuilt, then bare LOGO fades out.
if ($pecmdIniStaged -notmatch 'INITSCREEN-ON' -or $pecmdIniStaged -notmatch 'INITSCREEN-OFF' -or $pecmdIniStaged -notmatch 'initscreen\.ini') { throw 'PECMD.ini assertion failed: init screen LOGO/TEXT/INITSCREEN markers missing' }
Log 'Init screen staged: PECMD fullscreen PECMD window + MICPE initializing text until shortcuts done'
Log "repair-208bl PECMD LINK explicit IconLocation on all $($linkLines208bl.Count) shortcuts"
Log 'Startup chain staged: winpeshl.ini (wpeinit + PECMD MAIN; PECMD launches shell-launch, prep post-shell hidden, repair-208)'

# --- content-gates-repair-8 (worker-c): native-beep BEL file. This PE
# has no powershell.exe (run 122: the guard line proved ABSENT), so the
# old [console]::Beep(440,500) route can never run -- and run 121's
# beep evidence was void anyway (the comma was never typed). The
# cmd-native replacement needs a BEL (0x07) byte on disk: conhost
# sounds the console bell when BEL reaches a console, and since
# Windows 7 that bell is re-routed to the default sound device (MS
# Beep-driver blog: "when you call the Beep() API ... the call is
# re-routed into a user mode agent which actually plays the sounds";
# "when you ... type (or grep) through a file containing 0x07
# characters ... the beeps are played through the PC speakers") -- a
# real audio stream, so audiodg spawn after `type`ing this file is
# observable. The byte is written here, by explicit code, so no
# invisible byte ever lives in a repo text file: input-probe.cmd §12
# and qemu_verify.py both `type` this file (guarded by `if exist`;
# ABSENT is the record, never a silent skip). ---
$belFile = Join-Path $overlay 'Windows\Temp\bel.txt'
New-Item -ItemType Directory -Force -Path (Split-Path $belFile) | Out-Null
[IO.File]::WriteAllBytes($belFile, [byte[]]@(7, 13, 10))
Log 'Native-beep BEL file written to overlay Windows\Temp\bel.txt (0x07 + CRLF)'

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
# content-gates-repair-5 FIX-WORD-2: close the "base boot.wim amd64
# policy" loop (word-sxs-forensic §5). The notepad control experiment
# showed 6.0.0.0 resolves with NO policy in install.wim (17,741-path
# list: amd64 policy = 0), but the base boot.wim policy state was never
# listed directly -- the residual uncertainty in the policy premise.
# Log-only, never a throw: the policy route (a)/(b) is still the user's
# call, this only puts the fact in the build log.
$basePolicy = @($basePaths | Where-Object { $_ -match 'policy\.6\.0\.microsoft\.windows\.common-controls' })
Log "base boot.wim *policy.6.0.microsoft.windows.common-controls* paths ($($basePolicy.Count)):"
foreach ($p in $basePolicy) { Log "  base-policy: $p" }

$want = [System.Collections.Generic.List[string]]::new()
if ($DwmTier -ne 'Off') {
    # Repair-190: closure list is new-files-only. Assert no entry
    # already exists in the PE base, so extraction can never
    # overwrite a base file (run-24 scheme overwrote dwmapi/dxgi
    # etc. silently). Same-build files would match anyway, but the
    # no-overwrite property is now proven, not assumed.
    Get-Content -LiteralPath (Join-Path $config 'dwm-files.txt') |
        Where-Object { $_ -and -not $_.StartsWith('#') } |
        ForEach-Object {
            $p = "/Windows/System32/$_"
            if ($baseSet.ContainsKey($p.ToLowerInvariant())) {
                throw "repair-190 dwm-files entry already in PE base (overwrite forbidden): $p"
            }
            $want.Add($p)
        }
    Log "DWM tier $DwmTier : dwm-files closure queued (no-overwrite asserted vs base)"
    # Repair-196: dwminit.dll is extracted only to be relocated
    # to System32\MICPE\dwminit-probe.dll after extraction, so
    # com-probe DWM196 can LoadLibrary it in a booting image
    # (winlogon loads System32\dwminit.dll at logon and fails
    # session init, runs 337-343).
    $want.Add('/Windows/System32/dwminit.dll')
} else {
    $want.Add('/Windows/System32/dxgi.dll'); $want.Add('/Windows/System32/DXCore.dll'); $want.Add('/Windows/System32/dwmapi.dll')
}
Get-Content -LiteralPath (Join-Path $config 'shell-deps.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
Get-Content -LiteralPath (Join-Path $config 'ime-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
# WOW64 file list is re-enabled per user decision 2026-12-08 (see the flag
# above); file side + registry side land together.
if (-not $script:DiagSkipWow64) {
    Get-Content -LiteralPath (Join-Path $config 'wow64-files.txt') |
        Where-Object { $_ -and -not $_.StartsWith('#') } |
        ForEach-Object { $want.Add($_) }
} else {
    Log 'WOW64 file extraction skipped (wow64-files.txt not read; proven BSOD cause)'
}
Get-Content -LiteralPath (Join-Path $config 'audio-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
Get-Content -LiteralPath (Join-Path $config 'spp-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
# Repair-135: WMI provider set (CIMWin32 HWID classes).
Get-Content -LiteralPath (Join-Path $config 'wbem-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
Get-Content -LiteralPath (Join-Path $config 'tools-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
# Repair-208: classic Photo Viewer + classic WMP closures
# (user decision 2026-12-20; lists derived from WimBuilder2
# component references, self-written; base-present skipped).
Get-Content -LiteralPath (Join-Path $config 'photoviewer-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
Get-Content -LiteralPath (Join-Path $config 'wmp-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
# Repair-208bh: SkyKakapo system-side dependency closure
# (D3DCompiler_47 / WARP / xul static imports).
# repair-208bl: SysWOW64 comdlg32.dll extracted for
# app-local staging next to the 32-bit tools.
# repair-209 batch4 final: retest convicted comdlg32
# single again (run446), so the SysWOW64 copy is
# deleted after staging and hard-banned in the final
# image assertion below, as pre-batch4.
$want.Add('/Windows/SysWOW64/comdlg32.dll')
Get-Content -LiteralPath (Join-Path $config 'browser-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
# repair-209 batch5: service/network whole-chain whitelist
# (netprofm/NlaSvc/WcmSvc/Wlansvc/Dhcp + msiserver/MSI +
# ProfSvc/Appinfo; same-build install.wim only, census
# below logs every missing name).
Get-Content -LiteralPath (Join-Path $config 'service-network-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
# MICPE-setup line B: DISM + BCDBoot closure, same-build
# install.wim only (never tools-bundle copies; version must
# match image build). Base-present filtered, absent logged
# Skipped + SETUP-CENSUS below.
Get-Content -LiteralPath (Join-Path $config 'setup-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    ForEach-Object { $want.Add($_) }
# content-gates-repair-10: the P0 shared catalog for the x86 SxS
# assemblies (report-a-sxs.md §2/§5, repair-9 NOTES.md fact 1). Run 126
# proved the IsolatedSxSAssemblies + SMI store repair is NOT enough:
# 9 values + SMI x86 half landed and read back, Word still reports the
# identical 14001. The next experiment is this ONE file, extracted from
# install.wim (the only .cat whose member list contains the x86 P0
# files: comctl32.dll 6.0/5.82, sxsoa.dll, sxsoaps.dll). The expansion
# below drops it with a "Skipped" line if install.wim does not have it,
# and the hard assertion below fails the build instead of shipping
# without it -- the log-only WARNING era for this file is over.
$want.Add('/Windows/WinSxS/Catalogs/f83d251ceb64f90409dd5c2e357adbb74b05f7cd53d522622fe90fc735ac2b5c.cat')
$sourcePaths = @($want | Select-Object -Unique | Where-Object { -not (Test-InBase $_) })
# wimlib extract fails hard on a missing path; keep only paths present in install.wim.
$installPaths = & $wimlib dir $InstallWim "$installIndex"
if ($LASTEXITCODE -ne 0) { throw 'Could not read the install WIM directory.' }
# parallel/nic-driver NIC-CENSUS (run 450 follow-up): the
# guessed e1000 names (net1e64.inf + DriverStore
# net1e64.inf_amd64_* in audio-files.txt) matched nothing
# in install.wim and networking died at the driver layer
# (ipv4=none, ipconfig with no adapter) while the whole
# service chain above it started. Log the REAL names the
# same-build install.wim carries -- every DriverStore
# FileRepository net*.inf_amd64_* package directory and
# every Windows\INF\net*.inf -- so the log itself is the
# evidence for which Intel e1 package the service-network
# wildcards (net1*/nete1*/e1*.sys) can and cannot hit.
# Census only: warn-free, never a throw, extraction is
# still whitelist-driven below.
$nicStoreDirs = @($installPaths | ForEach-Object {
    if ($_ -match '\\DriverStore\\FileRepository\\(net[^\\]*\.inf_amd64_[^\\]*)\\') { $Matches[1] }
} | Select-Object -Unique | Sort-Object)
Log "NIC-CENSUS DriverStore net*.inf_amd64_* dirs in install.wim ($($nicStoreDirs.Count)):"
foreach ($nicDir in $nicStoreDirs) { Log "NIC-CENSUS-STORE $nicDir" }
$nicInfPaths = @($installPaths | Where-Object { $_ -match '\\Windows\\INF\\net[^\\]*\.inf$' } | Sort-Object)
Log "NIC-CENSUS Windows\INF\net*.inf in install.wim ($($nicInfPaths.Count)):"
foreach ($nicInf in $nicInfPaths) { Log "NIC-CENSUS-INF $nicInf" }
$nicSysPaths = @($installPaths | Where-Object { $_ -match '\\Windows\\System32\\drivers\\e1[^\\]*\.sys$' } | Sort-Object)
Log "NIC-CENSUS drivers\e1*.sys in install.wim ($($nicSysPaths.Count)):"
foreach ($nicSys in $nicSysPaths) { Log "NIC-CENSUS-SYS $nicSys" }
# Step 0 (diag-word-sxs.md §4.0): log EVERY install.wim path matching
# *common-controls* before any extraction, so the log itself answers
# whether the x86 manifest and the x86 policy assembly exist in
# install.wim at all. If they do not exist there, the Manifests globs in
# config/wow64-files.txt match nothing and the hard manifest assertion
# below fails explicitly -- that is the signal to take the §4.5 fallback
# route, not to fabricate a path.
$ccPaths = @($installPaths | Where-Object { $_ -match 'common-controls' })
Log "install.wim *common-controls* paths ($($ccPaths.Count)):"
foreach ($p in $ccPaths) { Log "  common-controls: $p" }
# x86 comctl32 v6 comes from install.wim, not the base image, so this is
# log-only, never a throw (diag-word-sxs.md §4.2 step 3): run 111 passed
# the amd64 check above while the x86 assembly was half-missing.
$comctlX86 = @($ccPaths | Where-Object { $_ -match 'x86_microsoft\.windows\.common-controls.*6\.0.*\\comctl32\.dll$' })
if ($comctlX86.Count -gt 0) { Log "comctl32 v6 x86 in install.wim WinSxS: $($comctlX86[0])" } else { Log 'WARNING: comctl32 v6 x86 NOT found in install.wim WinSxS' }
$installSet = @{}; foreach ($p in $installPaths) { $installSet[$p.ToLowerInvariant()] = $true }
# Expand wildcard entries (e.g. Language*.dll) against the install listing;
# directory entries match when any file under them exists.
$expanded = [System.Collections.Generic.List[string]]::new()
foreach ($p in $sourcePaths) {
    $win = $p.Replace('/', '\')
    if ($win.Contains('*')) {
        $rx = '^' + [regex]::Escape($win).Replace('\*', '[^\\]*') + '(\\.*)?$'
        $hits = @($installPaths | Where-Object { $_ -match $rx })
        if ($hits.Count -eq 0) { Log "Skipped (wildcard matched nothing in install.wim): $p" }
        foreach ($h in $hits) { $expanded.Add($h.Replace('\', '/')) }
    } elseif ($installSet.ContainsKey($win.ToLowerInvariant())) {
        $expanded.Add($p)
    } elseif (@($installPaths | Where-Object { $_.StartsWith($win + '\') }).Count -gt 0) {
        $expanded.Add($p)
    } else {
        Log "Skipped (not in install.wim index ${installIndex}): $p"
    }
}
$sourcePaths = @($expanded | Select-Object -Unique)
Log "Extracting $($sourcePaths.Count) files from install.wim"
# parallel/nic-driver: the actual e1 wildcard hits entering
# the image (real names, post-expansion), so an over-wide
# net1*/nete1* match is auditable in the build log next to
# the NIC-CENSUS above. Base-present entries were filtered
# earlier and show up in the final-image BATCH5-CENSUS.
$nicExtract = @($sourcePaths | Where-Object { $_ -match '(INF/net1|INF/nete1|FileRepository/net1|FileRepository/nete1|drivers/e1)' } | Sort-Object)
Log "NIC-EXTRACT e1-family paths entering image ($($nicExtract.Count)):"
foreach ($nicHit in $nicExtract) { Log "NIC-EXTRACT $nicHit" }
# WinSxS extraction evidence (diag-word-sxs.md §4.2 step 2): every
# WinSxS entry in the extraction list, so any future build log shows at
# a glance whether the x86 common-controls manifest made it in.
$winsxsPaths = @($sourcePaths | Where-Object { $_ -match 'WinSxS' })
Log "WinSxS entries in extraction list ($($winsxsPaths.Count)):"
foreach ($p in $winsxsPaths) { Log "  WinSxS extract: $p" }
if ($sourcePaths.Count -gt 0) {
    # Repair-208: chunk the extract. The WMP/PhotoViewer lists
    # pushed the single command line past the Windows limit
    # (run 358: wimlib-imagex "filename or extension is too
    # long"). 80 paths per call stays far below the cap.
    for ($ci = 0; $ci -lt $sourcePaths.Count; $ci += 80) {
        $chunk = @($sourcePaths[$ci..([Math]::Min($ci + 79, $sourcePaths.Count - 1))])
        Invoke-BuildTool $wimlib (@('extract', $InstallWim, "$installIndex") + $chunk +
            @("--dest-dir=$overlay", '--no-acls', '--preserve-dir-structure', '--quiet'))
    }
    Log "install.wim extraction done in chunks of 80 ($($sourcePaths.Count) paths, repair-208)"
}
# Repair-196: relocate dwminit.dll to the probe path (see above).
if ($DwmTier -ne 'Off') {
    $dwminitSrc = Join-Path $overlay 'Windows\System32\dwminit.dll'
    $dwminitDst = Join-Path $overlay 'Windows\System32\MICPE\dwminit-probe.dll'
    if (-not (Test-Path -LiteralPath $dwminitSrc)) { throw 'repair-196 dwminit.dll extraction missing for probe relocation' }
    New-Item -ItemType Directory -Path (Split-Path $dwminitDst) -Force | Out-Null
    Move-Item -LiteralPath $dwminitSrc -Destination $dwminitDst -Force
    Log 'dwminit.dll relocated to System32\MICPE\dwminit-probe.dll (repair-196)'
}

# repair-208bl: comdlg32 app-local staging. Tools that
# statically import comdlg32 (EasyGhost/WimTool/
# DiskGenius, run 422 click-no-response / missing-DLL
# dialogs) get the real 32-bit DLL beside their exe.
# repair-209 batch4: the SysWOW64 copy is NO LONGER
# deleted -- it ships as part of the forbidden-zone
# retest (presence assertion below). App-local copies
# are kept: redundant once the SysWOW64 copy exists,
# but removing them would add a second variable to
# this variant.
$comdlgSrc208bl = Join-Path $overlay 'Windows\SysWOW64\comdlg32.dll'
if (-not (Test-Path -LiteralPath $comdlgSrc208bl)) { throw 'repair-208bl comdlg32.dll extraction missing for app-local staging' }
foreach ($toolDir208bl in @('Program Files\MICPE-Tools', 'Program Files\MICPE-Tools\GhostCGI', 'Program Files\MICPE-Tools\WimTools', 'Program Files\MICPE-Tools\KeyBoard')) {
    $dst208bl = Join-Path $overlay "$toolDir208bl\comdlg32.dll"
    Copy-Item -LiteralPath $comdlgSrc208bl -Destination $dst208bl -Force
    if (-not (Test-Path -LiteralPath $dst208bl)) { throw "repair-208bl comdlg32 app-local misplaced: $dst208bl" }
}
# batch4 final: SysWOW64 comdlg32 copy deleted after
# app-local staging (comdlg32-only run446 BSOD-form;
# app-local copies beside tools are kept).
Remove-Item -LiteralPath $comdlgSrc208bl -Force
if (Test-Path -LiteralPath $comdlgSrc208bl) { throw 'batch4 final SysWOW64 comdlg32.dll still present after relocation (forbidden)' }
Log 'repair-209 batch4 final comdlg32 staged app-local (MICPE-Tools/GhostCGI/WimTools/KeyBoard), SysWOW64 copy removed'

# --- VC++ 2015-2022 x86 runtime fallback: MSO.dll/WINWORD.EXE link
# VCRUNTIME140.dll etc. These are inbox on Win11, but if install.wim lacks
# any of them, fetch the official Microsoft redistributable instead of
# shipping an Office that cannot start. Only runs when files are missing.
# NOTE (builder-27, run 47808168694): vc_redist.x86.exe is a WiX burn
# bundle, NOT a self-extracting archive — 7z only yields 32 extensionless
# files (u0-u31), no .cab/.msi, so 7z extraction can never work. Do not
# reintroduce it. Primary route runs the official installer; fallback
# unpacks the burn bundle with dark.exe (WiX Toolset) and expands the
# MSIs with msiexec /a. Only the two DLLs below are copied: PE import
# analysis of WINWORD/EXCEL/POWERPNT/MSO.DLL (all PE32, Machine 0x014c)
# shows the Office startup closure needs exactly vcruntime140.dll and
# msvcp140.dll from the VC runtime; the api-ms-win-crt-* forwarders they
# also import resolve to ucrtbase.dll, already in the WOW64 list. ---
$vcDlls = @('vcruntime140.dll', 'msvcp140.dll')
$syswow64 = Join-Path $overlay 'Windows\SysWOW64'
$missingVc = @($vcDlls | Where-Object { -not (Test-Path (Join-Path $syswow64 $_)) })
# The VC fallback also writes into SysWOW64, so it is gated on the same
# flag as the WOW64 file list (see the flag above); re-enabled with it.
if (-not $script:DiagSkipWow64 -and $missingVc.Count -gt 0) {
    Log "VC runtime missing from install.wim: $($missingVc -join ', '); downloading official vc_redist.x86.exe"
    $vcExe = Join-Path $work 'vc_redist.x86.exe'
    Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vc_redist.x86.exe' -OutFile $vcExe
    New-Item -ItemType Directory -Force -Path $syswow64 | Out-Null
    $stillMissingVc = @($missingVc)
    # Primary route: run the official installer, then take the DLLs from
    # the runner's own SysWOW64 (the 32-bit system directory on 64-bit
    # Windows). Exit 0 = installed, 3010 = reboot required, 1638 = a newer
    # runtime is already installed; all three leave the DLLs in place.
    try {
        $vcProc = Start-Process -FilePath $vcExe -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
        if ($vcProc.ExitCode -in @(0, 3010, 1638)) {
            Log "vc_redist.x86.exe installer exit code $($vcProc.ExitCode)"
        } else {
            Log "vc_redist.x86.exe installer exit code $($vcProc.ExitCode); falling back to dark.exe extraction"
        }
    } catch {
        Log "vc_redist.x86.exe run failed: $($_.Exception.Message); falling back to dark.exe extraction"
    }
    foreach ($dll in @($stillMissingVc)) {
        $src = Join-Path $env:SystemRoot "SysWOW64\$dll"
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination (Join-Path $syswow64 $dll)
            Log "VC runtime fallback: $dll from installed vc_redist.x86.exe (runner SysWOW64)"
            $stillMissingVc = @($stillMissingVc | Where-Object { $_ -ne $dll })
        }
    }
    if ($stillMissingVc.Count -gt 0) {
        # Fallback route: dark.exe unpacks the WiX burn bundle payloads
        # (the MSIs), msiexec /a expands each MSI, then copy the DLLs.
        # WiX Toolset 3.14.1 binaries (verified 2026-12-07: the release
        # asset URL answers 302 to the download).
        $wixZip = Join-Path $work 'wix314-binaries.zip'
        Invoke-WebRequest -Uri 'https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip' -OutFile $wixZip
        $wixDir = Join-Path $work 'wix314'
        Expand-Archive -LiteralPath $wixZip -DestinationPath $wixDir -Force
        $darkExe = Join-Path $wixDir 'dark.exe'
        if (-not (Test-Path -LiteralPath $darkExe)) { throw 'dark.exe not found in WiX Toolset binaries' }
        $vcDir = Join-Path $work 'vcredist'
        New-Item -ItemType Directory -Force -Path $vcDir | Out-Null
        & $darkExe @('-x', $vcDir, $vcExe) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "dark.exe extract of vc_redist.x86.exe failed with $LASTEXITCODE" }
        foreach ($msi in @(Get-ChildItem -Path $vcDir -Recurse -Filter '*.msi' -File)) {
            $msiDir = Join-Path $work ("msi_" + $msi.BaseName)
            New-Item -ItemType Directory -Force -Path $msiDir | Out-Null
            $msiProc = Start-Process -FilePath 'msiexec.exe' -ArgumentList '/a', "`"$($msi.FullName)`"", '/qn', "TARGETDIR=`"$msiDir`"" -Wait -PassThru
            if ($msiProc.ExitCode -ne 0) { throw "msiexec /a of $($msi.Name) failed with $($msiProc.ExitCode)" }
        }
        foreach ($dll in @($stillMissingVc)) {
            $foundVc = Get-ChildItem -Path $work -Recurse -Filter $dll -File | Where-Object { $_.FullName -like "*msi_*" } | Select-Object -First 1
            if (-not $foundVc) { throw "VC redist does not contain $dll" }
            Copy-Item -LiteralPath $foundVc.FullName -Destination (Join-Path $syswow64 $dll)
            Log "VC runtime fallback: $dll from vc_redist.x86.exe via dark.exe + msiexec /a"
        }
    }
} elseif (-not $script:DiagSkipWow64) {
    Log 'VC runtime x86 present from install.wim (vcruntime140/msvcp140)'
} else {
    Log 'WOW64 excluded, VC runtime fallback not run'
}

# InputService refuses to run under MiniNT (WinPE); WimBuilder2's IME
# component patches the check string. Apply the same byte patch.
$inputService = Join-Path $system32 'inputService.dll'
if (Test-Path -LiteralPath $inputService) {
    $bytes = [IO.File]::ReadAllBytes($inputService)
    $needle = [Text.Encoding]::Unicode.GetBytes('MiniNT')
    $patch = [Text.Encoding]::Unicode.GetBytes('NiniNT')
    $patched = 0
    for ($i = 0; $i -le $bytes.Length - $needle.Length; $i++) {
        $match = $true
        for ($j = 0; $j -lt $needle.Length; $j++) { if ($bytes[$i + $j] -ne $needle[$j]) { $match = $false; break } }
        if ($match) { [Array]::Copy($patch, 0, $bytes, $i, $patch.Length); $patched++; $i += $needle.Length - 1 }
    }
    if ($patched -gt 0) { [IO.File]::WriteAllBytes($inputService, $bytes) }
    Log "inputService.dll MiniNT patch applied: $patched occurrence(s)"
} else {
    Log 'inputService.dll not in overlay (already in base or skipped); MiniNT patch not applied'
}
# netprofm refuses to run while SystemSetupInProgress is set in PE;
# WimBuilder2's network component patches the check string.
$netprofm = Join-Path $system32 'netprofm.dll'
if (Test-Path -LiteralPath $netprofm) {
    $bytes = [IO.File]::ReadAllBytes($netprofm)
    $needle = [Text.Encoding]::Unicode.GetBytes('SystemSetupInProgress')
    $patch = [Text.Encoding]::Unicode.GetBytes('DisableNetworkListMgr')
    $patched = 0
    for ($i = 0; $i -le $bytes.Length - $needle.Length; $i++) {
        $match = $true
        for ($j = 0; $j -lt $needle.Length; $j++) { if ($bytes[$i + $j] -ne $needle[$j]) { $match = $false; break } }
        if ($match) { [Array]::Copy($patch, 0, $bytes, $i, $patch.Length); $patched++; $i += $needle.Length - 1 }
    }
    if ($patched -gt 0) { [IO.File]::WriteAllBytes($netprofm, $bytes) }
    Log "netprofm.dll SystemSetupInProgress patch applied: $patched occurrence(s)"
}

# --- Office 2016 (slim green build): splits live in the MIC-PE repo app/office
# tree (95 MB parts, pinned commit); CI downloads, merges, verifies SHA256,
# extracts into Program Files. Nothing Office-sized enters this repo's git. ---
# Repair-208: Office slim now ships as a MICPE-builder Release
# asset (micpe-office-2016-slim), same pinned SHA256; the build
# no longer depends on the legacy MIC-PE repo (which turned out
# to be public -- the Office pack was publicly downloadable).
$officeSha = '8a5ec5d7d8b77303029769f2f9e043b5f6c98e0cdd7cf5d6b56dc8e2ef6301f7'
$officeArchive = Join-Path $work 'office2016-slim.7z'
$officeHeaders = @{ 'User-Agent' = 'MICPE-builder' }
if ($env:GITHUB_TOKEN) { $officeHeaders['Authorization'] = "Bearer $env:GITHUB_TOKEN" }
$officeRel = Invoke-RestMethod -Uri 'https://api.github.com/repos/mic-yh10993/MICPE-builder/releases/tags/micpe-office-2016-slim' -Headers $officeHeaders
$officeAsset = $officeRel.assets | Where-Object { $_.name -eq 'office2016-slim.7z' } | Select-Object -First 1
if (-not $officeAsset) { throw 'micpe-office-2016-slim release has no office2016-slim.7z asset' }
Log "Office asset: $($officeAsset.browser_download_url)"
Invoke-WebRequest -Uri $officeAsset.browser_download_url -Headers $officeHeaders -OutFile $officeArchive
$officeHash = Get-Sha256 $officeArchive
Log "office2016-slim.7z SHA256: $officeHash ($((Get-Item $officeArchive).Length) bytes)"
if ($officeHash -ne $officeSha) { throw "Office archive SHA256 mismatch: $officeHash vs $officeSha" }
# Office extraction needs 7z. Primary: the runner's own 7z. Fallback (only
# when the runner has none): download the official 7-Zip 26.06 x64 installer
# (7-zip.org download page -> ip7z/7zip GitHub release, pinned SHA256),
# verify it, silent-install it, and use the installed 7z.exe. No
# WimBuilder2-bundled 7z.exe anymore.
$sevenZip = (Get-Command 7z -ErrorAction SilentlyContinue).Source
if (-not $sevenZip) {
    Log 'Runner has no 7z; downloading official 7-Zip 26.06 x64 installer as fallback'
    $sevenZipInstaller = Join-Path $work '7z2606-x64.exe'
    $sevenZipSha = '9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec'
    Invoke-WebRequest -Uri 'https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe' -OutFile $sevenZipInstaller
    $sevenZipHash = Get-Sha256 $sevenZipInstaller
    if ($sevenZipHash -ne $sevenZipSha) { throw "7-Zip installer SHA256 mismatch: $sevenZipHash vs $sevenZipSha" }
    $sevenZipProc = Start-Process -FilePath $sevenZipInstaller -ArgumentList '/S' -Wait -PassThru
    if ($sevenZipProc.ExitCode -ne 0) { throw "7-Zip silent install failed with exit code $($sevenZipProc.ExitCode)" }
    $sevenZip = Join-Path $env:ProgramFiles '7-Zip\7z.exe'
    Log "7-Zip 26.06 installed from official installer (SHA256 verified): $sevenZip"
}
if (-not $sevenZip) { throw '7z not found for Office extraction' }
$programFiles = Join-Path $overlay 'Program Files'
New-Item -ItemType Directory -Force -Path $programFiles | Out-Null
Invoke-BuildTool $sevenZip @('x', $officeArchive, "-o$programFiles", '-y')
foreach ($exe in @('WINWORD.EXE', 'EXCEL.EXE', 'POWERPNT.EXE')) {
    if (-not (Test-Path (Join-Path $programFiles "Office2016\Office16\$exe"))) { throw "Office integration incomplete: $exe missing" }
}
if (Test-Path (Join-Path $programFiles 'Office2016\Office16\MSACCESS.EXE')) { throw 'Office slim assertion failed: MSACCESS.EXE present' }
Log 'Office 2016 integrated to Program Files\Office2016 (WINWORD/EXCEL/POWERPNT present, Access absent)'
# --- content-gates-repair-32 A: mso.dll + its four Mso*Win32Client
# DLLs must ALSO live under "Program Files (x86)\Common Files\
# Microsoft Shared\Office16" -- that is the path winword.exe
# actually loads them from, and the 7z extraction above only puts
# them under Program Files\Office2016\MShared\Office16.
# Run 153 (head f15a432) convicted this by the full loader trace
# (ldr-snaps, DEBUGSTRINGS 3604, LdrpLoadDll 176, no truncation):
# @00199390-00199421 winword.exe probes mso20/30/40ui/99win32client.dll
# by full path under that Common Files directory -- all 0xc0000135 --
# then loads mso.dll by the same full path and fails 0xc0000135,
# because the builder never created that directory at all. mso.dll's
# static imports are exactly those four client DLLs (objdump -p:
# import-directory size 0x1a4 = 21 descriptors = 20 DLLs), and the
# first missing one aborts the whole load -- so the further 0xc0000135
# at @00199437 is Mso99LWin32Client.dll, the first client in the
# import table (everything before it -- VCRUNTIME140, MSVCP140,
# api-ms-win-crt-*, KERNEL32, ole32, RPCRT4 -- is in place).
# 0xc0000139 is acquitted: all 27 lines are LdrpReportError WARNINGs
# about BTCpuNotify* exports the 64-bit wow64cpu.dll simply does not
# export (7 BTCpu* exports, zero Notify*); the loader tolerates them
# and Word reaches 36 DLLs / 30 s. The dialog is Word's own post-load
# "错误" modal (class #32770, "确定" button) for the failed mso.dll
# load -- no DLL was initializing when it appeared (last LdrpLoadDll
# @00201890, loader phase already over). The four client DLLs are all
# in the 7z (MSO20 1,940,136 / MSO30 3,246,464 / MSO40UI 7,435,136 /
# MSO99L 5,877,232 bytes) -- they were never missing, only misplaced.
# Repair-41 supersedes the original repair-32 staging scope: the
# whole MShared tree is staged now (see the repair-41 block below);
# the five-file presence check above is kept as the named gate.
$officeSharedSrc = Join-Path $programFiles 'Office2016\MShared\Office16'
$officeSharedDst = Join-Path $overlay 'Program Files (x86)\Common Files\Microsoft Shared\Office16'
New-Item -ItemType Directory -Force -Path $officeSharedDst | Out-Null
foreach ($f in @('MSO.DLL', 'MSO20WIN32CLIENT.DLL', 'MSO30WIN32CLIENT.DLL', 'MSO40UIWIN32CLIENT.DLL', 'MSO99LWIN32CLIENT.DLL')) {
    $src = Join-Path $officeSharedSrc $f
    if (-not (Test-Path -LiteralPath $src)) { throw "Office integration incomplete: $f missing from $officeSharedSrc" }
}
# --- content-gates-repair-41: stage the WHOLE MShared\Office16 tree
# to Common Files, not just mso.dll + the four clients. Run 162
# (head e3c09b8) named the Word AV by frame: LDRSNAPS-FAULT
# module=MSO40UIWIN32CLIENT.DLL offset=0x126DA0 code=0xC0000005
# access=write fault-addr=0 contained=1 second-chance=1, both legs.
# Offline disassembly of that offset: `movl $1,0x0; int $0x29` --
# a deliberate MSVC failfast, reached when Mso40UI's init helper
# (0x1000a2cc) cannot get Mso30Win32Client ordinal 1108 to load
# component 0x48 and the Mso20Win32Client ordinal-1483 GOM state
# never reaches 4. Mso30 #1108 builds the component path as
# <its own module directory> + <component name> and LoadLibraryEx-es
# it: its DllMain (0x10003d6e -> 0x10003dbb -> 0x10003de5) stores
# GetModuleFileNameW(hinstDLL) truncated at the last backslash as
# the base path. In runs 159-162 Mso30 was loaded from the
# repair-37 Office16 copy, so the base was the application
# directory, where no MShared component DLL lives (MSO40UIRES.DLL,
# MSO99LRES.DLL, MSORES.DLL, MSOIDRES.DLL, ... all sit only in
# MShared\Office16) -- the load could never succeed and Mso40UI
# aborted itself. A real Office install keeps mso.dll, the four
# clients AND every component/resource DLL together in Common
# Files\Microsoft Shared\Office16; this staging restores that
# layout in full. WIM single-instance storage makes the second
# copy of the MShared tree cost ~nothing in boot.wim size.
# Run 163 (head f0ec459) died at the repair-32 assertion (MSO.DLL
# missing under Common Files) although this staging logged 45
# files: $officeSharedSrc is RELATIVE in CI (-OutDir out, never
# resolved), Get-ChildItem FullName is absolute, and
# Substring($officeSharedSrc.Length) chopped the absolute path
# mid-string -- every file landed in a garbage subtree
# (Office16\hared\Office16\...) while the count check still
# passed 45==45. Resolve the source to an absolute path before
# computing relative paths, and assert the five named files sit
# at the destination root so this class of bug fails here with a
# clear message instead of at the final-WIM assertion.
$officeSharedSrcAbs = (Resolve-Path -LiteralPath $officeSharedSrc).Path
$officeSharedSrcFiles = @(Get-ChildItem -LiteralPath $officeSharedSrcAbs -Recurse -File)
foreach ($srcFile in $officeSharedSrcFiles) {
    $rel = $srcFile.FullName.Substring($officeSharedSrcAbs.Length).TrimStart('\')
    $dstFile = Join-Path $officeSharedDst $rel
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dstFile) | Out-Null
    Copy-Item -LiteralPath $srcFile.FullName -Destination $dstFile -Force
}
$officeSharedDstFiles = @(Get-ChildItem -LiteralPath $officeSharedDst -Recurse -File)
if ($officeSharedDstFiles.Count -ne $officeSharedSrcFiles.Count) { throw "Office shared staging incomplete (repair-41): $($officeSharedDstFiles.Count) of $($officeSharedSrcFiles.Count) MShared files staged to Common Files" }
foreach ($f in @('MSO.DLL', 'MSO20WIN32CLIENT.DLL', 'MSO30WIN32CLIENT.DLL', 'MSO40UIWIN32CLIENT.DLL', 'MSO99LWIN32CLIENT.DLL', 'MSO40UIRES.DLL', 'MSO99LRES.DLL', 'MSORES.DLL')) {
    if (-not (Test-Path -LiteralPath (Join-Path $officeSharedDst $f))) { throw "Office shared staging misplaced (repair-41): $f not at Common Files Office16 root after staging (relative-path Substring misalignment; run 163)" }
}
Log "Office shared tree staged to Program Files (x86)\Common Files\Microsoft Shared\Office16 ($($officeSharedDstFiles.Count) files, full MShared\Office16 mirror; repair-41)"
# Repair-54: Office Software Protection Platform. Run 183:
# Word reaches its splash then shows "Word 不能启动。(6)" --
# the Office licensing check fails with no osppsvc service in
# the image (the package's MShared\ospp32 was never staged).
# Stage ospp32 to the real install path; Edit-MICPEHives
# registers the osppsvc service, prep.cmd starts it.
$osppSrc = Join-Path $programFiles 'Office2016\MShared\ospp32'
$osppDst = Join-Path $overlay 'Program Files (x86)\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform'
if (-not (Test-Path -LiteralPath (Join-Path $osppSrc 'OSPPSVC.EXE'))) { throw "Office integration incomplete: OSPPSVC.EXE missing from $osppSrc (repair-54)" }
New-Item -ItemType Directory -Force -Path $osppDst | Out-Null
foreach ($f in @('OSPPSVC.EXE', 'OSPPC.DLL', 'OSPPCEXT.DLL', 'OSPPOBJS.DLL', 'OSPPWMI.DLL', 'OSPPWMI.MOF', 'osppobjs-spp-plugin-manifest-signed.xrm-ms')) {
    $src = Join-Path $osppSrc $f
    if (-not (Test-Path -LiteralPath $src)) { throw "Office integration incomplete: $f missing from $osppSrc (repair-54)" }
    Copy-Item -LiteralPath $src -Destination (Join-Path $osppDst $f) -Force
}
Log 'Office SPP platform staged to Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform (repair-54)'
# Repair-208ar: ospp64 set. Run 404: the 64-bit WMI host
# only sees the 64-bit CLSID view, so the WOW-seeded
# OSppProvider still queries 0x80040154. Offline: the
# slim package (pinned SHA256 above) carries the full
# MShared\ospp64 set; OSPPWMI.DLL is PE32+ importing
# osppc/osppcext from its own directory and its MOF is
# byte-identical to ospp32's. Mirror the ospp32 staging
# into the 64-bit Common Files path; Edit-MICPEHives
# seeds the 64-bit CLSID. The osppsvc service itself
# stays the 32-bit one (repair-54).
$ospp64Src = Join-Path $programFiles 'Office2016\MShared\ospp64'
$ospp64Dst = Join-Path $overlay 'Program Files\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform'
if (-not (Test-Path -LiteralPath (Join-Path $ospp64Src 'OSPPWMI.DLL'))) { throw "Office integration incomplete: ospp64 OSPPWMI.DLL missing from $ospp64Src (repair-208ar)" }
New-Item -ItemType Directory -Force -Path $ospp64Dst | Out-Null
foreach ($f in @('OSPPSVC.EXE', 'OSPPC.DLL', 'OSPPCEXT.DLL', 'OSPPOBJS.DLL', 'OSPPWMI.DLL', 'OSPPWMI.MOF', 'osppobjs-spp-plugin-manifest-signed.xrm-ms')) {
    $src = Join-Path $ospp64Src $f
    if (-not (Test-Path -LiteralPath $src)) { throw "Office integration incomplete: ospp64 $f missing from $ospp64Src (repair-208ar)" }
    Copy-Item -LiteralPath $src -Destination (Join-Path $ospp64Dst $f) -Force
    if (-not (Test-Path -LiteralPath (Join-Path $ospp64Dst $f))) { throw "Office integration incomplete: ospp64 $f not staged to $ospp64Dst (repair-208ar)" }
}
Log 'Office SPP 64-bit platform staged to Program Files\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform (repair-208ar)'
# Repair-56: pre-create the osppsvc token-store directory so
# first start does not depend on the service creating it.
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'ProgramData\Microsoft\OfficeSoftwareProtectionPlatform') | Out-Null
# Repair-78: osppsvc token store also uses a cache subdir.
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'ProgramData\Microsoft\OfficeSoftwareProtectionPlatform\cache') | Out-Null
# Repair-208bh: tokens + SAM subdirs baked with the data key
# (run 419 arm B was cumulative chain+data; SAM is an
# OSPPSVC hardcoded path, tokens is the store leaf. Empty
# dirs have no guess-value risk; necessity of each leaf is
# unjudged and recorded as such).
foreach ($osppStoreDir in @('tokens', 'SAM')) {
    $osppStorePath = Join-Path $overlay "ProgramData\Microsoft\OfficeSoftwareProtectionPlatform\$osppStoreDir"
    New-Item -ItemType Directory -Force -Path $osppStorePath | Out-Null
    if (-not (Test-Path -LiteralPath $osppStorePath)) { throw "repair-208bh OSPP store dir staging failed: $osppStorePath" }
}
Log 'OSPP store dirs baked: cache + tokens + SAM (repair-78/208bh)'
# Repair-59: CNG machine-key store + Windows SPP store dirs
# precreated (SPP token-store init creates keys/files here).
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'ProgramData\Microsoft\Crypto\Keys') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'ProgramData\Microsoft\Crypto\RSA\MachineKeys') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'Windows\System32\spp\store\2.0') | Out-Null
# Repair-60: DPAPI machine-key store dir (SPP token-store
# encryption creates machine keys here).
New-Item -ItemType Directory -Force -Path (Join-Path $overlay 'Windows\System32\Microsoft\Protect') | Out-Null
# Repair-55: Office license files for osppsvc's token store.
$licSrc = Join-Path $programFiles 'Office2016\data\Licenses'
$licDst = Join-Path $osppDst 'Licenses'
if (Test-Path -LiteralPath $licSrc) {
    New-Item -ItemType Directory -Force -Path $licDst | Out-Null
    Copy-Item -Path (Join-Path $licSrc '*.xrm-ms') -Destination $licDst -Force
    Log "Office license files staged to OfficeSoftwareProtectionPlatform\Licenses (repair-55)"
}
# --- content-gates-repair-44: localized-library placement.
# Run 168 named Excel's death by frame (MSO99LWIN32CLIENT.DLL
# +0xC82EF, write to 0, second-chance). Offline disassembly
# convicted the mechanism: +0xC82EF is the __fastfail stub
# reached only when MsoGimmeLocalizedLibrary (MSO99L ordinal
# 1060, token=2 = MSOINTL.DLL) returns NULL -- found neither at
# its expected location nor via the installer component lookup
# (a real MSI lookup, deliberately unseeded), under Mso20
# ordinal 1483 not in {3,4} (a process global no registry value
# can flip) and MsoGetHinstIntl()==0. The expected path is
# <client module directory>\<decimal LCID>\MSOINTL.DLL: the
# clients load from Common Files, and with no language values
# anywhere the LCID falls to the SKULanguage descriptor default
# 1033 -- whose directory has no MSOINTL.DLL (MSOINTL30 is a
# different token), so the expected-location load missed by
# construction. The load-bearing repair is the language pinning
# in Edit-MICPEHives.ps1 (SKULanguage + UILanguage/
# InstallLanguage/HelpLanguage = 2052), which composes
# ...\Office16\2052\MSOINTL.DLL against the Common Files mirror
# above. This placement block is the belt to that brace:
# MSOINTL/MSOINTL30 also staged into the application-directory
# language subdirs (covers the alternative base-path reading),
# and MSOINTL.DLL additionally copied into both 1033 subdirs
# (covers the language chain landing on 1033 despite the
# seeds -- the file is a pure resource DLL with zero imports,
# so it loads under either language segment). The mso-probe
# discrimination tool prints the ordinal 1483 verdict, the
# ordinal 1060 result and the composed wzPath either way, so
# the run shows which segment actually won.
$msintlPlacements = @(
    @('2052\MSOINTL.DLL',   'Office2016\Office16\2052\MSOINTL.DLL'),
    @('2052\MSOINTL30.DLL', 'Office2016\Office16\2052\MSOINTL30.DLL'),
    @('1033\MSOINTL30.DLL', 'Office2016\Office16\1033\MSOINTL30.DLL'),
    @('2052\MSOINTL.DLL',   'Office2016\Office16\1033\MSOINTL.DLL')
)
foreach ($placement in $msintlPlacements) {
    $msintlSrc = Join-Path $officeSharedSrc $placement[0]
    if (-not (Test-Path -LiteralPath $msintlSrc)) { throw "Office localized-library staging incomplete (repair-44): $($placement[0]) missing from $officeSharedSrc" }
    $msintlDst = Join-Path $programFiles $placement[1]
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $msintlDst) | Out-Null
    Copy-Item -LiteralPath $msintlSrc -Destination $msintlDst -Force
    if (-not (Test-Path -LiteralPath $msintlDst)) { throw "Office localized-library staging misplaced (repair-44): $($placement[1]) not staged" }
}
$msintl1033Src = Join-Path $officeSharedSrc '2052\MSOINTL.DLL'
$msintl1033Dst = Join-Path $officeSharedDst '1033\MSOINTL.DLL'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $msintl1033Dst) | Out-Null
Copy-Item -LiteralPath $msintl1033Src -Destination $msintl1033Dst -Force
if (-not (Test-Path -LiteralPath $msintl1033Dst)) { throw 'Office localized-library staging misplaced (repair-44): Common Files 1033\MSOINTL.DLL not staged' }
Log 'Localized libraries staged to Office16\2052 + Office16\1033 + Common Files 1033 (MSOINTL/MSOINTL30; repair-44)'
# --- content-gates-repair-72: Excel's lexicon resource DLL
# XLLEX.DLL (zero imports, pure resources -- offline PE check
# run 206) ships only under Office16\2052; Excel still pops
# "XLLEX.DLL missing or corrupt" (runs 183-206), i.e. its
# lexicon path composes the 1033 segment the same way the
# MSOINTL chain did before the SKULanguage pin. Mirror the
# 2052 file into Office16\1033 (resource DLL, loads under
# either segment) and assert both placements.
$xllexSrc = Join-Path $programFiles 'Office2016\Office16\2052\XLLEX.DLL'
if (-not (Test-Path -LiteralPath $xllexSrc)) { throw 'Excel lexicon staging incomplete (repair-72): Office16\2052\XLLEX.DLL missing after extraction' }
$xllex1033Dst = Join-Path $programFiles 'Office2016\Office16\1033\XLLEX.DLL'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $xllex1033Dst) | Out-Null
Copy-Item -LiteralPath $xllexSrc -Destination $xllex1033Dst -Force
if (-not (Test-Path -LiteralPath $xllex1033Dst)) { throw 'Excel lexicon staging misplaced (repair-72): Office16\1033\XLLEX.DLL not staged' }
Log 'Excel lexicon staged to Office16\1033\XLLEX.DLL (2052 mirror; repair-72)'
# --- content-gates-repair-73: run 207 still popped the XLLEX
# dialog with the 1033 mirror in place. Offline strings check:
# EXCEL.EXE references the bare name "XLLEX.DLL" (LoadLibrary
# search path starts at the application directory), so the
# load looks for Office16\XLLEX.DLL at the ROOT, which the
# slim package never ships (only Office16\2052\XLLEX.DLL).
# Stage the root copy too and assert it.
$xllexRootDst = Join-Path $programFiles 'Office2016\Office16\XLLEX.DLL'
Copy-Item -LiteralPath $xllexSrc -Destination $xllexRootDst -Force
if (-not (Test-Path -LiteralPath $xllexRootDst)) { throw 'Excel lexicon staging misplaced (repair-73): Office16\XLLEX.DLL root copy not staged' }
Log 'Excel lexicon staged to Office16\XLLEX.DLL root (bare-name load; repair-73)'
# --- content-gates-repair-74: run 208 still popped the XLLEX
# dialog with root+1033+2052 copies in the application tree.
# The remaining composed-path candidate is the Common Files
# mirror (MsoGimmeLocalizedLibrary composes against the
# Common Files base, repair-44): stage XLLEX.DLL into the
# mirror's 2052/1033 subdirs and its root as well.
foreach ($xllexCfDst in @(
    (Join-Path $officeSharedDst '2052\XLLEX.DLL'),
    (Join-Path $officeSharedDst '1033\XLLEX.DLL'),
    (Join-Path $officeSharedDst 'XLLEX.DLL'))) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $xllexCfDst) | Out-Null
    Copy-Item -LiteralPath $xllexSrc -Destination $xllexCfDst -Force
    if (-not (Test-Path -LiteralPath $xllexCfDst)) { throw "Excel lexicon staging misplaced (repair-74): $xllexCfDst not staged" }
}
Log 'Excel lexicon staged to Common Files Office16 2052/1033/root (repair-74)'
# Repair-208: run 350 still pops the XLLEX dialog with all six
# placements staged. Offline version check: XLLEX.DLL is
# 16.0.4266.1001 vs EXCEL.EXE 16.0.5478.1002 -- the slim pack
# mixes builds and Excel validates the lexicon version. Align
# every staged XLLEX copy's version resource to EXCEL.EXE.
$excelVer = (Get-Item -LiteralPath (Join-Path $programFiles 'Office2016\Office16\EXCEL.EXE')).VersionInfo.FileVersion
if (-not $excelVer) { throw 'repair-208: EXCEL.EXE FileVersion unreadable for XLLEX alignment' }
$xllexPatch = Join-Path $root 'tools\patch-xllex-version.py'
foreach ($xllexCopy in @($xllexSrc, $xllex1033Dst, $xllexRootDst,
    (Join-Path $officeSharedDst '2052\XLLEX.DLL'),
    (Join-Path $officeSharedDst '1033\XLLEX.DLL'),
    (Join-Path $officeSharedDst 'XLLEX.DLL'))) {
    & python $xllexPatch $xllexCopy $excelVer
    if ($LASTEXITCODE -ne 0) { throw "repair-208 XLLEX version alignment failed: $xllexCopy" }
}
Log "Excel lexicon version aligned to EXCEL.EXE $excelVer (repair-208)"


# --- content-gates-repair-41 (supersedes repair-37): the four
# Mso*Win32Client DLLs must NOT live in the Office application
# directory. Repair-37 copied them there so mso.dll's static
# imports would resolve (run 158 named Mso99LWin32Client.dll
# 0xc0000135, Parent Module Common Files mso.dll) -- and the
# imports did resolve, but run 162 proved the copies are a trap:
# loaded from Office16, Mso30's DllMain base path points at
# Office16 and its own-directory component loads (Mso30 #1108)
# fail, so Mso40UI failfasts at +0x126DA0. The clients must load
# from Common Files, next to mso.dll and the component DLLs.
# mso.dll's import search reaches Common Files via the session
# PATH instead (Edit-MICPEHives.ps1 appends the shared dir to
# Session Manager\Environment Path; PATH is last in the standard
# search order, after SysWOW64, so no system DLL is shadowed).
# The repair-41 assertion below fails the build if any client
# copy is present in the application directory.
# --- content-gates-repair-14 A (H1): oart.dll gdiplus.dll forwarder shim.
# Word/Excel die at 0xc0000135 on oart.dll's static gdiplus.dll import
# (173 functions, all by name; EXCEL.EXE itself delay-imports 14 more,
# MSO.DLL 315; whole slim package: 353 distinct Gdip names, 0 by
# ordinal -- all inside the real GdiPlus.dll's 630 named exports).
# SysWOW64\gdiplus.dll is absent AND banned (0xC000021A trigger with
# SysWOW64\ntdll.dll), and repair-13 E2 proved the WinSxS copies are
# never hit for a plain import (run 134: Extracting 273, still
# 0xc0000135; no Office manifest references Microsoft.Windows.GdiPlus).
# H1 puts a forwarder shim named gdiplus.dll in the Office application
# directory (Program Files\Office2016\Office16\), where the loader's
# standard search order looks first, forwarding all 630 named exports
# to gdiplus_sxs.dll -- the real bytes, copied here from the E2 WinSxS
# copy already extracted into the overlay (x86 1.1.22621.1778, SHA256
# pinned below; byte-identical to the 1.0 copy). KnownDLLs do not block
# this: gdiplus.dll IS a KnownDLL in the base PE SYSTEM hive, but the
# section object \KnownDlls32\gdiplus.dll cannot exist at boot because
# smss has no SysWOW64\gdiplus.dll file to map -- and the image itself
# proves smss tolerates missing KnownDLL files (7 of 34 values have no
# SysWOW64 file, yet the image boots and runs 32-bit processes). That
# is inferred, not runtime-observed; the QEMU Word/Excel gate decides.
# One variable: charmap is NOT touched (its app directory is SysWOW64,
# not Office16) -- that is E3, a separate round. ---
$office16 = Join-Path $programFiles 'Office2016\Office16'
$gdiplusShim = Join-Path $root 'tools\gdiplus-shim\gdiplus.dll'
if (-not (Test-Path $gdiplusShim)) { throw 'gdiplus shim missing: compile tools/gdiplus-shim/shim.c first (CI does this in build.yml "Compile GDI+ shim"; locally: vcvarsall.bat x86 && cl.exe /nologo /O2 /W4 /LD tools\gdiplus-shim\shim.c /link /OUT:tools\gdiplus-shim\gdiplus.dll /MACHINE:X86)' }
$gdiplusSxsDirs = @(Get-ChildItem -LiteralPath (Join-Path $overlay 'Windows\WinSxS') -Directory -Filter 'x86_microsoft.windows.gdiplus_6595b64144ccf1df_1.1.*')
if ($gdiplusSxsDirs.Count -ne 1) { throw "gdiplus shim staging failed: expected exactly one x86 GdiPlus 1.1 WinSxS dir in overlay, found $($gdiplusSxsDirs.Count) (E2 WinSxS extraction did not land it)" }
$gdiplusReal = Join-Path $gdiplusSxsDirs[0].FullName 'GdiPlus.dll'
if (-not (Test-Path $gdiplusReal)) { throw "gdiplus shim staging failed: $gdiplusReal missing (E2 WinSxS extraction did not land it)" }
$gdiplusRealHash = Get-Sha256 $gdiplusReal
if ($gdiplusRealHash -ne '5aa14b6da6f6a376a8fe43aa35a9e0fe95afd2e906c321f2d88baae25307e689') { throw "gdiplus shim staging failed: WinSxS GdiPlus.dll SHA256 mismatch: $gdiplusRealHash" }
Copy-Item -LiteralPath $gdiplusReal -Destination (Join-Path $office16 'gdiplus_sxs.dll')
Copy-Item -LiteralPath $gdiplusShim -Destination (Join-Path $office16 'gdiplus.dll')
$shimBytes = [IO.File]::ReadAllBytes((Join-Path $office16 'gdiplus.dll'))
if ($shimBytes[0] -ne 0x4d -or $shimBytes[1] -ne 0x5a) { throw 'gdiplus shim staging failed: Office16\gdiplus.dll is not an MZ executable' }
$shimPeOff = [BitConverter]::ToInt32($shimBytes, 0x3c)
$shimMachine = [BitConverter]::ToUInt16($shimBytes, $shimPeOff + 4)
if ($shimMachine -ne 0x014c) { throw "gdiplus shim staging failed: Office16\gdiplus.dll Machine is 0x$($shimMachine.ToString('x4')), expected 0x014c (I386) -- was it compiled with vcvarsall.bat x86, not x64?" }
Log 'gdiplus shim staged: Office16\gdiplus.dll (forwarder, 630 exports) + gdiplus_sxs.dll (real GdiPlus.dll 1.1.22621.1778, SHA256 verified)'
# --- content-gates-repair-43 B: oartgrfserver.dll A/B stub.
# Run 165: Word's last load attempt before its clean self-exit is
# OART.DLL (16.0.5449.1000) lazily loading oartgrfserver.dll,
# which exists nowhere in the slim Office package (search
# Office16;SYSTEM32, both 0xc0000034 -> 0xc0000135). Candidates:
# (A) this missing DLL, (B) TSF/CTF session init failure. Offline
# disassembly (content-gates-repair-43/oart-offline/REPORT.md):
# OART's lazy loader (0x10005d28) resolves exactly two exports,
# both by ordinal (1 = init, called from OART init 0x10004e43;
# 2 = shutdown, called from 0x10070222), no arguments, return
# values ignored; OART itself tolerates the load failing (thunk
# fallback 0x100283f0 is a plain ret 0). The stub returns success
# from both ordinals and marks itself with OARTGRFSERVER-STUB
# debug strings so ldr-snaps proves it loaded. Staged into
# Office16, the first hit of the loader search path OART uses
# (X:\Program Files\Office2016\Office16\oartgrfserver.dll).
# A/B discrimination tool only, NOT the formal fix: if Word
# survives with the stub, A is convicted and the real fix
# replaces this in a later round; if Word still self-exits,
# only "load failure itself" is exonerated (the stub is a no-op
# success and cannot stand in for the real ordinal 1's side
# effects). ---
$oartStub = Join-Path $root 'tools\oartgrfserver-stub\oartgrfserver.dll'
if (-not (Test-Path $oartStub)) { throw 'oartgrfserver stub missing: compile tools/oartgrfserver-stub/oartgrfserver.c first (CI does this in build.yml "Compile oartgrfserver-stub"; locally: vcvarsall.bat x86 && cl.exe /nologo /O2 /W4 /LD tools\oartgrfserver-stub\oartgrfserver.c /link /OUT:tools\oartgrfserver-stub\oartgrfserver.dll /MACHINE:X86)' }
Copy-Item -LiteralPath $oartStub -Destination (Join-Path $office16 'oartgrfserver.dll')
$oartBytes = [IO.File]::ReadAllBytes((Join-Path $office16 'oartgrfserver.dll'))
if ($oartBytes[0] -ne 0x4d -or $oartBytes[1] -ne 0x5a) { throw 'oartgrfserver stub staging failed: Office16\oartgrfserver.dll is not an MZ executable' }
$oartPeOff = [BitConverter]::ToInt32($oartBytes, 0x3c)
$oartMachine = [BitConverter]::ToUInt16($oartBytes, $oartPeOff + 4)
if ($oartMachine -ne 0x014c) { throw "oartgrfserver stub staging failed: Office16\oartgrfserver.dll Machine is 0x$($oartMachine.ToString('x4')), expected 0x014c (I386) -- was it compiled with vcvarsall.bat x86, not x64?" }
Log 'oartgrfserver stub staged: Office16\oartgrfserver.dll (repair-43 A/B discrimination, ordinals 1+2 no-op success)'
# content-gates-repair-12 E1: the repair-4 winword.exe.config experiment is
# REMOVED (single-variable test). run 119 Word still failed 14001 with the
# config in place, so the config is deleted to see whether the failure
# morphology changes without it. The block itself said: if the Word gate
# still fails with 14001, delete this block and the file. No policy route,
# no offxml.dll change, no WinSxS addition -- this is the only variable.
# Start-menu entries so Office is reachable from the shell.
$startMenu = Join-Path $overlay 'ProgramData\Microsoft\Windows\Start Menu\Programs'
New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
$wsh = New-Object -ComObject WScript.Shell
foreach ($app in @(@('Word', 'WINWORD.EXE'), @('Excel', 'EXCEL.EXE'), @('PowerPoint', 'POWERPNT.EXE'))) {
    $lnk = $wsh.CreateShortcut((Join-Path $startMenu "$($app[0]).lnk"))
    $lnk.TargetPath = "X:\Program Files\Office2016\Office16\$($app[1])"
    $lnk.WorkingDirectory = 'X:\Program Files\Office2016\Office16'
    $lnk.Save()
}
foreach ($lnkName in @('Word.lnk', 'Excel.lnk', 'PowerPoint.lnk')) {
    if (-not (Test-Path (Join-Path $startMenu $lnkName))) { throw "Office Start-menu shortcut missing: $lnkName" }
}
Log 'Office Start-menu shortcuts verified (Word/Excel/PowerPoint)'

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
# MPCManager security descriptor: MICPE-owned data file (see
# config/mpc-manager.reg header for source + SHA256). Written only when
# DWM is enabled; see the EnableDwm guard in Edit-MICPEHives.ps1.
$mpc = Join-Path $config 'mpc-manager.reg'
& (Join-Path $config 'Edit-MICPEHives.ps1') -HiveFolder $hiveFolder -InstallHiveFolder $installHiveFolder -MpcRegistryFile $mpc -DwmTier $DwmTier

# --- IME registry readback: the values Edit-MICPEHives.ps1 just wrote must
# read back correctly from the edited hive files, or the build fails here
# instead of shipping an IME whose TIP can never load. Logged to build.log.
# Default Mode is deliberately NOT changed here (already 0 = Chinese). ---
$imeChecks = @(
    @{ HiveFile = 'DEFAULT'; Mount = 'MICPE_VERIFY_DEFAULT'; Path = 'Software\Microsoft\InputMethod\Settings\CHS'; Name = 'Default Mode'; Expected = 0 },
    @{ HiveFile = 'DEFAULT'; Mount = 'MICPE_VERIFY_DEFAULT'; Path = 'Software\Microsoft\CTF\Assemblies\0x00000804\{34745C63-B2F0-4784-8B67-5E12C8701A31}'; Name = 'Default'; Expected = '{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}' },
    @{ HiveFile = 'DEFAULT'; Mount = 'MICPE_VERIFY_DEFAULT'; Path = 'Software\Microsoft\CTF\TIP\{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}\LanguageProfile\0x00000804\{FA550B04-5AD7-411F-A5AC-CA038EC515D7}'; Name = 'Enable'; Expected = 1 },
    # content-gates-repair-7 R7-IME-5: Preload + HiddenDummyLayouts were
    # never asserted (worker-a §2: both values are in the image today,
    # via the build write and the base DEFAULT respectively, so this is
    # readback coverage against a future base swap silently dropping
    # them, not a missing-key fix). Preload is what the tray shows.
    @{ HiveFile = 'DEFAULT'; Mount = 'MICPE_VERIFY_DEFAULT'; Path = 'Keyboard Layout\Preload'; Name = '1'; Expected = '00000804' },
    @{ HiveFile = 'DEFAULT'; Mount = 'MICPE_VERIFY_DEFAULT'; Path = 'Software\Microsoft\CTF\HiddenDummyLayouts'; Name = '00000804'; Expected = '00000804' }
    # content-gates-repair-4 FIX-IME-3: the two SYSTEM\Software\Microsoft\
    # CTF entries that used to follow here are DELETED with the dead keys
    # themselves (Edit-MICPEHives.ps1 SYSTEM block). HKLM\SYSTEM has no
    # Software subtree; nothing reads those keys. The DEFAULT entries
    # above are the live copy.
)
$loadedVerify = @()
try {
    foreach ($h in @('DEFAULT', 'SYSTEM', 'SOFTWARE')) {
        $file = Join-Path $hiveFolder $h
        & reg.exe load "HKLM\MICPE_VERIFY_$h" $file | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "reg.exe load MICPE_VERIFY_$h failed with $LASTEXITCODE" }
        $loadedVerify += "MICPE_VERIFY_$h"
    }
    foreach ($c in $imeChecks) {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$($c.Mount)\$($c.Path)")
        if (-not $key) { throw "IME readback failed: $($c.HiveFile)\$($c.Path) missing" }
        $value = $key.GetValue($c.Name)
        $key.Dispose()
        Log "IME readback: $($c.HiveFile)\$($c.Path) [$($c.Name)] = $value (expected $($c.Expected))"
        if ("$value" -ne "$($c.Expected)") { throw "IME readback mismatch: $($c.HiveFile)\$($c.Path) [$($c.Name)] = $value, expected $($c.Expected)" }
    }
    # content-gates-repair-4 FIX-IME-1A readback: the 3 COM CLSIDs ctfmon
    # needs (MsCtfMonitor task handler + ClassicLangBar + Language bar).
    # The -Critical copy in Edit-MICPEHives.ps1 already fails the build
    # if a key is missing in install.wim; this proves the keys landed in
    # the shipped SOFTWARE hive with an InProcServer32 pointing at the
    # right DLL. (Default) values are matched by DLL name, not by exact
    # string: the factory value is %SystemRoot%\system32\<dll> (verified
    # offline via regipy), and the match must survive that expansion form.
    $ctfmonClsids = @(
        @{ Clsid = '{01575CFE-9A55-4003-A5E1-F38D1EBDCBE1}'; Dll = 'MsCtfMonitor.dll' },
        @{ Clsid = '{3318360C-1AFC-4D09-A86B-9F9CB6DCEB9C}'; Dll = 'msutb.dll' },
        @{ Clsid = '{540D8A8B-1C3F-4E32-8132-530F6A502090}'; Dll = 'msutb.dll' }
    )
    foreach ($entry in $ctfmonClsids) {
        $inproc = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("MICPE_VERIFY_SOFTWARE\Classes\CLSID\$($entry.Clsid)\InProcServer32")
        if (-not $inproc) { throw "IME readback failed: SOFTWARE\Classes\CLSID\$($entry.Clsid)\InProcServer32 missing" }
        $server = $inproc.GetValue('')
        $inproc.Dispose()
        Log "IME readback: SOFTWARE\Classes\CLSID\$($entry.Clsid)\InProcServer32 = $server (expected $($entry.Dll))"
        if (-not $server -or "$server" -notmatch [regex]::Escape($entry.Dll)) { throw "IME readback mismatch: SOFTWARE\Classes\CLSID\$($entry.Clsid)\InProcServer32 = $server, expected $($entry.Dll)" }
    }
    # content-gates-repair-7 R-A4: MMDeviceEnumerator COM registration
    # readback (worker-b §1.4 L1). The factory SOFTWARE hive HAS
    # Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E} (InProcServer32
    # = %SystemRoot%\System32\MMDevApi.dll, ThreadingModel Both -- verified
    # offline via regipy against the factory hive AND the shipped
    # sample SOFTWARE, which already carries it from the base image), but
    # no build step ever copied or asserted it (repo-wide grep: zero
    # hits), so a base swap could silently drop it and every COM audio
    # client would fail at CoCreateInstance with REGDB_E_CLASSNOTREG --
    # the exact run-118 TIP-CLSID failure shape. Edit-MICPEHives.ps1 now
    # copies it -Critical; this proves it landed with its InProcServer32.
    $mmdEnum = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('MICPE_VERIFY_SOFTWARE\Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}\InProcServer32')
    if (-not $mmdEnum) { throw 'Audio readback failed: SOFTWARE\Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}\InProcServer32 missing (MMDeviceEnumerator unregistered)' }
    $mmdServer = $mmdEnum.GetValue('')
    $mmdEnum.Dispose()
    Log "Audio readback: SOFTWARE\Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}\InProcServer32 = $mmdServer (expected MMDevAPI.dll)"
    if (-not $mmdServer -or "$mmdServer" -notmatch [regex]::Escape('MMDevAPI.dll')) { throw "Audio readback mismatch: MMDeviceEnumerator InProcServer32 = $mmdServer, expected MMDevAPI.dll" }
    # Text Input Management Service readback (diag-ime.md §6 P0-2): run 111
    # shipped InputService.dll with the MiniNT patch but no service key at
    # all, so ctfmon could never start. At least one of the two historical
    # service names must exist, with Start=2 and an AllowStart entry.
    # CORRECTION (run 112, build 48115445215): the diagnostic's claim that
    # Parameters\ServiceDll must point at InputService.dll is wrong -- the
    # factory value in install.wim is C:\Windows\System32\TabSvc.dll (the
    # service host; InputService.dll is the TextInputServer implementation
    # it loads, not the service DLL). The readback therefore LOGS the
    # ServiceDll value but does not assert its content; the host DLL itself
    # is guaranteed by config/ime-files.txt + the $required assertion.
    $imeSvcLanded = $null
    foreach ($svc in @('TextInputManagementService', 'TabletInputService')) {
        $svcKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("MICPE_VERIFY_SYSTEM\ControlSet001\Services\$svc")
        if ($svcKey) {
            $start = $svcKey.GetValue('Start')
            $svcKey.Dispose()
            Log "IME service readback: SYSTEM\ControlSet001\Services\$svc present, Start=$start"
            if ("$start" -ne '2') { throw "IME service readback mismatch: $svc Start=$start, expected 2" }
            $allowKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("MICPE_VERIFY_SYSTEM\Setup\AllowStart\$svc")
            if (-not $allowKey) { throw "IME service readback failed: Setup\AllowStart\$svc missing" }
            $allowKey.Dispose()
            $paramsKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("MICPE_VERIFY_SYSTEM\ControlSet001\Services\$svc\Parameters")
            if ($paramsKey) {
                $dll = $paramsKey.GetValue('ServiceDll')
                $paramsKey.Dispose()
                # Log-only: the factory value is TabSvc.dll, not
                # InputService.dll (see the correction note above); asserting
                # the content here failed run 112 on a correct image.
                Log "IME service readback: $svc Parameters ServiceDll=$dll"
            } else {
                Log "IME service readback: $svc has no Parameters subkey (ServiceDll check skipped)"
            }
            $imeSvcLanded = $svc
            break
        }
    }
    if (-not $imeSvcLanded) { throw 'IME service readback failed: neither TextInputManagementService nor TabletInputService exists in the SYSTEM hive' }
    Log "IME service readback passed ($imeSvcLanded landed, Start=2, AllowStart present)"
    # Svchost group readback (run 114 root cause): the Text Input
    # Management Service key + Start=2 + AllowStart all landed, but
    # LocalSystemNetworkRestricted did not list the service, so SCM never
    # hosted it and ctfmon never started. The group value must contain it.
    $svchostKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('MICPE_VERIFY_SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost')
    if (-not $svchostKey) { throw 'Svchost readback failed: SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost missing' }
    $lsnr = $svchostKey.GetValue('LocalSystemNetworkRestricted')
    $svchostKey.Dispose()
    Log "Svchost readback: LocalSystemNetworkRestricted = $($lsnr -join ',')"
    if (-not $lsnr -or $lsnr -notcontains 'TextInputManagementService') { throw 'Svchost readback failed: LocalSystemNetworkRestricted does not list TextInputManagementService' }
    # content-gates-repair-17 A: loader-snaps IFEO readback. The
    # Edit-MICPEHives.ps1 SOFTWARE edit writes IFEO GlobalFlag=2
    # (FLG_SHOW_LDR_SNAPS) for WINWORD.EXE and EXCEL.EXE -- plus
    # SNDVOL.EXE since content-gates-repair-20 C (run 141 sndvol
    # loader trace, input-probe.cmd section 22); the loader
    # only emits its DbgPrint trace when that value is in the hive
    # at process creation. A flag that never landed would make
    # ldr-snaps.exe report zero debug strings with no other
    # symptom, so this fails the build instead of shipping an
    # image whose section 20 / section 22 can only prove nothing.
    # All three keys must exist with GlobalFlag exactly 2.
    foreach ($ifeoExe in @('WINWORD.EXE', 'EXCEL.EXE', 'SNDVOL.EXE', 'EasyGhost.exe', 'KeyBoard.exe')) {
        $ifeoKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("MICPE_VERIFY_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\$ifeoExe")
        if (-not $ifeoKey) { throw "Loader-snaps readback failed: SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\$ifeoExe missing" }
        $ifeoFlag = $ifeoKey.GetValue('GlobalFlag')
        $ifeoKey.Dispose()
        Log "Loader-snaps readback: IFEO $ifeoExe GlobalFlag=$ifeoFlag (expected 2)"
        if ("$ifeoFlag" -ne '2') { throw "Loader-snaps readback mismatch: IFEO $ifeoExe GlobalFlag=$ifeoFlag, expected 2 (FLG_SHOW_LDR_SNAPS)" }
    }
    # TIP CLSID existence in install.wim SOFTWARE, LOG-ONLY (run 114
    # offline check: the CLSID was absent from the shipped SOFTWARE hive;
    # whether the factory install image has it decides if a copy is even
    # possible. No throw: this round only records the fact.)
    # Content-gates-repair-3: also read the CLSID's LocalServer32
    # (Default) value -- the out-of-proc server exe COM must launch for
    # the TIP (Microsoft Pinyin is a local server, ChsIME.exe; there is
    # NO InProcServer32 in install.wim SOFTWARE, verified offline via
    # regipy). The copy in Edit-MICPEHives.ps1 is -Critical, so a missing
    # CLSID in install.wim already fails the build there; this probe only
    # resolves which file the key points at, and the boot.wim assertion
    # below checks that file is actually in the shipped image (a copied
    # key pointing at a missing exe would still leave the TIP unloadable).
    # NOTE: only the build-time path resolution is mapped here; the
    # LocalServer32 value itself is NOT rewritten -- its X: prefix is
    # the PE system drive at runtime and is correct as-is.
    $script:TipLocalServerPath = $null
    $installSoftware = Join-Path $installHiveFolder 'SOFTWARE'
    if (Test-Path -LiteralPath $installSoftware) {
        & reg.exe load "HKLM\MICPE_VERIFY_INSTALL_SOFTWARE" $installSoftware | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $loadedVerify += 'MICPE_VERIFY_INSTALL_SOFTWARE'
            $tipKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('MICPE_VERIFY_INSTALL_SOFTWARE\Classes\CLSID\{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}')
            if ($tipKey) {
                $tipKey.Dispose()
                Log 'TIP CLSID probe: install SOFTWARE Classes\CLSID\{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E} PRESENT'
                $localServerKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('MICPE_VERIFY_INSTALL_SOFTWARE\Classes\CLSID\{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}\LocalServer32')
                if ($localServerKey) {
                    $tipLocalServer = $localServerKey.GetValue('')
                    $localServerKey.Dispose()
                    if ($tipLocalServer) {
                        Log "TIP CLSID LocalServer32: $tipLocalServer"
                        $script:TipLocalServerPath = ("$tipLocalServer" -replace '(?i)^(%SystemRoot%|X:\\Windows|C:\\Windows)', '\Windows') -replace '/', '\'
                        Log "TIP CLSID LocalServer32 resolved boot.wim path: $($script:TipLocalServerPath)"
                    } else {
                        Log 'TIP CLSID LocalServer32: (Default) value empty in install SOFTWARE (log-only)'
                    }
                } else {
                    Log 'TIP CLSID LocalServer32: subkey missing in install SOFTWARE (log-only)'
                }
            }
            else { Log 'TIP CLSID probe: install SOFTWARE Classes\CLSID\{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E} ABSENT (log-only)' }
        } else {
            Log "TIP CLSID probe skipped: reg.exe load MICPE_VERIFY_INSTALL_SOFTWARE failed with $LASTEXITCODE"
        }
    } else {
        Log 'TIP CLSID probe skipped: install SOFTWARE hive not found'
    }
    # content-gates-repair-9 worker-a (report-a-sxs.md §1): SxS store
    # readback. Run 125 proved files + manifests + Winners are NOT
    # enough for 14001 -- the sibling IsolatedSxSAssemblies key was
    # missing every x86 P0 value in the shipped image, and the SMI
    # tree was missing its whole x86 half. Edit-MICPEHives.ps1 now
    # copies both; this proves they landed in the shipped SOFTWARE
    # hive. Pattern-based (same 6 patterns as the copy): each pattern
    # must match at least one value, so a future install.wim re-pin
    # that renames an assembly fails loudly here instead of shipping
    # a partial store. The SMI gate is the x86 settings-2011 subtree
    # (sxs.dll reads SMI\WinSxS Settings at activation).
    # Content-gates-repair-10 correction (diag-round10-offline.md
    # §1.3): this block stays count-based ON PURPOSE. The per-value
    # byte-for-byte proof already happens inside
    # Copy-InstallIsolatedSxSAssembliesX86 (Edit-MICPEHives.ps1,
    # type + length + all bytes per value, build-126.log 9/9
    # passed); re-comparing the same hive files here would only
    # re-prove the copy. The byte gate that was actually missing
    # lives on the FINAL boot.wim below ("final-wim readback"):
    # SOFTWARE re-extracted from the shipped boot.wim, SHA256
    # against the Appendix A expectation table.
    $isoKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('MICPE_VERIFY_SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\IsolatedSxSAssemblies')
    if (-not $isoKey) { throw 'SxS readback failed: SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\IsolatedSxSAssemblies missing' }
    $isoNames = @($isoKey.GetValueNames())
    $isoKey.Dispose()
    $isoPatterns = @(
        'x86_microsoft.windows.systemcompatible_*',
        'x86_microsoft.windows.isolationautomation_*',
        'x86_microsoft.windows.i..utomation.proxystub_*',
        'x86_microsoft.windows.common-controls_*',
        'x86_microsoft.windows.c..-controls.resources_*_en-us_*',
        'x86_microsoft.windows.c..-controls.resources_*_zh-cn_*'
    )
    foreach ($pattern in $isoPatterns) {
        $hits = @($isoNames | Where-Object { $_ -like $pattern })
        Log "SxS readback: IsolatedSxSAssemblies pattern $pattern matched $($hits.Count) value(s)"
        if ($hits.Count -eq 0) { throw "SxS readback failed: IsolatedSxSAssemblies pattern matched nothing in shipped SOFTWARE: $pattern" }
    }
    $smiX86 = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('MICPE_VERIFY_SOFTWARE\Microsoft\Windows\CurrentVersion\SMI\WinSxS Settings\x86_microsoft-windows-settings-2011_31bf3856ad364e35_none_d53df90658ea41e6')
    if (-not $smiX86) { throw 'SxS readback failed: SOFTWARE\Microsoft\Windows\CurrentVersion\SMI\WinSxS Settings\x86_microsoft-windows-settings-2011_31bf3856ad364e35_none_d53df90658ea41e6 missing (x86 SMI half not copied)' }
    $smiX86.Dispose()
    Log 'SxS readback passed: IsolatedSxSAssemblies x86 P0 + resources values and x86 SMI settings present in shipped SOFTWARE'
    Log 'IME registry readback passed (Default Mode=0, Pinyin TIP enabled in DEFAULT, ctfmon CLSIDs present in SOFTWARE)'
} finally {
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    foreach ($mount in $loadedVerify) {
        foreach ($attempt in 1..5) {
            & reg.exe unload "HKLM\$mount" | Out-Null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 2
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
    }
}

# --- Hard-call aliases (content-gates-repair-45, v0.5.0 layout) ---
# explorer.exe aliases point at the shell core: PExplorer parses
# explorer-style command lines (ExplorerCmd::ParseCmdLine handles
# /select etc.), so programs shelling out to explorer.exe reach
# the core. taskmgr.exe must point at the task-manager component,
# NOT the core: the v0.4.0 single exe dispatched on argv0, the
# v0.5.0 core does not -- taskmgr.exe -> core would start a
# second shell instance instead of the task manager. The core's
# own taskbar/start-menu task-manager entries launch the sibling
# MICPE-TaskMgr.exe directly (MicpeLaunchTaskMgr), so this alias
# covers external callers (Ctrl+Shift+Esc handlers, scripts,
# the qemu-verify shell stage launching `taskmgr`).
$shellExe = Join-Path $components 'MICPE-Shell.exe'
$taskMgrExe = Join-Path $components 'MICPE-TaskMgr.exe'
New-Item -ItemType HardLink -Path (Join-Path $overlay 'Windows\explorer.exe') -Target $shellExe | Out-Null
New-Item -ItemType HardLink -Path (Join-Path $system32 'explorer.exe') -Target $shellExe | Out-Null
New-Item -ItemType HardLink -Path (Join-Path $system32 'taskmgr.exe') -Target $taskMgrExe | Out-Null

# --- Export, update, verify, assert ---
Invoke-BuildTool $wimlib @('export', $BaseBootWim, '1', $wim, 'MICPE', 'MICPE x64 zh-CN',
    '--boot', '--compress=LZX', '--check', '--quiet')
$wimCommands = @(
    'delete --force /Windows/explorer.exe'
    'delete --force /Windows/System32/explorer.exe'
    'delete --force /Windows/System32/taskmgr.exe'
    ('add --no-acls "{0}" /' -f $overlay)
)
$themecplMun = Join-Path (Split-Path $system32) 'SystemResources\themecpl.dll.mun'
$themecplDll = Join-Path $system32 'themecpl.dll'
if ((Test-Path -LiteralPath $themecplMun) -and -not (Test-Path -LiteralPath $themecplDll)) {
    Copy-Item -LiteralPath $themecplMun -Destination $themecplDll -Force
}
if (-not (Test-Path -LiteralPath $themecplDll)) { throw 'repair-171 themecpl.dll assertion failed' }
$wimCommands | & $wimlib update $wim 1 --rebuild --check --quiet
if ($LASTEXITCODE -ne 0) { throw "wimlib update failed with exit code $LASTEXITCODE" }
Invoke-BuildTool $wimlib @('verify', $wim, '--quiet')

$finalPaths = & $wimlib dir $wim 1
$required = @(
    '\Windows\System32\MICPE\MICPE-Shell\MICPE-Shell.exe',
    # content-gates-repair-45: v0.5.0 sibling components + config.
    # The core resolves these relative to its own directory, so a
    # missing one is a dead menu entry in PE -- assert each in the
    # final image, same as the old hook-dll assertion.
    '\Windows\System32\MICPE\MICPE-Shell\MICPE-TaskMgr.exe',
    '\Windows\System32\MICPE\MICPE-Shell\MICPE-Settings.exe',
    '\Windows\System32\MICPE\MICPE-Shell\MICPE-Panels.exe',
    '\Windows\System32\MICPE\MICPE-Shell\MICPE-Archive.exe',
    '\Windows\System32\MICPE\MICPE-Shell\MICPEShellthemes.mic',
    '\Windows\System32\MICPE\MICPE-Shell\MICPE-Explorer.exe',
    '\Windows\System32\MICPE\MICPE-Shell\wallpaper.jpg',
    '\Windows\System32\winpeshl.ini',
    '\Windows\System32\prep.cmd',
    '\Windows\System32\shell-launch.exe',
    '\Windows\System32\dwmapi.dll',
    '\Windows\System32\config\SYSTEM',
    '\Windows\System32\config\SOFTWARE',
    '\Windows\System32\config\DEFAULT',
    '\Windows\explorer.exe',
    '\Windows\System32\explorer.exe',
    '\Windows\System32\taskmgr.exe',
    '\Windows\System32\Ctfmon.exe',
    '\Windows\System32\msctf.dll',
    # repair-123: msctfp.dll is the TF proxy/stub DLL behind
    # ProxyStubClsid32 {B5F8FB3B}; run 257 proved every
    # cross-process TF QI fails E_NOINTERFACE without it.
    '\Windows\System32\msctfp.dll',
    # repair-126: ChsIME DS engine DLLs (ChsPinyinDS/
    # ChsProxyDS/ServiceDS) import profapi.dll,
    # msvcp110_win.dll and winhttp.dll; only SysWOW64
    # copies were shipped, so the x64 TIP object
    # degraded to a bare IUnknown (run 260).
    '\Windows\System32\profapi.dll',
    '\Windows\System32\msvcp110_win.dll',
    '\Windows\System32\winhttp.dll',
    # content-gates-repair-4 FIX-IME-4: msutb.dll + MsCtfMonitor.dll are
    # ctfmon's direct chain (MsCtfMonitor statically imports msutb; both
    # are in config/ime-files.txt) but were never asserted.
    '\Windows\System32\msutb.dll',
    '\Windows\System32\MsCtfMonitor.dll',
    '\Windows\System32\InputService.dll',
    '\Windows\System32\TabSvc.dll',
    # content-gates-repair-7 R7-IME-6: delay-import targets of
    # MsCtfMonitor.dll / msutb.dll (worker-a §1.3) plus WMIC.exe, the
    # R4 watchdog's kill tool. dwmapi.dll + msctf.dll were already
    # asserted above; all four were present but unasserted, so a
    # regression would have shipped silently.
    '\Windows\System32\imm32.dll',
    '\Windows\System32\wtsapi32.dll',
    '\Windows\System32\winsta.dll',
    '\Windows\System32\wbem\WMIC.exe',
    '\Windows\System32\sc.exe',
    # content-gates-repair-44: sc.exe.mui pair -- without the MUI
    # sc.exe prints nothing in this PE (its strings live in the
    # MUI; user real-PE 2026-12-13 sc queryex zero output).
    # Extracted from install.wim via config/tools-files.txt.
    '\Windows\System32\zh-CN\sc.exe.mui',
    # repair-158: shell32.dll comes from install.wim; its zh-CN
    # MUI must match or desktop verbs fall back to English
    # (user VMware run 291 frame: Display/Personalize).
    '\Windows\System32\zh-CN\shell32.dll.mui',
    '\Windows\System32\Display.dll',
    # repair-172: TabSvc.dll imports HID.DLL. hid.dll is in the
    # PE base (Test-InBase filters it from extraction), so assert
    # it in the final image rather than the overlay.
    '\Windows\System32\hid.dll',
    '\Windows\System32\drivers\kbdhid.sys',
    '\Windows\System32\drivers\hidusb.sys',
    # repair-178: HID binding INF + class driver in final image
    '\Windows\System32\drivers\kbdclass.sys',
    '\Windows\INF\keyboard.inf',
    '\Windows\INF\input.inf',
    '\Windows\System32\zh-CN\Display.dll.mui',
    '\Windows\SystemResources\themecpl.dll.mun',
    '\Windows\System32\zh-CN\themecpl.dll.mui',
# repair-171: run 306 menu: Display verb localized (Display.dll
# present) but Personalize stayed English: @themecpl.dll,-10
# resolves through themecpl.dll, which exists only as a .mun
# resource file in install.wim; the PE loader does not follow
# the .mun redirect for a missing DLL file. Materialize the
# .mun as System32\themecpl.dll so the indirect-string load
# succeeds and the zh-CN MUI applies.
    '\Windows\System32\en-US\sc.exe.mui',
    '\Windows\System32\tasklist.exe',
    # content-gates-repair-33: taskkill.exe, the §23 Word-cleanup
    # fallback (wmic terminate does not kill Word in this PE, run
    # 154); extracted from install.wim via config/tools-files.txt.
    '\Windows\System32\taskkill.exe',
    # content-gates-repair-44: findstr.exe for real-hardware
    # diagnosis (absent since run 105; the user's 2026-12-13
    # real-PE session had no filtering path -- tasklist /fi is
    # unsupported in this PE too); extracted from install.wim via
    # config/tools-files.txt.
    '\Windows\System32\findstr.exe',
    # content-gates-repair-44: notepad.exe, the IME gate's editor
    # (qemu_verify.py launches it via Win+R and types nihao) and
    # the real-PE user's only text editor. It ships in the base
    # boot.wim and CI proves it runs, but nothing asserted it --
    # the same implicit-dependency class as CoreMessaging.dll.
    # Asserted here, deliberately NOT extracted from install.wim:
    # the base's classic notepad is the CI-proven one, and the
    # Win11 install.wim notepad.exe is an AppX-redirect stub risk.
    # (The user's 2026-12-13 "no notepad" report is the
    # MICPE-Shell v0.4.0 entry side, not a missing file.)
    '\Windows\System32\notepad.exe',
    # repair-67: shell start-menu seed targets (v0.5.0 seeds
    # existence-check each target; the builder commits to
    # these being present so no seed is silently skipped --
    # user real-PE 2026-12-14: regedit missing). PowerShell
    # is the documented exception (no .NET in this PE; the
    # shell skips that seed by design).
    '\Windows\regedit.exe',
    '\Windows\zh-CN\regedit.exe.mui',
    '\Windows\System32\cmd.exe',
    # content-gates-repair-8 (worker-c): the native-beep BEL file the
    # build writes to the overlay above; input-probe.cmd §12 and
    # qemu_verify.py both `type` it to trigger a real audio stream.
    '\Windows\Temp\bel.txt',
    # content-gates-repair-13 B: native COM probe exe (compiled in CI
    # from tools/com-probe/com-probe.c, staged into System32 above);
    # input-probe.cmd section 18 runs it for the raw HRESULTs.
    '\Windows\System32\com-probe.exe',
    # content-gates-repair-14 C: native ctfmon watch exe (compiled in
    # CI from tools/ctfmon-watch/ctfmon-watch.c, staged into System32
    # above); input-probe.cmd section 19 runs it for the first-8s
    # module-load replay.
    '\Windows\System32\ctfmon-watch.exe',
    # content-gates-repair-23 B: native ctfmon debugger exe
    # (compiled in CI from tools/ctfmon-dbg/ctfmon-dbg.c, staged
    # into System32 above); input-probe.cmd section 19 runs it
    # after the watch replay for the exception-event fault-module
    # capture (Report.wer is dead as a source, run 144).
    '\Windows\System32\ctfmon-dbg.exe',
    # content-gates-repair-17 A: loader-snaps capture exe (compiled
    # in CI from tools/ldr-snaps/ldr-snaps.c, staged into System32
    # above); input-probe.cmd section 20 runs it for the Word
    # 0xc0000135 missing-DLL name, and qemu_verify.py runs it for
    # Word + Excel in the Office stage.
    '\Windows\System32\ldr-snaps.exe',
    # content-gates-repair-17 C: native sndvol watch exe (compiled in
    # CI from tools/sndvol-watch/sndvol-watch.c, staged into System32
    # above); input-probe.cmd section 21 runs it for the first-10s
    # module-load replay + exit code.
    '\Windows\System32\sndvol-watch.exe',
    # content-gates-repair-44: Mso localized-library discrimination
    # probe exe (compiled in CI from tools/mso-probe/mso-probe.c,
    # x86, staged into System32 above); input-probe.cmd runs it
    # for the Mso20 ordinal 1483 verdict + ordinal 1060 wzPath.
    '\Windows\System32\mso-probe.exe',
    # content-gates-repair-23 A: blank-dialog census exe (compiled in
    # CI from tools/dlg-watch/dlg-watch.c, staged into System32
    # above); input-probe.cmd section 23 runs it while Word's blank
    # dialog is up, for the window class / title / owner PID.
    '\Windows\System32\dlg-watch.exe',
    # Audio stack (diag-audio-probe.md §1.8 R-A3): run 108 verified all
    # seven in the image; assert them so a regression fails the build.
    '\Windows\System32\SndVol.exe',
    '\Windows\System32\audiodg.exe',
    '\Windows\System32\AudioEndpointBuilder.dll',
    '\Windows\System32\audiosrv.dll',
    '\Windows\System32\MMDevAPI.dll',
    '\Windows\System32\drivers\HdAudio.sys',
    '\Windows\System32\drivers\hdaudbus.sys',
    # content-gates-repair-4 FIX-AUD-3: HdAudio.sys runtime dependencies.
    # Verified present in install.wim (wimlib dir, 22631.2428) AND in the
    # extraction list config/audio-files.txt (same list HdAudio.sys /
    # hdaudbus.sys already ship from, both asserted above and green in
    # run 118), so they land in the image the same way.
    '\Windows\System32\drivers\portcls.sys',
    '\Windows\System32\drivers\drmk.sys',
    '\Windows\System32\drivers\ks.sys',
    # NOTE: the WOW64 $required entries live in the conditional block below
    # (active now that the flag is $false); do not re-add them here.
    # NOTE: api-ms-win-crt-runtime-l1-1-0.dll is deliberately NOT asserted.
    # It is an API-set forwarder: the loader resolves the api-ms-win-crt-*
    # contract through the API-set schema to ucrtbase.dll (already asserted
    # above), so the stub file itself is not required at runtime. And the
    # stub is genuinely absent from this image's install.wim: run
    # 47810870672 logged "Skipped (wildcard matched nothing in install.wim):
    # /Windows/SysWOW64/api-ms-win-*.dll" while other wildcards matched, so
    # the /Windows/SysWOW64/api-ms-win-*.dll entry in config/wow64-files.txt
    # expands to nothing. Asserting the file here contradicted the :208
    # comment and failed the build; removed, not papered over with a
    # fabricated source. (Same for ext-ms-win-*.dll, never asserted.)
    '\Windows\InputMethod\CHS\ChsPinyin.lex',
    '\Program Files\Office2016\Office16\WINWORD.EXE',
    # content-gates-repair-12 E1: winword.exe.config REMOVED (see the
    # Office extraction above) -- do not re-assert it here, or the build
    # would fail on the file this experiment deliberately deletes.
    '\Program Files\Office2016\Office16\EXCEL.EXE',
    '\Program Files\Office2016\Office16\POWERPNT.EXE'
)
# WOW64 file assertions run when the WOW64 files are enabled
# (flag $false since user decision 2026-12-08); see the flag above.
if (-not $script:DiagSkipWow64) {
    $required += @(
        '\Windows\System32\wow64.dll',
        '\Windows\System32\wow64win.dll',
        '\Windows\System32\wow64cpu.dll',
        '\Windows\SysWOW64\ntdll.dll',
        '\Windows\SysWOW64\kernel32.dll',
        '\Windows\SysWOW64\KernelBase.dll',
        '\Windows\SysWOW64\user32.dll',
        '\Windows\SysWOW64\gdi32.dll',
        '\Windows\SysWOW64\gdi32full.dll',
        '\Windows\SysWOW64\win32u.dll',
        '\Windows\SysWOW64\advapi32.dll',
        '\Windows\SysWOW64\ole32.dll',
        '\Windows\SysWOW64\oleaut32.dll',
        '\Windows\SysWOW64\combase.dll',
        '\Windows\SysWOW64\shell32.dll',
        '\Windows\SysWOW64\msvcrt.dll',
        '\Windows\SysWOW64\ucrtbase.dll',
        '\Windows\SysWOW64\comctl32.dll',
        '\Windows\SysWOW64\msctf.dll',
        '\Windows\SysWOW64\imm32.dll',
        '\Windows\SysWOW64\vcruntime140.dll',
        '\Windows\SysWOW64\msvcp140.dll',
        # x86 Common-Controls 6.0 assembly manifest (diag-word-sxs.md §4.2):
        # exact version 6.0.22621.2361 as shipped in run 111's WinSxS
        # directory. If a later install.wim bumps the version this fails
        # explicitly with the new version in the log -- that is wanted.
        # The x86 policy manifest is NOT asserted yet: step 0 must first
        # prove install.wim actually contains it.
        '\Windows\WinSxS\Manifests\x86_microsoft.windows.common-controls_6595b64144ccf1df_6.0.22621.2361_none_6ec005ac87ff2149.manifest'
    )
}
if ($DwmTier -ne 'Off') {
    # Repair-190: closure readback in the shipped boot.wim (Files tier
    # included -- files must land even though DWM stays off).
    # Repair-193: dwm.exe/dwminit are bisect-commented in
    # dwm-files.txt; assert the still-listed closure members.
    # Repair-194: dwm.exe back in, dwminit still out.
    # Repair-195: dwminit restored (Reg-tier test).
    # Repair-196: dwminit out of System32 again; probe copy at
    # System32\MICPE\dwminit-probe.dll (asserted below).
    $required += '\Windows\System32\dwm.exe'
    $required += '\Windows\System32\MICPE\dwminit-probe.dll'
    $required += '\Windows\System32\dwmcore.dll'
    $required += '\Windows\System32\uDWM.dll'
    $required += '\Windows\System32\dcomp.dll'
    $required += '\Windows\System32\themeservice.dll'
    $required += '\Windows\System32\zh-CN\dwmcore.dll.mui'
}
# TIP CLSID server exe (content-gates-repair-3): the LocalServer32 target
# resolved from install.wim in the probe above must be in the shipped
# boot.wim, or the copied CLSID key points at a missing file and the TIP
# still cannot load. Throws: a missing server exe is a build failure, not
# a log-only note. If the probe could not resolve a path at all (install
# hive unreadable), the check is skipped and the probe lines say why.
if ($script:TipLocalServerPath) {
    if ($finalPaths -notcontains $script:TipLocalServerPath) { throw "boot.wim assertion failed, TIP CLSID LocalServer32 target missing: $($script:TipLocalServerPath)" }
    Log "TIP CLSID LocalServer32 target present in boot.wim: $($script:TipLocalServerPath)"
} else {
    Log 'TIP CLSID LocalServer32 target not resolved from install.wim; boot.wim file check skipped (see probe lines above)'
}
$missing = @($required | Where-Object { $finalPaths -notcontains $_ })
if ($missing.Count -gt 0) { throw "boot.wim assertion failed, missing: $($missing -join ', ')" }
Log "boot.wim file assertions passed ($($required.Count) paths)"

# --- content-gates-repair-8 (worker-c): 32-bit SxS activation-chain
# assertions. Run 122 proved the x86 SxS infrastructure itself broken
# (charmap, required CC 6.0.0.0, fails with the same 14001 as Word),
# but the build never proved the x86 assembly FILES actually landed
# in the shipped boot.wim: only the Manifests manifest is in $required
# above, and SysWOW64\sxs.dll (the SxS loader itself, in
# wow64-files.txt) was never asserted anywhere. This block closes
# that gap with BUILD-TIME evidence only: it asserts, against the
# final boot.wim listing, exactly the x86 SxS entries the extraction
# list already contains (no fabricated paths, no policy route -- the
# x86 policy assembly does not exist in install.wim; run 122 log:
# both x86 policy wildcards matched nothing).
# (worker-d) The set is the full WimBuilder2 SysWOW64_Basic chain,
# not common-controls alone: worker-d proved sxs.dll resolves
# Microsoft.Windows.SystemCompatible on every activation (its own
# string: "SXS.DLL: assembly Microsoft.Windows.SystemCompatible is
# not found!"), and SystemCompatible requires IsolationAutomation,
# which requires its ProxyStub -- all three were absent in run 122,
# as were the 5.82 common-controls and en-us/zh-cn resources
# assemblies. (repair-13 worker-a, E2) GdiPlus joins the set as WinSxS
# assembly copies ONLY: run 131 proved Word/Excel/charmap all sit at
# 0xc0000135 once SxS activation passes, and the static chain is
# EXCEL.EXE -> oart.dll -> gdiplus.dll with no gdiplus.dll in
# SysWOW64. The SysWOW64 files stay banned -- (SysWOW64/ntdll.dll,
# gdiplus.dll) is a proven 0xC000021A bluescreen trigger, and the
# hard assertion below fails the build if either SysWOW64 file ever
# lands. Whether the loader's SxS probing picks the WinSxS copy up
# for oart.dll's plain import is the open mechanism question of this
# round (no Office manifest references Microsoft.Windows.GdiPlus;
# gdiplus.dll is a KnownDLL in the base PE SYSTEM hive) -- the QEMU
# Word/Excel gate decides, not this block.
# (repair-14 worker-a, H1) E2 is now FALSIFIED: run 134 landed the
# WinSxS copies (Extracting 273) and Word/Excel/charmap still sit at
# 0xc0000135, so SxS probing does NOT pick the WinSxS copy up for
# oart.dll's plain import -- as the E2 report warned. The WinSxS
# copies stay (they are the real bytes the H1 shim forwards to), and
# H1 stages a forwarder shim + real-bytes copy into the Office
# application directory instead; the H1 assertions sit below, next
# to the ban. The KnownDLL question is answered in
# content-gates-repair-14/report-a-word-h1.md §2: the KnownDLL
# section object for gdiplus cannot exist at boot (no
# SysWOW64\gdiplus.dll for smss to map), so the loader falls through
# to the standard search order, application directory first -- but
# that is inferred from the image's own boot history, not observed
# on a running Windows, so the QEMU Word/Excel gate is still the
# arbiter for H1 as well.
$finalSet = @{}
foreach ($p in $finalPaths) { $finalSet[$p.ToLowerInvariant()] = $true }
function Test-InFinal([string]$wimPath) {
    $lower = $wimPath.Replace('/', '\').ToLowerInvariant()
    if ($finalSet.ContainsKey($lower)) { return $true }
    # Directory entries (the assembly dir itself): pass when any final
    # path lives under it -- wimlib dir lists files, not every dir.
    foreach ($f in $finalPaths) { if ($f.ToLowerInvariant().StartsWith($lower + '\')) { return $true } }
    return $false
}
# (worker-d) install.wim presence of the SystemCompatible chain, so
# the log answers whether the source even has these assemblies before
# the hard assertion below can blame the extraction.
# (repair-13 worker-a, E2) gdiplus rides the same log line: the
# source must have the x86 1.0/1.1 + wow64 systemcopy assemblies.
$sxsChainInstall = @($installPaths | Where-Object { $_ -match 'isolationautomation|systemcompatible|gdiplus' })
Log "SxS chain in install.wim: isolationautomation/systemcompatible/gdiplus paths ($($sxsChainInstall.Count))"
$sxsExpected = @($sourcePaths | Where-Object { $_ -match 'WinSxS.*(x86_microsoft\.windows\.(common-controls|isolationautomation|i\.\.utomation\.proxystub|systemcompatible|c\.\.-controls\.resources|gdiplus)|wow64_microsoft\.windows\.gdiplus\.systemcopy|x86_microsoft\.vc(80|90)\.crt|x86_policy\.(8|9)\.0\.microsoft\.vc(80|90)\.crt|x86_microsoft-windows-servicingstack)' })
Log "SxS x86 Win32-assembly entries expected in final boot.wim ($($sxsExpected.Count)):"
foreach ($p in $sxsExpected) { Log "  SxS expected: $($p.Replace('/', '\'))" }
$sxsMissing = @($sxsExpected | Where-Object { -not (Test-InFinal $_) })
if ($sxsMissing.Count -gt 0) { throw "boot.wim SxS assertion failed, x86 SxS assembly entries missing from final boot.wim: $($sxsMissing -join ', ')" }
# sxs.dll is the SxS loader for 32-bit processes (SysWOW64 copy);
# extracted via wow64-files.txt but never asserted until now.
if (-not (Test-InFinal '\Windows\SysWOW64\sxs.dll')) { throw 'boot.wim SxS assertion failed, missing: \Windows\SysWOW64\sxs.dll' }
# (worker-d) the SxS store helper and the activation tracer ship next
# to the loader; both are in wow64-files.txt, neither is a bluescreen
# trigger. sxstrace.exe is what charmap's own failure text tells the
# user to run, so a PE without it cannot even diagnose the next 14001.
if (-not (Test-InFinal '\Windows\SysWOW64\sxsstore.dll')) { throw 'boot.wim SxS assertion failed, missing: \Windows\SysWOW64\sxsstore.dll' }
if (-not (Test-InFinal '\Windows\SysWOW64\sxstrace.exe')) { throw 'boot.wim SxS assertion failed, missing: \Windows\SysWOW64\sxstrace.exe' }
# (content-gates-repair-20 worker-a) wow64base.dll + wow64con.dll
# are wow64.dll's own static imports (objdump -p: ntdll.dll,
# wow64base.dll, wow64win.dll, wow64con.dll) and must be in the
# final boot.wim's System32. Run 141 loader-snaps proved Word's
# 0xc0000135 is wow64.dll itself failing to load
# (LdrpLoadWow64 -> LdrpInitializationFailure) because these two
# were never extracted -- H1 and the E2 gdiplus hypothesis are
# dead. $finalPaths is `wimlib dir` over the exported final
# boot.wim AFTER the overlay (which is where the install.wim
# extraction lands) is added to it, so Test-InFinal covers these
# two exactly like every other wow64-files.txt entry. Both are
# System32-side 64-bit files: the SysWOW64 gdiplus.dll/comdlg32.dll
# ban below covers SysWOW64 files only and is untouched.
if (-not (Test-InFinal '\Windows\System32\wow64base.dll')) { throw 'boot.wim WOW64 assertion failed, missing: \Windows\System32\wow64base.dll (static import of wow64.dll; run 141 loader-snaps: wow64.dll itself failed to load without it)' }
if (-not (Test-InFinal '\Windows\System32\wow64con.dll')) { throw 'boot.wim WOW64 assertion failed, missing: \Windows\System32\wow64con.dll (static import of wow64.dll; run 141 loader-snaps: wow64.dll itself failed to load without it)' }
# (content-gates-repair-21 worker-a) SysWOW64\msvcp_win.dll is the
# next DLL the loader itself names: run 142 (head 93b1e24) Word
# walks to LOADED-COUNT 25 with no fatal FAIL-LINE, and charmap.exe
# fails with the system dialog "由于找不到 msvcp_win.dll，无法继续
# 执行代码". It enters transitively via MSVCP140.dll (no Office PE
# names it in its static imports). 32-bit SysWOW64 copy only --
# the 64-bit System32 copy already ships (64-bit ctfmon loads it
# fine in run 142); this is NOT one of the banned
# SysWOW64\gdiplus.dll / comdlg32.dll pair, and the ban below is
# untouched. Verified present in install.wim index 1 as PE32,
# SHA256 b8ec7760e9d1f7b9dc33744a3a61df3ef5ea0e9b105f10dea429ac1a12a97daf.
if (-not (Test-InFinal '\Windows\SysWOW64\msvcp_win.dll')) { throw 'boot.wim WOW64 assertion failed, missing: \Windows\SysWOW64\msvcp_win.dll (run 142: loader names it as the next missing DLL; charmap.exe system dialog "由于找不到 msvcp_win.dll")' }
# repair-208au: SysWOW64\WinSCard.dll hard assertion (wow64-files.txt
# entry added this round; OSPPCEXT32 import, run 407 gle=126 both
# firmwares -- see wow64-files.txt). Listed-but-skipped must fail the
# build here, not silently ship the same broken OSPP chain.
if (-not (Test-InFinal '\Windows\SysWOW64\WinSCard.dll')) { throw 'boot.wim repair-208au assertion failed, missing: \Windows\SysWOW64\WinSCard.dll (OSPPCEXT32 static import; run 407 altered load gle=126)' }
# repair-209 batch4 FINAL hard bans: forbidden-zone
# retest (2026-12-31) convicted all three SysWOW64
# files as single-file 0xC000021A triggers AGAIN in
# the batch2 (whole Classes) + batch3 (WOW64 whole
# group) environment: run443 all-three BSOD (BIOS
# frame-008 stop code 0xc000021a), run444 pair-only,
# run445 gdiplus-only, run446 comdlg32-only, run447
# wldap32-only (legs ~3min BSOD-form). Original
# convictions: gdiplus/comdlg32 2026-12-08 commit
# 96581cd, wldap32 2026-12-27 bisect runs 428-439.
# Retained set = none of the trio; comdlg32 stays
# app-local beside tools, gdiplus stays WinSxS/shim.
# compat-smoke.cmd censuses 231 names inside PE.
foreach ($batch4Banned in @('gdiplus.dll', 'comdlg32.dll', 'wldap32.dll')) {
    if (Test-InFinal "\Windows\SysWOW64\$batch4Banned") { throw "boot.wim repair-209 batch4 assertion failed, FORBIDDEN file present: \Windows\SysWOW64\$batch4Banned (single-file 0xC000021A trigger re-convicted batch4 runs 443-447; see wow64-files.txt)" }
    Log "BATCH4-BANNED-ABSENT-OK SysWOW64\$batch4Banned"
}
# repair-209 batch3 census (warn-only, early-debug rule):
# every batch3 SysWOW64 name checked against the final
# boot.wim listing; missing names are logged one by one
# (absent from install.wim vs base-filtered vs extraction
# miss is decided by the Skipped lines above), never a
# build stop before QEMU. compat-smoke.cmd repeats the
# full 231-name census inside PE.
$batch3Names = @('umpdc.dll', 'imageres.dll', 'apphelp.dll', 'avrt.dll', 'bcryptprimitives.dll', 'Bcp47Langs.dll', 'cfgmgr32.dll', 'Coremessaging.dll', 'CoreUIComponents.dll', 'd3d10warp.dll', 'dbghelp.dll', 'dcomp.dll', 'ddraw.dll', 'dllhost.exe', 'dlnashext.dll', 'dsrole.dll', 'edputil.dll', 'hid.dll', 'InputHost.dll', 'linkinfo.dll', 'mfperfhelper.dll', 'msacm32.dll', 'msacm32.drv', 'msvcp110_win.dll', 'msvfw32.dll', 'oleaccrc.dll', 'OnDemandConnRouteHelper.dll', 'pdh.dll', 'psapi.dll', 'rasapi32.dll', 'rmclient.dll', 'rundll32.exe', 'twinapi.dll', 'wimgapi.dll', 'WindowsCodecs.dll', 'Windows.Globalization.dll', 'winsta.dll', 'WinTypes.dll', 'wsock32.dll', 'xmllite.dll', 'AudioSes.dll', 'devenum.dll', 'dsound.dll', 'MMDevAPI.dll', 'msdmo.dll', 'quartz.dll', 'msvcirt.dll', 'msvcp120_clr0400.dll', 'msvcrt20.dll', 'msvcr100_clr0400.dll', 'msvcr120_clr0400.dll', 'msvcp110.dll', 'msvcp140_clr0400.dll', 'msvcr110.dll', 'ucrtbase_clr0400.dll', 'ucrtbase_enclave.dll', 'vcruntime140_1_clr0400.dll')
$batch3Missing = @($batch3Names | Where-Object { -not (Test-InFinal "\Windows\SysWOW64\$_") })
Log "BATCH3-CENSUS present=$($batch3Names.Count - $batch3Missing.Count)/$($batch3Names.Count) missing=[$($batch3Missing -join ', ')]"
foreach ($batch3Miss in $batch3Missing) { Log "BATCH3-CENSUS-MISSING SysWOW64\$batch3Miss" }
if (Test-InFinal '\Windows\System32\wowreg32.exe') { Log 'BATCH3-CENSUS wowreg32-64=present' } else { Log 'BATCH3-CENSUS-MISSING System32\wowreg32.exe' }
# repair-209 batch5 census (warn-only, early-debug rule):
# every service-network-files.txt entry checked against the
# final boot.wim listing; wildcard entries count present
# when any final path matches. Missing names log one by
# one (absent from install.wim vs base-filtered vs
# extraction miss is decided by the Skipped lines above).
# compat-smoke.cmd repeats the service/MSI/network verdicts
# inside PE; the volume delta is read off the boot.wim/ISO
# byte lines at the end of this build vs run 448.
$batch5Entries = @(Get-Content -LiteralPath (Join-Path $config 'service-network-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') })
$batch5Missing = @()
foreach ($b5Entry in $batch5Entries) {
    $b5Win = $b5Entry.Replace('/', '\')
    if ($b5Win.Contains('*')) {
        $b5Rx = '^' + [regex]::Escape($b5Win).Replace('\*', '[^\\]*') + '(\\.*)?$'
        $b5Hit = @($finalPaths | Where-Object { $_ -match $b5Rx }).Count -gt 0
    } else {
        $b5Hit = Test-InFinal $b5Win
    }
    if (-not $b5Hit) { $batch5Missing += $b5Entry }
}
Log "BATCH5-CENSUS present=$($batch5Entries.Count - $batch5Missing.Count)/$($batch5Entries.Count) missing=[$($batch5Missing -join ', ')]"
foreach ($b5Miss in $batch5Missing) { Log "BATCH5-CENSUS-MISSING $b5Miss" }
# MICPE-setup SETUP-CENSUS (warn-only, early-debug rule):
# final-image presence per setup-files.txt entry; this log
# is the System32 dism/bcdboot in-base determination.
$setupEntries = @(Get-Content -LiteralPath (Join-Path $config 'setup-files.txt') |
    Where-Object { $_ -and -not $_.StartsWith('#') })
$setupMissing = @()
foreach ($suEntry in $setupEntries) {
    $suWin = $suEntry.Replace('/', '\')
    if ($suWin.Contains('*')) {
        $suRx = '^' + [regex]::Escape($suWin).Replace('\*', '[^\\]*') + '(\\.*)?$'
        $suHit = @($finalPaths | Where-Object { $_ -match $suRx }).Count -gt 0
    } else {
        $suHit = Test-InFinal $suWin
    }
    if (-not $suHit) { $setupMissing += $suEntry }
}
Log "SETUP-CENSUS present=$($setupEntries.Count - $setupMissing.Count)/$($setupEntries.Count) missing=[$($setupMissing -join ', ')]"
foreach ($suMiss in $setupMissing) { Log "SETUP-CENSUS-MISSING $suMiss" }
foreach ($suName in @('dism.exe','bcdboot.exe','bcdedit.exe','wimgapi.dll')) {
    if (Test-InFinal "\Windows\System32\$suName") { Log "SETUP-CENSUS System32\$suName=present" } else { Log "SETUP-CENSUS System32\$suName=ABSENT" }
}
# parallel/media-photoviewer-wmp MEDIA503-CENSUS (warn-only):
# 503 VMware PhotoViewer.dll missing-module + wav no-class.
# Per-file final-image presence for the explicit PhotoViewer
# closure + WMP player, so a missing dependency is named.
foreach ($mdName in @('\Program Files\Windows Photo Viewer\PhotoViewer.dll','\Program Files\Windows Photo Viewer\PhotoBase.dll','\Program Files\Windows Media Player\wmplayer.exe','\Windows\System32\d3d9.dll','\Windows\System32\gdiplus.dll','\Windows\System32\WindowsCodecs.dll','\Windows\System32\efswrt.dll','\Windows\System32\photowiz.dll','\Windows\System32\shimgvw.dll','\Windows\SystemResources\wmploc.DLL.mun')) {
    if (Test-InFinal $mdName) { Log "MEDIA503-CENSUS $mdName=present" } else { Log "MEDIA503-CENSUS $mdName=ABSENT" }
}
# (repair-14 worker-a, H1) The forwarder shim and the real bytes it
# forwards to must both be in the final boot.wim, in the Office
# application directory. The ban above still applies: no SysWOW64
# gdiplus.dll anywhere -- the shim lives in Office16, not SysWOW64.
if (-not (Test-InFinal '\Program Files\Office2016\Office16\gdiplus.dll')) { throw 'boot.wim H1 assertion failed, missing: \Program Files\Office2016\Office16\gdiplus.dll (gdiplus forwarder shim)' }
if (-not (Test-InFinal '\Program Files\Office2016\Office16\gdiplus_sxs.dll')) { throw 'boot.wim H1 assertion failed, missing: \Program Files\Office2016\Office16\gdiplus_sxs.dll (real GdiPlus.dll for the shim to forward to)' }
# (repair-43 B) The oartgrfserver A/B stub must be in the final
# boot.wim in Office16, the first hit of OART's lazy-load search
# path (run 165: Office16;SYSTEM32). Without it the A/B test
# silently does not run and Word's verdict means nothing.
if (-not (Test-InFinal '\Program Files\Office2016\Office16\oartgrfserver.dll')) { throw 'boot.wim repair-43 assertion failed, missing: \Program Files\Office2016\Office16\oartgrfserver.dll (oartgrfserver A/B stub; run 165 Word last load attempt)' }
# (repair-32 A) mso.dll + the four Mso*Win32Client DLLs must be in the
# final boot.wim at the Common Files path winword.exe loads them from
# (run 153: full-path probes 0xc0000135, mso.dll load 0xc0000135,
# "错误" dialog). The overlay copy above stages them there; this
# assertion fails the build if the copy did not land.
foreach ($f in @('MSO.DLL', 'MSO20WIN32CLIENT.DLL', 'MSO30WIN32CLIENT.DLL', 'MSO40UIWIN32CLIENT.DLL', 'MSO99LWIN32CLIENT.DLL')) {
    if (-not (Test-InFinal "\Program Files (x86)\Common Files\Microsoft Shared\Office16\$f")) { throw "boot.wim repair-32 assertion failed, missing: \Program Files (x86)\Common Files\Microsoft Shared\Office16\$f (winword.exe loads mso.dll + its four Mso*Win32Client DLLs from this path; run 153)" }
}
# (repair-41) The four Mso*Win32Client DLLs must NOT be in the
# final boot.wim in the Office application directory, and the
# MShared component DLLs must be in Common Files. Run 162 named
# the Word AV by frame (LDRSNAPS-FAULT MSO40UIWIN32CLIENT.DLL
# +0x126DA0, write to 0, contained=1): offline disassembly shows
# a deliberate failfast (`movl $1,0x0; int $0x29`) reached when
# Mso30Win32Client #1108 cannot load component 0x48 by
# own-directory path and the Mso20 GOM state never reaches 4.
# Mso30's DllMain sets its base path from its own module path, so
# the repair-37 Office16 copies made every component load seek
# Office16, where no MShared component lives. The clients must
# load from Common Files (mso.dll's imports reach it via the
# session PATH, Edit-MICPEHives.ps1), next to the full staged
# MShared tree. MSO40UIRES.DLL stands in for the component set.
foreach ($f in @('MSO20WIN32CLIENT.DLL', 'MSO30WIN32CLIENT.DLL', 'MSO40UIWIN32CLIENT.DLL', 'MSO99LWIN32CLIENT.DLL')) {
    if (Test-InFinal "\Program Files\Office2016\Office16\$f") { throw "boot.wim repair-41 assertion failed, forbidden copy present: \Program Files\Office2016\Office16\$f (clients must load from Common Files; Office16 copies make Mso30 own-dir component loads fail and Mso40UI failfasts at +0x126DA0; run 162)" }
}
foreach ($f in @('MSO40UIRES.DLL', 'MSO99LRES.DLL', 'MSORES.DLL')) {
    if (-not (Test-InFinal "\Program Files (x86)\Common Files\Microsoft Shared\Office16\$f")) { throw "boot.wim repair-41 assertion failed, missing: \Program Files (x86)\Common Files\Microsoft Shared\Office16\$f (Mso30 #1108 loads MShared components by own-directory path; run 162)" }
}
# (repair-44) The localized libraries must be in the final boot.wim
# under both language segments in both trees. Run 168's Excel
# failfast (MSO99L +0xC82EF) is MsoGimmeLocalizedLibrary(token=2
# = MSOINTL.DLL) returning NULL: the expected path is <client
# directory>\<decimal LCID>\MSOINTL.DLL, and with no language
# values the LCID fell to 1033, whose directory has no
# MSOINTL.DLL. The language seeds (Edit-MICPEHives.ps1) pin 2052
# so the Common Files 2052 copy satisfies the load; the
# application-directory copies cover the alternative base-path
# reading and the 1033 copies cover the language chain landing
# on 1033 anyway. MSOINTL.DLL has no native 1033 variant in the
# slim package (the 1033 copies are the 2052 file, a pure
# resource DLL); MSOINTL30.DLL is a different token and covers
# its own loads in both segments.
foreach ($f in @('2052\MSOINTL.DLL', '2052\MSOINTL30.DLL', '1033\MSOINTL30.DLL', '1033\MSOINTL.DLL')) {
    if (-not (Test-InFinal "\Program Files\Office2016\Office16\$f")) { throw "boot.wim repair-44 assertion failed, missing: \Program Files\Office2016\Office16\$f (MsoGimmeLocalizedLibrary expected-location load; run 168 Excel failfast MSO99L+0xC82EF)" }
}
foreach ($f in @('2052\MSOINTL.DLL', '1033\MSOINTL.DLL')) {
    if (-not (Test-InFinal "\Program Files (x86)\Common Files\Microsoft Shared\Office16\$f")) { throw "boot.wim repair-44 assertion failed, missing: \Program Files (x86)\Common Files\Microsoft Shared\Office16\$f (expected-location base is the client directory; run 168 Excel failfast)" }
}
# (repair-44) The CoreMessaging/CoreUI client DLLs must be in the
# final boot.wim System32. They are TextInputFramework's
# delay-load dependencies (CoreUICreate/CoreUIFactoryCreate in
# TextInputServerCreate's Initialize); run 168 loaded both only
# because the base boot.wim happened to carry them -- no file
# list named them. ime-files.txt lists them explicitly now; the
# service side (CoreMessagingRegistrar key + MPCManager
# descriptor, seeded unconditionally in Edit-MICPEHives.ps1) is
# what was actually missing when ctfmon fail-fasted at
# TextInputFramework+0x9CBB7.
foreach ($f in @('CoreMessaging.dll', 'CoreUIComponents.dll')) {
    if (-not (Test-InFinal "\Windows\System32\$f")) { throw "boot.wim repair-44 assertion failed, missing: \Windows\System32\$f (TextInputFramework delay-load client; run 168 ctfmon fail-fast)" }
}
# (repair-45) WindowManagementAPI.dll + twinapi.appcore.dll must be
# in the final boot.wim System32. Run 172 ctfmon fail-fasted
# REGDB_E_CLASSNOTREG (CTFDBG-FAILFAST hr=0x80040154 line=0x11c):
# TextInputFramework Initialize activates WinRT class AppViewInProc
# via RoGetActivationFactory; the class registrations were inside
# the DWM-gated WindowsRuntime copy and the implementing DLL was in
# no file list. Edit-MICPEHives.ps1 now copies the 27 class keys +
# Server\WindowManagement unconditionally (-Critical readback);
# ime-files.txt lists both DLLs (twinapi.appcore is
# WindowManagementAPI's delay-load dependency, previously only in
# the DWM-gated dwm-files.txt).
foreach ($f in @('WindowManagementAPI.dll', 'twinapi.appcore.dll')) {
    if (-not (Test-InFinal "\Windows\System32\$f")) { throw "boot.wim repair-45 assertion failed, missing: \Windows\System32\$f (TextInputFramework RoGetActivationFactory cluster; run 172 CTFDBG-FAILFAST line 0x11c)" }
}
# (repair-48) WinRT in-proc servers for the classes InputService.dll
# activates past the WindowManagement cluster (run 176: ctfmon
# death moved into InputService InsertVKey with uiclient/mtfclient
# failures in CTFDBG-TAIL). Edit-MICPEHives.ps1 copies the whole
# ActivatableClassId+Server trees; these DLLs back the
# text-input-relevant classes (CoreInputViewManager is in
# Windows.UI.Core.TextInput.dll, already listed; RoamingDictionary
# in MsSpellCheckingFacility.dll; UISettings in Windows.UI.dll).
foreach ($f in @('MsSpellCheckingFacility.dll', 'BCP47Langs.dll', 'Windows.UI.dll', 'Windows.UI.Accessibility.dll', 'twinapi.dll', 'InputViewExperience.dll', 'Windows.UI.Core.TextInput.dll')) {
    if (-not (Test-InFinal "\Windows\System32\$f")) { throw "boot.wim repair-48 assertion failed, missing: \Windows\System32\$f (InputService WinRT activation cluster; run 176 InputService InsertVKey failfast)" }
}
# (repair-44) The pre-created Office user directory tree must be
# in the final boot.wim. The placeholder file is the assertable
# proof (wimlib dir cannot prove an empty directory survived);
# Test-InFinal's prefix fallback covers the parent directories
# through it. Run 168 section 23: APPDATA empty, APPDATA-DIR
# MISSING, Word exited before writing any user configuration.
if (-not (Test-InFinal '\Users\Default\AppData\Roaming\Microsoft\Office\MICPE-USERDIR.txt')) { throw 'boot.wim repair-44 assertion failed, missing: \Users\Default\AppData\Roaming\Microsoft\Office\MICPE-USERDIR.txt (pre-created writable Office user directory; run 168 section 23)' }
if (-not (Test-InFinal '\Users\Default\AppData\Roaming\Microsoft\Templates\MICPE-USERDIR.txt')) { throw 'boot.wim repair-44 assertion failed, missing: \Users\Default\AppData\Roaming\Microsoft\Templates\MICPE-USERDIR.txt (Office Templates directory in the pre-created user tree)' }
if (-not (Test-InFinal '\Users\Default\AppData\Local\Microsoft\Office\MICPE-USERDIR.txt')) { throw 'boot.wim repair-44 assertion failed, missing: \Users\Default\AppData\Local\Microsoft\Office\MICPE-USERDIR.txt (LOCALAPPDATA Office directory in the pre-created user tree)' }
# (repair-32 B) SysWOW64\TextShaping.dll + TextInputFramework.dll are
# the two delay-load ERRORs in the run 153 trace: TextShaping.dll
# fails 0xc0000135 at @00199578-00199609 (its export
# ShapingCreateFontCacheData, needed by gdi32full.dll, is never
# found) and TextInputFramework.dll fails 0xc0000135 at @00200859
# (its exports InputFocusChanged / TsfOneCreate, needed by
# MSCTF.dll, are never found). Both are in install.wim index 1 as
# PE32 and export exactly those three names; they were simply never
# in wow64-files.txt. Neither is one of the banned pair.
if (-not (Test-InFinal '\Windows\SysWOW64\TextShaping.dll')) { throw 'boot.wim repair-32 assertion failed, missing: \Windows\SysWOW64\TextShaping.dll (run 153 delay-load ERROR: gdi32full.dll!ShapingCreateFontCacheData 0xc0000135)' }
if (-not (Test-InFinal '\Windows\SysWOW64\TextInputFramework.dll')) { throw 'boot.wim repair-32 assertion failed, missing: \Windows\SysWOW64\TextInputFramework.dll (run 153 delay-load ERROR: MSCTF.dll!InputFocusChanged / TsfOneCreate 0xc0000135)' }
# (repair-38) SysWOW64\SLC.dll + SysWOW64\sppc.dll must both be in
# the final boot.wim. SLC.dll has been listed in wow64-files.txt
# since builder-27 and extracts fine, but run 159 named the next
# layer by frame (UEFI probe-page-225, PROBE-PAGE 138/156):
# LdrpProcessWork - ERROR: Unable to load DLL: "SPPC.DLL", Parent
# Module: "X:\windows\SYSTEM32\SLC.dll", Status: 0xc0000135, then
# "SLC.dll" (Parent Mso99LWin32Client.dll), then "mso.dll".
# Offline: 32-bit slc.dll does not statically import SPPC -- 31
# of its exports are forwarders to SPPC.* and it delay-imports
# sppc.dll; forwarder resolution is load-time, so the client's
# SLC.dll import fails whole without the 32-bit SPPC.dll beside
# it. wow64-files.txt now lists sppc.dll too (repair-38); these
# assertions fail the build if either file did not land, instead
# of silently shipping the run-159 failure again.
if (-not (Test-InFinal '\Windows\SysWOW64\SLC.dll')) { throw 'boot.wim repair-38 assertion failed, missing: \Windows\SysWOW64\SLC.dll (Mso99LWin32Client.dll statically imports SLC.dll; run 159)' }
if (-not (Test-InFinal '\Windows\SysWOW64\sppc.dll')) { throw 'boot.wim repair-38 assertion failed, missing: \Windows\SysWOW64\sppc.dll (slc.dll exports forward to SPPC.*; run 159 named SPPC.DLL 0xc0000135)' }
if (-not (Test-InFinal '\Windows\System32\sppsvc.exe')) { throw 'boot.wim repair-50 assertion failed, missing: \Windows\System32\sppsvc.exe (SLOpen 0xC0020036 in run 178: sppc RPCs to sppsvc, absent from the WinPE base)' }
if (-not (Test-InFinal '\Windows\System32\pkeyhelper.dll')) { throw 'boot.wim repair-50 assertion failed, missing: \Windows\System32\pkeyhelper.dll (sppsvc.exe import, offline objdump)' }
# repair-208af: SPP plugin modules (manifest moduleName=
# sppobjs.dll/sppwinob.dll) + import closure. Run 387 SPP213:
# sppsvc starts, tokens.dat never created, SLOpen 0xC0020036;
# offline check showed all six absent from the PE image.
foreach ($sppPlug208af in @('sppobjs.dll','sppwinob.dll','Clipc.dll','cryptbase.dll','dsrole.dll','netapi32.dll')) {
    if (-not (Test-InFinal "\Windows\System32\$sppPlug208af")) { throw "boot.wim repair-208af assertion failed, missing: \Windows\System32\$sppPlug208af (SPP plugin layer, run 387 SPP213)" }
}
# repair-208ag: SysWOW64 msxml3 pair. Run 393 WMP showed the
# unspecified XML parse error; the 208y WOW mirror points the
# DOMDocument 3.0 CLSID at SysWOW64\msxml3.dll, but
# wow64-files.txt only carried msxml6.dll -- the registered
# server file was absent from the image. Both files verified
# present in install.wim (wimlib dir, 2026-12-22); assert the
# pair landed so the registration can never dangle again.
foreach ($msxml208ag in @('msxml3.dll','msxml3r.dll')) {
    if (-not (Test-InFinal "\Windows\SysWOW64\$msxml208ag")) { throw "boot.wim repair-208ag assertion failed, missing: \Windows\SysWOW64\$msxml208ag (DOMDocument 3.0 WOW server, run 393 WMP XML error)" }
}
# repair-208ah: WMP skin/MSXML closure hard assertions.
# Offline check (install.wim dir + final boot.wim dir):
# skin payload is Skins\Revert.wmz (no .wsz / loose skin
# XML exists in install.wim); the launched player is the
# 64-bit %ProgramFiles% wmplayer.exe, whose MSXML servers
# are System32\msxml3.dll / msxml6.dll and whose localized
# strings ride wmploc.DLL + zh-CN\wmploc.DLL.mui. The WOW
# servers (Classes\WOW6432Node\CLSID, repair-208ah hive
# fix) need the SysWOW64 msxml6 pair as well as msxml3.
foreach ($wmp208ah in @(
        '\Program Files\Windows Media Player\wmplayer.exe',
        '\Program Files\Windows Media Player\Skins\Revert.wmz',
        '\Windows\System32\msxml3.dll',
        '\Windows\System32\msxml6.dll',
        '\Windows\System32\wmploc.DLL',
        # repair-208an: default-skin RT_TEXT (type 256)
        # resources live in the .mun carrier, not the
        # System32 stub / zh-CN MUI (offline resource scan
        # of install.wim extracts; run 400 census found=0).
        '\Windows\SystemResources\wmploc.DLL.mun',
        '\Windows\System32\zh-CN\wmploc.DLL.mui',
        '\Windows\SysWOW64\msxml6.dll',
        '\Windows\SysWOW64\msxml6r.dll')) {
    if (-not (Test-InFinal $wmp208ah)) { throw "boot.wim repair-208ah assertion failed, missing: $wmp208ah (WMP skin/MSXML closure)" }
}
# repair-208ai (MEDIA217): System32 msxml resource satellites
# (wmp-files.txt) + SysWOW64 zh-CN msxml6r MUI (wow64-files.txt,
# install.wim presence noted in 208ah). Run 395: x86 loadXML
# AV, 64-bit WMP XML parse error; the satellites/MUI are the
# unproven layer, so assert they landed. The remaining MUI
# entries are probe-censused (MEDIA217-FILE), not asserted,
# until install.wim presence is proven by a build log.
foreach ($msxml208ai in @(
        '\Windows\System32\msxml3r.dll',
        '\Windows\System32\msxml6r.dll',
        '\Windows\SysWOW64\zh-CN\msxml6r.dll.mui')) {
    if (-not (Test-InFinal $msxml208ai)) { throw "boot.wim repair-208ai assertion failed, missing: $msxml208ai (MSXML satellite/MUI closure, run 395 loadXML AV)" }
}
# Repair-131: CSppExtComObj LocalServer32 (SppExtComObj.Exe) is
# the SPP COM server the license-install phase activates; it
# was never in the image (run 265: store still uninitialized,
# SPP WMI provider load failure downstream of it).
if (-not (Test-InFinal '\Windows\System32\SppExtComObj.Exe')) { throw 'boot.wim repair-131 assertion failed, missing: \Windows\System32\SppExtComObj.Exe (CSppExtComObj LocalServer32)' }
# Repair-135: CIMWin32 WMI provider (SPP HWID classes).
if (-not (Test-InFinal '\Windows\System32\wbem\cimwin32.dll')) { throw 'boot.wim repair-135 assertion failed, missing: \Windows\System32\wbem\cimwin32.dll (CIMWin32 WMI provider)' }
if (-not (Test-InFinal '\Windows\System32\wbem\cimwin32.mof')) { throw 'boot.wim repair-135 assertion failed, missing: \Windows\System32\wbem\cimwin32.mof (CIMWin32 WMI provider)' }
# Repair-208ar: ospp64 closure in final image (64-bit
# OSppProvider server + same-directory imports).
foreach ($ospp64f in @('OSPPWMI.DLL','OSPPC.DLL','OSPPCEXT.DLL','OSPPOBJS.DLL','OSPPWMI.MOF')) {
    $ospp64p = "\Program Files\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\$ospp64f"
    if (-not (Test-InFinal $ospp64p)) { throw "boot.wim repair-208ar assertion failed, missing: $ospp64p (ospp64 WMI provider closure)" }
}
# Repair-208bi: SkyKakapo loose files + config + launcher
# and the system-side dependency closure in final image.
foreach ($browserFinal in @(
        '\Program Files\SkyKakapo\skykakapo.exe',
        '\Program Files\SkyKakapo\xul.dll',
        '\Program Files\SkyKakapo\omni.ja',
        '\Program Files\SkyKakapo\browser\omni.ja',
        '\Program Files\SkyKakapo\application.ini',
        '\Program Files\SkyKakapo\tmemutil.ini',
        '\Program Files\SkyKakapo\micpe.cfg',
        '\Program Files\SkyKakapo\defaults\pref\autoconfig.js',
        '\Windows\System32\micpe-browser.cmd',
        '\Windows\System32\D3DCompiler_47.dll',
        '\Windows\System32\d3d11.dll',
        '\Windows\System32\dxgi.dll',
        '\Windows\System32\d2d1.dll',
        '\Windows\System32\dwrite.dll',
        '\Windows\System32\d3d10warp.dll',
        '\Windows\System32\WindowsCodecs.dll',
        '\Windows\System32\propsys.dll',
        '\Windows\System32\cfgmgr32.dll',
        '\Windows\System32\ktmw32.dll',
        '\Windows\System32\bcryptprimitives.dll',
        '\Windows\System32\dbghelp.dll')) {
    if (-not (Test-InFinal $browserFinal)) { throw "boot.wim repair-208bh assertion failed, missing: $browserFinal (SkyKakapo loose/config/dependency closure)" }
}
Log 'SkyKakapo final-image assertions passed: loose files + config + launcher + dependency closure (repair-208bi)'
# (repair-39) SysWOW64\msi.dll must be in the final boot.wim. Run
# 160 proved the repair-38 SPPC fix closed Word's static chain
# (UEFI probe-page-204: MSO.dll and all four clients RETURN
# 0x00000000), then named the next failure as a delay load:
# ENTER msi.dll RETURN 0xc0000135 (@00203203), with Word exiting
# 0xC06D007E (STATUS_DELAY_LOAD_FAILED) on both legs. MSO.DLL's
# delay-import table includes msi.dll; the 32-bit msi.dll's own
# physical static imports are already in the image and it has no
# forwarders or delay imports. wow64-files.txt now lists it; this
# assertion fails the build if it did not land.
if (-not (Test-InFinal '\Windows\SysWOW64\msi.dll')) { throw 'boot.wim repair-39 assertion failed, missing: \Windows\SysWOW64\msi.dll (MSO.DLL delay-imports msi.dll; run 160 named msi.dll 0xc0000135 / exit 0xC06D007E)' }
Log 'SxS assertion passed: x86 SxS assembly files + manifests landed in final boot.wim; SysWOW64\sxs.dll, sxsstore.dll, sxstrace.exe present; H1 gdiplus shim + gdiplus_sxs.dll present in Office16'
# WinSxS catalog files: the .cat that signs the assembly. The old
# check below matched catalog file NAMES against 'common-controls'
# and always found 0 -- catalog files are hash-named (64 hex chars),
# so a name match can never hit; run 122's "0 catalogs" was that
# grep artefact, and install.wim really has 954 .cat files. The
# P0 catalog was identified offline by CONTENT, not by name
# (content-gates-repair-9 worker-a, report-a-sxs.md §2): the .cat
# whose member list contains the x86 P0 assembly files
# (comctl32.dll 6.0/5.82, sxsoa.dll, sxsoaps.dll) is
# f83d251ceb64f90409dd5c2e357adbb74b05f7cd53d522622fe90fc735ac2b5c.cat
# in install.wim, and NO .cat in the run-122 shipped image mentions
# any x86 P0 assembly (the only common-controls catalog there is the
# amd64 one). SystemCompatible itself has no catalog member anywhere
# (manifest-only assembly, no files).
# Content-gates-repair-10: the file IS extracted by this round (see
# the $want.Add above), so the check is now a HARD assertion, not a
# log-only WARNING -- a build that silently ships without it would
# void the single-file experiment. If install.wim ever changes and
# the hash is gone, the extraction "Skipped" line above names it and
# this throw names it again; re-run the .cat content scan then.
$p0Catalog = '\Windows\WinSxS\Catalogs\f83d251ceb64f90409dd5c2e357adbb74b05f7cd53d522622fe90fc735ac2b5c.cat'
$finalCatalogs = @($finalPaths | Where-Object { $_ -match 'WinSxS\\Catalogs\\' })
Log "SxS catalog check: final boot.wim WinSxS\Catalogs entries ($($finalCatalogs.Count))"
if (Test-InFinal $p0Catalog) {
    Log "SxS catalog check: P0 catalog landed: $p0Catalog"
} else {
    throw "boot.wim SxS catalog assertion failed, missing: $p0Catalog (content-gates-repair-10 single-file experiment -- the file is extracted from install.wim above; if install.wim changed, re-run the .cat content scan in report-a-sxs.md §2)"
}
if (-not ($installPaths -match 'f83d251ceb64f90409dd5c2e357adbb74b05f7cd53d522622fe90fc735ac2b5c')) {
    Log 'SxS catalog check WARNING: P0 catalog hash not found in install.wim listing (install.wim changed? the hash above is pinned to the 22621.1 install.wim -- re-run the .cat content scan before trusting this check)'
}
# --- content-gates-repair-10 (diag-round10-offline.md §1.5): final-wim
# byte-for-byte readback. The copy function already byte-verifies each
# value at copy time (Edit-MICPEHives.ps1) and the verify-block readback
# above only counts pattern matches -- neither re-mounts the FINAL
# boot.wim. This gate closes that last link: SOFTWARE is re-extracted
# from the shipped boot.wim, mounted, and the 9 IsolatedSxSAssemblies
# values are compared as raw type + SHA256 of raw bytes against the
# Appendix A expectation table (install.wim SOFTWARE original bytes;
# CORRECTION to A report §1.1, diag §1.2: values are 144-157 bytes of
# plain-ASCII display names, NOT 256 bytes of hex -- regipy misread
# them as 128 bytes hex-encoded. Never cite regipy len()/value for
# hive bytes again; vk DataLength / RegQueryValueEx are the source).
# Raw P/Invoke RegQueryValueEx, not .NET GetValue (DriverDatabase
# lesson: GetValue returns null for non-standard types). Failure is a
# BUILD failure, never log-only: a weak gate equals no gate.
# SMI: all 6 x86 settings subtrees (2011/2013/2014/2016/2017/2019 --
# the A-report diff) must exist in the final hive AND every Settings
# value must equal the install source byte-for-byte (values read from
# the install hive, never hand-written expectations). The expected
# subtree FULL NAMES are pinned below, taken from the hash-verified
# r3 install.wim (SHA256 3d0723a1...a9304972, index 1): an offline
# raw byte scan + regipy enumeration of that file both confirm
# exactly one subtree per year, each full name occurring exactly
# twice in the hive bytes (1 live nk record). The names are
# hard-coded on purpose: if install.wim is re-pinned and the hash
# suffixes change, this gate FAILS LOUDLY instead of silently
# matching a different subtree -- that is the intended behaviour,
# not a bug.
# (Observation, diag §1.5 scope: install.wim also has a settings-2020
# subtree; the A-report diff named 6, so the gate asserts those 6.)
# CORRECTION (content-gates-repair-11, run 127): the final hive is
# the base WinPE package's subtrees MERGED with the install subtrees
# copied in, so counting the final side by year prefix is wrong
# (run 127 died on 7 final 2011 subtrees vs expected exactly 1).
# CORRECTION 2 (content-gates-repair-11, run 128): the install-side
# per-year count is ALSO wrong -- run 128 died on 7 install-side
# 2011 subtrees vs expected exactly 1, on the SAME hash-verified
# install.wim that locally enumerates to exactly 1 per year. The
# "install side has exactly 1 per year" premise is therefore
# FALSIFIED in CI; no count assertion survives on either side.
# Both sides are now asserted by EXACT full-name match against the
# pinned names. The per-year diagnostic Log lines (all matched
# subkey full names on both sides + both SOFTWARE SHA256s) are the
# only way to explain the 7; do not remove them until the 7 are
# explained. Do NOT re-assert any per-year count until then.
# NOTE on the 7: offline check (repair-11) against the hash-verified
# r3 base boot.wim shows the base ships ZERO x86 settings subtrees
# (amd64 only), so the extra 6 did NOT come from the base package;
# their source is unidentified (no duplication mechanism exists in
# Copy-KeyRecursive; CI does not hash-check boot.wim, so a
# re-uploaded base asset is one open hypothesis). The install-side
# 7 in run 128 has the same status: unidentified, possibly a
# mount/enumeration-layer artefact.
$micpeReadbackCode = @'
using System;
using System.Runtime.InteropServices;
public static class MicpeReadbackRaw {
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Auto)]
  static extern int RegQueryValueEx(IntPtr hKey, string lpValueName, IntPtr lpReserved, out uint lpType, byte[] lpData, ref uint lpcbData);
  public static int QueryValueRaw(IntPtr hKey, string name, out uint type, out byte[] data) {
    type = 0; data = null;
    uint size = 0;
    int rc = RegQueryValueEx(hKey, name, IntPtr.Zero, out type, null, ref size);
    if (rc != 0 && rc != 234) { return rc; }
    if (size == 0) { data = new byte[0]; return 0; }
    data = new byte[size];
    rc = RegQueryValueEx(hKey, name, IntPtr.Zero, out type, data, ref size);
    if (rc != 0) { return rc; }
    if (size != data.Length) { Array.Resize(ref data, (int)size); }
    return 0;
  }
}
'@
Add-Type -TypeDefinition $micpeReadbackCode -ErrorAction Stop
$isoExpected = @{
    'x86_microsoft.windows.c..-controls.resources_6595b64144ccf1df_5.82.22621.1_en-us_83fcc40dad3439fa' = '04bf927b89bcaeb159283df4fa1537a54f5b4af35b3406ddcc5fc2ef3bcbf721'
    'x86_microsoft.windows.c..-controls.resources_6595b64144ccf1df_5.82.22621.1_zh-cn_e3832e7b9456140c' = '3d9e2cda16702d35599b2c8cd7a1db36d5874d7cc116e05dee51f334470c09ab'
    'x86_microsoft.windows.c..-controls.resources_6595b64144ccf1df_6.0.22621.1_en-us_be9d8279dc1819e3' = '53d8bea69bd9d9a0c69f71888d1fac2f7f3160322211a32ef6431448fcf45eae'
    'x86_microsoft.windows.i..utomation.proxystub_6595b64144ccf1df_1.0.22621.1_none_5271b680f5cb008c' = 'fb9c1f6196ec75fba2a0144572eb0f5fe08173f3952af3f9d7d582e45f35b966'
    'x86_microsoft.windows.isolationautomation_6595b64144ccf1df_1.0.22621.1_none_a8fa654d96c0e678' = '2d18d2d489cfe2329ae853d83b793004d58f62ba625edf5fab64cae38ad2ef5b'
    'x86_microsoft.windows.systemcompatible_6595b64144ccf1df_6.0.22621.1_none_b02e7c786c08d5fd' = '6cc8a39a832fbff8273796de9ce51002096e899609d18760bd903e505d2a8714'
    'x86_microsoft.windows.c..-controls.resources_6595b64144ccf1df_6.0.22621.1485_zh-cn_e4535c699bc5c9a4' = '1baf55661f31ec0393c3e8210f203983c6e33345119b1db62e694e766f9008aa'
    'x86_microsoft.windows.common-controls_6595b64144ccf1df_5.82.22621.608_none_42d541138da2ebd2' = '3b1af32e419bb874c2cc2d6fd44a7fb7c07b6cdb3f675950999ba13aa1902b95'
    'x86_microsoft.windows.common-controls_6595b64144ccf1df_6.0.22621.2361_none_6ec005ac87ff2149' = 'dcd29f950cb59ca726fdb5256de533926c6b8aa6466b6983f91a603705ef1768'
}
$finalHiveTmp = Join-Path $work 'final-readback'
if (Test-Path -LiteralPath $finalHiveTmp) { Remove-Item -LiteralPath $finalHiveTmp -Recurse -Force }
New-Item -ItemType Directory -Force $finalHiveTmp | Out-Null
Invoke-BuildTool $wimlib @('extract', $wim, '1', '/Windows/System32/config/SOFTWARE', "--dest-dir=$finalHiveTmp", '--no-acls', '--quiet')
$finalSoftware = Join-Path $finalHiveTmp 'SOFTWARE'
$installSoftwareFinal = Join-Path $installHiveFolder 'SOFTWARE'
$finalItem = Get-Item -LiteralPath $finalSoftware
if ($finalItem.IsReadOnly) { $finalItem.IsReadOnly = $false }
# SOFTWARE file hashes for the run-128 "7" diagnosis (log-only, no
# gate semantics): MUST be computed BEFORE the reg.exe loads below --
# run 129 proved a loaded hive file is locked ("being used by another
# process") and Get-FileHash throws on it. The files do not change
# between here and the SMI loop (the loop only reads the mounted
# hives), so the hashes still describe the files the loop reads.
$finalSoftwareHash = (Get-FileHash -LiteralPath $finalSoftware -Algorithm SHA256).Hash
$installSoftwareFinalHash = (Get-FileHash -LiteralPath $installSoftwareFinal -Algorithm SHA256).Hash
$finalLoaded = @()
try {
    & reg.exe load "HKLM\MICPE_FINAL_SOFTWARE" $finalSoftware | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "final-wim readback failed: reg.exe load MICPE_FINAL_SOFTWARE failed with $LASTEXITCODE" }
    $finalLoaded += 'MICPE_FINAL_SOFTWARE'
    & reg.exe load "HKLM\MICPE_FINAL_INSTALL_SOFTWARE" $installSoftwareFinal | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "final-wim readback failed: reg.exe load MICPE_FINAL_INSTALL_SOFTWARE failed with $LASTEXITCODE" }
    $finalLoaded += 'MICPE_FINAL_INSTALL_SOFTWARE'
    $finalIsoKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('MICPE_FINAL_SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\IsolatedSxSAssemblies')
    if (-not $finalIsoKey) { throw 'final-wim readback failed: IsolatedSxSAssemblies missing from shipped SOFTWARE (final boot.wim)' }
    $finalIsoHandle = $finalIsoKey.Handle.DangerousGetHandle()
    foreach ($name in $isoExpected.Keys) {
        [uint32]$t = 0; [byte[]]$d = $null
        $rc = [MicpeReadbackRaw]::QueryValueRaw($finalIsoHandle, $name, [ref]$t, [ref]$d)
        if ($rc -ne 0) { throw "final-wim readback failed: IsolatedSxSAssemblies [$name] unreadable in final boot.wim (rc=$rc)" }
        $sha = ([System.Security.Cryptography.SHA256]::Create().ComputeHash($d) | ForEach-Object { $_.ToString('x2') }) -join ''
        if ($t -ne 3 -or $sha -ne $isoExpected[$name]) { throw "final-wim readback MISMATCH: IsolatedSxSAssemblies [$name] type=$t bytes=$($d.Length) sha256=$sha expected=$($isoExpected[$name])" }
        Log "final-wim readback: IsolatedSxSAssemblies [$name] byte-identical (type=$t bytes=$($d.Length) sha256=$sha)"
    }
    $finalIsoKey.Dispose()
    # Pinned SMI x86 settings subtree full names (see the comment
    # above the readback block): verified offline against the
    # hash-verified r3 install.wim -- raw byte scan (each name occurs
    # exactly twice in install SOFTWARE) + regipy enumeration
    # (exactly 1 per year). If install.wim is re-pinned with
    # different hash suffixes, the exact-name throws below fail
    # loudly by design.
    $smiExpected = [ordered]@{
        '2011' = 'x86_microsoft-windows-settings-2011_31bf3856ad364e35_none_d53df90658ea41e6'
        '2013' = 'x86_microsoft-windows-settings-2013_31bf3856ad364e35_none_d53dcb7658ea7528'
        '2014' = 'x86_microsoft-windows-settings-2014_31bf3856ad364e35_none_d53db4ae58ea8ec9'
        '2016' = 'x86_microsoft-windows-settings-2016_31bf3856ad364e35_none_d53d871e58eac20b'
        '2017' = 'x86_microsoft-windows-settings-2017_31bf3856ad364e35_none_d53d705658eadbac'
        '2019' = 'x86_microsoft-windows-settings-2019_31bf3856ad364e35_none_d53d42c658eb0eee'
    }
    $smiBaseFinal = 'MICPE_FINAL_SOFTWARE\Microsoft\Windows\CurrentVersion\SMI\WinSxS Settings'
    $smiBaseInstall = 'MICPE_FINAL_INSTALL_SOFTWARE\Microsoft\Windows\CurrentVersion\SMI\WinSxS Settings'
    foreach ($y in @('2011', '2013', '2014', '2016', '2017', '2019')) {
        $smiFinalParent = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($smiBaseFinal)
        $smiInstallParent = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($smiBaseInstall)
        if (-not $smiFinalParent) { throw 'final-wim readback failed: SMI\WinSxS Settings missing from shipped SOFTWARE (final boot.wim)' }
        if (-not $smiInstallParent) { throw 'final-wim readback failed: SMI\WinSxS Settings missing from install SOFTWARE' }
        $finalSubs = @($smiFinalParent.GetSubKeyNames() | Where-Object { $_ -like "x86_microsoft-windows-settings-${y}_*" })
        $installSubs = @($smiInstallParent.GetSubKeyNames() | Where-Object { $_ -like "x86_microsoft-windows-settings-${y}_*" })
        $smiFinalParent.Dispose()
        $smiInstallParent.Dispose()
        # Diagnostic Log lines for the run-127/run-128 "7": every
        # matched subkey full name on BOTH sides (count unlimited) +
        # both SOFTWARE SHA256s. Log-only, no gate semantics. Do not
        # remove until the 7 are explained.
        Log "final-wim readback: SMI x86 settings-$y subtrees matched: final=[$($finalSubs -join ', ')] install=[$($installSubs -join ', ')]"
        Log "final-wim readback: SMI x86 settings-$y SOFTWARE SHA256: final=$finalSoftwareHash install=$installSoftwareFinalHash"
        # Exact full-name match against the pinned install.wim names
        # (run 128 falsified the install-side per-year count, so no
        # count is asserted on either side any more).
        $installSubName = $smiExpected[$y]
        if ($installSubs -notcontains $installSubName) { throw "final-wim readback failed: SMI x86 settings-$y expected subtree [$installSubName] missing from install.wim" }
        if ($finalSubs -notcontains $installSubName) { throw "final-wim readback failed: SMI x86 settings-$y expected subtree [$installSubName] missing from final boot.wim" }
        $finalSub = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$smiBaseFinal\$installSubName")
        $installSub = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$smiBaseInstall\$installSubName")
        $finalHandle = $finalSub.Handle.DangerousGetHandle()
        $installHandle = $installSub.Handle.DangerousGetHandle()
        $installNames = @($installSub.GetValueNames())
        $finalNames = @($finalSub.GetValueNames())
        $missingVals = @($installNames | Where-Object { $finalNames -notcontains $_ })
        if ($missingVals.Count -gt 0) { throw "final-wim readback failed: SMI x86 settings-$y values missing from final boot.wim: $($missingVals -join ', ')" }
        $extraVals = @($finalNames | Where-Object { $installNames -notcontains $_ })
        if ($extraVals.Count -gt 0) { throw "final-wim readback failed: SMI x86 settings-$y unexpected extra values in final boot.wim: $($extraVals -join ', ')" }
        foreach ($v in $installNames) {
            [uint32]$st = 0; [byte[]]$sd = $null
            $rc = [MicpeReadbackRaw]::QueryValueRaw($installHandle, $v, [ref]$st, [ref]$sd)
            if ($rc -ne 0) { throw "final-wim readback failed: cannot re-read install SMI settings-$y [$v] (rc=$rc)" }
            [uint32]$dt = 0; [byte[]]$dd = $null
            $rc = [MicpeReadbackRaw]::QueryValueRaw($finalHandle, $v, [ref]$dt, [ref]$dd)
            if ($rc -ne 0) { throw "final-wim readback failed: cannot re-read final SMI settings-$y [$v] (rc=$rc)" }
            $vSame = ($st -eq $dt) -and ($sd.Length -eq $dd.Length) -and ([System.BitConverter]::ToString($sd) -eq [System.BitConverter]::ToString($dd))
            if (-not $vSame) { throw "final-wim readback MISMATCH: SMI x86 settings-$y [$v] (install type=$st bytes=$($sd.Length), final type=$dt bytes=$($dd.Length))" }
        }
        $installSub.Dispose()
        $finalSub.Dispose()
        Log "final-wim readback: SMI x86 settings-$y byte-identical ($($installNames.Count) value(s))"
    }
    Log 'final-wim readback passed: IsolatedSxSAssemblies 9 values (SHA256) + SMI x86 settings 2011/2013/2014/2016/2017/2019 byte-identical in final boot.wim'
} finally {
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    foreach ($mount in $finalLoaded) {
        foreach ($attempt in 1..5) {
            & reg.exe unload "HKLM\$mount" | Out-Null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 2
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
    }
    Remove-Item -LiteralPath $finalHiveTmp -Recurse -Force -ErrorAction SilentlyContinue
}
$system32Sxs = Test-InFinal '\Windows\System32\sxs.dll'
Log "SxS loader amd64 (base image, log-only): System32\sxs.dll present=$system32Sxs"
$winpeshlFinal = Get-Content -LiteralPath (Join-Path $system32 'winpeshl.ini') -Raw
if ($winpeshlFinal -match 'startnet\.cmd') { throw 'winpeshl.ini assertion failed: startnet.cmd is gone; use prep.cmd' }
# Repair-208: PECMD is the last LaunchApps item and holds the
# session; it EXECs shell-launch (prep.cmd stays post-shell).
if ($winpeshlFinal -notmatch 'wpeinit\.exe' -or $winpeshlFinal -match 'prep\.cmd' -or $winpeshlFinal -notmatch 'PECMD\.exe MAIN') { throw 'winpeshl.ini assertion failed: expected wpeinit.exe + PECMD.exe MAIN LaunchApps entries and no prep.cmd (repair-208)' }
if ($winpeshlFinal.IndexOf('PECMD.exe') -lt $winpeshlFinal.IndexOf('wpeinit.exe')) { throw 'winpeshl.ini assertion failed: PECMD.exe must be the last LaunchApps item, after wpeinit.exe' }
$pecmdFinal = Get-Content -LiteralPath (Join-Path $system32 'PECMD.ini') -Raw -Encoding Default
foreach ($needle in @('HOTK Ctrl+Alt+#0x2E', 'shell-launch.exe', 'PECMD208 SHORTCUTS', 'SUBPROG')) {
    if ($pecmdFinal -notmatch [regex]::Escape($needle)) { throw "PECMD.ini final assertion failed: missing $needle" }
}
Log 'winpeshl.ini assertion passed (wpeinit + PECMD MAIN last, repair-208)'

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
