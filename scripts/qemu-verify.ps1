[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Iso,
    [Parameter(Mandatory)][string]$OutDir,
    [int]$TimeoutMinutes = 25,
    [int]$MemoryMB = 4096
)
$ErrorActionPreference = 'Continue'
$script:Root = Split-Path -Parent $PSScriptRoot
$script:OutDir = (New-Item -ItemType Directory -Force -Path $OutDir).FullName
$script:LogFile = Join-Path $script:OutDir 'qemu-verify.log'
$script:Transcript = [System.Collections.Generic.List[string]]::new()
$script:Summary = [ordered]@{
    iso = $Iso
    attempts = @()
    desktop_candidate = $false
    start_changed = $false
    explorer_changed = $false
    screenshots = @()
    error = $null
}

function Log([string]$msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Write-Host $line
    Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
}
function Save-Summary {
    $script:Summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $script:OutDir 'summary.json') -Encoding UTF8
    $script:Transcript | Set-Content -LiteralPath (Join-Path $script:OutDir 'qmp-transcript.txt') -Encoding UTF8
}
function Find-Python {
    foreach ($name in @('python', 'py', 'python3')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
    }
    return $null
}
$script:Python = Find-Python
$script:ImageTools = Join-Path $script:Root 'scripts\image_tools.py'
function Invoke-ImageTools([string[]]$Arguments) {
    if (-not $script:Python) { return $null }
    $out = & $script:Python $script:ImageTools @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { Log "image_tools $($Arguments -join ' ') failed: $out"; return $null }
    return ($out | Select-Object -Last 1)
}
function Get-Metrics([string]$Png) {
    $json = Invoke-ImageTools @('metrics', $Png)
    if (-not $json) { return $null }
    try { return ($json | ConvertFrom-Json) } catch { Log "metrics parse failed for ${Png}: $_"; return $null }
}
function Get-DiffPct([string]$A, [string]$B) {
    $json = Invoke-ImageTools @('compare', $A, $B)
    if (-not $json) { return 0 }
    try { return [double](($json | ConvertFrom-Json).diff_pct) } catch { return 0 }
}
function Test-Png([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $bytes = [IO.File]::ReadAllBytes($Path)
    return ($bytes.Length -gt 100 -and $bytes[0] -eq 0x89 -and $bytes[1] -eq 0x50 -and $bytes[2] -eq 0x4E -and $bytes[3] -eq 0x47)
}

# --- QMP client -------------------------------------------------------------
$script:QmpClient = $null
$script:QmpStream = $null
$script:QmpWriter = $null
$script:QmpBuffer = ''
function Close-Qmp {
    try { if ($script:QmpWriter) { $script:QmpWriter.Dispose() } } catch {}
    try { if ($script:QmpStream) { $script:QmpStream.Dispose() } } catch {}
    try { if ($script:QmpClient) { $script:QmpClient.Dispose() } } catch {}
    $script:QmpClient = $null; $script:QmpStream = $null; $script:QmpWriter = $null; $script:QmpBuffer = ''
}
function Read-QmpLine([int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $bytes = New-Object byte[] 4096
    while ((Get-Date) -lt $deadline) {
        $idx = $script:QmpBuffer.IndexOf("`n")
        if ($idx -ge 0) {
            $line = $script:QmpBuffer.Substring(0, $idx).TrimEnd("`r")
            $script:QmpBuffer = $script:QmpBuffer.Substring($idx + 1)
            return $line
        }
        if (-not $script:QmpClient -or -not $script:QmpClient.Connected) { Log 'QMP client disconnected'; return $null }
        try {
            if ($script:QmpStream.DataAvailable) {
                $n = $script:QmpStream.Read($bytes, 0, $bytes.Length)
                if ($n -le 0) { Log 'QMP stream closed'; return $null }
                $script:QmpBuffer += [Text.Encoding]::UTF8.GetString($bytes, 0, $n)
            } else { Start-Sleep -Milliseconds 100 }
        } catch { Log "QMP read failed: $($_.Exception.Message)"; return $null }
    }
    Log "QMP line deadline exceeded (${TimeoutSec}s)"
    return $null
}
function Read-QmpResponse {
    for ($i = 0; $i -lt 8; $i++) {
        $line = Read-QmpLine 15
        if ($null -eq $line) { return $null }
        $script:Transcript.Add("<< $line")
        try { $obj = $line | ConvertFrom-Json } catch { continue }
        if ($obj.PSObject.Properties.Name -contains 'event') { continue }
        return $obj
    }
    return $null
}
function Invoke-Qmp([hashtable]$Command) {
    $json = $Command | ConvertTo-Json -Depth 12 -Compress
    $script:Transcript.Add(">> $json")
    try {
        $script:QmpWriter.WriteLine($json)
        $script:QmpWriter.Flush()
    } catch { Log "QMP write failed: $($_.Exception.Message)"; return $null }
    return Read-QmpResponse
}
function Connect-Qmp([int]$Port, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $client = New-Object Net.Sockets.TcpClient
            $async = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
            if (-not $async.AsyncWaitHandle.WaitOne(2000)) { $client.Dispose(); throw 'connect timeout' }
            $client.EndConnect($async)
            $stream = $client.GetStream()
            $stream.ReadTimeout = 1000
            $stream.WriteTimeout = 5000
            $script:QmpClient = $client
            $script:QmpStream = $stream
            $script:QmpBuffer = ''
            $script:QmpWriter = New-Object IO.StreamWriter($stream, (New-Object Text.UTF8Encoding($false)))
            $greeting = Read-QmpResponse
            if (-not $greeting) { throw 'no QMP greeting' }
            $resp = Invoke-Qmp @{ execute = 'qmp_capabilities' }
            if (-not $resp -or ($resp.PSObject.Properties.Name -contains 'error')) { throw 'qmp_capabilities failed' }
            Log "QMP connected on port $Port"
            return $true
        } catch {
            Log "QMP connect attempt failed: $($_.Exception.Message)"
            Close-Qmp
            Start-Sleep -Seconds 2
        }
    }
    return $false
}
function Invoke-Screendump([string]$PngPath) {
    $dir = Split-Path -Parent $PngPath
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $qemuPath = $PngPath -replace '\\', '/'
    $resp = Invoke-Qmp @{ execute = 'screendump'; arguments = @{ filename = $qemuPath; format = 'png' } }
    Start-Sleep -Milliseconds 800
    if (Test-Png $PngPath) { return $PngPath }
    if ($resp -and ($resp.PSObject.Properties.Name -contains 'error')) { Log "QMP png screendump error: $($resp.error | ConvertTo-Json -Compress)" }
    $ppmPath = [IO.Path]::ChangeExtension($PngPath, '.ppm')
    $qemuPpm = $ppmPath -replace '\\', '/'
    $resp = Invoke-Qmp @{ execute = 'screendump'; arguments = @{ filename = $qemuPpm } }
    Start-Sleep -Milliseconds 800
    if (Test-Path -LiteralPath $ppmPath) {
        $null = Invoke-ImageTools @('ppm2png', $ppmPath, $PngPath)
        if (Test-Png $PngPath) { return $PngPath }
        Log "PPM conversion failed for $ppmPath"
    }
    if ($resp -and ($resp.PSObject.Properties.Name -contains 'error')) { Log "QMP ppm screendump error: $($resp.error | ConvertTo-Json -Compress)" }
    Log "screendump produced no usable PNG at $PngPath"
    return $null
}
function Send-KeyCombo([string[]]$Codes) {
    $events = @()
    foreach ($c in $Codes) { $events += @{ type = 'key'; data = @{ down = $true; key = @{ type = 'qcode'; data = $c } } } }
    for ($i = $Codes.Count - 1; $i -ge 0; $i--) { $events += @{ type = 'key'; data = @{ down = $false; key = @{ type = 'qcode'; data = $Codes[$i] } } } }
    $resp = Invoke-Qmp @{ execute = 'input-send-event'; arguments = @{ events = $events } }
    if ($resp -and ($resp.PSObject.Properties.Name -contains 'error')) { Log "key combo $($Codes -join '+') error: $($resp.error | ConvertTo-Json -Compress)" }
}
function Send-MouseClick([double]$XFrac, [double]$YFrac) {
    $x = [int]($XFrac * 32767); $y = [int]($YFrac * 32767)
    $events = @(
        @{ type = 'abs'; data = @{ axis = 'x'; value = $x } },
        @{ type = 'abs'; data = @{ axis = 'y'; value = $y } },
        @{ type = 'btn'; data = @{ down = $true; button = 'left' } },
        @{ type = 'btn'; data = @{ down = $false; button = 'left' } }
    )
    $resp = Invoke-Qmp @{ execute = 'input-send-event'; arguments = @{ events = $events } }
    if ($resp -and ($resp.PSObject.Properties.Name -contains 'error')) { Log "mouse click error: $($resp.error | ConvertTo-Json -Compress)" }
}

# --- QEMU setup -------------------------------------------------------------
function Find-Qemu {
    $candidates = @('C:\Program Files\qemu\qemu-system-x86_64.exe', 'C:\Program Files\QEMU\qemu-system-x86_64.exe')
    foreach ($c in $candidates) { if (Test-Path -LiteralPath $c) { return $c } }
    $cmd = Get-Command qemu-system-x86_64 -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    Log 'QEMU not found; installing via Chocolatey'
    & choco install qemu -y --no-progress 2>&1 | ForEach-Object { Log "choco: $_" }
    foreach ($c in $candidates) { if (Test-Path -LiteralPath $c) { return $c } }
    $found = Get-ChildItem 'C:\Program Files' -Recurse -Filter 'qemu-system-x86_64.exe' -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { return $found.FullName }
    return $null
}
function Find-Firmware([string]$QemuExe) {
    $dir = Split-Path -Parent $QemuExe
    $code = Get-ChildItem $dir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -in @('edk2-x86_64-code.fd', 'OVMF_CODE.fd', 'OVMF_CODE_4M.fd') } | Select-Object -First 1
    $vars = Get-ChildItem $dir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -in @('edk2-x86_64-vars.fd', 'OVMF_VARS.fd', 'OVMF_VARS_4M.fd') } | Select-Object -First 1
    if ($code -and $vars) { return @{ Code = $code.FullName; Vars = $vars.FullName } }
    return $null
}
function Test-DesktopCandidate($Metrics) {
    if (-not $Metrics) { return $false }
    return ([int]$Metrics.width -ge 640 -and [double]$Metrics.nonblack_pct -ge 35 -and [double]$Metrics.bottom_nonblack_pct -ge 25 -and [int]$Metrics.unique_colors -ge 40)
}

function Invoke-QemuAttempt([hashtable]$Attempt, [string]$QemuExe, $Firmware, [datetime]$OverallDeadline) {
    $name = $Attempt.Name
    $attemptDir = Join-Path $script:OutDir $name
    New-Item -ItemType Directory -Force -Path $attemptDir | Out-Null
    $stdout = Join-Path $attemptDir 'qemu.stdout.log'
    $stderr = Join-Path $attemptDir 'qemu.stderr.log'
    $serial = Join-Path $attemptDir 'serial.log'
    $port = 4444
    $args = @(
        '-m', "$MemoryMB", '-smp', '2',
        '-boot', 'order=d',
        '-drive', "file=$($Iso -replace '\\','/'),format=raw,media=cdrom,readonly=on",
        '-vga', 'std',
        '-display', 'vnc=127.0.0.1:1',
        '-qmp', "tcp:127.0.0.1:$port,server,nowait",
        '-serial', "file:$($serial -replace '\\','/')",
        '-no-reboot', '-rtc', 'base=localtime',
        '-usb', '-device', 'usb-tablet'
    )
    if ($Attempt.Accel -eq 'whpx') { $args += @('-accel', 'whpx', '-cpu', 'host') }
    else { $args += @('-accel', 'tcg,thread=multi', '-cpu', 'max') }
    if ($Attempt.Firmware -eq 'uefi' -and $Firmware) {
        $varsCopy = Join-Path $attemptDir 'OVMF_VARS.fd'
        Copy-Item -LiteralPath $Firmware.Vars -Destination $varsCopy -Force
        $args += @('-drive', "if=pflash,format=raw,readonly=on,file=$($Firmware.Code -replace '\\','/')")
        $args += @('-drive', "if=pflash,format=raw,file=$($varsCopy -replace '\\','/')")
    }
    Log "Attempt $name args: $QemuExe $($args -join ' ')"
    $result = [ordered]@{ name = $name; firmware = $Attempt.Firmware; accel = $Attempt.Accel; frames = @(); desktop_candidate = $false; start_changed = $false; explorer_changed = $false; qemu_exit_code = $null; error = $null }
    $proc = $null
    try {
        $proc = Start-Process -FilePath $QemuExe -ArgumentList $args -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        Start-Sleep -Seconds 5
        if ($proc.HasExited) {
            $result.qemu_exit_code = $proc.ExitCode
            $result.error = "QEMU exited early with code $($proc.ExitCode)"
            Log $result.error
            foreach ($f in @($stderr, $stdout)) { if (Test-Path $f) { Get-Content $f -Tail 20 | ForEach-Object { Log "qemu-log: $_" } } }
            return $result
        }
        Save-Summary
        if (-not (Connect-Qmp $port 60)) {
            $result.error = 'QMP connect failed'
            foreach ($f in @($stderr, $stdout)) { if (Test-Path $f) { Get-Content $f -Tail 20 | ForEach-Object { Log "qemu-log: $_" } } }
            return $result
        }
        $attemptDeadline = (Get-Date).AddMinutes([double]$Attempt.Minutes)
        if ($attemptDeadline -gt $OverallDeadline) { $attemptDeadline = $OverallDeadline }
        $frame = 0
        $candidateCount = 0
        $desktopPng = $null
        $prevPng = $null
        while ((Get-Date) -lt $attemptDeadline) {
            if ($proc.HasExited) { $result.qemu_exit_code = $proc.ExitCode; $result.error = "QEMU exited during boot with code $($proc.ExitCode)"; break }
            $frame++
            $png = Join-Path $attemptDir ("frame-{0:000}.png" -f $frame)
            $shot = Invoke-Screendump $png
            if ($shot) {
                $m = Get-Metrics $shot
                if ($m) {
                    Log "frame $frame metrics: $($m | ConvertTo-Json -Compress)"
                    $result.frames += @{ file = (Split-Path -Leaf $shot); metrics = $m }
                    if (Test-DesktopCandidate $m) {
                        $candidateCount++
                        $desktopPng = $shot
                        if ($candidateCount -ge 2) { $result.desktop_candidate = $true; break }
                    } else { $candidateCount = 0 }
                } else { Log "frame $frame metrics unavailable" }
                $prevPng = $shot
            }
            Save-Summary
            Start-Sleep -Seconds 20
        }
        if (-not $result.desktop_candidate) {
            if (-not $result.error) { $result.error = 'desktop candidate not reached before attempt timeout' }
            Log "Attempt ${name}: $($result.error)"
            return $result
        }
        $desktopFinal = Join-Path $script:OutDir 'desktop.png'
        Copy-Item -LiteralPath $desktopPng -Destination $desktopFinal -Force
        $script:Summary.screenshots += 'desktop.png'
        Log "Desktop candidate reached in attempt $name; waiting for shell to settle"
        Start-Sleep -Seconds 15
        $settled = Invoke-Screendump (Join-Path $attemptDir 'desktop-settled.png')
        if ($settled) { Copy-Item -LiteralPath $settled -Destination $desktopFinal -Force; $desktopPng = $desktopFinal }

        # Start menu: Win key, then Ctrl+Esc, then mouse fallback.
        $startPng = Join-Path $script:OutDir 'start.png'
        Send-KeyCombo @('meta_l'); Start-Sleep -Seconds 6
        $shot = Invoke-Screendump (Join-Path $attemptDir 'start-win.png')
        $diff = if ($shot) { Get-DiffPct $desktopPng $shot } else { 0 }
        Log "start after Win diff_pct=$diff"
        if ($diff -lt 2) {
            Send-KeyCombo @('ctrl', 'esc'); Start-Sleep -Seconds 6
            $shot2 = Invoke-Screendump (Join-Path $attemptDir 'start-ctrlesc.png')
            $diff2 = if ($shot2) { Get-DiffPct $desktopPng $shot2 } else { 0 }
            Log "start after Ctrl+Esc diff_pct=$diff2"
            if ($diff2 -gt $diff) { $shot = $shot2; $diff = $diff2 }
        }
        if ($diff -lt 2) {
            Send-MouseClick 0.02 0.975; Start-Sleep -Seconds 6
            $shot3 = Invoke-Screendump (Join-Path $attemptDir 'start-click.png')
            $diff3 = if ($shot3) { Get-DiffPct $desktopPng $shot3 } else { 0 }
            Log "start after mouse click diff_pct=$diff3"
            if ($diff3 -gt $diff) { $shot = $shot3; $diff = $diff3 }
        }
        if ($shot) { Copy-Item -LiteralPath $shot -Destination $startPng -Force; $script:Summary.screenshots += 'start.png' }
        $result.start_changed = ($diff -ge 2)
        $result.start_diff_pct = $diff

        # File window: Win+E (registered by the shell host).
        $explorerPng = Join-Path $script:OutDir 'explorer.png'
        Send-KeyCombo @('esc'); Start-Sleep -Seconds 2
        Send-KeyCombo @('meta_l', 'e'); Start-Sleep -Seconds 8
        $eshot = Invoke-Screendump (Join-Path $attemptDir 'explorer-win-e.png')
        $ediff = if ($eshot) { Get-DiffPct $desktopPng $eshot } else { 0 }
        Log "explorer after Win+E diff_pct=$ediff"
        if ($ediff -lt 2) {
            Send-KeyCombo @('meta_l', 'e'); Start-Sleep -Seconds 8
            $eshot2 = Invoke-Screendump (Join-Path $attemptDir 'explorer-win-e2.png')
            $ediff2 = if ($eshot2) { Get-DiffPct $desktopPng $eshot2 } else { 0 }
            Log "explorer after second Win+E diff_pct=$ediff2"
            if ($ediff2 -gt $ediff) { $eshot = $eshot2; $ediff = $ediff2 }
        }
        if ($eshot) { Copy-Item -LiteralPath $eshot -Destination $explorerPng -Force; $script:Summary.screenshots += 'explorer.png' }
        $result.explorer_changed = ($ediff -ge 2)
        $result.explorer_diff_pct = $ediff
        return $result
    } catch {
        $result.error = $_.Exception.Message
        Log "Attempt $name failed: $($result.error)"
        return $result
    } finally {
        try { if ($script:QmpClient) { $null = Invoke-Qmp @{ execute = 'quit' } } } catch {}
        Close-Qmp
        if ($proc -and -not $proc.HasExited) {
            Start-Sleep -Seconds 3
            if (-not $proc.HasExited) { try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue; $proc.WaitForExit(5000) | Out-Null } catch {} }
        }
        if ($proc) { try { $result.qemu_exit_code = $proc.ExitCode } catch {} }
        foreach ($f in @($stderr, $stdout, $serial)) {
            if ((Test-Path -LiteralPath $f) -and (Get-Item -LiteralPath $f).Length -eq 0) {
                Add-Content -LiteralPath $f -Value "(empty: QEMU produced no output on this stream; see qemu-verify.log and qmp-transcript.txt)" -Encoding UTF8
            }
        }
    }
}

# --- Main -------------------------------------------------------------------
$exitCode = 1
$overallDeadline = (Get-Date).AddMinutes($TimeoutMinutes)
try {
    if (-not (Test-Path -LiteralPath $Iso)) { throw "ISO not found: $Iso" }
    $Iso = (Resolve-Path -LiteralPath $Iso).Path
    $script:Summary.iso = $Iso
    Log "QEMU verification for $Iso"
    Log "Python: $script:Python"
    Save-Summary
    $qemu = Find-Qemu
    if (-not $qemu) { throw 'QEMU executable not found after install attempt' }
    Log "QEMU: $qemu"
    & $qemu --version 2>&1 | ForEach-Object { Log "qemu-version: $_" }
    $firmware = Find-Firmware $qemu
    if ($firmware) { Log "UEFI firmware: $($firmware.Code)" } else { Log 'UEFI firmware not found; BIOS attempts only' }
    $attempts = @()
    if ($firmware) {
        $attempts += @{ Name = 'uefi-tcg'; Firmware = 'uefi'; Accel = 'tcg'; Minutes = 12 }
    }
    $attempts += @{ Name = 'bios-tcg'; Firmware = 'bios'; Accel = 'tcg'; Minutes = 12 }
    foreach ($attempt in $attempts) {
        if ((Get-Date) -ge $overallDeadline) { Log 'Overall QEMU verification timeout reached'; break }
        $r = Invoke-QemuAttempt $attempt $qemu $firmware $overallDeadline
        $script:Summary.attempts += $r
        Save-Summary
        if ($r.desktop_candidate -and $r.start_changed) {
            $script:Summary.desktop_candidate = $true
            $script:Summary.start_changed = $true
            $script:Summary.explorer_changed = [bool]$r.explorer_changed
            $exitCode = 0
            Log 'QEMU verification passed the desktop+start gate'
            break
        }
        if ($r.desktop_candidate) { $script:Summary.desktop_candidate = $true }
        Log "Attempt $($attempt.Name) did not pass the desktop+start gate; continuing"
    }
    # Copy key screenshots next to boot.wim/MICPE.iso so the release carries them too.
    $parentOut = Split-Path -Parent $script:OutDir
    foreach ($pair in @(@('desktop.png', 'qemu-desktop.png'), @('start.png', 'qemu-start.png'), @('explorer.png', 'qemu-explorer.png'))) {
        $src = Join-Path $script:OutDir $pair[0]
        if (Test-Png $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $parentOut $pair[1]) -Force; Log "copied $($pair[1]) for release" }
    }
    if ($exitCode -ne 0) { $script:Summary.error = 'QEMU screenshots did not prove desktop+taskbar+start; see summary.json, qemu-verify.log and attempt frames' }
} catch {
    $script:Summary.error = $_.Exception.Message
    Log "QEMU verification failed: $($script:Summary.error)"
    $exitCode = 1
} finally {
    Save-Summary
    Log "QEMU verification exit code: $exitCode"
}
exit $exitCode
