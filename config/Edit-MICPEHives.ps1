param(
    [Parameter(Mandatory)][string]$HiveFolder,
    [string]$MpcRegistryFile,
    [switch]$EnableDwm
)
$ErrorActionPreference = 'Stop'

function Invoke-Reg {
    param([string[]]$Arguments)
    & reg.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "reg.exe $($Arguments -join ' ') failed with $LASTEXITCODE" }
}

function Edit-Hive {
    param([string]$Name, [string]$Mount, [scriptblock]$Edit)
    $file = Join-Path $HiveFolder $Name
    $item = Get-Item -LiteralPath $file
    if ($item.IsReadOnly) { $item.IsReadOnly = $false }
    Invoke-Reg @('load', $Mount, $file)
    try { & $Edit $Mount } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        $unloaded = $false
        foreach ($attempt in 1..5) {
            & reg.exe unload $Mount | Out-Null
            if ($LASTEXITCODE -eq 0) { $unloaded = $true; break }
            Start-Sleep -Seconds 2
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
        if (-not $unloaded) { throw "reg.exe unload $Mount failed with $LASTEXITCODE" }
    }
}

Edit-Hive 'SYSTEM' 'HKLM\MICPE_SYSTEM' {
    param($m)
    $default = (Get-ItemProperty -Path "Registry::$m\Select").Default
    $cs = 'ControlSet{0:000}' -f $default
    New-Item -Path "Registry::$m\Setup\AllowStart\CoreMessagingRegistrar" -Force | Out-Null
    $env = "Registry::$m\$cs\Control\Session Manager\Environment"
    New-ItemProperty -Path $env -Name 'LOCALAPPDATA' -Value '%SystemRoot%\Temp\MICPE-Local' -PropertyType ExpandString -Force | Out-Null
}

Edit-Hive 'SOFTWARE' 'HKLM\MICPE_SOFTWARE' {
    param($m)
    $dwm = "Registry::$m\Microsoft\Windows\DWM"
    New-Item -Path $dwm -Force | Out-Null
    New-ItemProperty -Path $dwm -Name 'OneCoreNoBootDWM' -Value ([int](-not $EnableDwm)) -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $dwm -Name 'ForceEffectMode' -Value 2 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $dwm -Name 'ColorPrevalence' -Value 1 -PropertyType DWord -Force | Out-Null
    if ($MpcRegistryFile -and (Test-Path -LiteralPath $MpcRegistryFile)) {
        $mpc = "Registry::$m\Microsoft\SecurityManager\TransientObjects\%5C%5C.%5CAlpcPort%5CMPCManager"
        if (-not (Test-Path -Path $mpc)) {
            $contents = Get-Content -LiteralPath $MpcRegistryFile -Encoding Unicode -Raw
            $descriptor = [regex]::Match($contents, '"SecurityDescriptor"=hex:([0-9a-f,\\\r\n ]+)', 'IgnoreCase')
            if ($descriptor.Success) {
                $hex = $descriptor.Groups[1].Value -replace '[^0-9a-fA-F,]', ''
                $bytes = [byte[]]($hex.Split(',') | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) })
                New-Item -Path $mpc -Force | Out-Null
                New-ItemProperty -Path $mpc -Name 'SecurityDescriptor' -Value $bytes -PropertyType Binary -Force | Out-Null
            }
        }
    }
    $policy = "Registry::$m\Microsoft\Windows\CurrentVersion\Policies\System"
    New-Item -Path $policy -Force | Out-Null
    New-ItemProperty -Path $policy -Name 'EnableCursorSuppression' -Value 0 -PropertyType DWord -Force | Out-Null
}

Edit-Hive 'DEFAULT' 'HKLM\MICPE_DEFAULT' {
    param($m)
    $dwm = "Registry::$m\Software\Microsoft\Windows\DWM"
    New-Item -Path $dwm -Force | Out-Null
    New-ItemProperty -Path $dwm -Name 'Composition' -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $dwm -Name 'ColorizationGlassAttribute' -Value 0 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $dwm -Name 'ColorPrevalence' -Value 1 -PropertyType DWord -Force | Out-Null
    $desktop = "Registry::$m\Control Panel\Desktop"
    New-Item -Path $desktop -Force | Out-Null
    New-ItemProperty -Path $desktop -Name 'WallPaper' -Value 'X:\Windows\System32\MICPE\Branding\wallpaper.jpg' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $desktop -Name 'WallpaperStyle' -Value '10' -PropertyType String -Force | Out-Null
}
