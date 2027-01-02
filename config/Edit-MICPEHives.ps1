param(
    [Parameter(Mandatory)][string]$HiveFolder,
    [string]$InstallHiveFolder,
    [string]$MpcRegistryFile,
    [switch]$EnableDwm,
    # Repair-190 DWM four-tier bisect (see Build-MICPE.ps1). Reg/
    # Manual/Boot add the service/registry closure; only Boot flips
    # OneCoreNoBootDWM to 0 and writes appearance values.
    # -EnableDwm (legacy) means Boot.
    [ValidateSet('Off', 'Files', 'Reg', 'Manual', 'Boot')]
    [string]$DwmTier = 'Files'
)
$ErrorActionPreference = 'Stop'
if ($EnableDwm) { $DwmTier = 'Boot' }
$EnableDwm = ($DwmTier -eq 'Boot')
$DwmReg = ($DwmTier -in @('Reg', 'Manual', 'Boot'))

# P/Invoke helper: enable privileges in the current token, and open
# registry keys with REG_OPTION_BACKUP_RESTORE. The backup flag is the
# mechanism that bypasses a key's DACL: with SeBackupPrivilege enabled the
# key opens for read, with SeRestorePrivilege enabled it opens for write
# (per RegOpenKeyEx / RegCreateKeyEx docs) -- no ownership take, no DACL
# mutation in the shipped hive. Loaded lazily on first use.
$script:MicpePrivCode = @'
using System;
using System.Runtime.InteropServices;
public static class MicpePriv {
  [DllImport("advapi32.dll", SetLastError=true)]
  static extern bool OpenProcessToken(IntPtr h, uint a, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Auto)]
  static extern bool LookupPrivilegeValue(string s, string n, out long l);
  [DllImport("advapi32.dll", SetLastError=true)]
  static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TokPriv p, uint len, IntPtr prev, IntPtr rl);
  [DllImport("kernel32.dll")]
  static extern IntPtr GetCurrentProcess();
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Auto)]
  static extern int RegOpenKeyEx(IntPtr hKey, string subKey, uint options, uint sam, out IntPtr phkResult);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Auto)]
  static extern int RegCreateKeyEx(IntPtr hKey, string subKey, uint reserved, string cls, uint options, uint sam, IntPtr secAttr, out IntPtr phkResult, out uint disp);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Auto)]
  static extern int RegQueryValueEx(IntPtr hKey, string lpValueName, IntPtr lpReserved, out uint lpType, byte[] lpData, ref uint lpcbData);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Auto)]
  static extern int RegSetValueEx(IntPtr hKey, string lpValueName, uint reserved, uint dwType, byte[] lpData, uint cbData);
  [StructLayout(LayoutKind.Sequential, Pack = 4)]
  struct TokPriv { public uint Count; public long Luid; public uint Attr; }
  public static int LastError = 0;
  public static bool Enable(string name) {
    IntPtr tok;
    if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) { LastError = Marshal.GetLastWin32Error(); return false; }
    long luid;
    if (!LookupPrivilegeValue(null, name, out luid)) { LastError = Marshal.GetLastWin32Error(); return false; }
    TokPriv tp = new TokPriv { Count = 1, Luid = luid, Attr = 2 };
    if (!AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) { LastError = Marshal.GetLastWin32Error(); return false; }
    LastError = Marshal.GetLastWin32Error();
    return LastError == 0;
  }
  static IntPtr Hklm() { return new IntPtr(unchecked((int)0x80000002)); }
  public static IntPtr OpenBackupRead(string relPath) {
    IntPtr h;
    int rc = RegOpenKeyEx(Hklm(), relPath, 4, 0x20019, out h);
    LastError = rc;
    return rc == 0 ? h : IntPtr.Zero;
  }
  public static IntPtr CreateBackupWrite(string relPath) {
    IntPtr h; uint d;
    int rc = RegCreateKeyEx(Hklm(), relPath, 0, null, 4, 0xF003F, IntPtr.Zero, out h, out d);
    LastError = rc;
    return rc == 0 ? h : IntPtr.Zero;
  }
  // Raw value round-trip (run-37 regression fix): RegQueryValueEx returns
  // the raw type DWORD and raw bytes for ANY value type, including the
  // ones .NET's RegistryKey cannot represent (INF AddReg 0x2000x/0x4000x
  // flags, DEVPKEY 0x11/0x12/0x13/0x19), where GetValue returns null.
  // Returns 0 on success; on failure LastError holds the Win32 code.
  // A genuinely dataless value returns 0 with data = byte[0].
  public static int QueryValueRaw(IntPtr hKey, string name, out uint type, out byte[] data) {
    type = 0; data = null;
    uint size = 0;
    int rc = RegQueryValueEx(hKey, name, IntPtr.Zero, out type, null, ref size);
    if (rc != 0 && rc != 234) { LastError = rc; return rc; } // 234 = ERROR_MORE_DATA
    if (size == 0) { data = new byte[0]; return 0; }
    data = new byte[size];
    rc = RegQueryValueEx(hKey, name, IntPtr.Zero, out type, data, ref size);
    if (rc != 0) { LastError = rc; return rc; }
    if (size != data.Length) { Array.Resize(ref data, (int)size); }
    return 0;
  }
  public static int SetValueRaw(IntPtr hKey, string name, uint type, byte[] data) {
    int rc = RegSetValueEx(hKey, name, 0, type, data, (uint)(data == null ? 0 : data.Length));
    LastError = rc; return rc;
  }
}
'@
$script:MicpePrivLoaded = $false
$script:MicpePrivTokenLogged = $false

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

# Load the MicpePriv P/Invoke helper once (Add-Type). The raw value copy
# and the payload gate need it even when no privilege enable was required.
function Ensure-MicpePrivLoaded {
    if ($script:MicpePrivLoaded) { return $true }
    try {
        Add-Type -TypeDefinition $script:MicpePrivCode -ErrorAction Stop
        $script:MicpePrivLoaded = $true
        return $true
    } catch {
        Write-Host "micpepriv: Add-Type failed: $($_.Exception.Message)"
        return $false
    }
}

# Enable the three privileges the hive copy needs, once per process (they
# stay enabled in the token). TakeOwnership+Restore power the last-resort
# ACL repair; Backup+Restore power the REG_OPTION_BACKUP_RESTORE opens
# that bypass a key's DACL without mutating the shipped hive.
$script:MicpePrivEnabled = $false
function Enable-MicpePrivileges {
    if ($script:MicpePrivEnabled) { return $true }
    if (-not (Ensure-MicpePrivLoaded)) {
        Write-Host "privileges: Add-Type for helper failed"
        return $false
    }
    $took = [MicpePriv]::Enable('SeTakeOwnershipPrivilege'); $tookErr = [MicpePriv]::LastError
    $restored = [MicpePriv]::Enable('SeRestorePrivilege'); $restoredErr = [MicpePriv]::LastError
    $backed = [MicpePriv]::Enable('SeBackupPrivilege'); $backedErr = [MicpePriv]::LastError
    Write-Host "privileges: SeTakeOwnershipPrivilege=$took (LastError=$tookErr) SeRestorePrivilege=$restored (LastError=$restoredErr) SeBackupPrivilege=$backed (LastError=$backedErr)"
    $script:MicpePrivEnabled = ($took -and $restored -and $backed)
    return $script:MicpePrivEnabled
}

# Open a SOURCE (install hive) key for read: normal open first, backup
# semantics on denial. $RelativePath is mount-relative, e.g.
# 'MICPE_INSTALL_SYSTEM\DriverDatabase\DeviceIds'. Returns $null when the
# key genuinely does not exist.
function Open-SourceKey {
    param([string]$RelativePath)
    try {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($RelativePath)
        if ($k) { return $k }
        return $null
    } catch {
        if (-not (Enable-MicpePrivileges)) { throw }
        $h = [MicpePriv]::OpenBackupRead($RelativePath)
        if ($h -eq [IntPtr]::Zero) { throw "cannot open source key $RelativePath (normal + backup open failed, LastError=$([MicpePriv]::LastError))" }
        $safe = New-Object Microsoft.Win32.SafeHandles.SafeRegistryHandle($h, $true)
        Write-Host "copy: source key $RelativePath opened with backup semantics (normal open denied)"
        return [Microsoft.Win32.RegistryKey]::FromHandle($safe, [Microsoft.Win32.RegistryView]::Default)
    }
}

# Create (or open for write) a TARGET (PE hive) key: normal CreateSubKey
# first, backup semantics on denial. Leaves the shipped hive's DACLs
# untouched -- the backup open bypasses them instead of rewriting them.
function Open-TargetKey {
    param([string]$RelativePath)
    try {
        return [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($RelativePath)
    } catch {
        if (-not (Enable-MicpePrivileges)) { throw }
        $h = [MicpePriv]::CreateBackupWrite($RelativePath)
        if ($h -eq [IntPtr]::Zero) { throw }
        $safe = New-Object Microsoft.Win32.SafeHandles.SafeRegistryHandle($h, $true)
        Write-Host "copy: target key $RelativePath opened with backup semantics (normal create denied)"
        return [Microsoft.Win32.RegistryKey]::FromHandle($safe, [Microsoft.Win32.RegistryView]::Default)
    }
}

# Open a TARGET (PE hive) key for read: normal open first, backup
# semantics on denial. Needed by the DriverDatabase payload gate: the
# base WinPE hive's DriverDatabase root denies even a plain read open
# ("Requested registry access is not allowed"), so the gate must read
# through the same backup-semantics path the copy uses. Returns $null
# when the key genuinely does not exist.
function Open-TargetKeyRead {
    param([string]$RelativePath)
    try {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($RelativePath)
        if ($k) { return $k }
        return $null
    } catch {
        if (-not (Enable-MicpePrivileges)) { throw }
        $h = [MicpePriv]::OpenBackupRead($RelativePath)
        if ($h -eq [IntPtr]::Zero) { throw "cannot open target key $RelativePath for read (normal + backup open failed, LastError=$([MicpePriv]::LastError))" }
        $safe = New-Object Microsoft.Win32.SafeHandles.SafeRegistryHandle($h, $true)
        return [Microsoft.Win32.RegistryKey]::FromHandle($safe, [Microsoft.Win32.RegistryView]::Default)
    }
}

# Raw value copy (run-37 regression fix): copy one value with its raw type
# DWORD and raw bytes via RegQueryValueEx/RegSetValueEx, bypassing .NET's
# RegistryValueKind system entirely. .NET's GetValue returns $null for
# values whose type it cannot represent (INF AddReg 0x2000x/0x4000x flags,
# DEVPKEY 0x11/0x12/0x13/0x19) -- the old code then wrote empty byte[0],
# which landed as an empty REG_BINARY and cleared the DriverDatabase
# payload (371 values). The ONLY case that writes empty data is a value
# whose raw size really is 0 (QueryValueRaw returns byte[0] then); a
# failed raw read returns $false and the caller must fail, never write
# empty data on a guess. The handles come from the RegistryKey objects,
# so the backup-semantics opens (Open-SourceKey/Open-TargetKey) still
# apply. (Why not reg.exe export/import as the primary path: run 32
# proved reg.exe import cannot write the base hive's denied keys -- it
# does not open with REG_OPTION_BACKUP_RESTORE. The reg.exe fallback in
# Copy-InstallKey stays for a .NET failure, not for the payload.)
function Copy-ValueRaw {
    param($SrcKey, $DestKey, [string]$Name, [string]$SrcPath)
    if (-not (Ensure-MicpePrivLoaded)) { return $false }
    $srcHandle = $SrcKey.Handle.DangerousGetHandle()
    [uint32]$rawType = 0
    [byte[]]$rawData = $null
    $rc = [MicpePriv]::QueryValueRaw($srcHandle, $Name, [ref]$rawType, [ref]$rawData)
    if ($rc -ne 0) {
        Write-Host "copy: raw read failed ($rc, LastError=$([MicpePriv]::LastError)) for $SrcPath [$Name]; refusing to write empty data"
        return $false
    }
    $destHandle = $DestKey.Handle.DangerousGetHandle()
    $rc = [MicpePriv]::SetValueRaw($destHandle, $Name, $rawType, $rawData)
    if ($rc -ne 0) {
        Write-Host "copy: raw write failed ($rc, LastError=$([MicpePriv]::LastError)) for $SrcPath [$Name] type=$rawType bytes=$($rawData.Length)"
        return $false
    }
    Write-Host "copy: raw value copied: $SrcPath [$Name] type=$rawType bytes=$($rawData.Length)"
    return $true
}

# repair-209 batch2 counters (whole-Classes copy only; the
# -RewriteDriveX switch is never passed by the older copies, so
# their behaviour is byte-identical to before).
$script:B2Keys = 0
$script:B2Values = 0
$script:B2Rewrites = 0
function Copy-KeyRecursive($src, [string]$srcPath, [string]$destPath, [switch]$RewriteDriveX) {
    if ($RewriteDriveX) { $script:B2Keys++ }
    $dest = $null
    try {
        $dest = Open-TargetKey $destPath
    } catch {
        # Backup open also failed: last resort is the in-place ACL repair
        # (privilege enable + take ownership + grant Administrators
        # FullControl) on that one key, then retry once, right here --
        # restarting the whole tree per denied key would be O(n^2) on a
        # tree like DriverDatabase, where EVERY nested key denies.
        $msg = $_.Exception.Message
        if (($_.Exception.InnerException -is [System.UnauthorizedAccessException] -or $msg -match 'Access to the registry key') -and (Repair-TargetKeyAcl $destPath)) {
            Write-Host "copy: ACL repaired, retrying CreateSubKey $destPath"
            $dest = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($destPath)
        } else {
            throw
        }
    }
    foreach ($name in $src.GetValueNames()) {
        $kind = $src.GetValueKind($name)
        $value = $src.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $value -or $kind -eq 'Unknown') {
            # .NET cannot represent this value (run 37: GetValue returns
            # null for non-standard types -- INF AddReg 0x2000x/0x4000x
            # flags, DEVPKEY 0x11/0x12/0x13/0x19 -- and GetValueKind
            # reports Unknown). The old code wrote empty byte[0] here,
            # which landed as an empty REG_BINARY and cleared 371
            # DriverDatabase payload values. Copy the raw type + raw
            # bytes instead; only a genuinely dataless value (raw size
            # 0) writes empty data. A failed raw copy throws: never
            # ship a silently emptied value again.
            if (-not (Copy-ValueRaw $src $dest $name $srcPath)) { throw "copy: raw value copy failed, refusing to ship an emptied value: $srcPath [$name]" }
            continue
        }
        if ($RewriteDriveX) {
            $script:B2Values++
            # repair-209 batch2 (user five-step #2): install.wim
            # Classes values carry absolute C:\ paths; the PE
            # system drive is X:, so rewrite C:\ -> X:\ (and
            # C:/ -> X:/) in string values. Only the batch2
            # whole-Classes copy passes the switch.
            if ($kind -in @('String', 'ExpandString')) {
                $rewritten = $value -replace '(?i)C:\\', 'X:\' -replace '(?i)C:/', 'X:/'
                if ($rewritten -ne $value) { $script:B2Rewrites++; $value = $rewritten }
            } elseif ($kind -eq 'MultiString') {
                $rewrittenArr = @($value | ForEach-Object { $_ -replace '(?i)C:\\', 'X:\' -replace '(?i)C:/', 'X:/' })
                if (($rewrittenArr -join "`n") -ne (@($value) -join "`n")) { $script:B2Rewrites++; $value = [string[]]$rewrittenArr }
            }
        }
        $dest.SetValue($name, $value, $kind)
    }
    foreach ($sub in $src.GetSubKeyNames()) {
        $child = Open-SourceKey "$srcPath\$sub"
        if (-not $child) { throw "copy: source subkey $srcPath\$sub enumerated but cannot be opened; refusing to ship a partial tree" }
        Copy-KeyRecursive $child "$srcPath\$sub" "$destPath\$sub" -RewriteDriveX:$RewriteDriveX; $child.Dispose()
    }
    $dest.Dispose()
}

# ACL repair for a denied target key. Diagnosed cause (run 32, printed by
# the copy-failure diagnostic): the target key already exists in the base
# WinPE hive with owner BUILTIN\Administrators and a DACL of
# Everyone=ReadKey, OWNER RIGHTS=ReadPermissions, SYSTEM=FullControl --
# i.e. the runner admin can READ it but not write it, while SYSTEM has full
# control. Run 33 proved the naive repair does NOT work: opening the key
# for ChangePermissions fails with "Requested registry access is not
# allowed", i.e. the owner-implicit WRITE_DAC does not reach this token
# (whatever the token's group state is, the direct open is denied).
# So this version enables the privileges in the token (P/Invoke, via
# Enable-MicpePrivileges), takes ownership as the current USER
# (owner-implicit WRITE_DAC then applies to the token user for certain),
# grants Administrators FullControl, and verifies the key opens for write.
# NOTE: this is the LAST resort now, not the first fix. The first fix is
# the REG_OPTION_BACKUP_RESTORE open (Open-TargetKey), which bypasses the
# DACL without mutating the shipped hive. This repair mutates the hive
# (adds an Administrators:FullControl ACE, moves the owner to the runner
# account), so it only runs when the backup open also failed. SYSTEM keeps
# its FullControl either way, so PE runtime access is unchanged.
# Token diagnostics (whoami) print first, so a further failure names the
# token state instead of guessing.
function Repair-TargetKeyAcl {
    param([string]$KeyPath)  # mount-relative, e.g. 'MICPE_SYSTEM\DriverDatabase'
    # Token diagnostics print once per process (whoami is slow; the token
    # does not change mid-run).
    if (-not $script:MicpePrivTokenLogged) {
        $script:MicpePrivTokenLogged = $true
        try {
            $whoUser = (& whoami.exe /user | Select-Object -Last 1).Trim()
            $whoGroups = ((& whoami.exe /groups | Select-String -Pattern 'BUILTIN\\Administrators|S-1-5-32-544' | ForEach-Object { $_.Line.Trim() }) -join ' | ')
            $whoPriv = ((& whoami.exe /priv | Select-String -Pattern 'SeTakeOwnershipPrivilege|SeRestorePrivilege|SeBackupPrivilege' | ForEach-Object { $_.Line.Trim() }) -join ' | ')
            Write-Host "ACL repair token: user=[$whoUser] groups=[$whoGroups] privs=[$whoPriv]"
        } catch {
            Write-Host "ACL repair token diagnostics failed: $($_.Exception.Message)"
        }
    }
    if (-not (Enable-MicpePrivileges)) {
        Write-Host "ACL repair: privilege enable failed"
        return $false
    }
    try {
        $takeRights = [System.Security.AccessControl.RegistryRights]::TakeOwnership
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($KeyPath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $takeRights)
        if (-not $key) { Write-Host "ACL repair: target key $KeyPath does not exist (nothing to repair)"; return $false }
        $sec = $key.GetAccessControl()
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $sec.SetOwner($me)
        $key.SetAccessControl($sec)
        $key.Dispose()
        Write-Host "ACL repair: owner of $KeyPath set to $me"
    } catch {
        Write-Host "ACL repair: take-ownership failed for $KeyPath : $($_.Exception.Message)"
        return $false
    }
    try {
        $chgRights = [System.Security.AccessControl.RegistryRights]::ChangePermissions
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($KeyPath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $chgRights)
        $sec = $key.GetAccessControl()
        $admin = New-Object System.Security.Principal.NTAccount('BUILTIN', 'Administrators')
        $rule = New-Object System.Security.AccessControl.RegistryAccessRule($admin, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $sec.AddAccessRule($rule)
        $key.SetAccessControl($sec)
        $key.Dispose()
        $verify = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($KeyPath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::SetValue)
        if (-not $verify) { Write-Host "ACL repair: verify open for write failed on $KeyPath"; return $false }
        $verify.Dispose()
        Write-Host "ACL repair: Administrators FullControl granted + verified on $KeyPath"
        return $true
    } catch {
        Write-Host "ACL repair: grant failed for $KeyPath : $($_.Exception.Message)"
        return $false
    }
}
# reg.exe fallback for a .NET copy failure, used only after the backup
# opens and the ACL repair + retry loop in Copy-InstallKey have failed:
# reg.exe export of the source subtree, rewrite of the root key path,
# reg.exe import into the target hive. (Run 32 proved reg.exe alone does
# NOT bypass the denial -- import failed with "Error accessing the
# registry" on the same key -- so this is a last fallback, not the fix.)
# Import over a partially-copied tree is idempotent: same values land on
# the same keys again.
function Copy-InstallKeyViaRegExe {
    param([string]$HiveName, [string]$SourceKey, [string]$DestMount, [string]$DestKey)
    $srcHive = "MICPE_INSTALL_$HiveName"
    $tmpReg = Join-Path $env:TEMP ("micpe-reg-{0}.reg" -f [Guid]::NewGuid().ToString('N'))
    try {
        & reg.exe export "HKLM\$srcHive\$SourceKey" $tmpReg /y | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Host "reg.exe export of $SourceKey failed ($LASTEXITCODE); cannot contrast-test"; return $false }
        $destMountName = $DestMount -replace '^HKLM\\', ''
        $srcRoot = "HKEY_LOCAL_MACHINE\$srcHive\$SourceKey"
        $dstRoot = "HKEY_LOCAL_MACHINE\$destMountName\$DestKey"
        # Rewrite key-header lines only, line by line: value data must never
        # be touched (it could legitimately contain the source path text).
        $outLines = foreach ($line in (Get-Content -LiteralPath $tmpReg -Encoding Unicode)) {
            if ($line -eq "[$srcRoot]") { "[$dstRoot]" }
            elseif ($line.StartsWith("[$srcRoot\")) { "[$dstRoot\" + $line.Substring($srcRoot.Length + 2) }
            else { $line }
        }
        Set-Content -LiteralPath $tmpReg -Value $outLines -Encoding Unicode
        & reg.exe import $tmpReg | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Host "reg.exe import of $SourceKey failed ($LASTEXITCODE)"; return $false }
        if (-not (Test-Path -Path "Registry::HKLM\$destMountName\$DestKey")) { Write-Host "reg.exe import of $SourceKey exited 0 but $DestKey is still missing"; return $false }
        return $true
    } catch {
        Write-Host "reg.exe fallback for $SourceKey threw: $($_.Exception.Message)"
        return $false
    } finally {
        Remove-Item -LiteralPath $tmpReg -Force -ErrorAction SilentlyContinue
    }
}

# Post-copy readback for a -Critical key: the destination tree must be
# present AND non-empty in the target hive, or the build fails here.
# Run 47810870672 proved an exception-free copy is not proof of a landed
# copy: its Copy-InstallKey swallowed every denial as "skipping" and the
# build sailed on with a partial hive. The $VerifySubkeys are descendant
# paths (relative to the destination root) that must exist too -- each one
# is a key run 47810870672 was denied mid-copy, quoted verbatim from that
# run's log, so a denial at the same spot fails the build instead of
# shipping a partial tree again. Read-only opens: the target hive is
# loaded and the runner created/repaired these keys, so a read open that
# fails means the copy really did not land.
function Assert-CopiedKey {
    param([string]$DestMountName, [string]$DestKey, [string[]]$VerifySubkeys, [string]$SourceKey)
    $destPath = "$DestMountName\$DestKey"
    $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($destPath)
    if (-not $root) { throw "readback failed: critical install key $SourceKey did not land in target hive ($destPath missing)" }
    try {
        $subs = @($root.GetSubKeyNames()); $vals = @($root.GetValueNames())
        if (($subs.Count + $vals.Count) -eq 0) { throw "readback failed: critical install key $SourceKey landed empty in target hive ($destPath has no subkeys or values)" }
        Write-Host "readback: $DestKey present ($($subs.Count) subkeys, $($vals.Count) values)"
        foreach ($sub in $VerifySubkeys) {
            $child = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$destPath\$sub")
            if (-not $child) { throw "readback failed: critical install key $SourceKey landed without required subkey $sub ($destPath\$sub missing)" }
            $child.Dispose()
            Write-Host "readback: $DestKey\$sub present"
        }
    } finally { $root.Dispose() }
}

# DriverDatabase payload readback gate (run-37 regression): after the
# copy, EVERY value in the install hive's DriverDatabase must exist in
# the target hive with the identical raw type DWORD and identical raw
# bytes. An existence-only check cannot catch the regression -- cleared
# values "exist" as empty REG_BINARY. The walk is source-driven (extra
# target keys, e.g. base-WinPE leftovers, are allowed); a missing key, a
# missing value, a type change, or a single differing byte fails the
# build. Raw reads go through RegQueryValueEx so non-standard types
# (0x2000x/0x4000x, DEVPKEY 0x11/0x12/0x13/0x19) compare exactly.
function Compare-DriverDbTree {
    param($SrcKey, $DstKey, [string]$SrcRelPath, [string]$DstRelPath, [string]$LogPath)
    foreach ($name in $SrcKey.GetValueNames()) {
        $script:DriverDbChecked++
        $sH = $SrcKey.Handle.DangerousGetHandle()
        [uint32]$sType = 0; [byte[]]$sData = $null
        $rc = [MicpePriv]::QueryValueRaw($sH, $name, [ref]$sType, [ref]$sData)
        if ($rc -ne 0) { throw "driverdb gate: cannot read source value $LogPath [$name] (rc=$rc)" }
        $dH = $DstKey.Handle.DangerousGetHandle()
        [uint32]$dType = 0; [byte[]]$dData = $null
        $rc = [MicpePriv]::QueryValueRaw($dH, $name, [ref]$dType, [ref]$dData)
        if ($rc -ne 0) { throw "driverdb gate: target value missing/unreadable $LogPath [$name] (rc=$rc)" }
        $same = ($sType -eq $dType) -and ($sData.Length -eq $dData.Length) -and ([System.BitConverter]::ToString($sData) -eq [System.BitConverter]::ToString($dData))
        if (-not $same) { throw "driverdb gate: payload mismatch $LogPath [$name]: source type=$sType bytes=$($sData.Length), target type=$dType bytes=$($dData.Length)" }
    }
    foreach ($sub in $SrcKey.GetSubKeyNames()) {
        $dstChild = Open-TargetKeyRead "$DstRelPath\$sub"
        if (-not $dstChild) { throw "driverdb gate: target subkey missing $LogPath\$sub" }
        $srcChild = $null
        try {
            try { $srcChild = $SrcKey.OpenSubKey($sub) } catch { $srcChild = $null }
            if (-not $srcChild) { $srcChild = Open-SourceKey "$SrcRelPath\$sub" }
            Compare-DriverDbTree $srcChild $dstChild "$SrcRelPath\$sub" "$DstRelPath\$sub" "$LogPath\$sub"
        } finally {
            if ($srcChild) { $srcChild.Dispose() }
            $dstChild.Dispose()
        }
    }
}

function Assert-DriverDatabasePayload {
    param([string]$DestMountName)
    if (-not (Ensure-MicpePrivLoaded)) { throw "driverdb gate: cannot load MicpePriv helper" }
    if (-not $InstallHiveFolder) { throw "driverdb gate: no install hive folder given" }
    $file = Join-Path $InstallHiveFolder 'SYSTEM'
    if (-not (Test-Path -LiteralPath $file)) { throw "driverdb gate: install hive SYSTEM not found in $InstallHiveFolder" }
    $item = Get-Item -LiteralPath $file
    if ($item.IsReadOnly) { $item.IsReadOnly = $false }
    $mount = 'HKLM\MICPE_INSTALL_SYSTEM'
    Invoke-Reg @('load', $mount, $file)
    try {
        $srcRoot = Open-SourceKey 'MICPE_INSTALL_SYSTEM\DriverDatabase'
        if (-not $srcRoot) { throw "driverdb gate: DriverDatabase not found in install hive" }
        $dstRoot = Open-TargetKeyRead "$DestMountName\DriverDatabase"
        if (-not $dstRoot) { throw "driverdb gate: DriverDatabase missing in target hive" }
        try {
            $script:DriverDbChecked = 0
            Compare-DriverDbTree $srcRoot $dstRoot 'MICPE_INSTALL_SYSTEM\DriverDatabase' "$DestMountName\DriverDatabase" 'DriverDatabase'
            Write-Host "driverdb gate: payload identical for $($script:DriverDbChecked) source values (raw type + bytes)"
            $srcPkgs = Open-SourceKey 'MICPE_INSTALL_SYSTEM\DriverDatabase\DriverPackages'
            $dstPkgs = Open-TargetKeyRead "$DestMountName\DriverDatabase\DriverPackages"
            if (-not $srcPkgs) { throw "driverdb gate: source DriverPackages key not found" }
            if (-not $dstPkgs) { throw "driverdb gate: target DriverPackages key missing" }
            try {
                $sCount = @($srcPkgs.GetSubKeyNames()).Count
                $dCount = @($dstPkgs.GetSubKeyNames()).Count
                Write-Host "driverdb gate: DriverPackages source=$sCount target=$dCount (target extras are build-added driver packages, e.g. HDA audio / e1000 NIC)"
                if ($dCount -lt $sCount) { throw "driverdb gate: DriverPackages lost in copy (source=$sCount target=$dCount)" }
            } finally { $srcPkgs.Dispose(); $dstPkgs.Dispose() }
            # Named spot-checks, logged by name so the build log shows
            # them (the full walk above already covers them; these exist
            # so the three input-relevant values are visible by name).
            # Package hashes are install.wim-specific, so match by
            # wildcard; the machine.inf value is the (Default) value.
            $pkgRoot = Open-TargetKeyRead "$DestMountName\DriverDatabase\DriverPackages"
            if (-not $pkgRoot) { throw "driverdb gate: target DriverPackages key missing (spot-check)" }
            try {
                foreach ($spot in @(
                    @{ Pkg = 'keyboard.inf_amd64_*'; Path = 'Configurations\101B_TYPE_Inst\Device'; Name = 'KeyboardDataQueueSize' },
                    @{ Pkg = 'msmouse.inf_amd64_*'; Path = 'Configurations\PS2_Inst\Device'; Name = 'EnableWheelDetection' },
                    @{ Pkg = 'machine.inf_amd64_*'; Path = 'Configurations\NO_DRV_HPET\Properties\{a8b865dd-2e3d-4094-ad97-e593a70c75d6}\000C'; Name = '' }
                )) {
                    $pkgName = @($pkgRoot.GetSubKeyNames() | Where-Object { $_ -like $spot.Pkg })
                    if ($pkgName.Count -ne 1) { throw "driverdb gate: spot-check package $($spot.Pkg) matched $($pkgName.Count) keys, expected 1" }
                    $key = Open-TargetKeyRead "$DestMountName\DriverDatabase\DriverPackages\$($pkgName[0])\$($spot.Path)"
                    if (-not $key) { throw "driverdb gate: spot-check key missing: $($pkgName[0])\$($spot.Path)" }
                    try {
                        $h = $key.Handle.DangerousGetHandle()
                        [uint32]$t = 0; [byte[]]$d = $null
                        $rc = [MicpePriv]::QueryValueRaw($h, $spot.Name, [ref]$t, [ref]$d)
                        if ($rc -ne 0) { throw "driverdb gate: spot-check value unreadable: $($pkgName[0])\$($spot.Path) [$($spot.Name)] (rc=$rc)" }
                        $dispName = if ($spot.Name -eq '') { '(Default)' } else { $spot.Name }
                        Write-Host "driverdb gate: spot-check $($pkgName[0])\$($spot.Path) [$dispName]: type=$t bytes=$($d.Length)"
                        if ($d.Length -eq 0) { throw "driverdb gate: spot-check value is empty (payload cleared?): $($pkgName[0])\$($spot.Path) [$dispName]" }
                    } finally { $key.Dispose() }
                }
            } finally { $pkgRoot.Dispose() }
        } finally { $srcRoot.Dispose(); $dstRoot.Dispose() }
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        foreach ($attempt in 1..5) {
            & reg.exe unload $mount | Out-Null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 2
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
    }
}

# repair-209 batch2 (user five-step #2, 2026-12-27): whole-tree
# Classes import from the same-build install.wim SOFTWARE hive.
# Until now only Classes\CLSID / Interface / TypeLib /
# WOW6432Node were whole-copied (later in this script, kept);
# every ProgID, extension, AppID, protocol and shell verb
# outside those four was hand-written or absent -- the
# "no registered class" / unknown-icon class of failures.
# This copy runs FIRST in the SOFTWARE block so every existing
# special item below (associations, PhotoViewer/WMP direct
# verbs, SkyKakapo, Directory/Folder DelegateExecute removal,
# IME TIP, Office/SPP seeds, MSXML WOW mirror) overwrites the
# whole-tree values exactly as before; the four already-whole
# subtrees are skipped here because their later whole copies
# land them (net effect = whole Classes, no double copy of
# ~37k CLSID/Interface keys). SOFTWARE\WOW6432Node is likewise
# already whole-copied later. TrustedInstaller-owned source
# keys and denied target keys go through the existing
# backup-semantics opens (Open-SourceKey/Open-TargetKey) plus
# ACL-repair retry; a top-level child that still fails is
# logged by name in the skipped list and the copy continues
# (early-debug rule: warn, never silently skip, never block
# the build before QEMU). C:\ -> X:\ rewrite via
# Copy-KeyRecursive -RewriteDriveX.
function Copy-ClassesWholeTree {
    param([string]$DestMount)
    if (-not $InstallHiveFolder) { Write-Host 'BATCH2-CLASSES WARNING: no install hive folder; whole-Classes copy skipped'; return }
    $file = Join-Path $InstallHiveFolder 'SOFTWARE'
    if (-not (Test-Path -LiteralPath $file)) { Write-Host 'BATCH2-CLASSES WARNING: install SOFTWARE hive not found; whole-Classes copy skipped'; return }
    $item = Get-Item -LiteralPath $file
    if ($item.IsReadOnly) { $item.IsReadOnly = $false }
    $mount = 'HKLM\MICPE_INSTALL_SOFTWARE'
    Invoke-Reg @('load', $mount, $file)
    try {
        $srcRoot = Open-SourceKey 'MICPE_INSTALL_SOFTWARE\Classes'
        if (-not $srcRoot) { Write-Host 'BATCH2-CLASSES WARNING: Classes not found in install hive; copy skipped'; return }
        $destMountName = $DestMount -replace '^HKLM\\', ''
        $alreadyWhole = @('CLSID', 'Interface', 'TypeLib', 'WOW6432Node')
        $children = @($srcRoot.GetSubKeyNames())
        $copied = @(); $skipped = @()
        $script:B2Keys = 0; $script:B2Values = 0; $script:B2Rewrites = 0
        Write-Host "BATCH2-CLASSES begin: $($children.Count) top-level Classes children in install.wim (skipping already-whole: $($alreadyWhole -join ', '))"
        foreach ($childName in $children) {
            if ($alreadyWhole -contains $childName) {
                Write-Host "BATCH2-CLASSES skip-already-whole: Classes\$childName (whole-copied later in this script)"
                continue
            }
            $child = $null
            try {
                $child = Open-SourceKey "MICPE_INSTALL_SOFTWARE\Classes\$childName"
                if (-not $child) { throw "source child Classes\$childName enumerated but cannot be opened" }
                try {
                    Copy-KeyRecursive $child "MICPE_INSTALL_SOFTWARE\Classes\$childName" "$destMountName\Classes\$childName" -RewriteDriveX
                } catch {
                    # One ACL-repair retry on the child root, same
                    # last resort Copy-InstallKey uses.
                    if (Repair-TargetKeyAcl "$destMountName\Classes\$childName") {
                        Write-Host "BATCH2-CLASSES ACL repaired, retrying Classes\$childName"
                        Copy-KeyRecursive $child "MICPE_INSTALL_SOFTWARE\Classes\$childName" "$destMountName\Classes\$childName" -RewriteDriveX
                    } else { throw }
                }
                $copied += $childName
            } catch {
                $skipped += $childName
                Write-Host "BATCH2-CLASSES-SKIPPED Classes\$childName : $($_.Exception.Message)"
            } finally {
                if ($child) { $child.Dispose() }
            }
        }
        $srcRoot.Dispose()
        Write-Host "BATCH2-CLASSES done: children copied=$($copied.Count) skipped=$($skipped.Count) skippedList=[$($skipped -join ', ')] keys=$($script:B2Keys) values=$($script:B2Values) driveRewrites=$($script:B2Rewrites)"
        if ($skipped.Count -gt 0) { Write-Host "BATCH2-CLASSES WARNING: $($skipped.Count) top-level subtrees skipped (named above); build continues per early-debug rule" }
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        foreach ($attempt in 1..5) {
            & reg.exe unload $mount | Out-Null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 2
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
    }
}

# repair-209 batch2 readback (batch3 fix: the substring key
# was named Contains, but $c.Contains on a hashtable is the
# METHOD, always truthy -- 9 false WARNs in run 441; renamed
# Needle, and http now matches the micpe-browser.cmd wrapper
# actually seeded, not the SkyKakapo literal): after the whole-Classes copy AND
# every special-item overwrite, the convicted seeds must still
# read back. Early-debug rule (user 2026-11-24): failures are
# WARNINGs in the log, never a build stop before QEMU.
function Test-Batch2Readback {
    param([string]$DestMount)
    $root = $DestMount -replace '^HKLM\\', ''
    $checks = @(
        @{ Name = 'txt-ext';       Path = 'Classes\.txt';                                  Value = '';                Expect = 'txtfile' },
        @{ Name = 'txt-cmd';       Path = 'Classes\txtfile\shell\open\command';            Value = '';                Needle = 'notepad' },
        @{ Name = 'jpg-ext';       Path = 'Classes\.jpg';                                  Value = '';                Any = $true },
        @{ Name = 'photoviewer';   Path = 'Classes\PhotoViewer.FileAssoc.Tiff\shell\open\command'; Value = '';        Any = $true; NoDelegate = $true },
        @{ Name = 'wmp-wav';       Path = 'Classes\WMP11.AssocFile.WAV\shell\open\command'; Value = '';               Needle = 'wmplayer'; NoDelegate = $true },
        @{ Name = 'http-sky';      Path = 'Classes\http\shell\open\command';               Value = '';                Needle = 'micpe-browser.cmd' },
        @{ Name = 'directory';     Path = 'Classes\Directory\shell\open\command';          Value = '';                Expect = '%SystemRoot%\explorer.exe "%1"'; NoDelegate = $true },
        @{ Name = 'ime-tip';       Path = 'Classes\CLSID\{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}\LocalServer32'; Value = ''; Any = $true },
        @{ Name = 'spp-provider';  Path = 'Classes\CLSID\{6ACB028E-48C0-4A44-964C-E14567C578BA}\InprocServer32'; Value = ''; Any = $true },
        @{ Name = 'msi-ext';       Path = 'Classes\.msi';                                  Value = '';                Any = $true },
        @{ Name = 'msi-package';   Path = 'Classes\Msi.Package\shell\open\command';        Value = '';                Any = $true },
        @{ Name = 'appid';         Path = 'Classes\AppID';                                 Value = $null;             Exists = $true },
        @{ Name = 'wow-clsid';     Path = 'Classes\WOW6432Node\CLSID';                     Value = $null;             Exists = $true }
    )
    foreach ($c in $checks) {
        try {
            $key = Open-TargetKeyRead "$root\$($c.Path)"
            if (-not $key) { Write-Host "BATCH2-READBACK $($c.Name) WARN key-missing $($c.Path)"; continue }
            try {
                if ($c.Exists) {
                    $n = @($key.GetSubKeyNames()).Count
                    Write-Host "BATCH2-READBACK $($c.Name) OK subkeys=$n $($c.Path)"
                    continue
                }
                $v = $key.GetValue($c.Value, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $delegate = $key.GetValue('DelegateExecute', $null)
                $ok = $true; $why = ''
                if ($c.Expect -and "$v" -ne $c.Expect) { $ok = $false; $why = "expected '$($c.Expect)'" }
                if ($c.Needle -and "$v" -notlike "*$($c.Needle)*") { $ok = $false; $why = "expected containing '$($c.Needle)'" }
                if ($c.Any -and -not $v) { $ok = $false; $why = 'empty value' }
                if ($c.NoDelegate -and $null -ne $delegate) { $ok = $false; $why = "DelegateExecute present: $delegate" }
                if ($ok) { Write-Host "BATCH2-READBACK $($c.Name) OK value='$v'" }
                else { Write-Host "BATCH2-READBACK $($c.Name) WARN value='$v' $why ($($c.Path))" }
            } finally { $key.Dispose() }
        } catch {
            Write-Host "BATCH2-READBACK $($c.Name) WARN exception: $($_.Exception.Message)"
        }
    }
}

function Copy-InstallKey {
    # repair-209 batch5: -RewriteDriveX forwards the batch2
    # C:\ -> X:\ string rewrite to Copy-KeyRecursive (service
    # and Installer keys carry absolute C:\ paths; the PE
    # system drive is X: and must not steal the real system
    # drive letter). Older callers do not pass it.
    param([string]$HiveName, [string]$SourceKey, [string]$DestMount, [string]$DestKey, [switch]$Critical, [string[]]$VerifySubkeys, [switch]$RewriteDriveX)
    if (-not $InstallHiveFolder) {
        if ($Critical) { throw "critical install key $SourceKey cannot be copied: no install hive folder given" }
        return
    }
    $file = Join-Path $InstallHiveFolder $HiveName
    if (-not (Test-Path -LiteralPath $file)) {
        if ($Critical) { throw "critical install key $SourceKey cannot be copied: install hive $HiveName not found in $InstallHiveFolder" }
        Write-Host "install hive $HiveName not found; skipping $SourceKey"; return
    }
    $item = Get-Item -LiteralPath $file
    if ($item.IsReadOnly) { $item.IsReadOnly = $false }
    $mount = "HKLM\MICPE_INSTALL_$HiveName"
    Invoke-Reg @('load', $mount, $file)
    try {
        $srcRoot = Open-SourceKey "MICPE_INSTALL_$HiveName\$SourceKey"
        if (-not $srcRoot) {
            if ($Critical) { throw "critical install key $SourceKey not found in install hive $HiveName; cannot copy" }
            Write-Host "install key $SourceKey not found; skipping"; return
        }
        $destMountName = $DestMount -replace '^HKLM\\', ''
        $srcPath = "MICPE_INSTALL_$HiveName\$SourceKey"
        try {
        $copied = $false
        $lastErr = $null
        # Retry loop: each failure names the denied target key; repair that
        # key's ACL (owner-implicit WRITE_DAC, see Repair-TargetKeyAcl) and
        # retry the whole copy. Re-running over a partially-copied tree is
        # idempotent: same values land on the same keys again.
        for ($attempt = 1; $attempt -le 3 -and -not $copied; $attempt++) {
            try {
                Copy-KeyRecursive $srcRoot $srcPath "$destMountName\$DestKey" -RewriteDriveX:$RewriteDriveX
                Write-Host "copied install key $SourceKey -> $DestKey"
                $copied = $true
            } catch {
                $lastErr = $_.Exception.Message
                Write-Host "install key $SourceKey .NET copy failed (attempt $attempt): $lastErr"
                # Diagnostic, run on the runner where the failure happens:
                # does the denied target key already exist, and what is its
                # ACL? (Do NOT claim "permission denied" as a proven cause
                # until this prints; the ACL line below is the evidence.)
                $deniedRelative = $null
                if ($lastErr -match "'(HKEY_LOCAL_MACHINE\\[^']+)'") {
                    $denied = $Matches[1]
                    $deniedRelative = $denied -replace '^HKEY_LOCAL_MACHINE\\', ''
                    $exists = Test-Path -Path ("Registry::" + ($denied -replace '^HKEY_LOCAL_MACHINE\\', 'HKLM\'))
                    Write-Host "copy-failure diagnostic: target key exists=$exists path=$denied"
                    try {
                        $acl = Get-Acl -Path ("Registry::" + ($denied -replace '^HKEY_LOCAL_MACHINE\\', 'HKLM\'))
                        $rules = @($acl.Access | ForEach-Object { "$($_.IdentityReference):$($_.RegistryRights):$($_.AccessControlType)" }) -join '; '
                        Write-Host "copy-failure diagnostic ACL: owner=$($acl.Owner) access=[$rules]"
                    } catch {
                        Write-Host "copy-failure diagnostic ACL read failed: $($_.Exception.Message)"
                    }
                }
                if ($deniedRelative -and (Repair-TargetKeyAcl $deniedRelative)) {
                    Write-Host "install key $SourceKey : ACL repaired, retrying copy"
                    continue
                }
                break
            }
        }
        if (-not $copied) {
            $err = $lastErr
            # reg.exe contrast test / fallback: export the source subtree,
            # rewrite the root key path, import into the target hive. If
            # reg.exe succeeds where .NET failed, the copy is done and the
            # run learns something; if it fails too, the caller decides
            # (throw for -Critical keys, skip otherwise).
            if (Copy-InstallKeyViaRegExe $HiveName $SourceKey $DestMount $DestKey) {
                Write-Host "copied install key $SourceKey -> $DestKey (reg.exe fallback)"
                $copied = $true
            }
            if (-not $copied) {
                if ($Critical) { throw "critical install key $SourceKey copy failed (.NET + reg.exe): $err" }
                Write-Host "install key $SourceKey copy failed: $err; skipping (non-critical)"
            }
        }
        if ($copied -and $Critical) {
            Assert-CopiedKey -DestMountName $destMountName -DestKey $DestKey -VerifySubkeys $VerifySubkeys -SourceKey $SourceKey
        }
        } finally { $srcRoot.Dispose() }
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        foreach ($attempt in 1..5) {
            & reg.exe unload $mount | Out-Null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 2
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
    }
}

# Copy one named value (kind preserved) from an install hive into the PE hive.
function Copy-InstallValue {
    param([string]$HiveName, [string]$SourceKey, [string]$ValueName, [string]$DestMount, [string]$DestKey)
    if (-not $InstallHiveFolder) { return }
    $file = Join-Path $InstallHiveFolder $HiveName
    if (-not (Test-Path -LiteralPath $file)) { Write-Host "install hive $HiveName not found; skipping $SourceKey\$ValueName"; return }
    $item = Get-Item -LiteralPath $file
    if ($item.IsReadOnly) { $item.IsReadOnly = $false }
    $mount = "HKLM\MICPE_INSTALL_$HiveName"
    Invoke-Reg @('load', $mount, $file)
    try {
        $srcKey = Open-SourceKey "MICPE_INSTALL_$HiveName\$SourceKey"
        if (-not $srcKey) { Write-Host "install key $SourceKey not found; skipping value $ValueName"; return }
        try {
            if ($srcKey.GetValueNames() -notcontains $ValueName) { Write-Host "WARNING: install value $SourceKey\$ValueName not found in install hive $HiveName; skipping (run 47810870672: the SubSystems Wow value is absent from install.wim -- do NOT fabricate a value here; the QEMU Word gate decides whether 32-bit launch needs it)"; return }
            $kind = $srcKey.GetValueKind($ValueName)
            $value = $srcKey.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $destMountName = $DestMount -replace '^HKLM\\', ''
            # Same denial class as the key copies (base WinPE hive DACL):
            # use the backup-semantics open, not a plain CreateSubKey.
            $dest = Open-TargetKey "$destMountName\$DestKey"
            try {
                if ($null -eq $value -or $kind -eq 'Unknown') {
                    # Same unrepresentable-type case as Copy-KeyRecursive
                    # (run 37): copy raw type + raw bytes, never empty.
                    if (-not (Copy-ValueRaw $srcKey $dest $ValueName $SourceKey)) { throw "copy: raw value copy failed: $SourceKey [$ValueName]" }
                } else {
                    $dest.SetValue($ValueName, $value, $kind)
                }
            } finally { $dest.Dispose() }
            Write-Host "copied install value $SourceKey\$ValueName -> $DestKey"
        } finally { $srcKey.Dispose() }
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        foreach ($attempt in 1..5) {
            & reg.exe unload $mount | Out-Null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 2
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
    }
}

# Copy the SideBySide Winners keys for the x86 SxS assemblies the 32-bit
# activation chain needs (content-gates-repair-8 worker-d, WimBuilder2
# SysWOW64_Basic parity). Run 122 shipped ONLY the common-controls key,
# but sxs.dll resolves Microsoft.Windows.SystemCompatible on every
# activation, and SystemCompatible requires IsolationAutomation, which
# requires its ProxyStub -- their Winners keys were all absent, as were
# the 5.82 common-controls and en-us/zh-cn resources keys the store
# already advertises. The whole Winners tree is still far bigger than
# Office needs, so only these patterns are copied.
# Deliberately NOT copied: x86 servicingstack Winners keys (already
# present from the base image); x86 ...-isolationlayer (no such key
# exists in install.wim -- the WimBuilder2 pattern matches nothing on
# Win11 23H2; only the wow64 variant exists, and it is not on the x86
# activation path).
# (repair-13 worker-a, E2) The x86 GdiPlus / wow64 GdiPlus systemcopy
# Winners keys ARE copied now: the WinSxS GdiPlus assemblies land in
# the image this round (see wow64-files.txt), and the store must
# advertise the same versions the files carry. The SysWOW64 files
# stay out -- the ban is on SysWOW64\gdiplus.dll, not on the WinSxS
# assembly or its Winners key.
# Copy path: the same P/Invoke raw-byte Copy-KeyRecursive as before
# (run 37 proved .NET value reads silently empty unrepresentable
# types), plus an Assert-CopiedKey read-back per copied key that
# verifies its version subkeys landed. No reg.exe whole-tree copy:
# run 32 proved reg.exe import cannot write the base hive's denied
# keys (no REG_OPTION_BACKUP_RESTORE), so it cannot replace the
# primary path; reg.exe stays only as the per-key fallback inside
# Copy-InstallKey, which the Winners copy does not use.
function Copy-InstallWinnersX86SxS {
    param([string]$DestMount)
    if (-not $InstallHiveFolder) { return }
    $file = Join-Path $InstallHiveFolder 'SOFTWARE'
    if (-not (Test-Path -LiteralPath $file)) { Write-Host 'install hive SOFTWARE not found; skipping SxS Winners copy'; return }
    $item = Get-Item -LiteralPath $file
    if ($item.IsReadOnly) { $item.IsReadOnly = $false }
    $mount = 'HKLM\MICPE_INSTALL_SOFTWARE'
    Invoke-Reg @('load', $mount, $file)
    try {
        $winners = Open-SourceKey 'MICPE_INSTALL_SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\Winners'
        if (-not $winners) { Write-Host 'install SideBySide Winners key not found; skipping'; return }
        $destMountName = $DestMount -replace '^HKLM\\', ''
        $winnersPath = 'MICPE_INSTALL_SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\Winners'
        $copied = 0
        # Log every matching subkey name BEFORE copying (diag-word-sxs.md
        # §4.3): run 111 copied only 1 unversioned key, and the log must
        # show whether install.wim's SOFTWARE even has versioned keys.
        $sxsPatterns = @(
            'x86_microsoft.windows.common-controls_*',
            'x86_microsoft.windows.c..-controls.resources_*_en-us_*',
            'x86_microsoft.windows.c..-controls.resources_*_zh-cn_*',
            'x86_microsoft.windows.isolationautomation_*',
            'x86_microsoft.windows.i..utomation.proxystub_*',
            'x86_microsoft.windows.systemcompatible_*',
            # (repair-13 worker-a, E2) GdiPlus Winners keys: the WinSxS
            # GdiPlus assemblies land this round, so the store must
            # advertise them (1.0 -> 1.0.22621.1778, 1.1 ->
            # 1.1.22621.1778; wow64 systemcopy 10.0 -> 10.0.22621.1778).
            'x86_microsoft.windows.gdiplus_*',
            'wow64_microsoft.windows.gdiplus.systemcopy_*',
            # (repair-209 batch3) VC80/VC90 CRT + policy and
            # x86 servicingstack Winners: the assemblies and
            # manifests land in wow64-files.txt this batch
            # (WB2 VCRuntime / SysWOW64_Basic reference), so
            # the store must advertise them. Servicingstack
            # keys may already exist from the base image;
            # copying the same-build install values over
            # them is the parity move, not a new claim.
            'x86_microsoft.vc80.crt_*',
            'x86_microsoft.vc90.crt_*',
            'x86_policy.8.0.microsoft.vc80.crt_*',
            'x86_policy.9.0.microsoft.vc90.crt_*',
            'x86_microsoft-windows-servicingstack_*'
        )
        $matchedSubs = @($winners.GetSubKeyNames() | Where-Object {
            $name = $_
            ($sxsPatterns | Where-Object { $name -like $_ }).Count -gt 0
        })
        Write-Host "SxS Winners x86 SxS assemblies enumerated: $($matchedSubs -join ', ')"
        try {
            foreach ($sub in $matchedSubs) {
                $child = Open-SourceKey "$winnersPath\$sub"
                if (-not $child) { throw "copy: SxS Winners source key $winnersPath\$sub enumerated but cannot be opened" }
                $versionSubs = @($child.GetSubKeyNames())
                Copy-KeyRecursive $child "$winnersPath\$sub" "$destMountName\Microsoft\Windows\CurrentVersion\SideBySide\Winners\$sub"
                $child.Dispose()
                $copied++
                Write-Host "copied SxS Winners key $sub"
                Assert-CopiedKey -DestMountName $destMountName -DestKey "Microsoft\Windows\CurrentVersion\SideBySide\Winners\$sub" -VerifySubkeys $versionSubs -SourceKey "$winnersPath\$sub"
            }
        } finally { $winners.Dispose() }
        Write-Host "SxS Winners x86 SxS assembly keys copied: $copied"
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        foreach ($attempt in 1..5) {
            & reg.exe unload $mount | Out-Null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 2
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
    }
}

# Copy the IsolatedSxSAssemblies values for the x86 SxS assemblies the
# 32-bit activation chain needs (content-gates-repair-9 worker-a,
# report-a-sxs.md §1). Run 125 proved files + manifests + Winners are
# NOT enough: charmap and Word still report the identical 14001 with
# the P0 three-piece set landed and read back. The full-tree diff of
# HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide between
# install.wim SOFTWARE and the run-122 shipped SOFTWARE shows Winners
# was the only store registration copied -- the sibling key
# IsolatedSxSAssemblies is missing every x86 P0 value in the shipped
# image (install.wim: x86=120 values incl. SystemCompatible,
# IsolationAutomation, ProxyStub, CC 5.82, CC 6.0 and the en-us/zh-cn
# resources identities; shipped: x86=17, all servicing-stack, zero P0).
# Each value is a REG_BINARY holding the assembly display name as
# plain ASCII (round-10 diag §1.2 corrected the earlier "256-byte
# hex-encoded" claim -- regipy misread; true lengths are 144-157
# bytes, e.g. SystemCompatible is 144). No binary on the activation
# path references this key by string (sxs.dll, sxsstore.dll and the
# SysWOW64 loader DLLs were all checked), so this is a store-parity
# restoration and an experiment, not a proven cause -- the QEMU Word
# gate decides. Only values for assemblies whose files, manifests and
# Winners keys ARE in the image are copied (9 values + 2 GdiPlus
# values from repair-13 E2): deliberately NOT copied are VC80/VC90
# CRT + policy, and the licensing/professional identities (no files
# in the image, unrelated to activation).
# Copy path: the same P/Invoke raw-byte Copy-ValueRaw as the Winners
# copy (run 37: never ship an emptied value), plus a per-value raw
# read-back (type + bytes identical to source). No reg.exe whole-tree
# copy: run 32 proved reg.exe import cannot write the base hive's
# denied keys.
function Copy-InstallIsolatedSxSAssembliesX86 {
    param([string]$DestMount)
    if (-not $InstallHiveFolder) { return }
    $file = Join-Path $InstallHiveFolder 'SOFTWARE'
    if (-not (Test-Path -LiteralPath $file)) { Write-Host 'install hive SOFTWARE not found; skipping SxS IsolatedSxSAssemblies copy'; return }
    $item = Get-Item -LiteralPath $file
    if ($item.IsReadOnly) { $item.IsReadOnly = $false }
    $mount = 'HKLM\MICPE_INSTALL_SOFTWARE'
    Invoke-Reg @('load', $mount, $file)
    try {
        $isoPath = 'MICPE_INSTALL_SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\IsolatedSxSAssemblies'
        $src = Open-SourceKey $isoPath
        if (-not $src) { Write-Host 'install SideBySide IsolatedSxSAssemblies key not found; skipping'; return }
        try {
        $destMountName = $DestMount -replace '^HKLM\\', ''
        $isoPatterns = @(
            'x86_microsoft.windows.systemcompatible_*',
            'x86_microsoft.windows.isolationautomation_*',
            'x86_microsoft.windows.i..utomation.proxystub_*',
            'x86_microsoft.windows.common-controls_*',
            'x86_microsoft.windows.c..-controls.resources_*_en-us_*',
            'x86_microsoft.windows.c..-controls.resources_*_zh-cn_*',
            # (repair-13 worker-a, E2) x86 GdiPlus values (1.0 +
            # 1.1.22621.1778): the WinSxS GdiPlus assemblies land this
            # round, so their store values land with them. The old
            # exclusion ("files forbidden") was about SysWOW64 files,
            # which stay out; the WinSxS copies are a different thing.
            'x86_microsoft.windows.gdiplus_*'
        )
        # (repair-209 batch3) VC80/VC90 + policy +
        # servicingstack values: copied when present,
        # warn-only when a pattern matches nothing (unlike
        # the proven P0 patterns above, which throw).
        $isoPatternsOptional = @(
            'x86_microsoft.vc80.crt_*',
            'x86_microsoft.vc90.crt_*',
            'x86_policy.8.0.microsoft.vc80.crt_*',
            'x86_policy.9.0.microsoft.vc90.crt_*',
            'x86_microsoft-windows-servicingstack_*'
        )
        $allNames = @($src.GetValueNames())
        $matchedNames = @($allNames | Where-Object {
            $name = $_
            (($isoPatterns + $isoPatternsOptional) | Where-Object { $name -like $_ }).Count -gt 0
        })
        foreach ($pattern in $isoPatternsOptional) {
            $hits = @($matchedNames | Where-Object { $_ -like $pattern })
            Write-Host "SxS IsolatedSxSAssemblies batch3 pattern $pattern matched $($hits.Count) value(s)"
            if ($hits.Count -eq 0) { Write-Host "WARNING: SxS IsolatedSxSAssemblies batch3 pattern matched nothing in install.wim: $pattern (warn-only, build continues)" }
        }
        Write-Host "SxS IsolatedSxSAssemblies x86 SxS assemblies enumerated: $($matchedNames -join ', ')"
        foreach ($pattern in $isoPatterns) {
            $hits = @($matchedNames | Where-Object { $_ -like $pattern })
            if ($hits.Count -eq 0) { throw "copy: SxS IsolatedSxSAssemblies pattern matched nothing in install.wim: $pattern (install.wim changed, or the pattern is wrong -- refusing to ship a partial store)" }
        }
        $dest = Open-TargetKey "$destMountName\Microsoft\Windows\CurrentVersion\SideBySide\IsolatedSxSAssemblies"
        try {
            foreach ($name in $matchedNames) {
                if (-not (Copy-ValueRaw $src $dest $name $isoPath)) { throw "copy: raw value copy failed, refusing to ship an emptied value: $isoPath [$name]" }
            }
            # Per-value raw read-back: type + bytes identical to source.
            $srcHandle = $src.Handle.DangerousGetHandle()
            $destHandle = $dest.Handle.DangerousGetHandle()
            foreach ($name in $matchedNames) {
                [uint32]$sType = 0; [byte[]]$sData = $null
                $rc = [MicpePriv]::QueryValueRaw($srcHandle, $name, [ref]$sType, [ref]$sData)
                if ($rc -ne 0) { throw "readback failed: cannot re-read source value $isoPath [$name] (rc=$rc)" }
                [uint32]$dType = 0; [byte[]]$dData = $null
                $rc = [MicpePriv]::QueryValueRaw($destHandle, $name, [ref]$dType, [ref]$dData)
                if ($rc -ne 0) { throw "readback failed: SxS IsolatedSxSAssemblies value $name did not land in target hive (rc=$rc)" }
                $same = ($sType -eq $dType) -and ($sData.Length -eq $dData.Length) -and ([System.BitConverter]::ToString($sData) -eq [System.BitConverter]::ToString($dData))
                if (-not $same) { throw "readback failed: SxS IsolatedSxSAssemblies value $name payload mismatch (source type=$sType bytes=$($sData.Length), target type=$dType bytes=$($dData.Length))" }
                Write-Host "readback: IsolatedSxSAssemblies [$name] present (type=$dType bytes=$($dData.Length))"
            }
        } finally { $dest.Dispose() }
        Write-Host "SxS IsolatedSxSAssemblies x86 SxS assembly values copied: $($matchedNames.Count)"
        } finally { $src.Dispose() }
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        foreach ($attempt in 1..5) {
            & reg.exe unload $mount | Out-Null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Seconds 2
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        }
    }
}

Edit-Hive 'SYSTEM' 'HKLM\MICPE_SYSTEM' {
    param($m)
    $default = (Get-ItemProperty -Path "Registry::$m\Select").Default
    $cs = 'ControlSet{0:000}' -f $default
    # Repair-208: computer name MIC-PE (user decision 2026-12-20;
    # PE base ships MINWINPC). Build-time primary write; PECMD
    # REGI repeats it at runtime.
    foreach ($cnKey in @("$cs\Control\ComputerName\ComputerName", "$cs\Control\ComputerName\ActiveComputerName")) {
        New-Item -Path "Registry::$m\$cnKey" -Force | Out-Null
        New-ItemProperty -Path "Registry::$m\$cnKey" -Name 'ComputerName' -Value 'MIC-PE' -PropertyType String -Force | Out-Null
    }
    $tcpipParams = "Registry::$m\$cs\Services\Tcpip\Parameters"
    if (-not (Test-Path -Path $tcpipParams)) { New-Item -Path $tcpipParams -Force | Out-Null }
    New-ItemProperty -Path $tcpipParams -Name 'Hostname' -Value 'MIC-PE' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $tcpipParams -Name 'NV Hostname' -Value 'MIC-PE' -PropertyType String -Force | Out-Null
    $cnRead = (Get-ItemProperty -Path "Registry::$m\$cs\Control\ComputerName\ComputerName" -Name 'ComputerName').ComputerName
    if ($cnRead -ne 'MIC-PE') { throw "repair-208 ComputerName readback failed: $cnRead" }
    Write-Host 'repair-208 ComputerName=MIC-PE written + read back'
    # Repair-208q (EVT209) originally appended
    # SeRestorePrivilege + SeTakeOwnershipPrivilege to
    # EventLog RequiredPrivileges so the service token could
    # create .evtx files with the ChannelAccess owner (BA).
    # That premise is dead: 208t rewrote every ChannelAccess
    # owner to LocalService and 208y pre-creates the five
    # .evtx templates in the image (run 386 five channels
    # cfg/query ok), so wevtsvc only opens existing files
    # and needs no restore privilege. The append is now the
    # fault itself: LocalService does not hold those two
    # privileges by default, so SCM refuses every start
    # with 1297 (ERROR_PRIVILEGE_NOT_HELD) -- AUTO_START at
    # boot and prep-bg's restart alike. Run 518 both legs:
    # prep-bg evt-grant209 LSA grant rc=0, restart still
    # STOPPED, wevtutil 1722; the runtime grant is not
    # honoured by SCM for this account in PE (389/391
    # already showed the wevtsvc race, pid=0). Pre-208q the
    # stock privilege face started fine (EVT204 START
    # state=4). Build-time fix, single variable: strip the
    # two appended privileges back out of
    # RequiredPrivileges in the mounted SYSTEM hive and
    # read back, restoring the stock list so EventLog
    # auto-starts with no runtime grant dependency. The
    # prep-bg runtime LSA grant stays (harmless, untouched
    # this round); the offline SECURITY-hive edit stays
    # reverted (208r, run 378 black screen).
    $evtSvcPath = "Registry::$m\$cs\Services\EventLog"
    $evtPrivsBefore = @((Get-ItemProperty -Path $evtSvcPath -Name 'RequiredPrivileges' -ErrorAction SilentlyContinue).RequiredPrivileges)
    $evtPrivs = @($evtPrivsBefore | Where-Object { $_ -and $_ -notin @('SeRestorePrivilege', 'SeTakeOwnershipPrivilege') })
    New-ItemProperty -Path $evtSvcPath -Name 'RequiredPrivileges' -Value $evtPrivs -PropertyType MultiString -Force | Out-Null
    $evtPrivRead = @((Get-ItemProperty -Path $evtSvcPath -Name 'RequiredPrivileges').RequiredPrivileges)
    foreach ($evtPriv in @('SeRestorePrivilege', 'SeTakeOwnershipPrivilege')) {
        if ($evtPrivRead -contains $evtPriv) { throw "evt-priv EventLog RequiredPrivileges readback still contains $evtPriv" }
    }
    Write-Host "evt-priv EventLog RequiredPrivileges stock face restored: before=[$($evtPrivsBefore -join ',')] after=[$($evtPrivRead -join ',')]"
    # content-gates-repair-44 (IME): CoreMessagingRegistrar is NOT a
    # DWM-only service. ctfmon's TextInputFramework creates its text
    # input server through CoreMessaging/CoreUI client objects
    # (CoreUICreate/CoreUIFactoryCreate + QueryInterface in
    # TextInputServerCreate's Initialize, lines 0x93-0x9E); those
    # clients connect to the CoreMessaging service endpoint that
    # CoreMessagingRegistrar establishes (ALPC port protected by the
    # MPCManager security descriptor, written in the SOFTWARE hive
    # below). Run 168's ctfmon died at the WIL fail-fast trampoline
    # (CTFDBG-FAULT TextInputFramework.dll+0x9CBB7; offline
    # conviction in TextInputFramework-9CBB7.md) when that client
    # creation cluster failed. Real-PE evidence (user, 2026-12-13,
    # run 168 image) corrected the first draft of this block: the
    # service KEY was present in the DWM-off image (Start=2,
    # svchost -k LocalServiceNoNetwork, Parameters + Security
    # subkeys -- the base boot.wim carries it), so "no service key"
    # was wrong. What was never established: whether the service
    # actually hosts (Svchost LocalServiceNoNetwork membership,
    # asserted in the SOFTWARE hive below), whether
    # Parameters\ServiceDll names a loadable DLL, and whether the
    # MPCManager descriptor is valid. The key therefore copies
    # unconditionally from install.wim now (complete key, not
    # whatever the base happened to carry), with readbacks on the
    # pieces that decide hosting: Parameters\ServiceDll must read
    # back non-empty and the Security subkey must exist.
    # StateRepository/Themes stay DWM-gated and OneCoreNoBootDWM
    # stays 1 with DWM off, so this does not re-enter the run-24
    # DWM-on logon-failure path.
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\CoreMessagingRegistrar' $m "$cs\Services\CoreMessagingRegistrar" -Critical -VerifySubkeys @('Parameters', 'Security')
    $cmrParams = "Registry::$m\$cs\Services\CoreMessagingRegistrar\Parameters"
    $cmrServiceDll = (Get-ItemProperty -Path $cmrParams -Name 'ServiceDll' -ErrorAction SilentlyContinue).ServiceDll
    if (-not $cmrServiceDll) { throw "repair-44 CoreMessagingRegistrar assertion failed: Parameters\ServiceDll missing or empty after copy ($cmrParams); svchost cannot host the service and ctfmon's CoreMessaging clients fail-fast (run 168)" }
    Write-Host "CoreMessagingRegistrar Parameters\ServiceDll read back: $cmrServiceDll"
    if ($DwmReg) {
        # Repair-190 (DWM Reg tier): registry closure from the offline
        # diff (content-gates-repair-45/dwm/registry-report.txt).
        # UxSms does not exist in 22631 install.wim (Win11 removed the
        # service; dwminit.dll is hosted by winlogon), so there is no
        # UxSms key to copy -- the run-24 scheme's missing-UxSms
        # suspicion is moot on this build. Themes is absent from the
        # PE base and is the one service key to add; Start is copied
        # verbatim (2 in install) and read back, never rewritten.
        # StateRepository already ships in the PE base (Start=2,
        # appmodel group member): assert-only, no overwrite.
        Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\Themes' $m "$cs\Services\Themes" -Critical -VerifySubkeys @('Parameters')
        $themesStart = (Get-ItemProperty -Path "Registry::$m\$cs\Services\Themes" -Name 'Start').Start
        if ($themesStart -ne 2) { throw "repair-190 Themes Start readback failed: $themesStart (install original is 2; Start must stay verbatim, not 0/1)" }
        $themesDll = (Get-ItemProperty -Path "Registry::$m\$cs\Services\Themes\Parameters" -Name 'ServiceDll' -ErrorAction SilentlyContinue).ServiceDll
        if (-not $themesDll) { throw 'repair-190 Themes Parameters\ServiceDll missing after copy' }
        Write-Host "repair-190 Themes Start=$themesStart ServiceDll=$themesDll (verbatim from install)"
        $srStart = (Get-ItemProperty -Path "Registry::$m\$cs\Services\StateRepository" -Name 'Start' -ErrorAction SilentlyContinue).Start
        if ($srStart -ne 2) { throw "repair-190 StateRepository Start readback failed: $srStart (PE base ships 2)" }
        Write-Host "repair-190 StateRepository Start=$srStart (already in PE base, assert-only)"
        New-Item -Path "Registry::$m\Setup\AllowStart\StateRepository" -Force | Out-Null
        New-Item -Path "Registry::$m\Setup\AllowStart\Themes" -Force | Out-Null
    }
    New-Item -Path "Registry::$m\Setup\AllowStart\CoreMessagingRegistrar" -Force | Out-Null
    $env = "Registry::$m\$cs\Control\Session Manager\Environment"
    # content-gates-repair-44: LOCALAPPDATA joins the profile tree
    # (%USERPROFILE%\AppData\Local) instead of the historical
    # %SystemRoot%\Temp\MICPE-Local, so the environment, the User
    # Shell Folders seed and the pre-created directory tree all
    # name one location (offline seed report section 4.2; the
    # factory DEFAULT hive's TEMP convention points the same way).
    # %USERPROFILE% expands per-process from the USERPROFILE
    # value seeded just below.
    New-ItemProperty -Path $env -Name 'LOCALAPPDATA' -Value '%USERPROFILE%\AppData\Local' -PropertyType ExpandString -Force | Out-Null
    # content-gates-repair-44 (Word/Excel user environment): run 168
    # section 23 read APPDATA empty, APPDATA-DIR MISSING, no HKCU
    # Office 16.0 key -- Word exited before writing any user
    # configuration because it had no writable user environment to
    # write into. Only LOCALAPPDATA was ever set; APPDATA,
    # USERPROFILE, HOMEDRIVE/HOMEPATH and TEMP/TMP were absent
    # repo-wide. The profile root is X:\Users\Default (the ramdisk
    # profile location; the DEFAULT hive below points User Shell
    # Folders at the same tree, and Build-MICPE.ps1 pre-creates the
    # Office directory tree there with final-image assertions).
    # Every value is read back and throws if missing: a silent env
    # miss re-creates the run-168 "no user environment" state.
    $userEnv = @{
        'USERPROFILE' = 'X:\Users\Default'
        'APPDATA'     = 'X:\Users\Default\AppData\Roaming'
        'HOMEDRIVE'   = 'X:'
        'HOMEPATH'    = '\Users\Default'
        'TEMP'        = '%SystemRoot%\Temp'
        'TMP'         = '%SystemRoot%\Temp'
    }
    # Write/read via .NET (Open-TargetKey), not the registry
    # provider: the provider expands REG_EXPAND_SZ on read, so an
    # exact-value read-back compares against the runner's expanded
    # path (run 171: 'My Video' read back as the runner's Videos
    # folder). GetValue with DoNotExpandEnvironmentNames compares
    # the stored bytes, and GetValueKind pins ExpandString.
    $envRel = "$($m -replace '^HKLM\\', '')\$cs\Control\Session Manager\Environment"
    $envKey = Open-TargetKey $envRel
    try {
        $envKey.SetValue('LOCALAPPDATA', '%USERPROFILE%\AppData\Local', [Microsoft.Win32.RegistryValueKind]::ExpandString)
        foreach ($envName in $userEnv.Keys) {
            $envKey.SetValue($envName, [string]$userEnv[$envName], [Microsoft.Win32.RegistryValueKind]::ExpandString)
        }
    } finally { $envKey.Dispose() }
    $envExpected = @{ 'LOCALAPPDATA' = '%USERPROFILE%\AppData\Local' }
    foreach ($envName in $userEnv.Keys) { $envExpected[$envName] = $userEnv[$envName] }
    $envKey = Open-TargetKeyRead $envRel
    if (-not $envKey) { throw 'repair-44 user-environment assertion failed: Session Manager Environment key missing on read-back (run 168 section 23)' }
    try {
        foreach ($envName in $envExpected.Keys) {
            $envCheck = $envKey.GetValue($envName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($envCheck -ne $envExpected[$envName]) { throw "repair-44 user-environment assertion failed: Session Manager Environment $envName read back as '$envCheck', expected '$($envExpected[$envName])' (Word/Excel have no writable user environment; run 168 section 23)" }
            if ($envKey.GetValueKind($envName) -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) { throw "repair-44 user-environment assertion failed: Session Manager Environment $envName kind is not ExpandString" }
        }
    } finally { $envKey.Dispose() }
    Write-Host 'User environment: USERPROFILE/APPDATA/HOMEDRIVE/HOMEPATH/TEMP/TMP set + read back (repair-44)'
    # Office on PATH so Win+R / cmd can launch it by exe name (winword etc.).
    # content-gates-repair-41: the Common Files shared dir is on PATH
    # too, and this is load-bearing, not cosmetic. winword.exe loads
    # mso.dll by full path from Common Files, but the dependency
    # search for mso.dll's four Mso*Win32Client imports does not
    # include mso.dll's own directory (run 158 named
    # Mso99LWin32Client.dll 0xc0000135). Repair-37 answered that by
    # copying the clients into the application directory; run 162
    # proved those copies fatal -- Mso30Win32Client's DllMain sets
    # its component base path from its own module path, so loaded
    # from Office16 its own-directory component load (#1108,
    # component 0x48) sought Office16, found nothing, and
    # MSO40UIWIN32CLIENT failfasted at +0x126DA0
    # (LDRSNAPS-FAULT write-to-0, contained=1). The clients must
    # load from Common Files, beside mso.dll and the staged MShared
    # component tree; PATH (last in the standard search order,
    # after SysWOW64, so no system DLL is shadowed) is how
    # mso.dll's imports reach them. Read back and throw if the
    # shared dir is absent -- a silent PATH miss re-creates the
    # run-158 0xc0000135.
    $officeDir = 'X:\Program Files\Office2016\Office16'
    $officeSharedDir = 'X:\Program Files (x86)\Common Files\Microsoft Shared\Office16'
    $curPath = (Get-ItemProperty -Path $env -Name 'Path' -ErrorAction SilentlyContinue).Path
    foreach ($dir in @($officeDir, $officeSharedDir)) {
        if (-not $curPath) { $curPath = $dir }
        elseif ($curPath -notlike "*$dir*") { $curPath = "$curPath;$dir" }
    }
    New-ItemProperty -Path $env -Name 'Path' -Value $curPath -PropertyType ExpandString -Force | Out-Null
    $checkPath = (Get-ItemProperty -Path $env -Name 'Path' -ErrorAction SilentlyContinue).Path
    if (-not $checkPath -or $checkPath -notlike "*$officeSharedDir*") { throw "repair-41 PATH assertion failed: Session Manager Environment Path does not contain $officeSharedDir (mso.dll client imports resolve via PATH; run 158/162)" }
    Write-Host 'PATH extended with Office16 + Common Files shared dirs (repair-41)'
    # PnP driver database so added DriverStore packages (HDA audio, e1000 NIC) bind.
    # Critical: run 47810870672 denied this whole tree (CreateSubKey on the
    # root); a PE without it cannot bind the audio/NIC drivers. Readback
    # verifies the root landed non-empty (see Assert-CopiedKey).
    Copy-InstallKey 'SYSTEM' 'DriverDatabase' $m 'DriverDatabase' -Critical
    # Payload gate (run-37 regression): the copy must preserve every
    # value's raw type + raw bytes, not just its existence.
    Assert-DriverDatabasePayload -DestMountName ($m -replace '^HKLM\\', '')
    # Audio + network services.
    # Software Protection service (repair-50): slc/sppc RPC to
    # sppsvc; run 178 SLOpen=0xC0020036 with no service key in
    # the shipped SYSTEM hive (install.wim: Start=2,
    # sppsvc.exe, RpcSs). Copy + AllowStart like the audio set.
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\sppsvc' $m "$cs\Services\sppsvc" -Critical -VerifySubkeys @('Security', 'TriggerInfo')
    # Repair-59: CNG Key Isolation (KeyIso) -- both SPP
    # services hang at START_PENDING checkpoint 1 (run 188),
    # the token-store init point; SPP token-store crypto goes
    # through CNG, whose machine-key operations need KeyIso
    # (lsass-hosted). Copy the service key like sppsvc.
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\KeyIso' $m "$cs\Services\KeyIso" -Critical
    # Repair-178: HID keyboard stack service keys. Run 321
    # shipped the .sys files (176) but no keyboard-class
    # device ever started (kbdclass=0): PnP had no service
    # keys to bind. Copy from install (all Start=3 demand).
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\kbdhid' $m "$cs\Services\kbdhid" -Critical
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\hidusb' $m "$cs\Services\hidusb" -Critical
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\kbdclass' $m "$cs\Services\kbdclass" -Critical
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\i8042prt' $m "$cs\Services\i8042prt" -Critical
    New-Item -Path "Registry::$m\Setup\AllowStart\KeyIso" -Force | Out-Null
    New-Item -Path "Registry::$m\Setup\AllowStart\sppsvc" -Force | Out-Null
    # Repair-51: sppsvc ships LaunchProtected=1 (PPL) with
    # DelayedAutoStart=1. WinPE has no ELAM driver, so a PPL
    # service start is refused and sppc's RPC lands on a dead
    # endpoint (run 180: SLOpen 0xC0000022 ACCESS_DENIED).
    # PE needs no PPL: clear both flags on the copied key.
    $sppPath = "Registry::$m\$cs\Services\sppsvc"
    New-ItemProperty -Path $sppPath -Name 'LaunchProtected' -Value 0 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $sppPath -Name 'DelayedAutoStart' -Value 0 -PropertyType DWord -Force | Out-Null
    $sppLp = (Get-ItemProperty -Path $sppPath -Name 'LaunchProtected' -ErrorAction SilentlyContinue).LaunchProtected
    if ($sppLp -ne 0) { throw "repair-51 sppsvc LaunchProtected readback failed: '$sppLp'" }
    Write-Host 'sppsvc service copied + AllowStart + PPL cleared (repair-50/51)'
    # Repair-154: SPP event evidence + WPA key. Run 290 proved
    # the WMI instance enumeration itself returns 0xC0020036
    # (store uninitialized) and tokens.dat never appears, but
    # sppsvc's own failure reason is invisible: wevtutil by
    # provider name fails because neither the EventLog source
    # key nor the WINEVT publisher registration was copied
    # (offline install-hive facts: source
    # Services\EventLog\Application\Microsoft-Windows-Security-SPP
    # with ProviderGuid {e23b33b0-c8c9-472c-a5f9-f2bdfea0f156},
    # publisher ResourceFileName=%windir%\system32\sppsvc.exe).
    # Copy both so SPP events (store-init failures, token
    # store recreation) are readable in the PE. Also ensure
    # SYSTEM\WPA exists with NetworkService write access:
    # sppsvc.exe references SYSTEM\WPA at token-store init
    # (offline strings), and the WinPE base SYSTEM hive may
    # not carry the key at all.
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\EventLog\Application\Microsoft-Windows-Security-SPP' $m "$cs\Services\EventLog\Application\Microsoft-Windows-Security-SPP" -Critical
    $wpaPath = "Registry::$m\WPA"
    New-Item -Path $wpaPath -Force | Out-Null
    $wpaAcl = Get-Acl -Path $wpaPath
    $wpaRule = New-Object System.Security.AccessControl.RegistryAccessRule('NT AUTHORITY\NETWORK SERVICE', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $wpaAcl.AddAccessRule($wpaRule)
    Set-Acl -Path $wpaPath -AclObject $wpaAcl
    $wpaRules = (Get-Acl -Path $wpaPath).Access | Where-Object { $_.IdentityReference -match 'NETWORK SERVICE' }
    if (-not $wpaRules) { throw 'repair-154 WPA key ACL readback failed' }
    Write-Host 'SPP EventLog source copied + WPA key granted (repair-154)'
    # Repair-165: classic log channel configuration. User
    # VMware forensics: EventLog service RUNNING yet
    # wevtutil qe System hangs -- suspicion moved to the
    # channel/log-file layer. The classic System/Application/
    # Security logs are configured under Services\EventLog\<log>
    # (File/MaxSize/Retention), not WINEVT\Channels. Pin the
    # three logs' File/MaxSize/Retention from install so the
    # PE base cannot carry a broken channel definition.
    foreach ($logName in @('System', 'Application', 'Security')) {
        Copy-InstallKey 'SYSTEM' "ControlSet001\Services\EventLog\$logName" $m "$cs\Services\EventLog\$logName" -Critical
        $chkLog = Open-TargetKeyRead "$($m -replace '^HKLM\\', '')\$cs\Services\EventLog\$logName"
        try { $fileVal = $chkLog.GetValue('File', $null) } finally { $chkLog.Dispose() }
        if (-not $fileVal -or $fileVal -notmatch 'winevt') { throw "repair-165 EventLog $logName File readback failed: '$fileVal'" }
    }
    Write-Host 'EventLog classic log configs pinned (repair-165)'
    # Repair-75 set ObjectName=LocalSystem (exit-5 theory);
    # superseded by repair-208ba. Run 413 (both firmwares):
    # with the A-D backend dirs present, switching sppsvc to
    # NT AUTHORITY\NetworkService (the install shape) healed
    # SLOpen 0xC0020036 -> hr=0; restoring LocalSystem
    # re-broke it. Bake the healed account at build time
    # (registry import in CI, hard readback). Whether the
    # A-D directory chain is also required is judged by the
    # SPP233 baseline SLOpen in the guest: account-only is
    # baked here, no profile/SystemKeys dirs are baked.
    New-ItemProperty -Path $sppPath -Name 'ObjectName' -Value 'NT AUTHORITY\NetworkService' -PropertyType String -Force | Out-Null
    $sppAcct = (Get-ItemProperty -Path $sppPath -Name 'ObjectName' -ErrorAction SilentlyContinue).ObjectName
    if ($sppAcct -ne 'NT AUTHORITY\NetworkService') { throw "repair-208ba sppsvc ObjectName readback failed: '$sppAcct'" }
    Write-Host 'sppsvc ObjectName set to NT AUTHORITY\NetworkService (repair-208ba)'
    # Repair-54: osppsvc service (Office licensing). Created
    # (not copied -- install.wim has no osppsvc; Office setup
    # registers it). ImagePath matches the Build-MICPE staging
    # destination; demand-start (3) with prep.cmd starting it,
    # LocalSystem like the real registration.
    $osppSvc = "Registry::$m\$cs\Services\osppsvc"
    New-Item -Path $osppSvc -Force | Out-Null
    # Repair-56: literal X: path -- run 185 osppsvc STATE was
    # STOPPED at probe time; %ProgramFiles(x86)% expansion in
    # the PE service context is one suspect (the variable is
    # not guaranteed in the systemprofile environment), and
    # demand-start idle-stop is the other. Literal path +
    # Start=2 removes both suspects from the next verdict.
    New-ItemProperty -Path $osppSvc -Name 'ImagePath' -Value '"X:\Program Files (x86)\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPSVC.EXE"' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $osppSvc -Name 'DisplayName' -Value 'Office Software Protection Platform' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $osppSvc -Name 'Start' -Value 2 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $osppSvc -Name 'Type' -Value 16 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $osppSvc -Name 'ErrorControl' -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $osppSvc -Name 'ObjectName' -Value 'LocalSystem' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $osppSvc -Name 'DependOnService' -Value @('RpcSs') -PropertyType MultiString -Force | Out-Null
    New-Item -Path "Registry::$m\Setup\AllowStart\osppsvc" -Force | Out-Null
    $osppCheck = (Get-ItemProperty -Path $osppSvc -Name 'ImagePath' -ErrorAction SilentlyContinue).ImagePath
    if (-not $osppCheck) { throw 'repair-54 osppsvc ImagePath readback failed' }
    Write-Host 'osppsvc service created + AllowStart (repair-54)'
    # Repair-74: sppsvc still dies WIN32_EXIT_CODE=5 (runs
    # 192-208) after the token-store dirs (repair-63/72) and
    # the SoftwareProtectionPlatform key (repair-67) grants.
    # Remaining ACCESS_DENIED surface: the service's own key
    # tree (sppsvc opens Services\sppsvc\Parameters for write
    # at init; the copied key carries the default SYSTEM-hive
    # ACL where NetworkService is read-only). Grant
    # NetworkService FullControl on both SPP service keys.
    foreach ($svcKey in @($sppPath, $osppSvc)) {
        $svcAcl = Get-Acl -Path $svcKey
        $svcRule = New-Object System.Security.AccessControl.RegistryAccessRule('NT AUTHORITY\NETWORK SERVICE', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $svcAcl.AddAccessRule($svcRule)
        Set-Acl -Path $svcKey -AclObject $svcAcl
        $svcRules = (Get-Acl -Path $svcKey).Access | Where-Object { $_.IdentityReference -match 'NETWORK SERVICE' }
        if (-not $svcRules) { throw "repair-74 SPP service-key ACL readback failed: $svcKey" }
    }
    Write-Host 'SPP service keys NetworkService FullControl granted + read back (repair-74)'
    # Repair-51: system locale pin (Nls Language). MSO locale
    # init falls back through system locale when the user
    # locale is unset; pin both to 0804 so every fallback in
    # the chain lands on zh-CN.
    $nlsPath = "Registry::$m\$cs\Control\Nls\Language"
    if (Test-Path -Path $nlsPath) {
        New-ItemProperty -Path $nlsPath -Name 'Default' -Value '0804' -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $nlsPath -Name 'InstallLanguage' -Value '0804' -PropertyType String -Force | Out-Null
        Write-Host 'Nls Language pinned 0804 (repair-51)'
    }
    $muiPath = "Registry::$m\$cs\Control\MUI\UILanguages\zh-CN"
    New-Item -Path $muiPath -Force | Out-Null
    New-ItemProperty -Path $muiPath -Name 'LCID' -Value 2052 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $muiPath -Name 'Type' -Value 273 -PropertyType DWord -Force | Out-Null
    Write-Host 'MUI UILanguages zh-CN entry written (repair-52)'
    # Repair-66: SCM kills a service that stays START_PENDING
    # past ServicesPipeTimeout (default 30s). SPP init in PE
    # (plugin load + token store + WMI hardware hash) runs
    # longer; run 196 sppsvc never reached RUNNING in 60s and
    # ended STOPPED. Give services 180s to finish starting.
    $ctrlPath = "Registry::$m\$cs\Control"
    New-ItemProperty -Path $ctrlPath -Name 'ServicesPipeTimeout' -Value 180000 -PropertyType DWord -Force | Out-Null
    $spt = (Get-ItemProperty -Path $ctrlPath -Name 'ServicesPipeTimeout').ServicesPipeTimeout
    if ($spt -ne 180000) { throw "repair-66 ServicesPipeTimeout readback failed: $spt" }
    Write-Host 'ServicesPipeTimeout 180000 written + read back (repair-66)'
    foreach ($svc in @('Audiosrv', 'AudioEndpointBuilder', 'MMCSS', 'HDAudBus', 'Beep', 'camsvc')) {
        Copy-InstallKey 'SYSTEM' "ControlSet001\Services\$svc" $m "$cs\Services\$svc"
        New-Item -Path "Registry::$m\Setup\AllowStart\$svc" -Force | Out-Null
    }
    foreach ($svc in @('Audiosrv', 'AudioEndpointBuilder', 'MMCSS')) {
        $svcPath = "Registry::$m\$cs\Services\$svc"
        if (Test-Path -Path $svcPath) { New-ItemProperty -Path $svcPath -Name 'Start' -Value 2 -PropertyType DWord -Force | Out-Null }
    }
    # repair-209 batch5 supersedes the old netprofm Start=2
    # pin: the whole service key now copies from install
    # below and starts demand-ordered post-shell (WB2 sets
    # Start=3 + a startup starter; auto-start in PE with the
    # ServiceDll absent was the run-448 silent-failure shape).
    New-Item -Path "Registry::$m\Setup\AllowStart\netprofm" -Force | Out-Null
    # Text Input Management Service (service DLL: InputService.dll).
    # Microsoft Learn (IME common issues): "If the Text Input Management
    # Service is disabled, Ctfmon.exe can't start. If the service doesn't
    # start, the IME framework doesn't initialize, and you can't switch
    # input methods." Run 111 shipped InputService.dll with the MiniNT
    # patch applied but no service key at all, so ctfmon could never
    # start and the Pinyin TIP never loaded (Latin-only typing, no
    # candidate window). Service name history: on 22621 it is
    # TabletInputService ("Touch Keyboard and Handwriting Panel
    # Service"); 25H2 renamed it TextInputManagementService. Copy
    # whichever exists in install.wim; at least one must land (asserted
    # in Build-MICPE.ps1, see the IME service readback). (diag-ime.md §6 P0-1)
    foreach ($svc in @('TextInputManagementService', 'TabletInputService')) {
        Copy-InstallKey 'SYSTEM' "ControlSet001\Services\$svc" $m "$cs\Services\$svc"
        New-Item -Path "Registry::$m\Setup\AllowStart\$svc" -Force | Out-Null
        $svcPath = "Registry::$m\$cs\Services\$svc"
        if (Test-Path -Path $svcPath) { New-ItemProperty -Path $svcPath -Name 'Start' -Value 2 -PropertyType DWord -Force | Out-Null }
    }
    # repair-209 batch5 (user five-step #5): service/network
    # whole chain. Each service key copies WHOLE from the
    # same-build install.wim (C:\ -> X:\ rewritten), then the
    # MICPE special items overwrite: Start=3 (demand) +
    # AllowStart for every service, so nothing auto-starts in
    # front of logon/the desktop; PECMD launches
    # net-services209.cmd after SHEL and it starts them in
    # dependency order with a per-service cap + log. Files
    # land via config/service-network-files.txt. Every item
    # logs one BATCH5-SVC line (ImagePath/Start/Depend/
    # ServiceDll read back) so a missing layer is named in
    # the build log, never guessed. Warn-only on a missing
    # install key (early-debug rule), except the readback of
    # a copied key is always printed.
    # ProfSvc/Appinfo: audit count was 0 repo-wide before
    # this batch (no file, no key); the gap is real, so both
    # land demand-start like the rest instead of blind
    # auto-start (ProfSvc in front of logon is a hang risk).
    $script:Batch5Svchost = @{}
    foreach ($svc5 in @('Dhcp', 'netprofm', 'NlaSvc', 'WcmSvc', 'Wlansvc', 'ProfSvc', 'Appinfo', 'msiserver')) {
        Copy-InstallKey 'SYSTEM' "ControlSet001\Services\$svc5" $m "$cs\Services\$svc5" -RewriteDriveX
        New-Item -Path "Registry::$m\Setup\AllowStart\$svc5" -Force | Out-Null
        $svc5Path = "Registry::$m\$cs\Services\$svc5"
        if (Test-Path -Path $svc5Path) {
            New-ItemProperty -Path $svc5Path -Name 'Start' -Value 3 -PropertyType DWord -Force | Out-Null
            if ($svc5 -eq 'Wlansvc') {
                # WB2 full_functional dependency override: the
                # install DependOnService can pull EapHost and
                # friends that PE does not carry; the WLAN
                # chain that exists here is nativewifip +
                # Ndisuio + wcmsvc (keys copied below).
                New-ItemProperty -Path $svc5Path -Name 'DependOnService' -Value @('nativewifip', 'RpcSs', 'Ndisuio', 'wcmsvc') -PropertyType MultiString -Force | Out-Null
            }
            $svc5Props = Get-ItemProperty -Path $svc5Path -ErrorAction SilentlyContinue
            $svc5Dll = (Get-ItemProperty -Path "$svc5Path\Parameters" -Name 'ServiceDll' -ErrorAction SilentlyContinue).ServiceDll
            Write-Host "BATCH5-SVC $svc5 Start=$($svc5Props.Start) ImagePath=$($svc5Props.ImagePath) DependOnService=[$($svc5Props.DependOnService -join ',')] ObjectName=$($svc5Props.ObjectName) ServiceDll=$svc5Dll"
            if ($svc5Props.ImagePath -match '-k\s+(\S+)') { $script:Batch5Svchost[$svc5] = $Matches[1] }
        } else {
            Write-Host "BATCH5-SVC $svc5 MISSING after copy (install key absent or copy skipped; counted, not blind-filled)"
        }
    }
    # WLAN driver service keys (driver layer of the chain;
    # demand-start driver services, Start verbatim from
    # install, AllowStart so SCM may load them in PE).
    foreach ($drv5 in @('NativeWifiP', 'Ndisuio', 'vwifibus', 'vwififlt', 'WdiWiFi', 'Ndiscap')) {
        Copy-InstallKey 'SYSTEM' "ControlSet001\Services\$drv5" $m "$cs\Services\$drv5" -RewriteDriveX
        New-Item -Path "Registry::$m\Setup\AllowStart\$drv5" -Force | Out-Null
        $drv5Path = "Registry::$m\$cs\Services\$drv5"
        if (Test-Path -Path $drv5Path) {
            $drv5Props = Get-ItemProperty -Path $drv5Path -ErrorAction SilentlyContinue
            Write-Host "BATCH5-DRV $drv5 Start=$($drv5Props.Start) ImagePath=$($drv5Props.ImagePath)"
        } else {
            Write-Host "BATCH5-DRV $drv5 MISSING after copy (counted, not blind-filled)"
        }
    }
    # parallel/nic-driver protocol layer (run 458 follow-up):
    # PnP bound the e1000 (device started, nete1g3e.inf) yet
    # ipconfig showed NO adapter and Dhcp died exit 5,
    # netprofm exit 21. The batch5 chain copied the user-mode
    # services but never the protocol driver keys they depend
    # on: Dhcp DependOnService=[NSI,Afd], netprofm=[NSI,RpcSs,
    # TcpIp]. The only Tcpip write before this was the repair-
    # 208 Hostname stub (Tcpip\Parameters created empty), so
    # the ADK boot base may carry no Tcpip/Afd/NSI/NetBT driver
    # registration at all -- NDIS then has no protocol to bind
    # the started miniport to, no interface is created, and
    # Dhcp (LocalService) fails opening the stack (exit 5).
    # WB2 never copies these because its winre base already
    # carries the stack (only tcpipreg is copied there).
    # Copy each protocol driver key WHOLE from same-build
    # install (Start/ImagePath/Parameters verbatim, C:->X:),
    # AllowStart each, log one BATCH5-PROTO line per key with
    # Start/ImagePath/Depend read back. Hostname=MIC-PE is
    # re-applied after the Tcpip copy (install value would
    # otherwise overwrite the repair-208 stub). Control\Network
    # (NDIS class/binding registry) copies whole too.
    foreach ($proto5 in @('Tcpip', 'Tcpip6', 'NetBT', 'Afd', 'NSI', 'tcpipreg', 'Dnscache', 'iphlpsvc')) {
        Copy-InstallKey 'SYSTEM' "ControlSet001\Services\$proto5" $m "$cs\Services\$proto5" -RewriteDriveX
        New-Item -Path "Registry::$m\Setup\AllowStart\$proto5" -Force | Out-Null
        $proto5Path = "Registry::$m\$cs\Services\$proto5"
        if (Test-Path -Path $proto5Path) {
            $proto5Props = Get-ItemProperty -Path $proto5Path -ErrorAction SilentlyContinue
            Write-Host "BATCH5-PROTO $proto5 Start=$($proto5Props.Start) Type=$($proto5Props.Type) ImagePath=$($proto5Props.ImagePath) DependOnService=[$($proto5Props.DependOnService -join ',')] ObjectName=$($proto5Props.ObjectName)"
        } else {
            Write-Host "BATCH5-PROTO $proto5 MISSING after copy (counted, not blind-filled)"
        }
    }
    # parallel/nic-driver whole-chain batch (run 474
    # follow-up): build-side comparison convicted the gap --
    # Tcpip checked=50 diffs=52, install DataBasePath/Domain/
    # ForwardBroadcasts/ICSDomain/IPEnableRouter/NameServer/
    # SyncDomainWithMembership plus the Winsock subtree (43
    # values) all missing in PE, only the repair-208
    # Hostname stub present; Tcpip6/NSI/Afd Parameters landed
    # whole by the same loop. The whole-Tcpip copy above
    # therefore did NOT land Tcpip\Parameters values (stub
    # pre-created at the top of this SYSTEM block is the
    # suspected difference). Copy Tcpip\Parameters explicitly
    # as its own install key now, then read back the two
    # named witnesses (DataBasePath value + Winsock subtree)
    # as BATCH5-TCPIPPARAM-ASSERT lines; warn-only per the
    # early-debug rule, never a build stop before QEMU.
    # Hostname=MIC-PE re-applies after, below.
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\Tcpip\Parameters' $m "$cs\Services\Tcpip\Parameters" -RewriteDriveX
    try {
        $assertRoot5 = Open-TargetKeyRead "$($m -replace '^HKLM\\', '')\$cs\Services\Tcpip\Parameters"
        if (-not $assertRoot5) {
            Write-Host 'BATCH5-TCPIPPARAM-ASSERT Tcpip\Parameters WARN key-missing after explicit copy'
        } else {
            try {
                $dbPath5 = $assertRoot5.GetValue('DataBasePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($dbPath5) { Write-Host "BATCH5-TCPIPPARAM-ASSERT DataBasePath OK value=[$dbPath5]" }
                else { Write-Host 'BATCH5-TCPIPPARAM-ASSERT DataBasePath WARN missing-or-empty after explicit copy' }
                $winsock5 = $assertRoot5.OpenSubKey('Winsock')
                if (-not $winsock5) {
                    Write-Host 'BATCH5-TCPIPPARAM-ASSERT Winsock WARN subtree-missing after explicit copy'
                } else {
                    try {
                        $wsVals5 = @($winsock5.GetValueNames()).Count
                        $wsSubs5 = @($winsock5.GetSubKeyNames()).Count
                        if (($wsVals5 + $wsSubs5) -gt 0) { Write-Host "BATCH5-TCPIPPARAM-ASSERT Winsock OK values=$wsVals5 subkeys=$wsSubs5" }
                        else { Write-Host 'BATCH5-TCPIPPARAM-ASSERT Winsock WARN subtree-empty after explicit copy' }
                    } finally { $winsock5.Dispose() }
                }
            } finally { $assertRoot5.Dispose() }
        }
    } catch {
        Write-Host "BATCH5-TCPIPPARAM-ASSERT WARNING readback failed: $($_.Exception.Message)"
    }
    # Same batch, Tcpip6 error-2 discrimination (run 474):
    # Tcpip6 STOPPED, sc/net start both WIN32_EXIT_CODE=2,
    # its ImagePath is the relative form
    # System32\drivers\tcpip.sys (install verbatim; Tcpip
    # carries the same relative form and loads as
    # BOOT_START, Afd carries the \SystemRoot form). Normal
    # Windows also ships the relative form, so this is a
    # suspect, not a conviction: rewrite Tcpip6 ImagePath
    # to the \SystemRoot form (same driver file tcpip.sys,
    # Tcpip6 has no tcpip6.sys) and let the runtime probe's
    # sc start Tcpip6 error code judge it. Before/after
    # values log verbatim; warn-only.
    try {
        $tcpip6Path5 = "Registry::$m\$cs\Services\Tcpip6"
        $tcpip6Before5 = (Get-ItemProperty -Path $tcpip6Path5 -Name 'ImagePath' -ErrorAction SilentlyContinue).ImagePath
        New-ItemProperty -Path $tcpip6Path5 -Name 'ImagePath' -Value '\SystemRoot\System32\drivers\tcpip.sys' -PropertyType ExpandString -Force | Out-Null
        $tcpip6After5 = (Get-ItemProperty -Path $tcpip6Path5 -Name 'ImagePath' -ErrorAction SilentlyContinue).ImagePath
        if ($tcpip6After5 -eq '\SystemRoot\System32\drivers\tcpip.sys') {
            Write-Host "BATCH5-TCPIP6-IMAGEPATH OK before=[$tcpip6Before5] after=[$tcpip6After5]"
        } else {
            Write-Host "BATCH5-TCPIP6-IMAGEPATH WARN before=[$tcpip6Before5] after=[$tcpip6After5] expected=[\SystemRoot\System32\drivers\tcpip.sys]"
        }
    } catch {
        Write-Host "BATCH5-TCPIP6-IMAGEPATH WARNING rewrite failed: $($_.Exception.Message)"
    }
    if (-not (Test-Path -Path $tcpipParams)) { New-Item -Path $tcpipParams -Force | Out-Null }
    New-ItemProperty -Path $tcpipParams -Name 'Hostname' -Value 'MIC-PE' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $tcpipParams -Name 'NV Hostname' -Value 'MIC-PE' -PropertyType String -Force | Out-Null
    # run 477 conviction: New-Item -Force on an existing registry key
    # recreates it empty, wiping the just-copied Parameters values;
    # Test-Path guard above keeps the copied tree, only Hostname values
    # are (re)written here.
    Write-Host 'BATCH5-PROTO Hostname=MIC-PE re-applied after Tcpip whole-key copy (Test-Path guard, no key wipe)'

    # parallel/nic-driver Tcpip runtime probe batch (run 471
    # follow-up): registry/NetCfg/NDIS binding complete yet
    # Tcpip creates no adapter interface at runtime. Build-
    # side full-value comparison of the shipped Parameters
    # trees against same-build install (CI hive mount only,
    # read-only, warn-only per early-debug rule; NO registry
    # change in this batch -- evidence first). Every missing
    # /extra/differing value is one BATCH5-TCPIPPARAM-DIFF
    # line; identical trees print the checked count only.
    # Hostname/NV Hostname differ by design (MIC-PE).
    try {
        $cmpFile5 = if ($InstallHiveFolder) { Join-Path $InstallHiveFolder 'SYSTEM' } else { $null }
        if ($cmpFile5 -and (Test-Path -LiteralPath $cmpFile5)) {
            Invoke-Reg @('load', 'HKLM\MICPE_INSTALL_SYSTEM', $cmpFile5)
            try {
                foreach ($cmpSvc5 in @('Tcpip', 'Tcpip6', 'Afd', 'NSI')) {
                    $script:CmpChecked5 = 0; $script:CmpDiffs5 = 0
                    $cmpWalk5 = {
                        param($SrcK, $DstK, $Rel)
                        $srcNames = if ($SrcK) { @($SrcK.GetValueNames()) } else { @() }
                        $dstNames = if ($DstK) { @($DstK.GetValueNames()) } else { @() }
                        foreach ($vn in $srcNames) {
                            $script:CmpChecked5++
                            if ($dstNames -notcontains $vn) {
                                $script:CmpDiffs5++
                                Write-Host "BATCH5-TCPIPPARAM-DIFF $Rel [$vn] missing-in-pe install=[$($SrcK.GetValue($vn))]"
                            } else {
                                $sv = $SrcK.GetValue($vn); $dv = $DstK.GetValue($vn)
                                $ss = if ($sv -is [byte[]]) { [BitConverter]::ToString($sv) } elseif ($sv -is [array]) { $sv -join '|' } else { "$sv" }
                                $ds = if ($dv -is [byte[]]) { [BitConverter]::ToString($dv) } elseif ($dv -is [array]) { $dv -join '|' } else { "$dv" }
                                if ($ss -ne $ds -or $SrcK.GetValueKind($vn) -ne $DstK.GetValueKind($vn)) {
                                    $script:CmpDiffs5++
                                    Write-Host "BATCH5-TCPIPPARAM-DIFF $Rel [$vn] install=[$ss] pe=[$ds]"
                                }
                            }
                        }
                        foreach ($vn in $dstNames) {
                            if ($srcNames -notcontains $vn) {
                                $script:CmpDiffs5++
                                Write-Host "BATCH5-TCPIPPARAM-DIFF $Rel [$vn] extra-in-pe pe=[$($DstK.GetValue($vn))]"
                            }
                        }
                        $srcSubs = if ($SrcK) { @($SrcK.GetSubKeyNames()) } else { @() }
                        $dstSubs = if ($DstK) { @($DstK.GetSubKeyNames()) } else { @() }
                        foreach ($sn in ($srcSubs + $dstSubs | Select-Object -Unique)) {
                            $sChild = if ($srcSubs -contains $sn) { $SrcK.OpenSubKey($sn) } else { $null }
                            $dChild = if ($dstSubs -contains $sn) { $DstK.OpenSubKey($sn) } else { $null }
                            try { & $cmpWalk5 $sChild $dChild "$Rel\$sn" }
                            finally {
                                if ($sChild) { $sChild.Dispose() }
                                if ($dChild) { $dChild.Dispose() }
                            }
                        }
                    }
                    $srcRoot5 = Open-SourceKey "MICPE_INSTALL_SYSTEM\ControlSet001\Services\$cmpSvc5\Parameters"
                    $dstRoot5 = Open-TargetKeyRead "$($m -replace '^HKLM\\', '')\$cs\Services\$cmpSvc5\Parameters"
                    try {
                        if (-not $srcRoot5) { Write-Host "BATCH5-TCPIPPARAM $cmpSvc5 install Parameters absent" }
                        elseif (-not $dstRoot5) { Write-Host "BATCH5-TCPIPPARAM $cmpSvc5 WARNING pe Parameters absent after copy" }
                        else {
                            & $cmpWalk5 $srcRoot5 $dstRoot5 "$cmpSvc5\Parameters"
                            Write-Host "BATCH5-TCPIPPARAM $cmpSvc5 checked=$script:CmpChecked5 diffs=$script:CmpDiffs5"
                        }
                    } finally {
                        if ($srcRoot5) { $srcRoot5.Dispose() }
                        if ($dstRoot5) { $dstRoot5.Dispose() }
                    }
                }
            } finally {
                [GC]::Collect(); [GC]::WaitForPendingFinalizers()
                foreach ($attempt in 1..5) {
                    & reg.exe unload 'HKLM\MICPE_INSTALL_SYSTEM' | Out-Null
                    if ($LASTEXITCODE -eq 0) { break }
                    Start-Sleep -Seconds 2
                    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
                }
            }
        } else {
            Write-Host 'BATCH5-TCPIPPARAM WARNING no install hive; comparison skipped'
        }
    } catch {
        Write-Host "BATCH5-TCPIPPARAM WARNING comparison failed: $($_.Exception.Message)"
    }
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Control\Network' $m "$cs\Control\Network" -RewriteDriveX
    Write-Host 'BATCH5-PROTO Control\Network copied (NDIS class/binding registry)'
    # parallel/nic-driver ACL batch (run 461 follow-up):
    # protocol keys copied and Interfaces GUIDs generated
    # (EnableDHCP=1) yet Dhcp still died exit 5 and
    # ipconfig enumerated no adapter. Dhcp runs as
    # LocalService (S-1-5-19) with service SID
    # S-1-5-80-2940520708-3855866260-481812779-327648279-
    # 1710889582 (sc showsid, run 461 log); the copied
    # Tcpip/Dhcp parameter keys keep install-hive DACLs
    # that may not grant either identity write access to
    # the runtime-created Interfaces\<GUID> children.
    # Grant BOTH identities FullControl with container+
    # object inheritance on the parameter roots at build
    # time (CI hive edit, no in-PE registry import), so
    # GUID children created by PnP/NDIS at runtime inherit
    # the grant. Read back every rule as BATCH5-ACL-TCPIP
    # census lines; warn-only per early-debug rule.
    $dhcpSid5 = 'S-1-5-80-2940520708-3855866260-481812779-327648279-1710889582'
    $aclRoots5 = @(
        "$cs\Services\Tcpip\Parameters",
        "$cs\Services\Tcpip\Parameters\Interfaces",
        "$cs\Services\Tcpip6\Parameters",
        "$cs\Services\Tcpip6\Parameters\Interfaces",
        "$cs\Services\Dhcp\Parameters",
        "$cs\Services\NetBT\Parameters\Interfaces"
    )
    foreach ($aclRoot5 in $aclRoots5) {
        $aclPath5 = "Registry::$m\$aclRoot5"
        try {
            if (-not (Test-Path -Path $aclPath5)) { New-Item -Path $aclPath5 -Force | Out-Null }
            $aclObj5 = Get-Acl -Path $aclPath5
            foreach ($grant5 in @(@{ Sid = $dhcpSid5; Label = 'DhcpSvc' }, @{ Sid = 'S-1-5-19'; Label = 'LocalService' })) {
                $sidObj5 = New-Object System.Security.Principal.SecurityIdentifier($grant5.Sid)
                $ruleObj5 = New-Object System.Security.AccessControl.RegistryAccessRule($sidObj5, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                $aclObj5.AddAccessRule($ruleObj5)
            }
            Set-Acl -Path $aclPath5 -AclObject $aclObj5
            $back5 = (Get-Acl -Path $aclPath5).Access | ForEach-Object { "$($_.IdentityReference):$($_.RegistryRights):$($_.InheritanceFlags):$($_.AccessControlType)" }
            Write-Host "BATCH5-ACL-TCPIP $aclRoot5 rules=[$($back5 -join '; ')]"
        } catch {
            Write-Host "BATCH5-ACL-TCPIP $aclRoot5 WARNING grant failed: $($_.Exception.Message)"
        }
    }
    # Network class/setup registry (WB2 _networklist +
    # full_functional references): NetworkSetup2 filters/
    # plugins (ms_pacer QoS filter removed, WB2 parity),
    # NetworkUXManager, RadioManagement, VAN, and the
    # EventLog source keys for WLAN/MSI evidence.
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Control\NetworkSetup2' $m "$cs\Control\NetworkSetup2" -RewriteDriveX
    $pacer5 = "Registry::$m\$cs\Control\NetworkSetup2\Filters\{B5F4D659-7DAA-4565-8E41-BE220ED60542}"
    if (Test-Path -Path $pacer5) {
        Remove-Item -Path $pacer5 -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host 'BATCH5-REG NetworkSetup2 ms_pacer filter removed'
    }
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Control\NetworkUXManager' $m "$cs\Control\NetworkUXManager" -RewriteDriveX
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Control\RadioManagement' $m "$cs\Control\RadioManagement" -RewriteDriveX
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Control\VAN' $m "$cs\Control\VAN" -RewriteDriveX
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\EventLog\System\Microsoft-Windows-WLAN-AutoConfig' $m "$cs\Services\EventLog\System\Microsoft-Windows-WLAN-AutoConfig" -RewriteDriveX
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\EventLog\Application\MsiInstaller' $m "$cs\Services\EventLog\Application\MsiInstaller" -RewriteDriveX
    Write-Host 'BATCH5-REG NetworkSetup2/NetworkUXManager/RadioManagement/VAN/EventLog-sources copied'
    # repair-209 batch5 forbidden-zone mechanism review
    # (review only, NO unban: SysWOW64 gdiplus/comdlg32/
    # wldap32 stay hard-banned in Build-MICPE.ps1). WB2
    # never touches KnownDLLs (zero hits in its tree) and
    # ships the trio in SysWOW64 on an install/winre-derived
    # SYSTEM hive; our base is the ADK boot.wim hive. Log
    # the base hive's KnownDLLs surface verbatim so the
    # difference is evidence, not suspicion: which of the
    # trio smss would section-map at boot if the file
    # existed, plus DllDirectory/DllDirectory32.
    $kd5Path = "Registry::$m\$cs\Control\Session Manager\KnownDLLs"
    $kd5 = Get-ItemProperty -Path $kd5Path -ErrorAction SilentlyContinue
    if ($kd5) {
        $kd5Names = @($kd5.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $_.Name })
        Write-Host "BATCH5-KNOWNDLLS count=$($kd5Names.Count) DllDirectory=$($kd5.DllDirectory) DllDirectory32=$($kd5.DllDirectory32)"
        foreach ($trio5 in @('gdiplus.dll', 'comdlg32.dll', 'wldap32.dll')) {
            $kd5Hit = $kd5Names | Where-Object { $_ -ieq $trio5 }
            if ($kd5Hit) { Write-Host "BATCH5-KNOWNDLLS $trio5 LISTED value=$($kd5.$kd5Hit)" }
            else { Write-Host "BATCH5-KNOWNDLLS $trio5 not-listed" }
        }
        Write-Host "BATCH5-KNOWNDLLS all=[$($kd5Names -join ',')]"
    } else {
        Write-Host 'BATCH5-KNOWNDLLS key-missing in base SYSTEM hive'
    }
    # WOW64: the kernel finds the 32-bit subsystem through the Session
    # Manager SubSystems "Wow" value; without it a 32-bit exe fails with
    # "the subsystem needed to support the image type is not present"
    # (the builder-26 Word error). Copy the value verbatim from install.wim.
    Copy-InstallValue 'SYSTEM' 'ControlSet001\Control\Session Manager\SubSystems' 'Wow' $m "$cs\Control\Session Manager\SubSystems"
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Control\WOW' $m "$cs\Control\WOW"
    # Repair-116: sppsvc reads licensing policies
    # (Security-SPP-Reserved-Store-Token-Required et al.) from
    # ProductPolicy; the WinPE base's blob is minimal and the
    # token store still never materializes after the
    # EditionID/SKU fix (run 250). Copy the install
    # ProductPolicy value verbatim (user-mode policy queries
    # only; the kernel already consumed its own at boot).
    Copy-InstallValue 'SYSTEM' 'ControlSet001\Control\ProductOptions' 'ProductPolicy' $m "$cs\Control\ProductOptions"
    $ppRead = Open-TargetKeyRead "$($m -replace '^HKLM\\', '')\$cs\Control\ProductOptions"
    try { $pp = $ppRead.GetValue('ProductPolicy', $null) } finally { $ppRead.Dispose() }
    if ($null -eq $pp -or $pp.Length -lt 1000) { throw "repair-116 ProductPolicy readback failed (len=$($pp.Length))" }
    Write-Host "ProductPolicy copied + read back, $($pp.Length) bytes (repair-116)"
    # content-gates-repair-4 FIX-IME-3: the SYSTEM-hive CTF/Preload writes
    # that used to live here are DELETED, not moved. HKLM\SYSTEM has no
    # Software or Keyboard Layout subtrees and nothing reads
    # HKLM\SYSTEM\Software\Microsoft\CTF -- CTF only reads HKCU (= DEFAULT
    # hive) and HKLM\SOFTWARE\Microsoft\CTF. The DEFAULT-hive copy below
    # (same values) is the live one; the SYSTEM copy was dead keys that
    # only misled the readback into "passing". Do not re-add them.
}

Edit-Hive 'SOFTWARE' 'HKLM\MICPE_SOFTWARE' {
    param($m)
    # repair-209 batch2: whole Classes first; all special items
    # below overwrite it (see Copy-ClassesWholeTree).
    Copy-ClassesWholeTree $m
    $winlogon = Get-ItemProperty -Path "Registry::$m\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    Write-Host "Winlogon Shell=$($winlogon.Shell) Userinit=$($winlogon.Userinit)"
    # Repair-190: record the PE base original OneCoreNoBootDWM BEFORE
    # the DWM key copy below (offline diff: the whole DWM key is
    # absent in the PE base, install.wim has the key with 0 -- the
    # copy would otherwise smuggle 0 into Reg/Manual). Reg/Manual
    # restore the base original; Boot writes 0 (forces winlogon to
    # start DWM during logon init -- the run-24 failure trigger);
    # Off/Files keep the legacy explicit 1.
    $dwm = "Registry::$m\Microsoft\Windows\DWM"
    $ocnbdOrig = (Get-ItemProperty -Path $dwm -Name 'OneCoreNoBootDWM' -ErrorAction SilentlyContinue).OneCoreNoBootDWM
    if ($null -eq $ocnbdOrig) { $ocnbdOrig = 'absent' }
    if ($DwmReg) {
        Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows\DWM' $m 'Microsoft\Windows\DWM'
        # Repair-190: the run-24 scheme copied the Themes service key
        # but never added Themes to the svchost netsvcs group, so
        # svchost could not host it. PE base netsvcs exists without
        # Themes (offline diff). Append + read back. The whole-key
        # WindowsRuntime/AppModel/AppX copies of the old scheme are
        # dropped: repair-45 already copies WinRT classes for shipped
        # DLLs unconditionally, and whole-key copies would register
        # classes backed by absent DLLs.
        $svchostPath = "Registry::$m\Microsoft\Windows NT\CurrentVersion\Svchost"
        $netsvcs = @((Get-ItemProperty -Path $svchostPath -Name 'netsvcs' -ErrorAction SilentlyContinue).netsvcs)
        if ($netsvcs -notcontains 'Themes') {
            $netsvcs += 'Themes'
            Set-ItemProperty -Path $svchostPath -Name 'netsvcs' -Value $netsvcs
        }
        $netsvcsBack = @((Get-ItemProperty -Path $svchostPath -Name 'netsvcs').netsvcs)
        if ($netsvcsBack -notcontains 'Themes') { throw 'repair-190 Svchost netsvcs readback failed: Themes missing after append' }
        Write-Host "repair-190 Svchost netsvcs contains Themes ($($netsvcsBack.Count) members)"
    }
    New-Item -Path $dwm -Force | Out-Null
    if ($DwmTier -eq 'Boot') {
        New-ItemProperty -Path $dwm -Name 'OneCoreNoBootDWM' -Value 0 -PropertyType DWord -Force | Out-Null
    } elseif ($DwmTier -in @('Off', 'Files')) {
        New-ItemProperty -Path $dwm -Name 'OneCoreNoBootDWM' -Value 1 -PropertyType DWord -Force | Out-Null
    } elseif ($ocnbdOrig -eq 'absent') {
        Remove-ItemProperty -Path $dwm -Name 'OneCoreNoBootDWM' -ErrorAction SilentlyContinue
    } else {
        New-ItemProperty -Path $dwm -Name 'OneCoreNoBootDWM' -Value ([int]$ocnbdOrig) -PropertyType DWord -Force | Out-Null
    }
    $ocnbd = (Get-ItemProperty -Path $dwm -Name 'OneCoreNoBootDWM' -ErrorAction SilentlyContinue).OneCoreNoBootDWM
    if ($null -eq $ocnbd) { $ocnbd = 'absent' }
    Write-Host "repair-190 OneCoreNoBootDWM base-original=$ocnbdOrig final=$ocnbd (DwmTier=$DwmTier)"

    # Repair-208: classic Photo Viewer + classic WMP registry
    # (user decision 2026-12-20; WB2 component references,
    # self-written copies). PhotoViewer.FileAssoc.Tiff is the
    # classic viewer's ProgId; WMP11.AssocFile.* are WMP's.
    Copy-InstallKey 'SOFTWARE' 'Classes\PhotoViewer.FileAssoc.Tiff' $m 'Classes\PhotoViewer.FileAssoc.Tiff' -Critical
    # Capabilities lives under SOFTWARE\Microsoft (not Classes)
    # in install.wim; run 359 proved the Classes copy target
    # absent. Copy from the real path, then create the
    # FileAssociations subkey explicitly before writing.
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows Photo Viewer\Capabilities' $m 'Microsoft\Windows Photo Viewer\Capabilities'
    $pvCaps = "Registry::$m\Microsoft\Windows Photo Viewer\Capabilities"
    New-Item -Path "$pvCaps\FileAssociations" -Force | Out-Null
    if (-not (Get-ItemProperty -Path $pvCaps -Name 'ApplicationName' -ErrorAction SilentlyContinue)) {
        New-ItemProperty -Path $pvCaps -Name 'ApplicationName' -Value 'Windows Photo Viewer' -PropertyType String -Force | Out-Null
    }
    foreach ($pvExt in @('.bmp','.jpg','.jpeg','.png','.gif','.jfif','.tif','.tiff')) {
        New-ItemProperty -Path "$pvCaps\FileAssociations" -Name $pvExt -Value 'PhotoViewer.FileAssoc.Tiff' -PropertyType String -Force | Out-Null
    }
    Copy-InstallKey 'SOFTWARE' 'Microsoft\MediaPlayer' $m 'Microsoft\MediaPlayer'
    foreach ($wmpProg in @('WMP11.AssocFile.WAV','WMP11.AssocFile.MP3','WMP11.AssocFile.AVI','WMP11.AssocFile.MOV','WMP11.AssocFile.MP4','WMP11.AssocFile.MKV','WMP11.AssocFile.WMA','WMP11.AssocFile.WMV')) {
        Copy-InstallKey 'SOFTWARE' "Classes\$wmpProg" $m "Classes\$wmpProg"
        # Repair-208h: run 364 double-clicking a .wav raised
        # "没有注册类" (REGDB_E_CLASSNOTREG) -- the copied
        # ProgId open verb delegates to a WMP COM class that
        # is not registered in the PE. Force a direct command
        # verb and drop DelegateExecute so ShellExecute never
        # needs the COM registration.
        $wmpCmd = "Registry::$m\Classes\$wmpProg\shell\open\command"
        New-Item -Path $wmpCmd -Force | Out-Null
        New-ItemProperty -Path $wmpCmd -Name '(Default)' -Value '"%ProgramFiles%\Windows Media Player\wmplayer.exe" /prefetch:1 /Open "%L"' -PropertyType ExpandString -Force | Out-Null
        Remove-ItemProperty -Path $wmpCmd -Name 'DelegateExecute' -ErrorAction SilentlyContinue
    }
    foreach ($wmpExt in @(@('.mp3','WMP11.AssocFile.MP3'),@('.wav','WMP11.AssocFile.WAV'),@('.wma','WMP11.AssocFile.WMA'),@('.avi','WMP11.AssocFile.AVI'),@('.mov','WMP11.AssocFile.MOV'),@('.mp4','WMP11.AssocFile.MP4'),@('.mkv','WMP11.AssocFile.MKV'),@('.wmv','WMP11.AssocFile.WMV'))) {
        New-Item -Path "Registry::$m\Classes\$($wmpExt[0])" -Force | Out-Null
        New-ItemProperty -Path "Registry::$m\Classes\$($wmpExt[0])" -Name '(Default)' -Value $wmpExt[1] -PropertyType String -Force | Out-Null
    }
    $pvRead = (Get-ItemProperty -Path "Registry::$m\Classes\PhotoViewer.FileAssoc.Tiff\shell\open\command" -Name '(Default)' -ErrorAction SilentlyContinue).'(Default)'
    if (-not $pvRead) { throw 'repair-208 PhotoViewer open command missing after copy' }
    Write-Host "repair-208 PhotoViewer open command: $pvRead"
    # Repair-208j: runs 364/365 double-clicking .jpg/.wav
    # raised "没有注册类" (REGDB_E_CLASSNOTREG) even after
    # the WMP direct-verb fix -- association resolution
    # still lands on a ProgId whose open verb delegates to
    # an unregistered COM class (fallback ProgIds such as
    # jpegfile carry the Photos DelegateExecute, and the
    # DEFAULT-hive UserChoice hash we wrote is not valid
    # for the PE SYSTEM user, so resolution falls through
    # to those fallbacks). Make every reachable ProgId
    # direct: PhotoViewer + the stock image fallbacks get
    # the rundll32 PhotoViewer command, DelegateExecute is
    # dropped everywhere, HKLM extension defaults point at
    # PhotoViewer.FileAssoc.Tiff, and the DEFAULT-hive
    # UserChoice keys are removed so HKLM governs.
    $pvCmd = '"%SystemRoot%\System32\rundll32.exe" "%ProgramFiles%\Windows Photo Viewer\PhotoViewer.dll", ImageView_FullscreenW %1'
    foreach ($pvProg in @('PhotoViewer.FileAssoc.Tiff', 'jpegfile', 'pngfile', 'giffile', 'bmpfile', 'tifffile')) {
        $pvCmdPath = "Registry::$m\Classes\$pvProg\shell\open\command"
        New-Item -Path $pvCmdPath -Force | Out-Null
        New-ItemProperty -Path $pvCmdPath -Name '(Default)' -Value $pvCmd -PropertyType ExpandString -Force | Out-Null
        Remove-ItemProperty -Path $pvCmdPath -Name 'DelegateExecute' -ErrorAction SilentlyContinue
    }
    foreach ($pvExt in @('.bmp', '.jpg', '.jpeg', '.png', '.gif', '.jfif', '.tif', '.tiff')) {
        New-Item -Path "Registry::$m\Classes\$pvExt" -Force | Out-Null
        New-ItemProperty -Path "Registry::$m\Classes\$pvExt" -Name '(Default)' -Value 'PhotoViewer.FileAssoc.Tiff' -PropertyType String -Force | Out-Null
    }
    Write-Host 'repair-208j PhotoViewer direct verbs pinned; image extensions default to PhotoViewer'
    # Repair-208k: ASSOC208 (run 367) found HKCR\.txt has
    # no default ProgId at all in the PE (progid empty),
    # so .txt opens cannot resolve. Pin .txt/.log ->
    # txtfile with a direct notepad verb.
    foreach ($txtExt in @('.txt', '.log')) {
        New-Item -Path "Registry::$m\Classes\$txtExt" -Force | Out-Null
        New-ItemProperty -Path "Registry::$m\Classes\$txtExt" -Name '(Default)' -Value 'txtfile' -PropertyType String -Force | Out-Null
    }
    $txtCmdPath = "Registry::$m\Classes\txtfile\shell\open\command"
    New-Item -Path $txtCmdPath -Force | Out-Null
    New-ItemProperty -Path $txtCmdPath -Name '(Default)' -Value '"%SystemRoot%\System32\notepad.exe" "%1"' -PropertyType ExpandString -Force | Out-Null
    Remove-ItemProperty -Path $txtCmdPath -Name 'DelegateExecute' -ErrorAction SilentlyContinue
    Write-Host 'repair-208k txtfile direct verb pinned'
    # Repair-208bh: SkyKakapo (tete009 successor) default
    # browser. The tier2 archive extracts at boot to
    # X:\Program Files\SkyKakapo (PECMD async, after SHEL);
    # open verbs go through micpe-browser.cmd, which waits
    # for / performs extraction before launching, so a link
    # clicked during extraction still opens. All values are
    # baked here at build time (no in-PE registry import).
    $skyExe = 'X:\Program Files\SkyKakapo\skykakapo.exe'
    $skyCmd = '"X:\Windows\System32\cmd.exe" /c X:\Windows\System32\micpe-browser.cmd -osint -url "%1"'
    foreach ($skyProg in @(@('SkyKakapoHTML', 'SkyKakapo HTML Document'), @('SkyKakapoURL', 'SkyKakapo URL'))) {
        $skyProgPath = "Registry::$m\Classes\$($skyProg[0])"
        if (-not (Test-Path $skyProgPath)) { New-Item -Path $skyProgPath -Force | Out-Null }
        New-ItemProperty -Path $skyProgPath -Name '(Default)' -Value $skyProg[1] -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $skyProgPath -Name 'AppUserModelId' -Value 'tete009.SkyKakapo' -PropertyType String -Force | Out-Null
        if ($skyProg[0] -eq 'SkyKakapoURL') {
            New-ItemProperty -Path $skyProgPath -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null
        }
        $skyIconPath = "$skyProgPath\DefaultIcon"
        if (-not (Test-Path $skyIconPath)) { New-Item -Path $skyIconPath -Force | Out-Null }
        New-ItemProperty -Path $skyIconPath -Name '(Default)' -Value "$skyExe,0" -PropertyType String -Force | Out-Null
        $skyOpenPath = "$skyProgPath\shell\open\command"
        if (-not (Test-Path $skyOpenPath)) { New-Item -Path $skyOpenPath -Force | Out-Null }
        New-ItemProperty -Path $skyOpenPath -Name '(Default)' -Value $skyCmd -PropertyType String -Force | Out-Null
        Remove-ItemProperty -Path $skyOpenPath -Name 'DelegateExecute' -ErrorAction SilentlyContinue
    }
    foreach ($skyExt in @(@('.html', 'text/html'), @('.htm', 'text/html'), @('.shtml', ''), @('.xhtml', ''))) {
        $skyExtPath = "Registry::$m\Classes\$($skyExt[0])"
        if (-not (Test-Path $skyExtPath)) { New-Item -Path $skyExtPath -Force | Out-Null }
        New-ItemProperty -Path $skyExtPath -Name '(Default)' -Value 'SkyKakapoHTML' -PropertyType String -Force | Out-Null
        if ($skyExt[1]) {
            New-ItemProperty -Path $skyExtPath -Name 'Content Type' -Value $skyExt[1] -PropertyType String -Force | Out-Null
        }
    }
    foreach ($skyProto in @('http', 'https')) {
        $skyProtoPath = "Registry::$m\Classes\$skyProto"
        if (-not (Test-Path $skyProtoPath)) { New-Item -Path $skyProtoPath -Force | Out-Null }
        New-ItemProperty -Path $skyProtoPath -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null
        $skyProtoCmd = "$skyProtoPath\shell\open\command"
        if (-not (Test-Path $skyProtoCmd)) { New-Item -Path $skyProtoCmd -Force | Out-Null }
        New-ItemProperty -Path $skyProtoCmd -Name '(Default)' -Value $skyCmd -PropertyType String -Force | Out-Null
        Remove-ItemProperty -Path $skyProtoCmd -Name 'DelegateExecute' -ErrorAction SilentlyContinue
    }
    $skyClient = "Registry::$m\Clients\StartMenuInternet\SkyKakapo"
    if (-not (Test-Path $skyClient)) { New-Item -Path $skyClient -Force | Out-Null }
    New-ItemProperty -Path $skyClient -Name '(Default)' -Value 'SkyKakapo' -PropertyType String -Force | Out-Null
    foreach ($skySub in @('DefaultIcon', 'shell\open\command', 'Capabilities', 'Capabilities\StartMenu', 'Capabilities\FileAssociations', 'Capabilities\URLAssociations')) {
        if (-not (Test-Path "$skyClient\$skySub")) { New-Item -Path "$skyClient\$skySub" -Force | Out-Null }
    }
    New-ItemProperty -Path "$skyClient\DefaultIcon" -Name '(Default)' -Value "$skyExe,0" -PropertyType String -Force | Out-Null
    New-ItemProperty -Path "$skyClient\shell\open\command" -Name '(Default)' -Value '"X:\Windows\System32\cmd.exe" /c X:\Windows\System32\micpe-browser.cmd' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path "$skyClient\Capabilities" -Name 'ApplicationName' -Value 'SkyKakapo' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path "$skyClient\Capabilities" -Name 'ApplicationDescription' -Value 'SkyKakapo Web Browser' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path "$skyClient\Capabilities" -Name 'ApplicationIcon' -Value "$skyExe,0" -PropertyType String -Force | Out-Null
    New-ItemProperty -Path "$skyClient\Capabilities\StartMenu" -Name 'StartMenuInternet' -Value 'SkyKakapo' -PropertyType String -Force | Out-Null
    foreach ($skyFa in @('.html', '.htm', '.shtml', '.xhtml')) {
        New-ItemProperty -Path "$skyClient\Capabilities\FileAssociations" -Name $skyFa -Value 'SkyKakapoHTML' -PropertyType String -Force | Out-Null
    }
    foreach ($skyUa in @('http', 'https')) {
        New-ItemProperty -Path "$skyClient\Capabilities\URLAssociations" -Name $skyUa -Value 'SkyKakapoURL' -PropertyType String -Force | Out-Null
    }
    if (-not (Test-Path "Registry::$m\RegisteredApplications")) { New-Item -Path "Registry::$m\RegisteredApplications" -Force | Out-Null }
    New-ItemProperty -Path "Registry::$m\RegisteredApplications" -Name 'SkyKakapo' -Value 'Software\Clients\StartMenuInternet\SkyKakapo\Capabilities' -PropertyType String -Force | Out-Null
    $skyAppPath = "Registry::$m\Microsoft\Windows\CurrentVersion\App Paths\skykakapo.exe"
    if (-not (Test-Path $skyAppPath)) { New-Item -Path $skyAppPath -Force | Out-Null }
    New-ItemProperty -Path $skyAppPath -Name '(Default)' -Value $skyExe -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $skyAppPath -Name 'Path' -Value 'X:\Program Files\SkyKakapo' -PropertyType String -Force | Out-Null
    $skyRead = (Get-ItemProperty -Path "Registry::$m\Classes\SkyKakapoHTML\shell\open\command" -Name '(Default)' -ErrorAction SilentlyContinue).'(Default)'
    if ($skyRead -ne $skyCmd) { throw "repair-208bh SkyKakapo open command readback failed: '$skyRead'" }
    Write-Host 'repair-208bh SkyKakapo default browser baked (ProgIds/http/https/Capabilities/App Paths)'
    # Repair-208l: ASSOC208 proved the resolved ProgIds and
    # their open verbs are direct, yet ShellExecute still
    # raises REGDB_E_CLASSNOTREG for .jpg/.wav (run 368
    # frames) while .txt opens fine. The copied ProgIds
    # carry more than the open verb: extra verbs (play),
    # DropTarget CLSIDs and shellex handlers from the
    # install hive. Harden every verb of the media ProgIds:
    # default verb open, every verb command direct, no
    # DelegateExecute, no DropTarget/DropHandler. ASSOC209
    # dumps the full chain + a real ShellExecuteEx result
    # so any remaining class reference is named, not guessed.
    $assocHardening = @(
        @{ Prog = 'PhotoViewer.FileAssoc.Tiff'; Cmd = $pvCmd },
        @{ Prog = 'WMP11.AssocFile.WAV'; Cmd = '"%ProgramFiles%\Windows Media Player\wmplayer.exe" /prefetch:1 /Open "%L"' },
        @{ Prog = 'WMP11.AssocFile.MP3'; Cmd = '"%ProgramFiles%\Windows Media Player\wmplayer.exe" /prefetch:1 /Open "%L"' },
        @{ Prog = 'WMP11.AssocFile.AVI'; Cmd = '"%ProgramFiles%\Windows Media Player\wmplayer.exe" /prefetch:1 /Open "%L"' },
        @{ Prog = 'WMP11.AssocFile.MOV'; Cmd = '"%ProgramFiles%\Windows Media Player\wmplayer.exe" /prefetch:1 /Open "%L"' },
        @{ Prog = 'WMP11.AssocFile.MP4'; Cmd = '"%ProgramFiles%\Windows Media Player\wmplayer.exe" /prefetch:1 /Open "%L"' },
        @{ Prog = 'WMP11.AssocFile.MKV'; Cmd = '"%ProgramFiles%\Windows Media Player\wmplayer.exe" /prefetch:1 /Open "%L"' },
        @{ Prog = 'WMP11.AssocFile.WMA'; Cmd = '"%ProgramFiles%\Windows Media Player\wmplayer.exe" /prefetch:1 /Open "%L"' },
        @{ Prog = 'WMP11.AssocFile.WMV'; Cmd = '"%ProgramFiles%\Windows Media Player\wmplayer.exe" /prefetch:1 /Open "%L"' }
    )
    foreach ($ah in $assocHardening) {
        $shellPath = "Registry::$m\Classes\$($ah.Prog)\shell"
        # Repair-208o: New-Item -Force on an existing registry
        # key DELETES and recreates it (run 374: hardening
        # wiped shell\open, final hive shell had zero
        # subkeys). Create only when missing.
        if (-not (Test-Path $shellPath)) { New-Item -Path $shellPath | Out-Null }
        New-ItemProperty -Path $shellPath -Name '(Default)' -Value 'open' -PropertyType String -Force | Out-Null
        foreach ($verb in @('open', 'play')) {
            $verbCmdPath = "$shellPath\$verb\command"
            if (Test-Path "$shellPath\$verb") {
                if (-not (Test-Path $verbCmdPath)) { New-Item -Path $verbCmdPath | Out-Null }
                New-ItemProperty -Path $verbCmdPath -Name '(Default)' -Value $ah.Cmd -PropertyType ExpandString -Force | Out-Null
                Remove-ItemProperty -Path $verbCmdPath -Name 'DelegateExecute' -ErrorAction SilentlyContinue
                Remove-Item -Path "$shellPath\$verb\DropTarget" -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        Remove-Item -Path "Registry::$m\Classes\$($ah.Prog)\shellex\DropHandler" -Recurse -Force -ErrorAction SilentlyContinue
        $ahRead = (Get-ItemProperty -Path "$shellPath\open\command" -Name '(Default)' -ErrorAction SilentlyContinue).'(Default)'
        if (-not $ahRead) { throw "repair-208o hardening readback failed: $($ah.Prog) shell\open\command missing" }
    }
    Write-Host 'repair-208l media ProgId verbs hardened (open default, direct commands, no DelegateExecute/DropTarget)'
    Write-Host 'repair-208 WMP AssocFile ProgIds copied; media extensions default to WMP'
    if ($DwmTier -eq 'Boot') {
        # Appearance values belong to the Boot tier only (Reg/Manual
        # carry no appearance state).
        New-ItemProperty -Path $dwm -Name 'ForceEffectMode' -Value 2 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $dwm -Name 'ColorPrevalence' -Value 1 -PropertyType DWord -Force | Out-Null
    }
    # content-gates-repair-44 (IME): the MPCManager security
    # descriptor protects the CoreMessaging ALPC port, and the
    # CoreMessagingRegistrar service (now copied unconditionally in
    # the SYSTEM hive above) needs it to establish the endpoint
    # ctfmon's TextInputFramework clients connect to. It is not a
    # DWM-composition artifact. Real-PE evidence (2026-12-13, run
    # 168 image) showed the service key present from the base, so
    # the descriptor's run-168 state is unproven either way; what
    # is proven is ctfmon's fail-fast in the CoreUICreate/
    # CoreUIFactoryCreate cluster (TextInputFramework-9CBB7.md).
    # The descriptor is therefore written unconditionally whenever
    # the registry file is given (only when missing/empty, so a
    # base-carried value is kept), and read back: a missing
    # descriptor after this block is a build failure, never a
    # silent ctfmon death. DWM composition itself stays off
    # (OneCoreNoBootDWM above), so this does not re-enter the
    # run-24 DWM-on logon-failure path.
    if ($MpcRegistryFile -and (Test-Path -LiteralPath $MpcRegistryFile)) {
        $mpc = "Registry::$m\Microsoft\SecurityManager\TransientObjects\%5C%5C.%5CAlpcPort%5CMPCManager"
        $mpcExisting = (Get-ItemProperty -Path $mpc -Name 'SecurityDescriptor' -ErrorAction SilentlyContinue).SecurityDescriptor
        if (-not $mpcExisting -or $mpcExisting.Length -eq 0) {
            $contents = Get-Content -LiteralPath $MpcRegistryFile -Encoding Unicode -Raw
            $descriptor = [regex]::Match($contents, '"SecurityDescriptor"=hex:([0-9a-f,\\\r\n ]+)', 'IgnoreCase')
            if ($descriptor.Success) {
                $hex = $descriptor.Groups[1].Value -replace '[^0-9a-fA-F,]', ''
                $bytes = [byte[]]($hex.Split(',') | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) })
                New-Item -Path $mpc -Force | Out-Null
                New-ItemProperty -Path $mpc -Name 'SecurityDescriptor' -Value $bytes -PropertyType Binary -Force | Out-Null
            }
        }
        $mpcCheck = (Get-ItemProperty -Path $mpc -Name 'SecurityDescriptor' -ErrorAction SilentlyContinue).SecurityDescriptor
        if (-not $mpcCheck -or $mpcCheck.Length -eq 0) { throw 'repair-44 MPCManager assertion failed: SecurityDescriptor missing or empty after write (CoreMessaging ALPC endpoint unprotected; ctfmon TextInputServerCreate fail-fasts, run 168)' }
        Write-Host 'MPCManager SecurityDescriptor written + read back (repair-44, DWM-independent)'
    }
    # content-gates-repair-44 (Word/Excel HKLM installation
    # seeds, offline seed report S1-S6): this PE installs Office
    # by file copy, so the HKLM registration a real MSI install
    # leaves is absent, and Mso code reads it directly:
    # Mso20/MSO.DLL cold blocks open Common\FilesPaths in BOTH
    # registry views (the second open carries KEY_WOW64_64KEY)
    # and require the mso.dll value to be REG_SZ; Mso30 reads
    # the office.odf value from the same key with
    # RRF_RT_REG_SZ. SKULanguage (descriptor-proven, default
    # 1033) is the HKLM half of the language chain that
    # composes the localized-library path: pinned to 2052 here
    # and in HKCU, the expected path lands on
    # ...\Office16\2052\MSOINTL.DLL, which exists; at 1033 it
    # cannot (no MSOINTL.DLL in the 1033 directory -- the run
    # 168 Excel failfast, MSO99L+0xC82EF). InstallRoot\Path
    # names the application directory (key reference proven by
    # descriptor; the Path value name is the real MSI layout).
    # Deliberately NOT seeded: MSI component GUIDs, C2R
    # ProductReleaseIds, Registration licensing values -- the
    # installer-lookup path stays unseeded by design, and the
    # Mso20 ordinal 1483 install-form verdict is a process
    # global no registry value can flip (offline report
    # section 1.2), so nothing here pretends to be a C2R
    # install. 32-bit Office reads the WOW6432Node view by
    # default; FilesPaths is seeded in both views because the
    # second open is proven, SKULanguage/InstallRoot in the
    # 32-bit view (no 64-bit direct-read evidence). Every value
    # is read back and throws if missing.
    $officeHklmSeeds = @(
        @{ Key = 'WOW6432Node\Microsoft\Office\16.0\Common\FilesPaths'; Name = 'mso.dll'; Value = 'X:\Program Files (x86)\Common Files\Microsoft Shared\Office16\MSO.DLL'; Type = 'String' },
        @{ Key = 'Microsoft\Office\16.0\Common\FilesPaths'; Name = 'mso.dll'; Value = 'X:\Program Files (x86)\Common Files\Microsoft Shared\Office16\MSO.DLL'; Type = 'String' },
        @{ Key = 'WOW6432Node\Microsoft\Office\16.0\Common\FilesPaths'; Name = 'office.odf'; Value = 'X:\Program Files (x86)\Common Files\Microsoft Shared\Office16\Cultures\Office.odf'; Type = 'String' },
        @{ Key = 'Microsoft\Office\16.0\Common\FilesPaths'; Name = 'office.odf'; Value = 'X:\Program Files (x86)\Common Files\Microsoft Shared\Office16\Cultures\Office.odf'; Type = 'String' },
        @{ Key = 'WOW6432Node\Microsoft\Office\16.0\Common\LanguageResources'; Name = 'SKULanguage'; Value = 2052; Type = 'DWord' },
        @{ Key = 'WOW6432Node\Microsoft\Office\16.0\Common\LanguageResources'; Name = 'UILanguage'; Value = 2052; Type = 'DWord' },
        @{ Key = 'WOW6432Node\Microsoft\Office\16.0\Common\LanguageResources'; Name = 'InstallLanguage'; Value = 2052; Type = 'DWord' },
        @{ Key = 'WOW6432Node\Microsoft\Office\16.0\Common\LanguageResources'; Name = 'HelpLanguage'; Value = 2052; Type = 'DWord' },
        @{ Key = 'Microsoft\Office\16.0\Common\LanguageResources'; Name = 'SKULanguage'; Value = 2052; Type = 'DWord' },
        @{ Key = 'Microsoft\Office\16.0\Common\LanguageResources'; Name = 'UILanguage'; Value = 2052; Type = 'DWord' },
        @{ Key = 'Microsoft\Office\16.0\Common\LanguageResources'; Name = 'InstallLanguage'; Value = 2052; Type = 'DWord' },
        @{ Key = 'Microsoft\Office\16.0\Common\LanguageResources'; Name = 'HelpLanguage'; Value = 2052; Type = 'DWord' },
        @{ Key = 'WOW6432Node\Microsoft\Office\16.0\Registration\{90160000-0011-0000-0000-0000000FF1CE}'; Name = 'ProductName'; Value = 'Microsoft Office Professional Plus 2016'; Type = 'String' },
        @{ Key = 'Microsoft\Office\16.0\Registration\{90160000-0011-0000-0000-0000000FF1CE}'; Name = 'ProductName'; Value = 'Microsoft Office Professional Plus 2016'; Type = 'String' },
        @{ Key = 'WOW6432Node\Microsoft\Office\16.0\Common\InstallRoot'; Name = 'Path'; Value = 'X:\Program Files\Office2016\Office16\'; Type = 'String' }
    )
    # Write/read through Open-TargetKey/Open-TargetKeyRead (.NET
    # RegistryKey + backup-semantics fallback), NOT the registry
    # provider: run 170 wrote these seeds with New-Item/
    # New-ItemProperty and the WOW6432Node mso.dll value read
    # back empty -- the provider write under the loaded hive's
    # WOW6432Node did not land where the read looked. The .NET
    # path is the one Copy-InstallKey already proves on these
    # hives, and GetValueKind pins the REG_SZ requirement Mso
    # imposes on FilesPaths.
    foreach ($seed in $officeHklmSeeds) {
        $rel = "$($m -replace '^HKLM\\', '')\$($seed.Key)"
        $key = Open-TargetKey $rel
        try {
            if ($seed.Type -eq 'DWord') {
                $key.SetValue($seed.Name, [int]$seed.Value, [Microsoft.Win32.RegistryValueKind]::DWord)
            } else {
                $key.SetValue($seed.Name, [string]$seed.Value, [Microsoft.Win32.RegistryValueKind]::String)
            }
        } finally { $key.Dispose() }
    }
    foreach ($seed in $officeHklmSeeds) {
        $rel = "$($m -replace '^HKLM\\', '')\$($seed.Key)"
        $key = Open-TargetKeyRead $rel
        if (-not $key) { throw "repair-44 Office HKLM-seed assertion failed: $($seed.Key) missing on read-back (installation registration; run 168 Excel failfast)" }
        try {
            $seedCheck = $key.GetValue($seed.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $seedKind = $key.GetValueKind($seed.Name)
        } finally { $key.Dispose() }
        if ($seedCheck -ne $seed.Value) { throw "repair-44 Office HKLM-seed assertion failed: $($seed.Key)\$($seed.Name) read back as '$seedCheck', expected '$($seed.Value)' (installation registration; run 168 Excel failfast)" }
        $wantKind = if ($seed.Type -eq 'DWord') { [Microsoft.Win32.RegistryValueKind]::DWord } else { [Microsoft.Win32.RegistryValueKind]::String }
        if ($seedKind -ne $wantKind) { throw "repair-44 Office HKLM-seed assertion failed: $($seed.Key)\$($seed.Name) kind is $seedKind, expected $wantKind (Mso requires REG_SZ for FilesPaths)" }
    }
    Write-Host 'Office HKLM installation seeds (FilesPaths/SKULanguage/InstallRoot) written + read back (repair-44)'
    # Repair-57: Office SPP registry. Run 186: osppsvc exits
    # with WIN32_EXIT_CODE 2 and the token-store dir stays
    # empty. Offline strings on OSPPSVC.EXE: it reads
    # HKLM\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform
    # (InactivityShutdownDelay), its Plugins subkey
    # (ActivePlugins / ManifestFile value names) and builds
    # the token store under %ALLUSERSPROFILE%\Microsoft\
    # OfficeSoftwareProtectionPlatform. A real Office setup
    # registers the osppobjs plugin (moduleId
    # ba38975c-7786-44bc-b924-147c77920328, from the signed
    # manifest) there; our file-copy install never did, so
    # SLSvcInit_TokenStore has no plugin/manifest to load.
    # osppsvc is a 32-bit service: seed both registry views.
    # InactivityShutdownDelay pinned long so the service
    # cannot idle-stop between prep and the Word launch.
    $osppGuid = '{ba38975c-7786-44bc-b924-147c77920328}'
    $osppManifest = 'X:\Program Files (x86)\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\osppobjs-spp-plugin-manifest-signed.xrm-ms'
    # Repair-208as: PluginFile. Run 405 osppsvc module census:
    # osppobjs/osppc/osppcext never load, service clean-exits,
    # no store. Offline: OSPPSVC.EXE strings carry BOTH
    # ManifestFile and PluginFile value names and no plugin
    # DLL filename string; the Windows SPP analog
    # (install hive Plugins\Modules\<guid>) carries both
    # ManifestFile and PluginFile. The seed only ever wrote
    # ManifestFile, so the loader has no DLL path. Seed
    # PluginFile (32-bit OSPPOBJS.DLL; osppsvc is 32-bit
    # whichever view it reads, mirroring the manifest seed)
    # in both views + hard read-back below.
    $osppPluginFile = 'X:\Program Files (x86)\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPOBJS.DLL'
    foreach ($osppView in @('Microsoft\OfficeSoftwareProtectionPlatform', 'WOW6432Node\Microsoft\OfficeSoftwareProtectionPlatform')) {
        $osppBaseRel = "$($m -replace '^HKLM\\', '')\$osppView"
        $osppBase = Open-TargetKey $osppBaseRel
        try { $osppBase.SetValue('InactivityShutdownDelay', 86400, [Microsoft.Win32.RegistryValueKind]::DWord) } finally { $osppBase.Dispose() }
        $osppPlugRel = "$osppBaseRel\Plugins"
        $osppPlug = Open-TargetKey $osppPlugRel
        try { $osppPlug.SetValue('ActivePlugins', [string[]]@($osppGuid), [Microsoft.Win32.RegistryValueKind]::MultiString) } finally { $osppPlug.Dispose() }
        $osppEntry = Open-TargetKey "$osppPlugRel\$osppGuid"
        try {
            $osppEntry.SetValue('ManifestFile', $osppManifest, [Microsoft.Win32.RegistryValueKind]::String)
            $osppEntry.SetValue('PluginFile', $osppPluginFile, [Microsoft.Win32.RegistryValueKind]::String)
        } finally { $osppEntry.Dispose() }
        $osppEntryRead = Open-TargetKeyRead "$osppPlugRel\$osppGuid"
        if (-not $osppEntryRead) { throw "repair-57 OSPP plugin key missing on read-back: $osppView" }
        try {
            $osppMf = $osppEntryRead.GetValue('ManifestFile', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $osppPf = $osppEntryRead.GetValue('PluginFile', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } finally { $osppEntryRead.Dispose() }
        if ($osppMf -ne $osppManifest) { throw "repair-57 OSPP ManifestFile readback failed in $osppView : '$osppMf'" }
        if ($osppPf -ne $osppPluginFile) { throw "repair-208as OSPP PluginFile readback failed in $osppView : '$osppPf'" }
        # Repair-208at: Plugins\Modules + Plugins\Objects shape.
        # Run 406: PluginFile seeded both views, osppsvc still
        # self-exits at poll0, plugin DLLs never load, store
        # empty. Offline (spp226-offline/FINDINGS.txt): Windows
        # SPP shape in install hive is Plugins\Modules\<guid
        # no-braces> {ManifestFile,PluginFile} +
        # Plugins\Objects\<uri nested> {IsService REG_DWORD,
        # ModuleId REG_SZ no-braces}, no ActivePlugins value;
        # OSPPSVC.EXE strings carry Modules/Objects/ModuleId/
        # IsService alongside ActivePlugins. Our seed had only
        # ActivePlugins + Plugins\{guid}. Manifest objects (17)
        # and IsService=<type>1 mapping proven 28/28 on SPP
        # sppobjs manifest vs install Objects. Seed the full
        # shape both views, keep ActivePlugins/{guid} (which
        # enumeration the loader uses first is unjudged), hard
        # read-back every value.
        $osppModuleId = 'ba38975c-7786-44bc-b924-147c77920328'
        $osppModEntry = Open-TargetKey "$osppPlugRel\Modules\$osppModuleId"
        try {
            $osppModEntry.SetValue('ManifestFile', $osppManifest, [Microsoft.Win32.RegistryValueKind]::String)
            $osppModEntry.SetValue('PluginFile', $osppPluginFile, [Microsoft.Win32.RegistryValueKind]::String)
        } finally { $osppModEntry.Dispose() }
        $osppObjects = @(
            @('msft:spp/volume/services/kms/licenserenewal/1.0', 1),
            @('msft:rm/algorithm/hwid/4.0', 0),
            @('msft:rm/algorithm/phone/1.0', 1),
            @('msft:rm/algorithm/volume/1.0', 0),
            @('msft:rm/algorithm/pkey/2005', 0),
            @('msft:rm/algorithm/pkey/2009', 0),
            @('msft:rm/algorithm/pkey/detect', 1),
            @('msft:spp/statecollector/pkey', 1),
            @('msft:rm/algorithm/vmd/1.0', 0),
            @('msft:rm/algorithm/flags/1.0', 0),
            @('msft:spp/licenseacquisition/sequence/1.0', 0),
            @('msft:spp/licenseacquisition/payloadhandler/spc/1.0', 0),
            @('msft:spp/licenseacquisition/payloadhandler/rac/1.0', 0),
            @('msft:spp/licenseacquisition/payloadhandler/pkc/1.0', 0),
            @('msft:spp/licenseacquisition/payloadhandler/eul/1.0', 0),
            @('msft:spp/licenseacquisition/payloadhandler/pa/1.0', 0),
            @('msft:spp/TaskScheduler/1.0', 1)
        )
        foreach ($osppObj in $osppObjects) {
            $osppObjRel = "$osppPlugRel\Objects\$($osppObj[0] -replace '/', '\')"
            $osppObjKey = Open-TargetKey $osppObjRel
            try {
                $osppObjKey.SetValue('IsService', [int]$osppObj[1], [Microsoft.Win32.RegistryValueKind]::DWord)
                $osppObjKey.SetValue('ModuleId', $osppModuleId, [Microsoft.Win32.RegistryValueKind]::String)
            } finally { $osppObjKey.Dispose() }
            $osppObjRead = Open-TargetKeyRead $osppObjRel
            if (-not $osppObjRead) { throw "repair-208at OSPP Objects key missing on read-back: $osppView $($osppObj[0])" }
            try {
                $osppIsSvc = $osppObjRead.GetValue('IsService', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $osppModId = $osppObjRead.GetValue('ModuleId', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            } finally { $osppObjRead.Dispose() }
            if ($osppIsSvc -ne [int]$osppObj[1]) { throw "repair-208at OSPP Objects IsService readback failed in $osppView $($osppObj[0]): '$osppIsSvc'" }
            if ($osppModId -ne $osppModuleId) { throw "repair-208at OSPP Objects ModuleId readback failed in $osppView $($osppObj[0]): '$osppModId'" }
        }
        $osppModRead = Open-TargetKeyRead "$osppPlugRel\Modules\$osppModuleId"
        if (-not $osppModRead) { throw "repair-208at OSPP Modules key missing on read-back: $osppView" }
        try {
            $osppModMf = $osppModRead.GetValue('ManifestFile', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $osppModPf = $osppModRead.GetValue('PluginFile', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } finally { $osppModRead.Dispose() }
        if ($osppModMf -ne $osppManifest) { throw "repair-208at OSPP Modules ManifestFile readback failed in $osppView : '$osppModMf'" }
        if ($osppModPf -ne $osppPluginFile) { throw "repair-208at OSPP Modules PluginFile readback failed in $osppView : '$osppModPf'" }
        # Repair-208bh: OSPP data key baked empty, both
        # views. Run 419 SPP239 arm B proved the WOW data
        # key's existence is the gate that keeps osppsvc
        # resident and advancing to the plugin-registration
        # reads (directory chain alone: exit 2). No
        # Directory value: arm B tolerated its absence and
        # its correct shape is unjudged -- guessing could
        # point the store at a wrong path and pollute the
        # SPP241 trigger census (which records whether the
        # service writes it itself). Native view is
        # preventive (ospp64 closure ships; only WOW is
        # proven). Created inside this loop so the
        # repair-74 NS ACL below inherits onto it.
        $osppDataKey = Open-TargetKey "$osppBaseRel\data"
        $osppDataKey.Dispose()
        $osppDataRead = Open-TargetKeyRead "$osppBaseRel\data"
        if (-not $osppDataRead) { throw "repair-208bh OSPP data key missing on read-back: $osppView" }
        try { $osppDataValues = $osppDataRead.ValueCount } finally { $osppDataRead.Dispose() }
        if ($osppDataValues -ne 0) { throw "repair-208bh OSPP data key must bake empty in $osppView, found $osppDataValues values" }
    }
    Write-Host 'Office SPP registry (OSPP key + osppobjs plugin + Modules/Objects shape + empty data key, both views) written + read back (repair-57/208at/208bh)'
    # Repair-208aq: OSppProvider WMI CLSID registration.
    # Offline (regipy + OSPPWMI.MOF): OSppProvider CLSID
    # {9E390D9E-7641-4819-BF38-8EEE08964681}
    # HostingModel=NetworkServiceHost, class
    # OfficeSoftwareProtectionService; the CLSID is absent
    # from install.wim and PE base alike (Office setup
    # registers it via OSPPWMI.DLL DllRegisterServer) and
    # the builder never seeded it, so the WMI provider
    # load must fail WBEM_E_PROVIDER_LOAD_FAILURE even
    # though OSPPWMI.DLL ships and prep mofcomps the MOF.
    # osppwmi.dll is 32-bit: seed both WOW views, mirroring
    # install's SppProvider shape (InprocServer32 default +
    # ThreadingModel Apartment). SPP223 discriminates.
    $osppProvClsid = '{9E390D9E-7641-4819-BF38-8EEE08964681}'
    $osppProvDll = 'X:\Program Files (x86)\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.DLL'
    foreach ($osppProvView in @("WOW6432Node\Classes\CLSID\$osppProvClsid", "Classes\WOW6432Node\CLSID\$osppProvClsid")) {
        $osppProvRel = "$($m -replace '^HKLM\\', '')\$osppProvView"
        $osppProvKey = Open-TargetKey $osppProvRel
        try { $osppProvKey.SetValue('', 'OSppProvider', [Microsoft.Win32.RegistryValueKind]::String) } finally { $osppProvKey.Dispose() }
        $osppProvInproc = Open-TargetKey "$osppProvRel\InprocServer32"
        try {
            $osppProvInproc.SetValue('', $osppProvDll, [Microsoft.Win32.RegistryValueKind]::String)
            $osppProvInproc.SetValue('ThreadingModel', 'Apartment', [Microsoft.Win32.RegistryValueKind]::String)
        } finally { $osppProvInproc.Dispose() }
        $osppProvRead = Open-TargetKeyRead "$osppProvRel\InprocServer32"
        if (-not $osppProvRead) { throw "repair-208aq OSppProvider InprocServer32 missing on read-back: $osppProvView" }
        try { $osppProvVal = $osppProvRead.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $osppProvRead.Dispose() }
        if ($osppProvVal -ne $osppProvDll) { throw "repair-208aq OSppProvider InprocServer32 readback failed in $osppProvView : '$osppProvVal'" }
    }
    Write-Host 'OSppProvider WMI CLSID seeded both WOW views + read back (repair-208aq)'
    # Repair-208ar: 64-bit OSppProvider CLSID. Run 404
    # SPP223: WOW seed landed but the 64-bit WMI host
    # only sees Classes\CLSID, query 0x80040154. The
    # slim package carries ospp64 (PE32+ OSPPWMI.DLL,
    # same-directory osppc/osppcext imports); Build-
    # MICPE stages it to the 64-bit Common Files path.
    # Seed the 64-bit view mirroring the WOW shape.
    $osppProv64Dll = 'X:\Program Files\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.DLL'
    $osppProv64Rel = "$($m -replace '^HKLM\\', '')\Classes\CLSID\$osppProvClsid"
    $osppProv64Key = Open-TargetKey $osppProv64Rel
    try { $osppProv64Key.SetValue('', 'OSppProvider', [Microsoft.Win32.RegistryValueKind]::String) } finally { $osppProv64Key.Dispose() }
    $osppProv64Inproc = Open-TargetKey "$osppProv64Rel\InprocServer32"
    try {
        $osppProv64Inproc.SetValue('', $osppProv64Dll, [Microsoft.Win32.RegistryValueKind]::String)
        $osppProv64Inproc.SetValue('ThreadingModel', 'Apartment', [Microsoft.Win32.RegistryValueKind]::String)
    } finally { $osppProv64Inproc.Dispose() }
    $osppProv64Read = Open-TargetKeyRead "$osppProv64Rel\InprocServer32"
    if (-not $osppProv64Read) { throw 'repair-208ar OSppProvider 64-bit InprocServer32 missing on read-back' }
    try { $osppProv64Val = $osppProv64Read.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $osppProv64Read.Dispose() }
    if ($osppProv64Val -ne $osppProv64Dll) { throw "repair-208ar OSppProvider 64-bit InprocServer32 readback failed: '$osppProv64Val'" }
    Write-Host 'OSppProvider WMI CLSID seeded 64-bit view + read back (repair-208ar)'
    # Repair-74: the seeded OSPP keys carry the default hive
    # ACL; osppsvc (LocalSystem) is unaffected, but the SL
    # client path and sppsvc's Office-app handling touch this
    # tree as NetworkService. Grant NS FullControl both views.
    foreach ($osppView in @('Microsoft\OfficeSoftwareProtectionPlatform', 'WOW6432Node\Microsoft\OfficeSoftwareProtectionPlatform')) {
        $osppAclPath = "Registry::$m\$osppView"
        $osppAcl = Get-Acl -Path $osppAclPath
        $osppRule = New-Object System.Security.AccessControl.RegistryAccessRule('NT AUTHORITY\NETWORK SERVICE', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $osppAcl.AddAccessRule($osppRule)
        Set-Acl -Path $osppAclPath -AclObject $osppAcl
        $osppRules = (Get-Acl -Path $osppAclPath).Access | Where-Object { $_.IdentityReference -match 'NETWORK SERVICE' }
        if (-not $osppRules) { throw "repair-74 OSPP key ACL readback failed: $osppView" }
    }
    Write-Host 'OSPP keys NetworkService FullControl granted + read back (repair-74)'
    # Repair-61: Windows SPP registry key. sppsvc reads
    # HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\
    # SoftwareProtectionPlatform at token-store init; the r3
    # base SOFTWARE hive may not carry it. Copy from install.
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform' $m 'Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform' -Critical
    Write-Host 'Windows SPP registry key copied (repair-61)'
    # Repair-154: WINEVT publisher registration for
    # Microsoft-Windows-Security-SPP ({e23b33b0-c8c9-472c-a5f9-
    # f2bdfea0f156}, ResourceFileName sppsvc.exe) so wevtutil
    # can resolve the provider name and render SPP events;
    # pairs with the SYSTEM EventLog source copy above.
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{e23b33b0-c8c9-472c-a5f9-f2bdfea0f156}' $m 'Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{e23b33b0-c8c9-472c-a5f9-f2bdfea0f156}' -Critical
    Write-Host 'SPP WINEVT publisher copied (repair-154)'
    # Repair-208l: channel synthesis lives in the SOFTWARE
    # block (208j wrote it inside the SYSTEM Edit-Hive block,
    # so the keys landed in the wrong hive and EVT205 read
    # rc=2 in-PE).
    # Repair-208j (EVT205): EVT197-CFGOPEN gle=2 across runs
    # 357-365 -- EvtOpenChannelConfig cannot open the System
    # channel at all, so the service never creates the .evtx
    # file (EVT204's rights grant + restart changed nothing:
    # the failure is upstream, at channel config). Offline
    # hive facts (coordinator, regipy on the extracted
    # hives): neither install.wim's SOFTWARE nor the PE
    # base boot.wim's SOFTWARE carries a WINEVT key at all
    # -- on a full install the channel keys are created by
    # setup's manifest import, which never runs here.
    # Synthesize the three classic channels with the values
    # a full Win11 install carries (wevtutil gl shape:
    # classic channels have no OwningPublisher; Security
    # isolation=Custom with its restricted ChannelAccess).
    # Repair-208o ground truth was later corrected by the
    # 208q install-hive diff: install.wim carries NO classic
    # Channels keys at all (see 208q block below).
    # Repair-208s (EVT210): run 379 falsified the 208q
    # shape-only theory -- with privileges granted at
    # runtime (prep EVT209-GRANT rc=0) and RequiredPrivileges
    # extended, channel config still opens gle=2 and no
    # .evtx appears (EVT209PRE/EVT204/EVT207 all gle=2).
    # Run 377 had the synthesized keys without the token
    # privileges and also failed. The untested combination
    # is keys + privileges: install.wim lacks the classic
    # Channels keys because setup creates them after first
    # boot, which WinPE never runs. Restore the 208o
    # synthesis (real publisher GUID, Setup-channel shape)
    # and keep the 208r privilege chain.
    $chanDefs208s = @(
        @{ Name = 'System';      Isolation = 1
           Access = 'O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;BO)(A;;0x5;;;SO)(A;;0x1;;;IU)(A;;0x3;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x2;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)' },
        @{ Name = 'Application'; Isolation = 0
           Access = 'O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;BO)(A;;0x5;;;SO)(A;;0x1;;;IU)(A;;0x3;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x2;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)' },
        @{ Name = 'Security';    Isolation = 2
           Access = 'O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)' }
    )
    foreach ($chanDef208s in $chanDefs208s) {
        $chanName208s = $chanDef208s.Name
        $chanPath208s = "Registry::$m\Microsoft\Windows\CurrentVersion\WINEVT\Channels\$chanName208s"
        if (-not (Test-Path $chanPath208s)) { New-Item -Path $chanPath208s | Out-Null }
        New-ItemProperty -Path $chanPath208s -Name 'OwningPublisher' -Value '{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}' -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $chanPath208s -Name 'Enabled' -Value 1 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $chanPath208s -Name 'Type' -Value 0 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $chanPath208s -Name 'Isolation' -Value ([int]$chanDef208s.Isolation) -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $chanPath208s -Name 'ChannelAccess' -Value $chanDef208s.Access -PropertyType String -Force | Out-Null
        Remove-ItemProperty -Path $chanPath208s -Name 'LogFilePath' -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $chanPath208s -Name 'MaxSize' -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $chanPath208s -Name 'Retention' -ErrorAction SilentlyContinue
        $chanEnabled208s = (Get-ItemProperty -Path $chanPath208s -Name 'Enabled' -ErrorAction SilentlyContinue).Enabled
        $chanPub208s = (Get-ItemProperty -Path $chanPath208s -Name 'OwningPublisher' -ErrorAction SilentlyContinue).OwningPublisher
        if ($chanEnabled208s -ne 1) { throw "repair-208s WINEVT channel $chanName208s Enabled readback failed: '$chanEnabled208s'" }
        if ($chanPub208s -ne '{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}') { throw "repair-208s WINEVT channel $chanName208s OwningPublisher readback failed: '$chanPub208s'" }
        Write-Host "repair-208s WINEVT channel $chanName208s synthesized (Eventlog publisher)"
    }
    $appRefPath208s = "Registry::$m\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}\ChannelReferences\5"
    if (-not (Test-Path $appRefPath208s)) {
        New-Item -Path $appRefPath208s | Out-Null
        New-ItemProperty -Path $appRefPath208s -Name '(Default)' -Value 'Application' -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $appRefPath208s -Name 'Id' -Value 9 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $appRefPath208s -Name 'Flags' -Value 1 -PropertyType DWord -Force | Out-Null
        Write-Host 'repair-208s Application ChannelReference added (Id 9)'
    }
    # Repair-208t (EVT211): run 380 (keys + privileges)
    # still fails every channel config gle=2, including
    # base-original Setup. Unified cause: every stock
    # ChannelAccess SD has owner BA; on a full install the
    # .evtx files are pre-created by setup (SYSTEM), so
    # wevtsvc only opens them. In PE no file exists and
    # wevtsvc must create it with owner BA from its
    # LocalService token -- that needs SeRestorePrivilege
    # enabled, which wevtsvc never enables (stock
    # RequiredPrivileges lacks it; our grant alone does
    # not make the service enable it). Rewrite the owner
    # to LocalService (S-1-5-19, the token user) on every
    # channel so creation succeeds without the privilege.
    $chanRoot208t = "Registry::$m\Microsoft\Windows\CurrentVersion\WINEVT\Channels"
    $chanRewritten208t = 0
    foreach ($chanKey208t in @(Get-ChildItem -Path $chanRoot208t -ErrorAction SilentlyContinue)) {
        $ca208t = (Get-ItemProperty -Path $chanKey208t.PSPath -Name 'ChannelAccess' -ErrorAction SilentlyContinue).ChannelAccess
        if ($ca208t -and $ca208t.StartsWith('O:BA')) {
            $caNew208t = 'O:S-1-5-19' + $ca208t.Substring(4)
            New-ItemProperty -Path $chanKey208t.PSPath -Name 'ChannelAccess' -Value $caNew208t -PropertyType String -Force | Out-Null
            $chanRewritten208t++
        }
    }
    $sysCa208t = (Get-ItemProperty -Path "$chanRoot208t\System" -Name 'ChannelAccess' -ErrorAction SilentlyContinue).ChannelAccess
    if (-not $sysCa208t -or -not $sysCa208t.StartsWith('O:S-1-5-19')) { throw "repair-208t System ChannelAccess owner rewrite failed: '$sysCa208t'" }
    Write-Host "repair-208t ChannelAccess owner BA->LocalService on $chanRewritten208t channels + System read back"
    # Repair-208y (MEDIA212): the 208t premise was wrong --
    # {F5078F32} is DOMDocument 3.0 (stock msxml3.dll) and
    # DOMDocument60 is {88d96a05...} (already msxml6.dll);
    # the F5078Fxx remap is reverted by omission.
    # Repair-208ah offline hive check (install SOFTWARE vs
    # base PE SOFTWARE, regipy): the 32-bit COM tree is
    # Classes\WOW6432Node\CLSID (install: 5414 entries,
    # DOMDocument 3.0 -> %SystemRoot%\System32\msxml3.dll,
    # DOMDocument60 -> X:\Windows\SysWOW64\msxml6.dll;
    # base: 61 entries, neither MSXML CLSID present). The
    # 208y mirror wrote WOW6432Node\Classes\CLSID instead
    # -- a tree 32-bit COM never consults -- and its
    # readback read the same wrong tree, so it passed
    # while changing nothing (run 394 WMP XML error
    # unchanged after the SysWOW64 msxml3 pair landed).
    # The later whole-tree Classes\WOW6432Node copy from
    # install (repair-49 section below) is what actually
    # registers these classes in the final image; this
    # mirror now writes the correct tree as well, so the
    # registration does not depend on copy order. Server
    # paths after the System32->SysWOW64 rewrite point at
    # SysWOW64\msxml3.dll / msxml6.dll, both in
    # wow64-files.txt and hard-asserted in Build-MICPE.ps1.
    # ProgIDs live in the shared Classes tree (install has
    # no ProgIDs under Classes\WOW6432Node), so the ProgID
    # loop below re-asserts them there, not in a WOW tree.
    # WMPlayer.OCX has no 64-bit CLSID/ProgID in the base
    # hive to mirror from; it arrives via the whole-tree
    # copies. SysWOW64\wmp.dll is deliberately NOT added:
    # it statically imports gdiplus.dll, and SysWOW64
    # gdiplus.dll is a proven 0xC000021A trigger.
    $wowRoot208y = ($m -replace '^HKLM\\', '')
    $msxmlWowCount208y = 0
    $clsidRoot208y = Open-TargetKeyRead "$wowRoot208y\Classes\CLSID"
    foreach ($clsidName208y in $clsidRoot208y.GetSubKeyNames()) {
        $inproc208y = Open-TargetKeyRead "$wowRoot208y\Classes\CLSID\$clsidName208y\InprocServer32"
        if (-not $inproc208y) { continue }
        $srv208y = $inproc208y.GetValue('', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $tm208y = $inproc208y.GetValue('ThreadingModel', '')
        $inproc208y.Close()
        if (-not $srv208y -or $srv208y -notmatch 'msxml|wmp\.dll|WmpDui|wmpshell|wmpdxm|wmploc') { continue }
        $clsidKey208y = Open-TargetKeyRead "$wowRoot208y\Classes\CLSID\$clsidName208y"
        $clsidNameVal208y = $clsidKey208y.GetValue('', '')
        $clsidKey208y.Close()
        $wowClsid208y = Open-TargetKey "$wowRoot208y\Classes\WOW6432Node\CLSID\$clsidName208y"
        $wowClsid208y.SetValue('', $clsidNameVal208y)
        $wowClsid208y.Close()
        $wowInproc208y = Open-TargetKey "$wowRoot208y\Classes\WOW6432Node\CLSID\$clsidName208y\InprocServer32"
        $wowSrv208y = $srv208y -replace 'System32', 'SysWOW64'
        $wowInproc208y.SetValue('', $wowSrv208y, [Microsoft.Win32.RegistryValueKind]::ExpandString)
        if ($tm208y) { $wowInproc208y.SetValue('ThreadingModel', $tm208y) }
        $wowInproc208y.Close()
        $msxmlWowCount208y++
    }
    $clsidRoot208y.Close()
    foreach ($prog208y in @('Msxml2.DOMDocument.6.0', 'Msxml2.DOMDocument.3.0', 'Msxml2.FreeThreadedDOMDocument.6.0', 'Msxml2.FreeThreadedDOMDocument.3.0', 'Msxml2.XMLHTTP.6.0', 'Msxml2.XMLHTTP.3.0', 'Msxml2.XSLTemplate.6.0', 'Msxml2.XSLTemplate.3.0', 'Msxml2.SAXXMLReader.6.0', 'Msxml2.SAXXMLReader.3.0', 'Msxml2.MXXMLWriter.6.0', 'Msxml2.MXXMLWriter.3.0', 'WMPlayer.OCX', 'WMPlayer.OCX.7')) {
        $progClsid208y = Open-TargetKeyRead "$wowRoot208y\Classes\$prog208y\CLSID"
        if (-not $progClsid208y) { continue }
        $progClsidVal208y = $progClsid208y.GetValue('', '')
        $progClsid208y.Close()
        if (-not $progClsidVal208y) { continue }
        $wowProg208y = Open-TargetKey "$wowRoot208y\Classes\$prog208y\CLSID"
        $wowProg208y.SetValue('', $progClsidVal208y)
        $wowProg208y.Close()
    }
    foreach ($wowCheck208ah in @(
            @{ Clsid = '{88d96a05-f192-11d4-a65f-0040963251e5}'; Dll = 'msxml6\.dll'; Tag = 'DOMDocument60' },
            @{ Clsid = '{F5078F32-C551-11D3-89B9-0000F81FE221}'; Dll = 'msxml3\.dll'; Tag = 'DOMDocument30' })) {
        $wowRead208y = Open-TargetKeyRead "$wowRoot208y\Classes\WOW6432Node\CLSID\$($wowCheck208ah.Clsid)\InprocServer32"
        if (-not $wowRead208y) { throw "repair-208ah WOW $($wowCheck208ah.Tag) readback key missing (Classes\WOW6432Node\CLSID)" }
        $wowSrvRead208y = $wowRead208y.GetValue('', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $wowRead208y.Close()
        if ($wowSrvRead208y -notmatch "SysWOW64\\$($wowCheck208ah.Dll)") { throw "repair-208ah WOW $($wowCheck208ah.Tag) readback failed: '$wowSrvRead208y'" }
        Write-Host "repair-208ah WOW $($wowCheck208ah.Tag) -> $wowSrvRead208y (Classes\WOW6432Node\CLSID)"
    }
    Write-Host "repair-208ah WOW MSXML mirror: $msxmlWowCount208y CLSIDs into Classes\WOW6432Node\CLSID + shared Classes ProgIDs"
    # Repair-115: sppsvc binds licenses by EditionId
    # (SppPkeyBindingEditionId in sppsvc strings). The WinPE
    # base carries EditionID=WindowsPE, which has no SKU
    # licenses under spp\tokens\skus -- token-store init has
    # no edition to bind. Seed the install edition
    # (Professional; its skus licenses join spp-files.txt).
    # MiniNT / InstallationType stay untouched, so WinPE
    # detection paths are unaffected.
    $cvKey = Open-TargetKey "$($m -replace '^HKLM\\', '')\Microsoft\Windows NT\CurrentVersion"
    try { $cvKey.SetValue('EditionID', 'Professional', [Microsoft.Win32.RegistryValueKind]::String) } finally { $cvKey.Dispose() }
    $cvRead = Open-TargetKeyRead "$($m -replace '^HKLM\\', '')\Microsoft\Windows NT\CurrentVersion"
    try { $edId = $cvRead.GetValue('EditionID', $null) } finally { $cvRead.Dispose() }
    if ($edId -ne 'Professional') { throw "repair-115 EditionID readback failed: '$edId'" }
    Write-Host 'EditionID=Professional seeded + read back (repair-115)'
    # Repair-77: osppsvc still exits 2 with the plugin
    # manifest staged and ACLs granted (run 211). The
    # osppobjs plugin manifest is a SIGNED .xrm-ms; plugin
    # load validates its signature chain, which needs the
    # Microsoft root/CA certificate stores. The r3 base
    # SOFTWARE hive's SystemCertificates may be empty.
    # Copy ROOT + CA stores from install.
    Copy-InstallKey 'SOFTWARE' 'Microsoft\SystemCertificates\ROOT' $m 'Microsoft\SystemCertificates\ROOT' -Critical
    Copy-InstallKey 'SOFTWARE' 'Microsoft\SystemCertificates\CA' $m 'Microsoft\SystemCertificates\CA' -Critical
    Write-Host 'SystemCertificates ROOT+CA copied (repair-77)'
    # Repair-67: sppsvc runs as NetworkService and writes
    # under SoftwareProtectionPlatform at token-store init;
    # the copied key carries the default hive ACL (Users
    # read-only) so init dies with ACCESS_DENIED (exit 5,
    # runs 192-197). Grant NetworkService FullControl on
    # the key tree, as on real Windows.
    $sppKeyPath = "Registry::$m\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform"
    $sppAcl = Get-Acl -Path $sppKeyPath
    $nsRule = New-Object System.Security.AccessControl.RegistryAccessRule('NT AUTHORITY\NETWORK SERVICE', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $sppAcl.AddAccessRule($nsRule)
    Set-Acl -Path $sppKeyPath -AclObject $sppAcl
    $sppRules = (Get-Acl -Path $sppKeyPath).Access | Where-Object { $_.IdentityReference -match 'NETWORK SERVICE' }
    if (-not $sppRules) { throw 'repair-67 SPP key ACL readback failed' }
    Write-Host 'SPP key NetworkService FullControl granted + read back (repair-67)'
    $policy = "Registry::$m\Microsoft\Windows\CurrentVersion\Policies\System"
    New-Item -Path $policy -Force | Out-Null
    New-ItemProperty -Path $policy -Name 'EnableCursorSuppression' -Value 0 -PropertyType DWord -Force | Out-Null
    # Microsoft Pinyin IME registration (WimBuilder2 IME component parity).
    # Critical: run 47810870672 denied Microsoft\CTF\Modern mid-copy; a
    # partial CTF tree means the TIP can never load. Readback verifies
    # Modern landed (see Assert-CopiedKey).
    Copy-InstallKey 'SOFTWARE' 'Microsoft\CTF' $m 'Microsoft\CTF' -Critical -VerifySubkeys @('Modern')
    # content-gates-repair-45/48: WinRT class registrations.
    # Repair-45 copied the 27-class WindowManagement cluster after
    # run 172 convicted ctfmon's TextInputFramework failfast
    # (REGDB_E_CLASSNOTREG line 0x11c): the whole-tree
    # WindowsRuntime copy sits inside if ($EnableDwm), so DWM-off
    # builds never landed these keys. Run 176 proved the cluster
    # worked -- ctfmon's death moved into InputService.dll
    # (InsertVKey WIL failfast; CTFDBG-TAIL names uiclient.cpp /
    # mtfclient.cpp failures) -- the next hop activates more
    # WinRT classes (CoreInputViewManager in
    # Windows.UI.Core.TextInput.dll, RoamingDictionary in
    # MsSpellCheckingFacility.dll, UISettings in Windows.UI.dll).
    # Rather than chase clusters one CI round at a time, copy the
    # ENTIRE ActivatableClassId + Server trees unconditionally:
    # registration for a class whose DLL is absent is inert (the
    # activation fails exactly as it does today), while every
    # class backed by a shipped DLL becomes activatable. DWM
    # composition stays off (OneCoreNoBootDWM untouched); this is
    # registration data only. The critical classes below are read
    # back individually so a partial tree copy fails the build.
    Copy-InstallKey 'SOFTWARE' 'Microsoft\WindowsRuntime\ActivatableClassId' $m 'Microsoft\WindowsRuntime\ActivatableClassId' -Critical -VerifySubkeys @('Windows.Internal.ApplicationModel.WindowManagement.AppViewInProc', 'Windows.UI.Internal.Input.ActivationWatcher', 'Windows.UI.Internal.Text.Core.CoreInputViewManager', 'Windows.Internal.Spelling.RoamingDictionary', 'Windows.UI.ViewManagement.UISettings')
    Copy-InstallKey 'SOFTWARE' 'Microsoft\WindowsRuntime\Server' $m 'Microsoft\WindowsRuntime\Server' -Critical -VerifySubkeys @('WindowManagement')
    $rtCount = @(Get-ChildItem -Path "Registry::$m\Microsoft\WindowsRuntime\ActivatableClassId" -ErrorAction SilentlyContinue).Count
    if ($rtCount -lt 4000) { throw "repair-48 WinRT class tree readback failed: only $rtCount ActivatableClassId keys landed (install.wim carries ~4754)" }
    Write-Host "WinRT ActivatableClassId+Server trees copied + read back: $rtCount classes (repair-48)"
    # Repair-49: shell namespace / COM class registration parity.
    # Run 177: the This PC double-click selects the icon but no
    # file window opens (PExplorer separate-mode launch ->
    # FileExplorerWindow creation is silent from outside). The
    # MyComputer CLSID itself IS registered in the shipped hive
    # (offline regipy check of run 177's SOFTWARE), but the
    # shipped Classes\CLSID tree holds 1863 classes against
    # install.wim's 6857 -- DefView/shell-view creation walks
    # CLSIDs well beyond the namespace root (view objects,
    # column/property handlers, context-menu extensions). Copy
    # the whole CLSID tree plus the folder/drive/link
    # association keys, same doctrine as the WinRT tree:
    # registration for absent DLLs is inert, everything backed
    # by a shipped DLL becomes creatable. Section 20c's
    # ldr-snaps shell-open capture names any remaining failure
    # precisely instead of leaving it silent.
    Copy-InstallKey 'SOFTWARE' 'Classes\CLSID' $m 'Classes\CLSID' -Critical -VerifySubkeys @('{20D04FE0-3AEA-1069-A2D8-08002B30309D}', '{645FF040-5081-101B-9F08-00AA002F954E}', '{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}')
    $clsidCount = @(Get-ChildItem -Path "Registry::$m\Classes\CLSID" -ErrorAction SilentlyContinue).Count
    if ($clsidCount -lt 6000) { throw "repair-49 Classes\CLSID tree readback failed: only $clsidCount CLSID keys landed (install.wim carries ~6857)" }
    Write-Host "Classes\CLSID tree copied + read back: $clsidCount classes (repair-49)"
    # Repair-208aq: SppProvider WMI CLSID must ride the
    # whole-tree copy (offline install: Classes\CLSID\
    # {6ACB028E-48C0-4A44-964C-E14567C578BA}\InprocServer32
    # = %SystemRoot%\System32\sppwmi.dll, Apartment; PE
    # base lacks it). Run 403 WMI query still returned
    # WBEM_E_PROVIDER_LOAD_FAILURE, so assert the copied
    # registration explicitly -- SPP223 then separates
    # registry presence from host/DLL load failure.
    $sppProvRel = "$($m -replace '^HKLM\\', '')\Classes\CLSID\{6ACB028E-48C0-4A44-964C-E14567C578BA}\InprocServer32"
    $sppProvRead = Open-TargetKeyRead $sppProvRel
    if (-not $sppProvRead) { throw 'repair-208aq SppProvider InprocServer32 missing after Classes\CLSID copy' }
    try { $sppProvVal = $sppProvRead.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $sppProvRead.Dispose() }
    if ($sppProvVal -notmatch 'sppwmi\.dll') { throw "repair-208aq SppProvider InprocServer32 unexpected: '$sppProvVal'" }
    Write-Host "SppProvider WMI CLSID present after copy: $sppProvVal (repair-208aq)"
    # repair-122: cross-process COM marshaling registrations.
    # Run 256: every QI on the out-of-proc ChsIME TIP object
    # returned E_NOINTERFACE (IUnknown OK, six TF interfaces
    # all failed) while in-process TF works -- the PE Classes
    # tree never received the Interface (ProxyStubClsid32)
    # or TypeLib trees, so no TF interface can marshal
    # across processes. Copy both trees whole like CLSID.
    Copy-InstallKey 'SOFTWARE' 'Classes\Interface' $m 'Classes\Interface' -Critical -VerifySubkeys @('{FEE47777-163C-4769-996A-6E9C50AD8F54}', '{AA80E801-2021-11D2-93E0-0060B067B86E}')
    $ifaceCount = @(Get-ChildItem -Path "Registry::$m\Classes\Interface" -ErrorAction SilentlyContinue).Count
    if ($ifaceCount -lt 20000) { throw "repair-122 Classes\Interface tree readback failed: only $ifaceCount interface keys landed (install.wim carries ~24875)" }
    Write-Host "Classes\Interface tree copied + read back: $ifaceCount interfaces (repair-122)"
    Copy-InstallKey 'SOFTWARE' 'Classes\TypeLib' $m 'Classes\TypeLib' -Critical
    $tlbCount = @(Get-ChildItem -Path "Registry::$m\Classes\TypeLib" -ErrorAction SilentlyContinue).Count
    if ($tlbCount -lt 200) { throw "repair-122 Classes\TypeLib tree readback failed: only $tlbCount typelib keys landed (install.wim carries ~251)" }
    Write-Host "Classes\TypeLib tree copied + read back: $tlbCount typelibs (repair-122)"
    foreach ($assoc in @('Folder', 'Directory', 'Drive', 'lnkfile', 'DesktopBackground')) {
        Copy-InstallKey 'SOFTWARE' "Classes\$assoc" $m "Classes\$assoc"
    }
    Write-Host 'Shell association keys copied (repair-49)'
    # repair-208bk/bl: Directory/Folder open association.
    # Run 423 census: Directory had no open verb; Folder
    # open/explore/opennewprocess/opennewtab/opennewwindow
    # all delegate to CLSID {11dbb47c-...}, unregistered in
    # PE = "no registered class" on folder open. Run 424
    # proved DelegateExecute lives under shell\<verb>\
    # command (208bk deleted only the verb key, census
    # still carried it). Register a direct explorer.exe
    # alias command on every folder verb, delete
    # DelegateExecute at BOTH layers, read back both.
    # Baked in CI hive edit (registry imports in CI only).
    foreach ($assoc208bk in @('Directory', 'Folder')) {
        $shellRel208bk = "$($m -replace '^HKLM\\', '')\Classes\$assoc208bk\shell"
        $shellKey208bk = Open-TargetKey $shellRel208bk
        if (-not $shellKey208bk) { throw "repair-208bl $assoc208bk shell key cannot be opened/created" }
        try {
            $shellKey208bk.SetValue('', 'open', [Microsoft.Win32.RegistryValueKind]::String)
        } finally { $shellKey208bk.Dispose() }
        $verbs208bl = if ($assoc208bk -eq 'Folder') { @('open', 'explore', 'opennewprocess', 'opennewtab', 'opennewwindow') } else { @('open') }
        foreach ($verb208bl in $verbs208bl) {
            $openRel208bk = "$shellRel208bk\$verb208bl"
            $cmdRel208bk = "$openRel208bk\command"
            foreach ($rel208bl in @($openRel208bk, $cmdRel208bk)) {
                $key208bl = Open-TargetKey $rel208bl
                if (-not $key208bl) { throw "repair-208bl $assoc208bk $verb208bl key cannot be opened/created: $rel208bl" }
                try {
                    if ($null -ne $key208bl.GetValue('DelegateExecute', $null)) {
                        $key208bl.DeleteValue('DelegateExecute', $false)
                    }
                    if ($rel208bl -eq $cmdRel208bk) {
                        $key208bl.SetValue('', '%SystemRoot%\explorer.exe "%1"', [Microsoft.Win32.RegistryValueKind]::ExpandString)
                    }
                } finally { $key208bl.Dispose() }
            }
            $cmdRead208bk = Open-TargetKeyRead $cmdRel208bk
            if (-not $cmdRead208bk) { throw "repair-208bl $assoc208bk $verb208bl open\command readback missing" }
            try {
                $cmdVal208bk = $cmdRead208bk.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $delegate208bk = $cmdRead208bk.GetValue('DelegateExecute', $null)
            } finally { $cmdRead208bk.Dispose() }
            if ($cmdVal208bk -ne '%SystemRoot%\explorer.exe "%1"') { throw "repair-208bl $assoc208bk $verb208bl command readback unexpected: '$cmdVal208bk'" }
            if ($null -ne $delegate208bk) { throw "repair-208bl $assoc208bk $verb208bl command DelegateExecute still present: '$delegate208bk'" }
            $openRead208bk = Open-TargetKeyRead $openRel208bk
            try {
                $verbDelegate208bl = if ($openRead208bk) { $openRead208bk.GetValue('DelegateExecute', $null) } else { 'missing-key' }
            } finally { if ($openRead208bk) { $openRead208bk.Dispose() } }
            if ($null -ne $verbDelegate208bl) { throw "repair-208bl $assoc208bk $verb208bl verb DelegateExecute still present: '$verbDelegate208bl'" }
            Write-Host "repair-208bl $assoc208bk $verb208bl direct command registered, DelegateExecute removed both layers"
        }
    }
    # Pinyin TIP COM registration (content-gates-repair-3): the TIP CLSID
    # {81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E} lives at
    # SOFTWARE\Classes\CLSID\{...} -- NOT under Microsoft\CTF (copied
    # above, whole tree) and NOT under Classes\WOW6432Node (32-bit view,
    # copied below). No earlier copy covered Classes\CLSID at all, so the
    # key was PRESENT in install.wim SOFTWARE (run 115 build-log probe)
    # but never landed in the shipped PE SOFTWARE (run 114 offline check:
    # absent) and COM could never instantiate the TIP. Copy just this one
    # key, not the whole Classes\CLSID tree. -Critical readback verifies
    # it landed with its LocalServer32 subkey (see Assert-CopiedKey).
    # NOTE: the TIP has NO InProcServer32 in install.wim SOFTWARE
    # (offline regipy check of the factory image): it is an out-of-proc
    # local server, LocalServer32 = X:\Windows\System32\InputMethod\CHS\
    # ChsIME.exe. Do NOT re-add an InProcServer32 expectation here.
    Copy-InstallKey 'SOFTWARE' 'Classes\CLSID\{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}' $m 'Classes\CLSID\{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}' -Critical -VerifySubkeys @('LocalServer32')
    # content-gates-repair-4 FIX-IME-1A: the 3 COM registrations ctfmon
    # needs (MsCtfMonitor task handler + ClassicLangBar + Language bar).
    # Factory SOFTWARE has all 3 (InProcServer32 -> MsCtfMonitor.dll /
    # msutb.dll, verified offline via regipy); the shipped image only had
    # the TIP CLSID above, so DoMsCtfMonitor's CoCreateInstance failed
    # with REGDB_E_CLASSNOTREG and ctfmon exited within 5s of starting
    # (run 118). Unlike the TIP (out-of-proc, LocalServer32 only) these
    # are in-proc servers, hence -VerifySubkeys InProcServer32.
    Copy-InstallKey 'SOFTWARE' 'Classes\CLSID\{01575CFE-9A55-4003-A5E1-F38D1EBDCBE1}' $m 'Classes\CLSID\{01575CFE-9A55-4003-A5E1-F38D1EBDCBE1}' -Critical -VerifySubkeys @('InProcServer32')
    Copy-InstallKey 'SOFTWARE' 'Classes\CLSID\{3318360C-1AFC-4D09-A86B-9F9CB6DCEB9C}' $m 'Classes\CLSID\{3318360C-1AFC-4D09-A86B-9F9CB6DCEB9C}' -Critical -VerifySubkeys @('InProcServer32')
    Copy-InstallKey 'SOFTWARE' 'Classes\CLSID\{540D8A8B-1C3F-4E32-8132-530F6A502090}' $m 'Classes\CLSID\{540D8A8B-1C3F-4E32-8132-530F6A502090}' -Critical -VerifySubkeys @('InProcServer32')
    # content-gates-repair-7 R-A4: MMDeviceEnumerator COM registration
    # (worker-b §1.4 L1). Classes\CLSID was only ever copied key by key
    # (the 4 IME CLSIDs above); MMDeviceEnumerator
    # {BCDE0395-E52F-467C-8E3D-C4579291692E} was never copied (repo-wide
    # grep: zero hits). Factory SOFTWARE has it (InProcServer32 =
    # %SystemRoot%\System32\MMDevApi.dll, ThreadingModel Both, verified
    # offline via regipy); the shipped sample SOFTWARE also carries it
    # from the base image, so this copy is idempotent today and guards
    # against a future base that drops it. Without it every COM audio
    # client (sndvol, all WASAPI clients) fails at CoCreateInstance with
    # REGDB_E_CLASSNOTREG -- no stream, audiodg never spawns. -Critical
    # readback verifies it landed with its InProcServer32 (see
    # Assert-CopiedKey); Build-MICPE.ps1 asserts the same from the
    # shipped hive.
    Copy-InstallKey 'SOFTWARE' 'Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}' $m 'Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}' -Critical -VerifySubkeys @('InProcServer32')
    Copy-InstallKey 'SOFTWARE' 'Microsoft\IME' $m 'Microsoft\IME'
    Copy-InstallKey 'SOFTWARE' 'Microsoft\IMETC' $m 'Microsoft\IMETC'
    Copy-InstallKey 'SOFTWARE' 'Microsoft\InputMethod' $m 'Microsoft\InputMethod'
    Copy-InstallKey 'SOFTWARE' 'Microsoft\FuzzyDS' $m 'Microsoft\FuzzyDS'
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Input' $m 'Microsoft\Input'
    # Previous-version Microsoft Pinyin (all-users policy): the modern
    # candidate window is a XAML window hosted by TextInputHost, which needs
    # DWM composition; with DWM off the classic candidate window (plain Win32,
    # no DWM needed) is the one that can actually appear. Registry value per
    # Microsoft Q&A: Policies\Microsoft\InputMethod\Settings\CHS\
    # ConfigureImeVersion (DWORD): 0 = new version, 1 = previous version.
    $imePolicy = "Registry::$m\Policies\Microsoft\InputMethod\Settings\CHS"
    New-Item -Path $imePolicy -Force | Out-Null
    New-ItemProperty -Path $imePolicy -Name 'ConfigureImeVersion' -Value 1 -PropertyType DWord -Force | Out-Null
    Write-Host 'IME: ConfigureImeVersion=1 (previous-version Pinyin, classic candidate window)'
    # Svchost group membership for the Text Input Management Service
    # (run 114 root cause, content-gates-repair-2): the service key +
    # Start=2 + AllowStart all landed, but LocalSystemNetworkRestricted did
    # not list TextInputManagementService, so SCM never loads TabSvc.dll
    # for it under svchost -k LocalSystemNetworkRestricted -- ctfmon never
    # starts and the Pinyin TIP never loads (Latin-only typing, no
    # candidate window). Append the name if absent; readback asserts it in
    # Build-MICPE.ps1. Never clobber the group: if the value is missing
    # entirely, log and skip instead of writing a one-entry group.
    $svchostPath = "Registry::$m\Microsoft\Windows NT\CurrentVersion\Svchost"
    $lsnr = (Get-ItemProperty -Path $svchostPath -Name 'LocalSystemNetworkRestricted' -ErrorAction SilentlyContinue).LocalSystemNetworkRestricted
    if ($null -eq $lsnr) {
        Write-Host 'WARNING: Svchost LocalSystemNetworkRestricted value missing; TextInputManagementService NOT added'
    } elseif ($lsnr -notcontains 'TextInputManagementService') {
        New-ItemProperty -Path $svchostPath -Name 'LocalSystemNetworkRestricted' -Value (@($lsnr) + 'TextInputManagementService') -PropertyType MultiString -Force | Out-Null
        Write-Host 'Svchost LocalSystemNetworkRestricted: added TextInputManagementService'
    }
    # content-gates-repair-44 (IME): the same membership rule for
    # CoreMessagingRegistrar. Its ImagePath is svchost -k
    # LocalServiceNoNetwork; SCM loads the ServiceDll only for
    # services listed in that group value. Real-PE evidence
    # (2026-12-13, run 168 image) showed the service key present
    # but hosting unproven -- group membership was never asserted
    # anywhere. Append if absent and read back with a throw: a
    # missing group value or a membership that does not stick
    # fails the build here instead of shipping a ctfmon that
    # fail-fasts at TextInputServerCreate (run 168).
    $lsnn = (Get-ItemProperty -Path $svchostPath -Name 'LocalServiceNoNetwork' -ErrorAction SilentlyContinue).LocalServiceNoNetwork
    if ($null -eq $lsnn) { throw 'repair-44 CoreMessagingRegistrar assertion failed: Svchost LocalServiceNoNetwork group value missing; CoreMessagingRegistrar (svchost -k LocalServiceNoNetwork) cannot host' }
    if ($lsnn -notcontains 'CoreMessagingRegistrar') {
        New-ItemProperty -Path $svchostPath -Name 'LocalServiceNoNetwork' -Value (@($lsnn) + 'CoreMessagingRegistrar') -PropertyType MultiString -Force | Out-Null
        Write-Host 'Svchost LocalServiceNoNetwork: added CoreMessagingRegistrar'
    }
    $lsnnCheck = (Get-ItemProperty -Path $svchostPath -Name 'LocalServiceNoNetwork' -ErrorAction SilentlyContinue).LocalServiceNoNetwork
    if ($lsnnCheck -notcontains 'CoreMessagingRegistrar') { throw 'repair-44 CoreMessagingRegistrar assertion failed: LocalServiceNoNetwork membership did not read back after write' }
    Write-Host 'Svchost LocalServiceNoNetwork membership read back: CoreMessagingRegistrar present'
    # Audio endpoint registration (WimBuilder2 03-Audio parity).
    # Critical: run 47810870672 denied an AudioEngine APO subtree and the
    # whole MMDevices tree; without them there are no audio endpoints.
    # Readback verifies the denied APO key landed (see Assert-CopiedKey).
    Copy-InstallKey 'SOFTWARE' 'Classes\AudioEngine' $m 'Classes\AudioEngine' -Critical -VerifySubkeys @('AudioProcessingObjects\{06587E71-F043-403A-BF49-CB591BA6E103}')
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows\CurrentVersion\Audio' $m 'Microsoft\Windows\CurrentVersion\Audio'
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows\CurrentVersion\MMDevices' $m 'Microsoft\Windows\CurrentVersion\MMDevices' -Critical
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows NT\CurrentVersion\drivers.desc' $m 'Microsoft\Windows NT\CurrentVersion\drivers.desc'
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows NT\CurrentVersion\Drivers32' $m 'Microsoft\Windows NT\CurrentVersion\Drivers32'
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows NT\CurrentVersion\MCI Extensions' $m 'Microsoft\Windows NT\CurrentVersion\MCI Extensions'
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows NT\CurrentVersion\MCI32' $m 'Microsoft\Windows NT\CurrentVersion\MCI32'
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows NT\CurrentVersion\Multimedia' $m 'Microsoft\Windows NT\CurrentVersion\Multimedia'
    $mtcuvc = "Registry::$m\Microsoft\Windows NT\CurrentVersion\MTCUVC"
    New-Item -Path $mtcuvc -Force | Out-Null
    New-ItemProperty -Path $mtcuvc -Name 'EnableMtcUvc' -Value 0 -PropertyType DWord -Force | Out-Null
    # WOW64 registry: 32-bit COM registration (Classes\WOW6432Node) and
    # 32-bit application settings (WOW6432Node), plus the SxS Winners keys
    # for the x86 SxS assemblies the 32-bit activation chain needs
    # (common-controls, SystemCompatible, IsolationAutomation, ProxyStub,
    # resources -- see Copy-InstallWinnersX86SxS).
    # Critical: run 47810870672 denied a WOW6432Node CLSID and a WCN key
    # mid-copy; 32-bit Office COM registration must be complete, not partial.
    # Readback verifies both denied descendants landed (see Assert-CopiedKey).
    Copy-InstallKey 'SOFTWARE' 'Classes\WOW6432Node' $m 'Classes\WOW6432Node' -Critical -VerifySubkeys @('CLSID\{0000030B-0000-0000-C000-000000000046}')
    Copy-InstallKey 'SOFTWARE' 'WOW6432Node' $m 'WOW6432Node' -Critical -VerifySubkeys @('Microsoft\Device Association Framework\InboxProviders\WCN')
    Copy-InstallWinnersX86SxS $m
    # content-gates-repair-9 worker-a (report-a-sxs.md §1, §4): the
    # store registration Winners alone does not cover. The sibling
    # IsolatedSxSAssemblies key is missing every x86 P0 value in the
    # shipped image (see Copy-InstallIsolatedSxSAssembliesX86), and
    # the SMI tree is missing its whole x86 half: install.wim SMI has
    # the x86 microsoft-windows-settings-20xx subtrees (2011/2013/2014/
    # 2016/2017/2019, dpiAwareness/gdiScaling/longPathAware et al.)
    # under WinSxS Settings, the base image only the amd64 ones --
    # and sxs.dll itself reads Software\Microsoft\Windows\
    # CurrentVersion\SMI\WinSxs Settings (its "Builtin Compatibility
    # Info contributor"). Whole-tree SMI copy is WimBuilder2
    # SysWOW64_Basic parity (RegCopy HKLM\Software\Microsoft\Windows\
    # CurrentVersion\SMI); install.wim SMI is ONLY WinSxS Settings,
    # so the copy adds exactly the 6 x86 settings subtrees. -Critical
    # with the 2011 x86 subtree as the read-back gate.
    Copy-InstallIsolatedSxSAssembliesX86 $m
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows\CurrentVersion\SMI' $m 'Microsoft\Windows\CurrentVersion\SMI' -Critical -VerifySubkeys @('WinSxS Settings\x86_microsoft-windows-settings-2011_31bf3856ad364e35_none_d53df90658ea41e6')
    # content-gates-repair-17 A: loader-snaps flag for the Word/Excel
    # 0xc0000135. FLG_SHOW_LDR_SNAPS (0x2) in the Image File Execution
    # Options GlobalFlag makes ntdll's loader emit its trace via
    # DbgPrint -- but DbgPrint output is DISCARDED when no debugger
    # is attached, and this PE has no debugger, no DebugView and no
    # gflags.exe, so the flag alone captures nothing. The consumer
    # is tools/ldr-snaps/ldr-snaps.c: it launches the target with
    # DEBUG_ONLY_THIS_PROCESS and the kernel delivers the DbgPrint
    # lines to it as OUTPUT_DEBUG_STRING_DEBUG_EVENTs, which it
    # writes to %WinDir%\Temp\ldr-snaps-<target>.txt. The flag is
    # written here, offline, because the loader reads IFEO
    # GlobalFlag at process creation -- a runtime reg add in PE
    # would only affect later launches, and typing the long key
    # path through QMP is hostile (braces/quotes). Only WINWORD.EXE
    # and EXCEL.EXE get the flag (the two 0xc0000135 targets; one
    # variable, charmap is untouched) -- plus SNDVOL.EXE since
    # content-gates-repair-20 C (run 141: sndvol exits 0 in 281ms
    # without touching the audio stack, so its loader trace is the
    # next evidence; same flag, same cost: discarded silently with
    # no debugger attached, on plain launches too).
    # the snaps lines are discarded silently, so the flag costs
    # nothing on the plain Run-dialog launches the verifier still
    # does for the gate. Build-MICPE.ps1 reads both values back; a
    # flag that never landed is a build failure, never a silent
    # zero-debug-strings run.
    foreach ($ifeoExe in @('WINWORD.EXE', 'EXCEL.EXE', 'SNDVOL.EXE')) {
        $ifeo = "Registry::$m\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$ifeoExe"
        New-Item -Path $ifeo -Force | Out-Null
        New-ItemProperty -Path $ifeo -Name 'GlobalFlag' -Value 2 -PropertyType DWord -Force | Out-Null
    }
    Write-Host 'Loader snaps: IFEO GlobalFlag=2 (FLG_SHOW_LDR_SNAPS) for WINWORD.EXE + EXCEL.EXE + SNDVOL.EXE'
    # repair-209 batch5 SOFTWARE side of the service/network
    # chain (whole-key copies from install, C:\ -> X:\
    # rewritten, special items after): NetworkList (+ SID
    # ACLs), WcmSvc/WlanSvc policy+settings, MSI Installer
    # keys + CryptSIP OID registrations (both bitnesses),
    # and svchost group membership for every batch5 service
    # whose ImagePath names a group (parsed from the copied
    # SYSTEM keys above; a service absent from its group
    # value is never hosted -- run 114 lesson). All
    # warn-only with one BATCH5 line per item.
    Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows NT\CurrentVersion\NetworkList' $m 'Microsoft\Windows NT\CurrentVersion\NetworkList' -RewriteDriveX
    $nl5 = "Registry::$m\Microsoft\Windows NT\CurrentVersion\NetworkList"
    if (Test-Path -Path $nl5) {
        # Service SIDs (WB2 _networklist reference): netprofm
        # full on NetworkList, NlaSvc full on NetworkList\Nla,
        # Everyone full on Permissions. SID-form rules so a
        # zh-CN runner/PE name resolution cannot silently
        # drop the grant. Warn-only: a failed ACL is logged
        # and the runtime starter still tries the service.
        $nl5Grants = @(
            @{ Path = $nl5; Sid = 'S-1-5-80-3635958274-2059881490-2225992882-984577281-633327304'; Label = 'netprofm' },
            @{ Path = "$nl5\Nla"; Sid = 'S-1-5-80-3141615172-2057878085-1754447212-2405740020-3916490453'; Label = 'NlaSvc' },
            @{ Path = "$nl5\Permissions"; Sid = 'S-1-1-0'; Label = 'Everyone' }
        )
        foreach ($g5 in $nl5Grants) {
            try {
                if (-not (Test-Path -Path $g5.Path)) { New-Item -Path $g5.Path -Force | Out-Null }
                $acl5 = Get-Acl -Path $g5.Path
                $sid5 = New-Object System.Security.Principal.SecurityIdentifier($g5.Sid)
                $rule5 = New-Object System.Security.AccessControl.RegistryAccessRule($sid5, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                $acl5.AddAccessRule($rule5)
                Set-Acl -Path $g5.Path -AclObject $acl5
                Write-Host "BATCH5-ACL NetworkList $($g5.Label) $($g5.Sid) FullControl granted"
            } catch {
                Write-Host "BATCH5-ACL NetworkList $($g5.Label) WARNING grant failed: $($_.Exception.Message)"
            }
        }
    } else {
        Write-Host 'BATCH5-ACL NetworkList MISSING after copy (counted, not blind-filled)'
    }
    Copy-InstallKey 'SOFTWARE' 'Microsoft\wcmsvc' $m 'Microsoft\wcmsvc' -RewriteDriveX
    Copy-InstallKey 'SOFTWARE' 'Policies\Microsoft\Windows\WcmSvc' $m 'Policies\Microsoft\Windows\WcmSvc' -RewriteDriveX
    Copy-InstallKey 'SOFTWARE' 'Microsoft\WlanSvc' $m 'Microsoft\WlanSvc' -RewriteDriveX
    Write-Host 'BATCH5-REG wcmsvc/WcmSvc-policy/WlanSvc copied'
    foreach ($wow5 in @('', 'Wow6432Node\')) {
        Copy-InstallKey 'SOFTWARE' "${wow5}Microsoft\Windows\CurrentVersion\Installer" $m "${wow5}Microsoft\Windows\CurrentVersion\Installer" -RewriteDriveX
        foreach ($sip5 in @('CryptSIPDllCreateIndirectData', 'CryptSIPDllGetSignedDataMsg', 'CryptSIPDllIsMyFileType2', 'CryptSIPDllPutSignedDataMsg', 'CryptSIPDllRemoveSignedDataMsg', 'CryptSIPDllVerifyIndirectData')) {
            Copy-InstallKey 'SOFTWARE' "${wow5}Microsoft\Cryptography\OID\EncodingType 0\$sip5\{000C10F1-0000-0000-C000-000000000046}" $m "${wow5}Microsoft\Cryptography\OID\EncodingType 0\$sip5\{000C10F1-0000-0000-C000-000000000046}" -RewriteDriveX
        }
    }
    Write-Host 'BATCH5-REG Installer + CryptSIP OID (both bitnesses) copied'
    if ($script:Batch5Svchost) {
        $svchost5Path = "Registry::$m\Microsoft\Windows NT\CurrentVersion\Svchost"
        foreach ($svc5 in $script:Batch5Svchost.Keys) {
            $grp5 = $script:Batch5Svchost[$svc5]
            $members5 = (Get-ItemProperty -Path $svchost5Path -Name $grp5 -ErrorAction SilentlyContinue).$grp5
            if ($null -eq $members5) {
                Write-Host "BATCH5-SVCHOST $svc5 WARNING group $grp5 value missing; membership not added (never clobber a group)"
            } elseif (@($members5) -notcontains $svc5) {
                New-ItemProperty -Path $svchost5Path -Name $grp5 -Value (@($members5) + $svc5) -PropertyType MultiString -Force | Out-Null
                Write-Host "BATCH5-SVCHOST $svc5 added to $grp5"
            } else {
                Write-Host "BATCH5-SVCHOST $svc5 already in $grp5"
            }
        }
    }
    # repair-209 batch2: special-item readback after whole-tree
    # import + overwrites (warn-only, early-debug rule).
    Test-Batch2Readback $m
}

Edit-Hive 'DEFAULT' 'HKLM\MICPE_DEFAULT' {
    param($m)
    $dwm = "Registry::$m\Software\Microsoft\Windows\DWM"
    New-Item -Path $dwm -Force | Out-Null
    # Repair-190: per-user appearance values are Boot-tier only.
    if ($DwmTier -eq 'Boot') {
        New-ItemProperty -Path $dwm -Name 'Composition' -Value 1 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $dwm -Name 'ColorizationGlassAttribute' -Value 0 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $dwm -Name 'ColorPrevalence' -Value 1 -PropertyType DWord -Force | Out-Null
    }
    # Repair-208: image extensions default to the classic
    # Photo Viewer. Repair-208j: the copied UserChoice hash
    # is not valid for the PE SYSTEM user (runs 364/365:
    # resolution fell through to DelegateExecute fallback
    # ProgIds -> REGDB_E_CLASSNOTREG). Remove UserChoice
    # for image+media extensions so the HKLM defaults
    # (PhotoViewer / WMP11 direct verbs) govern.
    foreach ($pvExt in @('.bmp','.jpg','.jpeg','.png','.gif','.jfif','.tif','.tiff','.mp3','.wav','.wma','.avi','.mov','.mp4','.mkv','.wmv','.html','.htm','.shtml','.xhtml')) {
        $uc = "Registry::$m\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$pvExt\UserChoice"
        Remove-Item -Path $uc -Recurse -Force -ErrorAction SilentlyContinue
        # Repair-208l: stale OpenWithProgids entries can steer
        # ShellExecute to AppX-era ProgIds with delegate
        # classes; HKLM defaults govern instead.
        $owp = "Registry::$m\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$pvExt\OpenWithProgids"
        Remove-Item -Path $owp -Recurse -Force -ErrorAction SilentlyContinue
    }
    foreach ($ovProg in @('PhotoViewer.FileAssoc.Tiff','WMP11.AssocFile.WAV','WMP11.AssocFile.MP3','WMP11.AssocFile.AVI','WMP11.AssocFile.MOV','WMP11.AssocFile.MP4','WMP11.AssocFile.MKV','WMP11.AssocFile.WMA','WMP11.AssocFile.WMV','jpegfile','pngfile','giffile','bmpfile','tifffile','txtfile')) {
        Remove-Item -Path "Registry::$m\Software\Classes\$ovProg\shell" -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Host 'repair-208l FileExts OpenWithProgids + HKCU ProgId shell overrides cleared'
    Write-Host 'repair-208j FileExts UserChoice removed for image+media extensions'
    # Repair-208bh: http/https UserChoice (invalid hash for
    # the PE SYSTEM user) removed so the HKLM SkyKakapo
    # protocol verbs govern.
    foreach ($skyProtoUc in @('http', 'https')) {
        Remove-Item -Path "Registry::$m\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\$skyProtoUc\UserChoice" -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Host 'repair-208bh UrlAssociations UserChoice removed for http/https'
    # WMP first-run preferences (skip setup dialogs in PE).
    $wmpPref = "Registry::$m\Software\Microsoft\MediaPlayer\Preferences"
    New-Item -Path $wmpPref -Force | Out-Null
    New-ItemProperty -Path $wmpPref -Name 'AcceptedPrivacyStatement' -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $wmpPref -Name 'FirstRun' -Value 0 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $wmpPref -Name 'MetadataRetrieval' -Value 0 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $wmpPref -Name 'SilentAcquisition' -Value 0 -PropertyType DWord -Force | Out-Null
    $desktop = "Registry::$m\Control Panel\Desktop"
    New-Item -Path $desktop -Force | Out-Null
    New-ItemProperty -Path $desktop -Name 'WallPaper' -Value 'X:\Windows\System32\MICPE\Branding\wallpaper.jpg' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $desktop -Name 'WallpaperStyle' -Value '10' -PropertyType String -Force | Out-Null
    # content-gates-repair-44 (Word/Excel user environment): point
    # the shell folders at the same writable profile tree the
    # SYSTEM hive Session Manager Environment declares
    # (USERPROFILE=X:\Users\Default, APPDATA=...\AppData\Roaming,
    # LOCALAPPDATA=%USERPROFILE%\AppData\Local). Office resolves
    # its per-user paths through SHGetFolderPath (User Shell
    # Folders) as well as %APPDATA% expansion; run 168 section 23
    # read APPDATA empty and no HKCU Office key existed because
    # neither side was ever seeded (offline check: the factory
    # DEFAULT hive has no Explorer\User Shell Folders key at
    # all). Build-MICPE.ps1 pre-creates this directory tree in
    # boot.wim with final-image assertions; prep.cmd mkdir is
    # only a fallback. The value set is the standard Default
    # profile set (offline seed report D10-D18); the expanded
    # Shell Folders copy (D19, REG_SZ absolute paths) covers
    # code paths that read Shell Folders directly instead of
    # SHGetFolderPath. Every value is read back and throws if
    # missing.
    $userShellFolders = "Registry::$m\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    New-Item -Path $userShellFolders -Force | Out-Null
    $shellFolderSeeds = @{
        'AppData'       = '%USERPROFILE%\AppData\Roaming'
        'Local AppData' = '%USERPROFILE%\AppData\Local'
        'Local Settings' = '%USERPROFILE%\AppData\Local'
        'Personal'      = '%USERPROFILE%\Documents'
        'Templates'     = '%USERPROFILE%\AppData\Roaming\Microsoft\Templates'
        'Desktop'       = '%USERPROFILE%\Desktop'
        'Recent'        = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Recent'
        'SendTo'        = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\SendTo'
        'Cache'         = '%USERPROFILE%\AppData\Local\Microsoft\Windows\INetCache'
        'Start Menu'    = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu'
        'Programs'      = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs'
        'Startup'       = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        'Favorites'     = '%USERPROFILE%\Favorites'
        'My Music'      = '%USERPROFILE%\Music'
        'My Pictures'   = '%USERPROFILE%\Pictures'
        'My Video'      = '%USERPROFILE%\Videos'
        'Fonts'         = '%USERPROFILE%\AppData\Local\Microsoft\Windows\Fonts'
    }
    # .NET write/read (Open-TargetKey), not the registry
    # provider: provider reads expand REG_EXPAND_SZ against the
    # runner's environment (run 171: 'My Video' read back as the
    # runner's C:\Users\runneradmin\Videos). DoNotExpand compares
    # the stored bytes; kinds pinned (ExpandString / String).
    $usfRel = "$($m -replace '^HKLM\\', '')\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    $usfKey = Open-TargetKey $usfRel
    try {
        foreach ($folderName in $shellFolderSeeds.Keys) {
            $usfKey.SetValue($folderName, [string]$shellFolderSeeds[$folderName], [Microsoft.Win32.RegistryValueKind]::ExpandString)
        }
    } finally { $usfKey.Dispose() }
    $usfKey = Open-TargetKeyRead $usfRel
    if (-not $usfKey) { throw 'repair-44 user-environment assertion failed: User Shell Folders key missing on read-back (run 168 section 23)' }
    try {
        foreach ($folderName in $shellFolderSeeds.Keys) {
            $folderCheck = $usfKey.GetValue($folderName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($folderCheck -ne $shellFolderSeeds[$folderName]) { throw "repair-44 user-environment assertion failed: User Shell Folders $folderName read back as '$folderCheck', expected '$($shellFolderSeeds[$folderName])' (run 168 section 23)" }
            if ($usfKey.GetValueKind($folderName) -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) { throw "repair-44 user-environment assertion failed: User Shell Folders $folderName kind is not ExpandString" }
        }
    } finally { $usfKey.Dispose() }
    $sfRel = "$($m -replace '^HKLM\\', '')\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
    $sfKey = Open-TargetKey $sfRel
    try {
        foreach ($folderName in $shellFolderSeeds.Keys) {
            $expanded = $shellFolderSeeds[$folderName] -replace '%USERPROFILE%', 'X:\Users\Default'
            $sfKey.SetValue($folderName, [string]$expanded, [Microsoft.Win32.RegistryValueKind]::String)
        }
    } finally { $sfKey.Dispose() }
    $sfKey = Open-TargetKeyRead $sfRel
    if (-not $sfKey) { throw 'repair-44 user-environment assertion failed: Shell Folders key missing on read-back (run 168 section 23)' }
    try {
        foreach ($folderName in $shellFolderSeeds.Keys) {
            $expanded = $shellFolderSeeds[$folderName] -replace '%USERPROFILE%', 'X:\Users\Default'
            $folderCheck = $sfKey.GetValue($folderName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($folderCheck -ne $expanded) { throw "repair-44 user-environment assertion failed: Shell Folders $folderName read back as '$folderCheck', expected '$expanded' (run 168 section 23)" }
            if ($sfKey.GetValueKind($folderName) -ne [Microsoft.Win32.RegistryValueKind]::String) { throw "repair-44 user-environment assertion failed: Shell Folders $folderName kind is not String" }
        }
    } finally { $sfKey.Dispose() }
    Write-Host 'User Shell Folders + Shell Folders seeded to X:\Users\Default tree + read back (repair-44)'
    # content-gates-repair-44 (Word/Excel language + first-run
    # seeds, offline seed report D1-D9): the Excel failfast chain
    # composes its localized-library path from the UI language
    # LCID; with no language values anywhere the chain falls to
    # the SKULanguage descriptor default 1033, whose directory
    # has no MSOINTL.DLL (token 2), so the expected-location load
    # misses and the installer lookup fails behind it (MSO99L
    # +0xC82EF). Pinning UILanguage/InstallLanguage/HelpLanguage
    # to 2052 (descriptor-proven value names; 2052 is the
    # language whose MSOINTL.DLL the package carries) makes the
    # composed path land on an existing file. The FirstRun
    # values: every FirstRun descriptor defaults to 1 (treat as
    # first run), so an unseeded profile starts Office in
    # first-run state every time; 0 is the post-first-run state
    # a real install leaves behind. ShownFirstRunOptin=1 and
    # DisableBootToOfficeStart=1 keep first-run dialogs and the
    # Office Start screen out of the way. Every value is read
    # back and throws if missing.
    # Repair-51: user-locale seeds. Run 180: MSO30's locale
    # lazy-init (mso-probe LOCALEINIT) resolves 0x409 (en-US)
    # in the PE SYSTEM session even with UILanguage=2052
    # seeded -- the init's locale source is the user locale
    # (HKCU Control Panel\International), which the WinPE
    # base DEFAULT hive leaves en-US. Pin the zh-CN set so
    # GetUserDefaultLocaleName yields zh-CN (0x804) and the
    # composed MSOINTL path lands on 2052.
    $intl = "Registry::$m\Control Panel\International"
    New-Item -Path $intl -Force | Out-Null
    New-ItemProperty -Path $intl -Name 'LocaleName' -Value 'zh-CN' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $intl -Name 'sLanguage' -Value 'CHS' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $intl -Name 'Locale' -Value '00000804' -PropertyType String -Force | Out-Null
    $intlCheck = (Get-ItemProperty -Path $intl -Name 'LocaleName' -ErrorAction SilentlyContinue).LocaleName
    if ($intlCheck -ne 'zh-CN') { throw "repair-51 International LocaleName readback failed: '$intlCheck'" }
    Write-Host 'DEFAULT hive International locale pinned zh-CN (repair-51)'
    # Repair-52: MUI pins. Run 181: GetUserDefaultLCID=2052
    # yet MSO30 locale init still resolves 0x409 -- its source
    # is the UI language (GetUserDefaultUILanguage), which in
    # this WinPE base resolves en-US. Pin PreferredUILanguages
    # (HKCU) + the SYSTEM MUI UILanguages zh-CN entry.
    $desk = "Registry::$m\Control Panel\Desktop"
    New-Item -Path $desk -Force | Out-Null
    New-ItemProperty -Path $desk -Name 'PreferredUILanguages' -Value @('zh-CN') -PropertyType MultiString -Force | Out-Null
    Write-Host 'DEFAULT hive PreferredUILanguages pinned zh-CN (repair-52)'
    $officeUserSeeds = @(
        @{ Key = 'Software\Microsoft\Office\16.0\Common\LanguageResources'; Name = 'UILanguage'; Value = 2052 },
        @{ Key = 'Software\Microsoft\Office\16.0\Common\LanguageResources'; Name = 'SKULanguage'; Value = 2052 },
        @{ Key = 'Software\Microsoft\Office\16.0\Common\LanguageResources'; Name = 'InstallLanguage'; Value = 2052 },
        @{ Key = 'Software\Microsoft\Office\16.0\Common\LanguageResources'; Name = 'HelpLanguage'; Value = 2052 },
        @{ Key = 'Software\Microsoft\Office\16.0\Common\General'; Name = 'FirstRun'; Value = 0 },
        @{ Key = 'Software\Microsoft\Office\16.0\Common\General'; Name = 'ShownFirstRunOptin'; Value = 1 },
        @{ Key = 'Software\Microsoft\Office\16.0\Common\General'; Name = 'DisableBootToOfficeStart'; Value = 1 },
        @{ Key = 'Software\Microsoft\Office\16.0\Word\Options'; Name = 'FirstRun'; Value = 0 },
        @{ Key = 'Software\Microsoft\Office\16.0\Excel\Options'; Name = 'FirstRun'; Value = 0 },
        @{ Key = 'Software\Microsoft\Office\16.0\PowerPoint\First Run'; Name = 'FirstRun'; Value = 0 }
    )
    # .NET write/read (Open-TargetKey), same provider-avoidance
    # as the HKLM seeds (run 170) and shell folders (run 171).
    foreach ($seed in $officeUserSeeds) {
        $rel = "$($m -replace '^HKLM\\', '')\$($seed.Key)"
        $key = Open-TargetKey $rel
        try {
            $key.SetValue($seed.Name, [int]$seed.Value, [Microsoft.Win32.RegistryValueKind]::DWord)
        } finally { $key.Dispose() }
    }
    foreach ($seed in $officeUserSeeds) {
        $rel = "$($m -replace '^HKLM\\', '')\$($seed.Key)"
        $key = Open-TargetKeyRead $rel
        if (-not $key) { throw "repair-44 Office user-seed assertion failed: $($seed.Key) missing on read-back (language pinning + first-run state; run 168)" }
        try {
            $seedCheck = $key.GetValue($seed.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $seedKind = $key.GetValueKind($seed.Name)
        } finally { $key.Dispose() }
        if ($seedCheck -ne $seed.Value) { throw "repair-44 Office user-seed assertion failed: $($seed.Key)\$($seed.Name) read back as '$seedCheck', expected $($seed.Value) (language pinning + first-run state; run 168)" }
        if ($seedKind -ne [Microsoft.Win32.RegistryValueKind]::DWord) { throw "repair-44 Office user-seed assertion failed: $($seed.Key)\$($seed.Name) kind is $seedKind, expected DWord" }
    }
    Write-Host 'Office HKCU language (2052) + first-run seeds written + read back (repair-44)'
    # zh-CN keyboard + Microsoft Pinyin as the default input method.
    $preload = "Registry::$m\Keyboard Layout\Preload"
    New-Item -Path $preload -Force | Out-Null
    New-ItemProperty -Path $preload -Name '1' -Value '00000804' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $preload -Name '2' -Value '00000409' -PropertyType String -Force | Out-Null
    $pinyinClsid = '{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}'
    $pinyinProfile = '{FA550B04-5AD7-411F-A5AC-CA038EC515D7}'
    $assembly = '{34745C63-B2F0-4784-8B67-5E12C8701A31}'
    $asm804 = "Registry::$m\Software\Microsoft\CTF\Assemblies\0x00000804\$assembly"
    New-Item -Path $asm804 -Force | Out-Null
    New-ItemProperty -Path $asm804 -Name 'Default' -Value $pinyinClsid -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $asm804 -Name 'Profile' -Value $pinyinProfile -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $asm804 -Name 'KeyboardLayout' -Value 0x8040804 -PropertyType DWord -Force | Out-Null
    $asm409 = "Registry::$m\Software\Microsoft\CTF\Assemblies\0x00000409\$assembly"
    New-Item -Path $asm409 -Force | Out-Null
    New-ItemProperty -Path $asm409 -Name 'Default' -Value '{00000000-0000-0000-0000-000000000000}' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $asm409 -Name 'Profile' -Value '{00000000-0000-0000-0000-000000000000}' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $asm409 -Name 'KeyboardLayout' -Value 0x4090409 -PropertyType DWord -Force | Out-Null
    $sort804 = "Registry::$m\Software\Microsoft\CTF\SortOrder\AssemblyItem\0x00000804\$assembly\00000000"
    New-Item -Path $sort804 -Force | Out-Null
    New-ItemProperty -Path $sort804 -Name 'CLSID' -Value $pinyinClsid -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $sort804 -Name 'Profile' -Value $pinyinProfile -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $sort804 -Name 'KeyboardLayout' -Value 0 -PropertyType DWord -Force | Out-Null
    $lang = "Registry::$m\Software\Microsoft\CTF\SortOrder\Language"
    New-Item -Path $lang -Force | Out-Null
    New-ItemProperty -Path $lang -Name '00000000' -Value '00000804' -PropertyType String -Force | Out-Null
    # Repair-87: install DEFAULT carries HiddenDummyLayouts
    # 00000804=00000804 (the zh-CN layout is a dummy layout
    # replaced by the TIP); our seed lacked it.
    $hdl = "Registry::$m\Software\Microsoft\CTF\HiddenDummyLayouts"
    New-Item -Path $hdl -Force | Out-Null
    New-ItemProperty -Path $hdl -Name '00000804' -Value '00000804' -PropertyType String -Force | Out-Null
    $tip = "Registry::$m\Software\Microsoft\CTF\TIP\$pinyinClsid\LanguageProfile\0x00000804\$pinyinProfile"
    New-Item -Path $tip -Force | Out-Null
    New-ItemProperty -Path $tip -Name 'Enable' -Value 1 -PropertyType DWord -Force | Out-Null
    $chs = "Registry::$m\Software\Microsoft\InputMethod\Settings\CHS"
    New-Item -Path $chs -Force | Out-Null
    # Default Mode for CHS IMEs (WimBuilder2 Ime_zh-CN.bat): 0 = Chinese,
    # 1 = English. Run 25 shipped 1, so Pinyin started in English mode and
    # typing "nihao" stayed Latin with no candidate window. Stock zh-CN
    # Windows defaults to Chinese mode (0).
    New-ItemProperty -Path $chs -Name 'Default Mode' -Value 0 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $chs -Name 'EnableUMode' -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $chs -Name 'EnableVMode' -Value 1 -PropertyType DWord -Force | Out-Null
    $imePolicyUser = "Registry::$m\Software\Policies\Microsoft\InputMethod\Settings\CHS"
    New-Item -Path $imePolicyUser -Force | Out-Null
    New-ItemProperty -Path $imePolicyUser -Name 'ConfigureImeVersion' -Value 1 -PropertyType DWord -Force | Out-Null
    Write-Host 'IME: Default Mode=0 (Chinese), ConfigureImeVersion=1 (previous-version Pinyin)'
}

# Repair-208r (EVT209): the 208q offline SECURITY-hive
# account-rights edit black-screened run 378 (both
# firmwares: Windows logo, then black + cursor, no
# desktop, rescue HDD empty). Offline ground truth: the
# base boot.wim SECURITY hive is an 8 KB stub with an
# empty root (install.wim's is identical); LSA builds
# its policy at runtime. Writing a partial
# Policy\Accounts tree into that stub hangs LSA/logon.
# The LocalService grant therefore happens at runtime
# via LSA (com-probe.exe evt-grant209, called by
# prep-bg.cmd before its bounded EventLog restart).
# Update (evt-priv, after run 518): the 208q build-time
# RequiredPrivileges extension is reverted in the SYSTEM
# block above -- SCM refused every EventLog start with
# 1297 despite the runtime grant rc=0, and the 208t/208y
# owner rewrite + pre-created .evtx templates removed
# the need for SeRestorePrivilege in the service token.
# The runtime grant remains as a harmless belt-and-braces
# step; EventLog must auto-start on the stock face.
