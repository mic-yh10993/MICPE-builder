param(
    [Parameter(Mandatory)][string]$HiveFolder,
    [string]$InstallHiveFolder,
    [string]$MpcRegistryFile,
    [switch]$EnableDwm
)
$ErrorActionPreference = 'Stop'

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

function Copy-KeyRecursive($src, [string]$srcPath, [string]$destPath) {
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
        $dest.SetValue($name, $value, $kind)
    }
    foreach ($sub in $src.GetSubKeyNames()) {
        $child = Open-SourceKey "$srcPath\$sub"
        if (-not $child) { throw "copy: source subkey $srcPath\$sub enumerated but cannot be opened; refusing to ship a partial tree" }
        Copy-KeyRecursive $child "$srcPath\$sub" "$destPath\$sub"; $child.Dispose()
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

function Copy-InstallKey {
    param([string]$HiveName, [string]$SourceKey, [string]$DestMount, [string]$DestKey, [switch]$Critical, [string[]]$VerifySubkeys)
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
                Copy-KeyRecursive $srcRoot $srcPath "$destMountName\$DestKey"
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

# Copy the SideBySide Winners keys for the x86 common-controls SxS assembly
# only (MSO.DLL's manifest depends on it); the whole Winners tree is far
# bigger than Office needs.
function Copy-InstallWinnersX86CommonControls {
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
        $matchedSubs = @($winners.GetSubKeyNames() | Where-Object { $_ -like 'x86_microsoft.windows.common-controls_*' })
        Write-Host "SxS Winners x86 common-controls enumerated: $($matchedSubs -join ', ')"
        try {
            foreach ($sub in $matchedSubs) {
                $child = Open-SourceKey "$winnersPath\$sub"
                if (-not $child) { throw "copy: SxS Winners source key $winnersPath\$sub enumerated but cannot be opened" }
                Copy-KeyRecursive $child "$winnersPath\$sub" "$destMountName\Microsoft\Windows\CurrentVersion\SideBySide\Winners\$sub"
                $child.Dispose()
                $copied++
                Write-Host "copied SxS Winners key $sub"
            }
        } finally { $winners.Dispose() }
        Write-Host "SxS Winners x86 common-controls keys copied: $copied"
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
    if ($EnableDwm) {
        Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\CoreMessagingRegistrar' $m "$cs\Services\CoreMessagingRegistrar"
        Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\StateRepository' $m "$cs\Services\StateRepository"
        Copy-InstallKey 'SYSTEM' 'ControlSet001\Services\Themes' $m "$cs\Services\Themes"
        New-Item -Path "Registry::$m\Setup\AllowStart\StateRepository" -Force | Out-Null
        New-Item -Path "Registry::$m\Setup\AllowStart\Themes" -Force | Out-Null
    }
    New-Item -Path "Registry::$m\Setup\AllowStart\CoreMessagingRegistrar" -Force | Out-Null
    $env = "Registry::$m\$cs\Control\Session Manager\Environment"
    New-ItemProperty -Path $env -Name 'LOCALAPPDATA' -Value '%SystemRoot%\Temp\MICPE-Local' -PropertyType ExpandString -Force | Out-Null
    # Office on PATH so Win+R / cmd can launch it by exe name (winword etc.).
    $officeDir = 'X:\Program Files\Office2016\Office16'
    $curPath = (Get-ItemProperty -Path $env -Name 'Path' -ErrorAction SilentlyContinue).Path
    if ($curPath -and $curPath -notlike "*$officeDir*") {
        New-ItemProperty -Path $env -Name 'Path' -Value "$curPath;$officeDir" -PropertyType ExpandString -Force | Out-Null
        Write-Host 'PATH extended with Office16 dir'
    } elseif (-not $curPath) {
        New-ItemProperty -Path $env -Name 'Path' -Value $officeDir -PropertyType ExpandString -Force | Out-Null
        Write-Host 'PATH set to Office16 dir (was empty)'
    }
    # PnP driver database so added DriverStore packages (HDA audio, e1000 NIC) bind.
    # Critical: run 47810870672 denied this whole tree (CreateSubKey on the
    # root); a PE without it cannot bind the audio/NIC drivers. Readback
    # verifies the root landed non-empty (see Assert-CopiedKey).
    Copy-InstallKey 'SYSTEM' 'DriverDatabase' $m 'DriverDatabase' -Critical
    # Payload gate (run-37 regression): the copy must preserve every
    # value's raw type + raw bytes, not just its existence.
    Assert-DriverDatabasePayload -DestMountName ($m -replace '^HKLM\\', '')
    # Audio + network services.
    foreach ($svc in @('Audiosrv', 'AudioEndpointBuilder', 'MMCSS', 'HDAudBus', 'Beep', 'camsvc')) {
        Copy-InstallKey 'SYSTEM' "ControlSet001\Services\$svc" $m "$cs\Services\$svc"
        New-Item -Path "Registry::$m\Setup\AllowStart\$svc" -Force | Out-Null
    }
    foreach ($svc in @('Audiosrv', 'AudioEndpointBuilder', 'MMCSS')) {
        $svcPath = "Registry::$m\$cs\Services\$svc"
        if (Test-Path -Path $svcPath) { New-ItemProperty -Path $svcPath -Name 'Start' -Value 2 -PropertyType DWord -Force | Out-Null }
    }
    $netprofmPath = "Registry::$m\$cs\Services\netprofm"
    if (Test-Path -Path $netprofmPath) { New-ItemProperty -Path $netprofmPath -Name 'Start' -Value 2 -PropertyType DWord -Force | Out-Null }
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
    # WOW64: the kernel finds the 32-bit subsystem through the Session
    # Manager SubSystems "Wow" value; without it a 32-bit exe fails with
    # "the subsystem needed to support the image type is not present"
    # (the builder-26 Word error). Copy the value verbatim from install.wim.
    Copy-InstallValue 'SYSTEM' 'ControlSet001\Control\Session Manager\SubSystems' 'Wow' $m "$cs\Control\Session Manager\SubSystems"
    Copy-InstallKey 'SYSTEM' 'ControlSet001\Control\WOW' $m "$cs\Control\WOW"
    # Microsoft Pinyin: mirror WimBuilder2's SYSTEM-hive IME keys (Ime_zh-CN.bat
    # :UDPATE_IME_REGISTY Tmp_System). The PE runs as SYSTEM; the DEFAULT-hive
    # copy alone did not activate the TIP in the run-25 QEMU test (typing
    # stayed Latin, no candidate window).
    $pinyinClsidSys = '{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}'
    $pinyinProfileSys = '{FA550B04-5AD7-411F-A5AC-CA038EC515D7}'
    $assemblySys = '{34745C63-B2F0-4784-8B67-5E12C8701A31}'
    $preloadSys = "Registry::$m\Keyboard Layout\Preload"
    New-Item -Path $preloadSys -Force | Out-Null
    New-ItemProperty -Path $preloadSys -Name '1' -Value '00000804' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $preloadSys -Name '2' -Value '00000409' -PropertyType String -Force | Out-Null
    $asm804Sys = "Registry::$m\Software\Microsoft\CTF\Assemblies\0x00000804\$assemblySys"
    New-Item -Path $asm804Sys -Force | Out-Null
    New-ItemProperty -Path $asm804Sys -Name 'Default' -Value $pinyinClsidSys -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $asm804Sys -Name 'Profile' -Value $pinyinProfileSys -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $asm804Sys -Name 'KeyboardLayout' -Value 0x8040804 -PropertyType DWord -Force | Out-Null
    $asm409Sys = "Registry::$m\Software\Microsoft\CTF\Assemblies\0x00000409\$assemblySys"
    New-Item -Path $asm409Sys -Force | Out-Null
    New-ItemProperty -Path $asm409Sys -Name 'Default' -Value '{00000000-0000-0000-0000-000000000000}' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $asm409Sys -Name 'Profile' -Value '{00000000-0000-0000-0000-000000000000}' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $asm409Sys -Name 'KeyboardLayout' -Value 0x4090409 -PropertyType DWord -Force | Out-Null
    $sort804Sys = "Registry::$m\Software\Microsoft\CTF\SortOrder\AssemblyItem\0x00000804\$assemblySys\00000000"
    New-Item -Path $sort804Sys -Force | Out-Null
    New-ItemProperty -Path $sort804Sys -Name 'CLSID' -Value $pinyinClsidSys -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $sort804Sys -Name 'Profile' -Value $pinyinProfileSys -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $sort804Sys -Name 'KeyboardLayout' -Value 0 -PropertyType DWord -Force | Out-Null
    $langSys = "Registry::$m\Software\Microsoft\CTF\SortOrder\Language"
    New-Item -Path $langSys -Force | Out-Null
    New-ItemProperty -Path $langSys -Name '00000000' -Value '00000804' -PropertyType String -Force | Out-Null
    $hiddenSys = "Registry::$m\Software\Microsoft\CTF\HiddenDummyLayouts"
    New-Item -Path $hiddenSys -Force | Out-Null
    New-ItemProperty -Path $hiddenSys -Name '00000804' -Value '00000804' -PropertyType String -Force | Out-Null
    $tipSys = "Registry::$m\Software\Microsoft\CTF\TIP\$pinyinClsidSys\LanguageProfile\0x00000804\$pinyinProfileSys"
    New-Item -Path $tipSys -Force | Out-Null
    New-ItemProperty -Path $tipSys -Name 'Enable' -Value 1 -PropertyType DWord -Force | Out-Null
    Write-Host 'IME SYSTEM-hive CTF keys mirrored (WimBuilder2 parity)'
}

Edit-Hive 'SOFTWARE' 'HKLM\MICPE_SOFTWARE' {
    param($m)
    $winlogon = Get-ItemProperty -Path "Registry::$m\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    Write-Host "Winlogon Shell=$($winlogon.Shell) Userinit=$($winlogon.Userinit)"
    if ($EnableDwm) {
        Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows\DWM' $m 'Microsoft\Windows\DWM'
        Copy-InstallKey 'SOFTWARE' 'Microsoft\WindowsRuntime' $m 'Microsoft\WindowsRuntime'
        Copy-InstallKey 'SOFTWARE' 'Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel' $m 'Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel'
        Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows\CurrentVersion\AppModel' $m 'Microsoft\Windows\CurrentVersion\AppModel'
        Copy-InstallKey 'SOFTWARE' 'Microsoft\Windows\CurrentVersion\AppX' $m 'Microsoft\Windows\CurrentVersion\AppX'
    }
    $dwm = "Registry::$m\Microsoft\Windows\DWM"
    New-Item -Path $dwm -Force | Out-Null
    New-ItemProperty -Path $dwm -Name 'OneCoreNoBootDWM' -Value ([int](-not $EnableDwm)) -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $dwm -Name 'ForceEffectMode' -Value 2 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $dwm -Name 'ColorPrevalence' -Value 1 -PropertyType DWord -Force | Out-Null
    # DWM off: do NOT write the MPCManager descriptor. The old code had no
    # EnableDwm guard here, so a DWM-off build still wrote a DWM-only
    # security descriptor into the SOFTWARE hive.
    if ($EnableDwm -and $MpcRegistryFile -and (Test-Path -LiteralPath $MpcRegistryFile)) {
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
    # Microsoft Pinyin IME registration (WimBuilder2 IME component parity).
    # Critical: run 47810870672 denied Microsoft\CTF\Modern mid-copy; a
    # partial CTF tree means the TIP can never load. Readback verifies
    # Modern landed (see Assert-CopiedKey).
    Copy-InstallKey 'SOFTWARE' 'Microsoft\CTF' $m 'Microsoft\CTF' -Critical -VerifySubkeys @('Modern')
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
    # for the x86 common-controls assembly MSO.DLL's manifest depends on.
    # Critical: run 47810870672 denied a WOW6432Node CLSID and a WCN key
    # mid-copy; 32-bit Office COM registration must be complete, not partial.
    # Readback verifies both denied descendants landed (see Assert-CopiedKey).
    Copy-InstallKey 'SOFTWARE' 'Classes\WOW6432Node' $m 'Classes\WOW6432Node' -Critical -VerifySubkeys @('CLSID\{0000030B-0000-0000-C000-000000000046}')
    Copy-InstallKey 'SOFTWARE' 'WOW6432Node' $m 'WOW6432Node' -Critical -VerifySubkeys @('Microsoft\Device Association Framework\InboxProviders\WCN')
    Copy-InstallWinnersX86CommonControls $m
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
