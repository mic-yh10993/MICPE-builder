@echo off
rem repair-209 fixed compat smoke (user 2026-12-27): every build
rem runs this. Batch 2 adds MSI/file-dialog/network/IME/Classes
rem lines after the DiskGenius leg. Batch 1 scope: 94-file WOW64 census (wldap32 removed, bisect runs 428-439) + DiskGenius
rem x86 bounded launch with exit code. Later batches extend the
rem same script (DiskGenius x64 when an x64 build ships in the
rem tools bundle -- current bundle DiskGenius.exe is PE32 only --
rem plus one MSI, file dialog, network, IME; IME/tool frames
rem already run as qemu gates meanwhile).
rem Child mode: run DiskGenius in foreground, record exit code.
if /I "%~1"=="dg-child" goto dgchild
setlocal EnableDelayedExpansion
set "LOG=%WinDir%\Temp\compat209.txt"
set "DGEXIT=%WinDir%\Temp\compat209-dg-exit.txt"
echo COMPAT209-BEGIN %DATE% %TIME% > "%LOG%"
set PRESENT=0
set MISSING=
for %%F in (KBDUS.DLL mlang.dll aclui.dll actxprxy.dll adsldp.dll adsldpc.dll asycfilt.dll atlthunk.dll attrib.exe authz.dll avifil32.dll bcp47mrm.dll cabinet.dll clb.dll clip.exe cmd.exe cmdext.dll crtdll.dll cryptdll.dll cryptnet.dll cscapi.dll d3d9.dll d3d12.dll DataExchange.dll davhlpr.dll dbgcore.dll devobj.dll devrtl.dll dfscli.dll directmanipulation.dll dpapi.dll drvstore.dll dui70.dll duser.dll ExplorerFrame.dll FirewallAPI.dll fltlib.dll fwbase.dll fwpolicyiomgr.dll FWPUCLNT.DLL gpapi.dll mscories.dll msdelta.dll msIso.dll mskeyprotect.dll msls31.dll msvbvm60.dll msvcp60.dll msvcrt40.dll mswsock.dll ncryptprov.dll ncryptsslp.dll net.exe net1.exe netmsg.dll normaliz.dll ntasn1.dll ntdsapi.dll ntshrui.dll odbc32.dll olepro32.dll OneCoreUAPCommonProxyStub.dll policymanager.dll rasadhlp.dll reg.exe regedt32.exe regsvr32.exe riched20.dll riched32.dll rtutils.dll run64.exe samlib.dll SensApi.dll shellstyle.dll shfolder.dll spfileq.dll SPInf.dll stdole2.tlb stdole32.tlb StructuredQuery.dll svchost.exe thumbcache.dll tzres.dll ulib.dll UIAnimation.dll UIAutomationCore.dll vbscript.dll webio.dll winbrand.dll winnlsres.dll wldp.dll wow32.dll ieframe.dll mshtml.dll) do (
  if exist "%WinDir%\SysWOW64\%%F" (set /a PRESENT+=1) else set "MISSING=!MISSING! %%F"
)
echo COMPAT209-CENSUS present=!PRESENT!/94 missing=[!MISSING!] >> "%LOG%"
if not exist "%ProgramFiles%\MICPE-Tools\DiskGenius.exe" (
  echo COMPAT209-DISKGENIUS ABSENT >> "%LOG%"
  goto smoke2
)
if exist "%DGEXIT%" del "%DGEXIT%"
start "compat209-dg" /min cmd /c "%WinDir%\System32\compat-smoke.cmd" dg-child
set WAITED=0
:dgwait
if exist "%DGEXIT%" goto dgexited
if !WAITED! GEQ 20 goto dgalive
ping -n 2 127.0.0.1 >nul
set /a WAITED+=1
goto dgwait
:dgexited
type "%DGEXIT%" >> "%LOG%"
echo COMPAT209-DISKGENIUS EXITED-EARLY waited=!WAITED!s >> "%LOG%"
goto smoke2
:dgalive
tasklist | find /I "DiskGenius.exe" >nul
if errorlevel 1 (
  echo COMPAT209-DISKGENIUS NOT-ALIVE-NO-EXITFILE waited=!WAITED!s >> "%LOG%"
  goto smoke2
)
echo COMPAT209-DISKGENIUS ALIVE-AFTER-20S >> "%LOG%"
taskkill /IM DiskGenius.exe /F >> "%LOG%" 2>&1
ping -n 3 127.0.0.1 >nul
if exist "%DGEXIT%" type "%DGEXIT%" >> "%LOG%"
:smoke2
rem --- repair-209 batch2 fixed smoke extensions (bounded, log-only) ---
echo COMPAT209-SMOKE2-BEGIN %TIME% >> "%LOG%"
echo COMPAT209-DISKGENIUS-BUNDLE-BEGIN >> "%LOG%"
dir /s /b "%ProgramFiles%\MICPE-Tools\DiskGenius*.exe" >> "%LOG%" 2>&1
echo COMPAT209-DISKGENIUS-BUNDLE-END (x64 build absent if only DiskGenius.exe listed) >> "%LOG%"
for %%K in (".txt" ".msi" ".wav" ".jpg") do (
  echo COMPAT209-CLASSES %%~K >> "%LOG%"
  reg query "HKLM\SOFTWARE\Classes\%%~K" /ve >> "%LOG%" 2>&1
)
echo COMPAT209-CLASSES Msi.Package-open >> "%LOG%"
reg query "HKLM\SOFTWARE\Classes\Msi.Package\shell\open\command" /ve >> "%LOG%" 2>&1
echo COMPAT209-CLASSES Directory-open >> "%LOG%"
reg query "HKLM\SOFTWARE\Classes\Directory\shell\open\command" /ve >> "%LOG%" 2>&1
echo COMPAT209-CLASSES http-open >> "%LOG%"
reg query "HKLM\SOFTWARE\Classes\http\shell\open\command" /ve >> "%LOG%" 2>&1
if exist "%WinDir%\System32\msiexec.exe" (echo COMPAT209-MSI msiexec=present >> "%LOG%") else (echo COMPAT209-MSI msiexec=ABSENT >> "%LOG%")
if exist "%WinDir%\System32\msi.dll" (echo COMPAT209-MSI msi64=present >> "%LOG%") else (echo COMPAT209-MSI msi64=ABSENT >> "%LOG%")
if exist "%WinDir%\SysWOW64\msi.dll" (echo COMPAT209-MSI msi32=present >> "%LOG%") else (echo COMPAT209-MSI msi32=ABSENT >> "%LOG%")
sc query msiserver | find "STATE" >> "%LOG%" 2>&1
if errorlevel 1 echo COMPAT209-MSI msiserver-service=not-found >> "%LOG%"
if exist "%WinDir%\System32\comdlg32.dll" (echo COMPAT209-FILEDIALOG comdlg32-64=present >> "%LOG%") else (echo COMPAT209-FILEDIALOG comdlg32-64=ABSENT >> "%LOG%")
if exist "%WinDir%\SysWOW64\comdlg32.dll" (echo COMPAT209-FILEDIALOG comdlg32-32=PRESENT-BANNED >> "%LOG%") else (echo COMPAT209-FILEDIALOG comdlg32-32=absent-banned-ok >> "%LOG%")
if exist "%WinDir%\SysWOW64\wldap32.dll" (echo COMPAT209-BANNED wldap32-32=PRESENT-BANNED >> "%LOG%") else (echo COMPAT209-BANNED wldap32-32=absent-ok >> "%LOG%")
if exist "%WinDir%\SysWOW64\gdiplus.dll" (echo COMPAT209-BANNED gdiplus-32=PRESENT-BANNED >> "%LOG%") else (echo COMPAT209-BANNED gdiplus-32=absent-ok >> "%LOG%")
ipconfig | find "IPv4" >> "%LOG%" 2>&1
if errorlevel 1 echo COMPAT209-NETWORK ipv4=none >> "%LOG%"
ping -n 1 -w 2000 1.1.1.1 | find "TTL=" >> "%LOG%" 2>&1
if errorlevel 1 (echo COMPAT209-NETWORK ping-1.1.1.1=no-reply >> "%LOG%") else (echo COMPAT209-NETWORK ping-1.1.1.1=reply >> "%LOG%")
tasklist | find /I "ctfmon.exe" >> "%LOG%" 2>&1
if errorlevel 1 (echo COMPAT209-IME ctfmon=not-running >> "%LOG%") else (echo COMPAT209-IME ctfmon=running >> "%LOG%")
reg query "HKLM\SOFTWARE\Microsoft\CTF\TIP\{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}\LanguageProfile\0x00000804\{FA550B04-5AD7-411F-A5AC-CA038EC515D7}" /v Enable >> "%LOG%" 2>&1
echo COMPAT209-SMOKE2-DONE %TIME% >> "%LOG%"
:done
echo COMPAT209-DONE %TIME% >> "%LOG%"
endlocal
exit /b 0
:dgchild
"%ProgramFiles%\MICPE-Tools\DiskGenius.exe"
echo COMPAT209-DISKGENIUS-EXIT=%errorlevel% > "%WinDir%\Temp\compat209-dg-exit.txt"
exit /b 0
