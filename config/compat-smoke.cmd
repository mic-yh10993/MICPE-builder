@echo off
rem repair-209 fixed compat smoke (user 2026-12-27): every build
rem runs this. Batch 1 scope: 94-file WOW64 census (wldap32 removed, bisect runs 428-439) + DiskGenius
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
  goto done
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
goto done
:dgalive
tasklist | find /I "DiskGenius.exe" >nul
if errorlevel 1 (
  echo COMPAT209-DISKGENIUS NOT-ALIVE-NO-EXITFILE waited=!WAITED!s >> "%LOG%"
  goto done
)
echo COMPAT209-DISKGENIUS ALIVE-AFTER-20S >> "%LOG%"
taskkill /IM DiskGenius.exe /F >> "%LOG%" 2>&1
ping -n 3 127.0.0.1 >nul
if exist "%DGEXIT%" type "%DGEXIT%" >> "%LOG%"
:done
echo COMPAT209-DONE %TIME% >> "%LOG%"
endlocal
exit /b 0
:dgchild
"%ProgramFiles%\MICPE-Tools\DiskGenius.exe"
echo COMPAT209-DISKGENIUS-EXIT=%errorlevel% > "%WinDir%\Temp\compat209-dg-exit.txt"
exit /b 0
