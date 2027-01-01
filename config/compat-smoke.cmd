@echo off
rem repair-209 fixed compat smoke (user 2026-12-27): every build
rem Batch 4 final: census = WB2 SysWOW64_Basic 234-name pool
rem minus 3 re-convicted banned (gdiplus/comdlg32/wldap32) = 231.
rem runs this. Batch 2 adds MSI/file-dialog/network/IME/Classes
rem lines after the DiskGenius leg. Batch 1 scope: 94-file WOW64 census (wldap32 removed, bisect runs 428-439) + DiskGenius
rem x86 bounded launch with exit code. Later batches extend the
rem same script (DiskGenius x64 when an x64 build ships in the
rem tools bundle -- current bundle DiskGenius.exe is PE32 only --
rem plus one MSI, file dialog, network, IME; IME/tool frames
rem already run as qemu gates meanwhile).
rem Child mode: run DiskGenius in foreground, record exit code.
if /I "%~1"=="dg-child" goto dgchild
if /I "%~1"=="tool-child" goto toolchild
setlocal EnableDelayedExpansion
set "LOG=%WinDir%\Temp\compat209.txt"
set "DGEXIT=%WinDir%\Temp\compat209-dg-exit.txt"
echo COMPAT209-BEGIN %DATE% %TIME% > "%LOG%"
set PRESENT=0
set MISSING=
for %%F in (KBDUS.DLL DXCore.dll umpdc.dll TextShaping.dll comctl32.dll mlang.dll imageres.dll aclui.dll actxprxy.dll adsldp.dll adsldpc.dll advapi32.dll apphelp.dll asycfilt.dll atlthunk.dll attrib.exe authz.dll avifil32.dll avrt.dll bcrypt.dll bcryptprimitives.dll Bcp47Langs.dll bcp47mrm.dll cabinet.dll cfgmgr32.dll clb.dll clbcatq.dll clip.exe cmd.exe cmdext.dll combase.dll Coremessaging.dll CoreUIComponents.dll crtdll.dll crypt32.dll cryptbase.dll cryptdll.dll cryptnet.dll cryptsp.dll cscapi.dll d2d1.dll d3d9.dll d3d10warp.dll d3d11.dll d3d12.dll DataExchange.dll davhlpr.dll dbgcore.dll dbghelp.dll dcomp.dll ddraw.dll devobj.dll devrtl.dll dfscli.dll dhcpcsvc.dll dhcpcsvc6.dll directmanipulation.dll dllhost.exe dlnashext.dll dnsapi.dll dpapi.dll drvstore.dll dsrole.dll dui70.dll duser.dll dwmapi.dll Dwrite.dll dxgi.dll edputil.dll ExplorerFrame.dll FirewallAPI.dll fltlib.dll fwbase.dll fwpolicyiomgr.dll FWPUCLNT.DLL gdi32.dll gdi32full.dll gpapi.dll hid.dll iertutil.dll imm32.dll InputHost.dll iphlpapi.dll kernel.appcore.dll kernel32.dll kernelbase.dll linkinfo.dll logoncli.dll mfperfhelper.dll mfc42.dll mpr.dll msacm32.dll msacm32.drv msasn1.dll mscms.dll mscories.dll msctf.dll msdelta.dll msi.dll msimg32.dll msIso.dll mskeyprotect.dll msls31.dll msv1_0.dll msvbvm60.dll msvcp60.dll msvcp_win.dll msvcp110_win.dll msvcrt.dll msvcrt40.dll msvfw32.dll mswsock.dll msxml3.dll msxml3r.dll msxml6.dll msxml6r.dll ncrypt.dll ncryptprov.dll ncryptsslp.dll net.exe net1.exe netmsg.dll netapi32.dll netutils.dll normaliz.dll ntasn1.dll ntdll.dll ntdsapi.dll ntlanman.dll ntmarta.dll ntshrui.dll odbc32.dll ole32.dll oleacc.dll oleaccrc.dll oleaut32.dll oledlg.dll olepro32.dll OnDemandConnRouteHelper.dll OneCoreUAPCommonProxyStub.dll pdh.dll policymanager.dll powrprof.dll profapi.dll propsys.dll psapi.dll rasadhlp.dll rasapi32.dll reg.exe regedt32.exe regsvr32.exe riched20.dll riched32.dll rmclient.dll rpcrt4.dll rsaenh.dll rtutils.dll run64.exe rundll32.exe samcli.dll samlib.dll schannel.dll sechost.dll secur32.dll SensApi.dll setupapi.dll SHCore.dll shell32.dll shellstyle.dll shfolder.dll shlwapi.dll slc.dll spfileq.dll SPInf.dll srvcli.dll sspicli.dll stdole2.tlb stdole32.tlb StructuredQuery.dll svchost.exe sxs.dll sxsstore.dll sxstrace.exe TextInputFramework.dll thumbcache.dll twinapi.dll twinapi.appcore.dll tzres.dll ulib.dll ucrtbase.dll UIAnimation.dll UIAutomationCore.dll urlmon.dll user32.dll userenv.dll usp10.dll uxtheme.dll vbscript.dll version.dll webio.dll wimgapi.dll win32u.dll winbrand.dll WindowsCodecs.dll Windows.Globalization.dll windows.storage.dll wininet.dll winmm.dll winmmbase.dll winnlsres.dll winnsi.dll winspool.drv winsta.dll WinTypes.dll wintrust.dll wkscli.dll wldp.dll wow32.dll ws2_32.dll wsock32.dll wtsapi32.dll xmllite.dll AudioSes.dll devenum.dll dsound.dll MMDevAPI.dll msdmo.dll quartz.dll winhttp.dll ieframe.dll mshtml.dll) do (
  if exist "%WinDir%\SysWOW64\%%F" (set /a PRESENT+=1) else set "MISSING=!MISSING! %%F"
)
echo COMPAT209-CENSUS present=!PRESENT!/231 missing=[!MISSING!] >> "%LOG%"
if not exist "%ProgramFiles%\MICPE-Tools\DiskGenius.exe" (
  echo COMPAT209-DISKGENIUS ABSENT >> "%LOG%"
  goto vc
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
:vc
echo COMPAT209-VC-BEGIN >> "%LOG%"
for %%F in (msvcirt.dll msvcp120_clr0400.dll msvcrt20.dll msvcr100_clr0400.dll msvcr120_clr0400.dll msvcp110.dll msvcp140_clr0400.dll msvcr110.dll ucrtbase_clr0400.dll ucrtbase_enclave.dll vcruntime140_1_clr0400.dll msvcp110_win.dll) do (
  if exist "%WinDir%\SysWOW64\%%F" (echo COMPAT209-VC %%F=present >> "%LOG%") else (echo COMPAT209-VC %%F=ABSENT >> "%LOG%")
)
if exist "%WinDir%\System32\wowreg32.exe" (echo COMPAT209-VC wowreg32-64=present >> "%LOG%") else (echo COMPAT209-VC wowreg32-64=ABSENT >> "%LOG%")
dir /b "%WinDir%\WinSxS" | findstr /I "vc80 vc90 servicingstack" >> "%LOG%" 2>&1
echo COMPAT209-VC-END (WinSxS dirs listed above; none = SxS VC face absent) >> "%LOG%"
:smoke2
rem --- repair-209 batch2 fixed smoke extensions (bounded, log-only) ---
echo COMPAT209-SMOKE2-BEGIN %TIME% >> "%LOG%"
rem --- parallel/easyghost-tools: per-tool bounded launch smoke ---
rem Every shipped tool gets one bounded launch: census, alive
rem after ~12s vs exited-early with exit code, then taskkill.
rem DiskGenius keeps its dedicated 20s leg above. Frame gates
rem in qemu_verify are separate; this log is the exit-code
rem truth (frame OCR false-positived EasyGhost in run 425).
echo COMPAT209-TOOLS-BEGIN %TIME% >> "%LOG%"
call :toolrun 7zfm "%ProgramFiles%\MICPE-Tools\7-zip\7zFM.exe" 7zFM.exe
call :toolrun bootice "%ProgramFiles%\MICPE-Tools\BOOTICE.exe" BOOTICE.exe
call :toolrun dism "%ProgramFiles%\MICPE-Tools\Dism++\Dism++x64.exe" Dism++x64.exe
call :toolrun easyghost "%ProgramFiles%\MICPE-Tools\GhostCGI\EasyGhost.exe" EasyGhost.exe
call :toolrun gohash "%ProgramFiles%\MICPE-Tools\GoHash.EXE" GoHash.EXE
call :toolrun memtest "%ProgramFiles%\MICPE-Tools\MEMTEST.EXE" MEMTEST.EXE
call :toolrun wimtool "%ProgramFiles%\MICPE-Tools\WimTools\WimTool.EXE" WimTool.EXE
call :toolrun winntsetup "%ProgramFiles%\MICPE-Tools\WinNTSetup\WinNTSetup.exe" WinNTSetup.exe
call :toolrun winosinfo "%ProgramFiles%\MICPE-Tools\WinosInfo.exe" WinosInfo.exe
call :toolrun cpuz "%ProgramFiles%\MICPE-Tools\cpuz.exe" cpuz.exe
call :toolrun keyboard "%ProgramFiles%\MICPE-Tools\KeyBoard\KeyBoard.exe" KeyBoard.exe
echo COMPAT209-TOOLS-DONE %TIME% >> "%LOG%"
rem --- EasyGhost 0xc0000142 discrimination (single-variable arms) ---
rem Offline PE census: EasyGhost.exe PE32, 12 static imports
rem (KERNEL32/USER32/ADVAPI32/SHELL32/ole32/OLEAUT32/SHLWAPI/
rem oledlg/OLEACC/GDI32/WINSPOOL/COMDLG32), no delay imports,
rem comctl32 v6 SxS manifest. oledlg is in SysWOW64, comdlg32
rem app-local beside the exe (SysWOW64 copy banned). 0142 is
rem DLL-init failure, not missing-DLL. Arms, each restored:
rem  snaps = ldr-snaps loader trace (IFEO GlobalFlag=2 baked)
rem  oledlgapp = oledlg.dll copied app-local beside EasyGhost
rem  gdiplusapp = Office16 32-bit gdiplus.dll copied app-local
rem  nocomdlg = app-local comdlg32 renamed away (proves whether
rem    the app-local copy is the one being loaded/init-failing)
echo COMPAT209-EASYGHOST-CENSUS-BEGIN >> "%LOG%"
dir "%ProgramFiles%\MICPE-Tools\GhostCGI\EasyGhost.exe" >> "%LOG%" 2>&1
dir "%ProgramFiles%\MICPE-Tools\GhostCGI\comdlg32.dll" >> "%LOG%" 2>&1
dir "%WinDir%\SysWOW64\oledlg.dll" >> "%LOG%" 2>&1
dir "%WinDir%\SysWOW64\comdlg32.dll" >> "%LOG%" 2>&1
echo COMPAT209-EASYGHOST-CENSUS-END >> "%LOG%"
if exist "%WinDir%\System32\ldr-snaps.exe" (
  "%WinDir%\System32\ldr-snaps.exe" --timeout 20000 --kill-on-timeout "%ProgramFiles%\MICPE-Tools\GhostCGI\EasyGhost.exe" >> "%LOG%" 2>&1
  echo COMPAT209-EASYGHOST-SNAPS-RC=%errorlevel% >> "%LOG%"
  if exist "%WinDir%\Temp\ldr-snaps-easyghost.txt" type "%WinDir%\Temp\ldr-snaps-easyghost.txt" >> "%LOG%"
)
copy /y "%WinDir%\SysWOW64\oledlg.dll" "%ProgramFiles%\MICPE-Tools\GhostCGI\oledlg.dll" >> "%LOG%" 2>&1
call :toolrun easyghost-oledlgapp "%ProgramFiles%\MICPE-Tools\GhostCGI\EasyGhost.exe" EasyGhost.exe
del "%ProgramFiles%\MICPE-Tools\GhostCGI\oledlg.dll" >> "%LOG%" 2>&1
if exist "%ProgramFiles%\Office2016\Office16\gdiplus.dll" copy /y "%ProgramFiles%\Office2016\Office16\gdiplus.dll" "%ProgramFiles%\MICPE-Tools\GhostCGI\gdiplus.dll" >> "%LOG%" 2>&1
call :toolrun easyghost-gdiplusapp "%ProgramFiles%\MICPE-Tools\GhostCGI\EasyGhost.exe" EasyGhost.exe
del "%ProgramFiles%\MICPE-Tools\GhostCGI\gdiplus.dll" >> "%LOG%" 2>&1
ren "%ProgramFiles%\MICPE-Tools\GhostCGI\comdlg32.dll" comdlg32.dll.off >> "%LOG%" 2>&1
call :toolrun easyghost-nocomdlg "%ProgramFiles%\MICPE-Tools\GhostCGI\EasyGhost.exe" EasyGhost.exe
ren "%ProgramFiles%\MICPE-Tools\GhostCGI\comdlg32.dll.off" comdlg32.dll >> "%LOG%" 2>&1
echo COMPAT209-EASYGHOST-ARMS-DONE %TIME% >> "%LOG%"

rem --- parallel/easyghost-tools run490 follow-up: three open ---
rem items, single-variable discrimination arms (log-only).
rem 1 KeyBoard AV 00463149 read 00000BC4 (TMainForm up, Delphi
rem   exception dialog): staged census t3/t12 (AV timing + dialog
rem   static text via dlg-watch filter mode), --ok dismiss then
rem   census (main form usable after? second AV?), FreeVK.ini
rem   renamed-away arm (config face), ldr-snaps loader trace
rem   (shell32 chain census). ini restored after its arm.
rem 2 Dism++ temp-space warning: --ok dismiss then census x2
rem   (main window after warning?), TEMP/TMP pointed at the
rem   persistent rescue volume arm (warning gone?).
rem 3 WinosInfo ALIVE, frame shows only a top strip: staged
rem   census (rect/visible of every window), --front, --show
rem   (hidden form restore), census after each.
echo COMPAT209-TOOL2-BEGIN %TIME% >> "%LOG%"
echo COMPAT209-KB-CENSUS-BEGIN >> "%LOG%"
dir "%ProgramFiles%\MICPE-Tools\KeyBoard" >> "%LOG%" 2>&1
type "%ProgramFiles%\MICPE-Tools\KeyBoard\FreeVK.ini" >> "%LOG%" 2>&1
dir "%WinDir%\SysWOW64\shell32.dll" >> "%LOG%" 2>&1
dir "%WinDir%\SysWOW64\comctl32.dll" >> "%LOG%" 2>&1
dir "%WinDir%\System32\shell32.dll" >> "%LOG%" 2>&1
echo COMPAT209-KB-CENSUS-END >> "%LOG%"
call :launchwait kb-base "%ProgramFiles%\MICPE-Tools\KeyBoard\KeyBoard.exe" KeyBoard.exe 4
call :census kb-base-t3 KeyBoard.exe
ping -n 10 127.0.0.1 >nul
call :census kb-base-t12 KeyBoard.exe
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" --ok KeyBoard.exe >> "%LOG%" 2>&1
echo COMPAT209-TOOL2 kb-base-after-ok %TIME% >> "%LOG%"
ping -n 5 127.0.0.1 >nul
call :census kb-base-after-ok KeyBoard.exe
call :killtool kb-base KeyBoard.exe
ren "%ProgramFiles%\MICPE-Tools\KeyBoard\FreeVK.ini" FreeVK.ini.off >> "%LOG%" 2>&1
if exist "%ProgramFiles%\MICPE-Tools\KeyBoard\FreeVK.ini" (echo COMPAT209-TOOL2 kb-noini ini-STILL-PRESENT rename failed >> "%LOG%") else (echo COMPAT209-TOOL2 kb-noini ini-absent ok >> "%LOG%")
call :launchwait kb-noini "%ProgramFiles%\MICPE-Tools\KeyBoard\KeyBoard.exe" KeyBoard.exe 4
call :census kb-noini-t3 KeyBoard.exe
ping -n 10 127.0.0.1 >nul
call :census kb-noini-t12 KeyBoard.exe
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" --ok KeyBoard.exe >> "%LOG%" 2>&1
ping -n 5 127.0.0.1 >nul
call :census kb-noini-after-ok KeyBoard.exe
call :killtool kb-noini KeyBoard.exe
ren "%ProgramFiles%\MICPE-Tools\KeyBoard\FreeVK.ini.off" FreeVK.ini >> "%LOG%" 2>&1
if exist "%ProgramFiles%\MICPE-Tools\KeyBoard\FreeVK.ini" (echo COMPAT209-TOOL2 kb-noini ini-restored ok >> "%LOG%") else (echo COMPAT209-TOOL2 kb-noini ini-RESTORE-FAILED >> "%LOG%")
dir "%ProgramFiles%\MICPE-Tools\KeyBoard" >> "%LOG%" 2>&1
rem run495 follow-up single arm: kb-front. run495 convicted the
rem AV as activation/foreground-dependent (minimized compat
rem launch: no AV dialog at t3/t12/after-ok, ini arm same;
rem foreground shell-frame launch: AV 00463149 read 00000BC4
rem within 9s). This arm changes ONLY foreground activation:
rem same minimized launch, census pre-front (expect no AV),
rem dlg-watch --front KeyBoard.exe, census after-front x2
rem (AV dialog appears = activation path convicted), --ok
rem dismiss, census, kill. Log-only, nothing to restore.
call :launchwait kb-front "%ProgramFiles%\MICPE-Tools\KeyBoard\KeyBoard.exe" KeyBoard.exe 4
call :census kb-front-pre KeyBoard.exe
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" --front KeyBoard.exe >> "%LOG%" 2>&1
echo COMPAT209-TOOL2 kb-front-after-front %TIME% >> "%LOG%"
ping -n 4 127.0.0.1 >nul
call :census kb-front-t3 KeyBoard.exe
ping -n 7 127.0.0.1 >nul
call :census kb-front-t9 KeyBoard.exe
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" --ok KeyBoard.exe >> "%LOG%" 2>&1
echo COMPAT209-TOOL2 kb-front-after-ok %TIME% >> "%LOG%"
ping -n 5 127.0.0.1 >nul
call :census kb-front-after-ok KeyBoard.exe
call :killtool kb-front KeyBoard.exe
rem run501 follow-up single arm: kb-startnormal. run501 showed
rem post-launch foreground activation is NOT sufficient (kb-front
rem FOREGROUND=TMainForm, dialog=0 at t3/t9/after-ok), while the
rem shell-frame start "" launch AVs 00463149 read 00000BC4
rem within 9s. This arm changes ONLY the initial show state:
rem compat-context start "" (SW_SHOWNORMAL, no /min child, no
rem post-launch --front), census t3/t9 (AV dialog appears =
rem startup initial-display path convicted; absent = shell-frame
rem launch context itself differs), --ok dismiss, census, kill.
rem Log-only, nothing to restore. ini state logged first (the
rem kb-noini run may have rewritten FreeVK.ini geometry).
type "%ProgramFiles%\MICPE-Tools\KeyBoard\FreeVK.ini" >> "%LOG%" 2>&1
echo COMPAT209-TOOL2 kb-startnormal-launch %TIME% >> "%LOG%"
start "" "%ProgramFiles%\MICPE-Tools\KeyBoard\KeyBoard.exe"
ping -n 4 127.0.0.1 >nul
tasklist | find /I "KeyBoard.exe" >nul
if errorlevel 1 (echo COMPAT209-TOOL2 kb-startnormal NOT-ALIVE after-wait >> "%LOG%") else (echo COMPAT209-TOOL2 kb-startnormal ALIVE after-wait >> "%LOG%")
call :census kb-startnormal-t3 KeyBoard.exe
ping -n 7 127.0.0.1 >nul
call :census kb-startnormal-t9 KeyBoard.exe
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" --ok KeyBoard.exe >> "%LOG%" 2>&1
echo COMPAT209-TOOL2 kb-startnormal-after-ok %TIME% >> "%LOG%"
ping -n 5 127.0.0.1 >nul
call :census kb-startnormal-after-ok KeyBoard.exe
call :killtool kb-startnormal KeyBoard.exe
if exist "%WinDir%\System32\ldr-snaps.exe" (
  "%WinDir%\System32\ldr-snaps.exe" --timeout 15000 --kill-on-timeout "%ProgramFiles%\MICPE-Tools\KeyBoard\KeyBoard.exe" >> "%LOG%" 2>&1
  echo COMPAT209-KB-SNAPS-RC=%errorlevel% >> "%LOG%"
  if exist "%WinDir%\Temp\ldr-snaps-keyboard.txt" type "%WinDir%\Temp\ldr-snaps-keyboard.txt" >> "%LOG%"
)
echo COMPAT209-TOOL2 dism-env TEMP=%TEMP% TMP=%TMP% >> "%LOG%"
dir "%TEMP%" >> "%LOG%" 2>&1
dir C:\ >> "%LOG%" 2>&1
call :launchwait dism-base "%ProgramFiles%\MICPE-Tools\Dism++\Dism++x64.exe" Dism++x64.exe 13
call :census dism-base-t12 Dism++x64.exe
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" --ok Dism++x64.exe >> "%LOG%" 2>&1
ping -n 9 127.0.0.1 >nul
call :census dism-base-after-ok Dism++x64.exe
ping -n 9 127.0.0.1 >nul
call :census dism-base-after-ok2 Dism++x64.exe
call :killtool dism-base Dism++x64.exe
if exist "C:\MICPE-LOGS" (
  if not exist "C:\MICPE-LOGS\dism-temp" mkdir "C:\MICPE-LOGS\dism-temp" >> "%LOG%" 2>&1
  set "SAVEDTEMP=%TEMP%"
  set "SAVEDTMP=%TMP%"
  set "TEMP=C:\MICPE-LOGS\dism-temp"
  set "TMP=C:\MICPE-LOGS\dism-temp"
  echo COMPAT209-TOOL2 dism-temp-arm TEMP=!TEMP! >> "%LOG%"
  call :launchwait dism-temp "%ProgramFiles%\MICPE-Tools\Dism++\Dism++x64.exe" Dism++x64.exe 13
  call :census dism-temp-t12 Dism++x64.exe
  if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" --ok Dism++x64.exe >> "%LOG%" 2>&1
  ping -n 9 127.0.0.1 >nul
  call :census dism-temp-after-ok Dism++x64.exe
  call :killtool dism-temp Dism++x64.exe
  set "TEMP=!SAVEDTEMP!"
  set "TMP=!SAVEDTMP!"
  echo COMPAT209-TOOL2 dism-temp-arm TEMP-restored=!TEMP! >> "%LOG%"
) else (
  echo COMPAT209-TOOL2 dism-temp-arm SKIP no C:\MICPE-LOGS persistent volume >> "%LOG%"
)
call :launchwait winos-base "%ProgramFiles%\MICPE-Tools\WinosInfo.exe" WinosInfo.exe 4
call :census winos-t3 WinosInfo.exe
ping -n 10 127.0.0.1 >nul
call :census winos-t12 WinosInfo.exe
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" --front WinosInfo.exe >> "%LOG%" 2>&1
echo COMPAT209-TOOL2 winos-after-front %TIME% >> "%LOG%"
ping -n 4 127.0.0.1 >nul
call :census winos-after-front WinosInfo.exe
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" --show WinosInfo.exe >> "%LOG%" 2>&1
echo COMPAT209-TOOL2 winos-after-show %TIME% >> "%LOG%"
ping -n 4 127.0.0.1 >nul
call :census winos-after-show WinosInfo.exe
call :killtool winos-base WinosInfo.exe
echo COMPAT209-TOOL2-DONE %TIME% >> "%LOG%"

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
rem --- repair-209 batch5 service/network verdicts ---
rem Service states as the ordered starter left them; MSI
rem gets one bounded start attempt here (demand service,
rem idle-stop is normal, RUNNING at query time is the
rem verdict). Gateway ping separates local-address from
rem routed reachability (QEMU user-net gateway 10.0.2.2).
for %%S in (Dhcp netprofm NlaSvc WcmSvc Wlansvc ProfSvc Appinfo msiserver) do (
  sc query %%S | find "STATE" >> "%LOG%" 2>&1
  if errorlevel 1 echo COMPAT209-BATCH5-SVC %%S=not-found >> "%LOG%"
)
start /b sc start msiserver >> "%LOG%" 2>&1
ping -n 6 127.0.0.1 >nul
sc query msiserver | find "RUNNING" >nul 2>&1
if errorlevel 1 (echo COMPAT209-MSI msiserver-running=no >> "%LOG%") else (echo COMPAT209-MSI msiserver-running=yes >> "%LOG%")
ping -n 1 -w 2000 10.0.2.2 | find "TTL=" >> "%LOG%" 2>&1
if errorlevel 1 (echo COMPAT209-NETWORK ping-gateway=no-reply >> "%LOG%") else (echo COMPAT209-NETWORK ping-gateway=reply >> "%LOG%")
for %%F in (netprofmsvc.dll nlasvc.dll nlaapi.dll wcmsvc.dll wlansvc.dll dhcpcore.dll dhcpcsvc.dll msiexec.exe msihnd.dll profsvc.dll appinfo.dll) do (
  if exist "%WinDir%\System32\%%F" (echo COMPAT209-BATCH5-FILE %%F=present >> "%LOG%") else (echo COMPAT209-BATCH5-FILE %%F=ABSENT >> "%LOG%")
)
echo COMPAT209-BATCH5-IPCONFIG-BEGIN >> "%LOG%"
ipconfig /all >> "%LOG%" 2>&1
echo COMPAT209-BATCH5-IPCONFIG-END >> "%LOG%"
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

:toolrun
rem %1=key %2=exe path %3=image name. Bounded ~12s.
if not exist %2 (
  echo COMPAT209-TOOL %~1 verdict=ABSENT path=%~2 >> "%LOG%"
  goto :eof
)
set "TEXIT=%WinDir%\Temp\compat209-tool-%~1-exit.txt"
if exist "%TEXIT%" del "%TEXIT%"
start "compat209-%~1" /min cmd /c ""%WinDir%\System32\compat-smoke.cmd" tool-child %~1 %2"
set TWAIT=0
:toolwait
if exist "%TEXIT%" goto toolexited
if !TWAIT! GEQ 12 goto toolalive
ping -n 2 127.0.0.1 >nul
set /a TWAIT+=1
goto toolwait
:toolexited
type "%TEXIT%" >> "%LOG%"
echo COMPAT209-TOOL %~1 verdict=EXITED-EARLY waited=!TWAIT!s >> "%LOG%"
goto :eof
:toolalive
tasklist | find /I "%~3" >nul
if errorlevel 1 (
  echo COMPAT209-TOOL %~1 verdict=NOT-ALIVE-NO-EXITFILE waited=!TWAIT!s >> "%LOG%"
  goto :eof
)
echo COMPAT209-TOOL %~1 verdict=ALIVE-AFTER-12S >> "%LOG%"
rem Window census while alive: #32770 dialog vs real main
rem window separates loader-error-dialog-alive (EasyGhost
rem 0xc0000142 shape) from a genuinely opened tool.
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" >nul 2>&1
if exist "%WinDir%\Temp\dlg-watch.txt" findstr /I /C:"%~3" "%WinDir%\Temp\dlg-watch.txt" >> "%LOG%" 2>&1
taskkill /IM "%~3" /F >> "%LOG%" 2>&1
ping -n 3 127.0.0.1 >nul
if exist "%TEXIT%" type "%TEXIT%" >> "%LOG%"
goto :eof
:toolchild
%3
echo COMPAT209-TOOL %~2 exit=%errorlevel% > "%WinDir%\Temp\compat209-tool-%~2-exit.txt"
exit /b 0

:census
rem %1=label %2=exe filter. dlg-watch filter mode prints only
rem the matching exe windows (run490 32-window truncation fix).
echo COMPAT209-CENSUS %~1 begin %TIME% >> "%LOG%"
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" %~2 >> "%LOG%" 2>&1
if not exist "%WinDir%\System32\dlg-watch.exe" echo COMPAT209-CENSUS %~1 dlg-watch ABSENT >> "%LOG%"
echo COMPAT209-CENSUS %~1 end >> "%LOG%"
goto :eof
:launchwait
rem %1=key %2=exe path %3=image name %4=ping count (~%4-1 s).
set "LEXIT=%WinDir%\Temp\compat209-tool-%~1-exit.txt"
if exist "%LEXIT%" del "%LEXIT%"
start "compat209-%~1" /min cmd /c ""%WinDir%\System32\compat-smoke.cmd" tool-child %~1 %2"
ping -n %~4 127.0.0.1 >nul
tasklist | find /I "%~3" >nul
if errorlevel 1 (echo COMPAT209-TOOL2 %~1 NOT-ALIVE after-wait >> "%LOG%") else (echo COMPAT209-TOOL2 %~1 ALIVE after-wait >> "%LOG%")
if exist "%LEXIT%" type "%LEXIT%" >> "%LOG%"
goto :eof
:killtool
rem %1=key %2=image name.
taskkill /IM "%~2" /F >> "%LOG%" 2>&1
ping -n 4 127.0.0.1 >nul
tasklist | find /I "%~2" >nul
if errorlevel 1 (echo COMPAT209-TOOL2 %~1 killed-ok >> "%LOG%") else (echo COMPAT209-TOOL2 %~1 STILL-ALIVE after taskkill >> "%LOG%")
if exist "%WinDir%\Temp\compat209-tool-%~1-exit.txt" type "%WinDir%\Temp\compat209-tool-%~1-exit.txt" >> "%LOG%"
goto :eof
