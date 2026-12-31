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
