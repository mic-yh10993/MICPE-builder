@echo off
rem MICPE native WinPE startup prep (no PECMD).
rem winpeshl.ini [LaunchApps] runs, in order, wpeinit.exe, this script via
rem cmd /c prep.cmd, then MICPE-Shell.exe as the LAST item, in the
rem foreground. Apps in [LaunchApps] run in order and each waits for the
rem previous one to terminate (Microsoft Learn, Winpeshl.ini Reference),
rem so wpeinit has finished by the time this runs, and WinPE lifetime is
rem tied to the last item: the shell runs, the session runs; the shell
rem exits, winpeshl ends and WinPE restarts (PECMD SHEL semantics).
rem
rem This script only does prep and then EXITS: its console closes before
rem the shell draws the desktop, so no console window covers the desktop.
rem (run 48 kept the old foreground startnet.cmd console open over the
rem desktop; run 49 detached the shell instead, the console closed, but
rem nothing held the WinPE session open and the guest reset as soon as
rem startnet.cmd ended. Both failure modes are fixed by this split:
rem prep exits here, the shell itself is the last LaunchApps item.)
rem
rem ctfmon: the IME TIP only loads once ctfmon.exe runs (builder-26 lesson:
rem typing stayed Latin with no candidate window until ctfmon was started
rem explicitly). Started detached; it is a background service and the
rem shell does not depend on it.
rem
rem LOGO: PECMD's LOGO splash has no native equivalent in this chain; boot
rem shows this console briefly until the shell draws the desktop. Known gap,
rem accepted for this round (see README).
rem
rem LINK: the shell release's PECMD.ini contains no LINK lines (only IFEX
rem hard-call links + SHEL), and the shell draws its own desktop icons;
rem Office Start-menu .lnk files are baked into the image at build time
rem (Build-MICPE.ps1), so no shortcut generation is needed here.
echo MICPE startnet: %DATE% %TIME% > "%WinDir%\Temp\MICPE-startnet.log"
rem content-gates-repair-8 R8-IME-1: verdict-file header (overwrite, so
rem a stale file can never be read back as this boot's verdict).
echo [BEGIN prep-verdict] %DATE% %TIME% > "%WinDir%\Temp\prep-verdict.txt"
rem content-gates-repair-4 FIX-IME-1B: self-register the two COM DLLs
rem ctfmon needs (MsCtfMonitor task handler + language-bar classes).
rem WimBuilder2 does exactly this at PE startup; MICPE never did, so the
rem 3 CLSIDs were absent from the image and ctfmon exited within 5s
rem (run 118). Guarded both ways: regsvr32.exe itself is NOT confirmed
rem present in this PE (not in any file list), so a missing regsvr32 or
rem DLL must be visible in the startnet log, never silent. Log-only:
rem a failed registration must not block the startup chain.
rem content-gates-repair-8 R8-IME-1: file the regsvr32 verdict. Run 122
rem proved the log-only exit lines are unreadable: the startnet log is
rem typed at probe section 10 under two full tasklist tables, so the
rem two exit lines had scrolled out of every frame and R7's condition
rem (non-zero exit = copy the Component Categories keys) could never
rem fire. Each exit code is now ALSO written to
rem %WinDir%\Temp\prep-verdict.txt, a file that holds nothing else, and
rem input-probe.cmd section 12 types that file back into the probe log.
rem The verdict echo sits on the line right after its log echo: cmd
rem `echo` does not reset %errorlevel%, so the same value is written.
rem It is guarded by the same if-exist pair as the regsvr32 call itself:
rem a skipped registration must not write a stale %errorlevel% into the
rem verdict file -- a skip is recorded by the SKIPPED mirror lines
rem below instead. The R7 log echo lines below are kept verbatim (the
rem R7 unit test anchors on them). Condition: NOTES.md R7-IME-7.
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\Msutb.dll" "%WinDir%\System32\regsvr32.exe" /S "%WinDir%\System32\Msutb.dll" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo regsvr32 Msutb.dll exit=%errorlevel% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\Msutb.dll" echo regsvr32 Msutb.dll exit=%errorlevel% >> "%WinDir%\Temp\prep-verdict.txt"
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\MsCtfMonitor.dll" "%WinDir%\System32\regsvr32.exe" /S "%WinDir%\System32\MsCtfMonitor.dll" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo regsvr32 MsCtfMonitor.dll exit=%errorlevel% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\MsCtfMonitor.dll" echo regsvr32 MsCtfMonitor.dll exit=%errorlevel% >> "%WinDir%\Temp\prep-verdict.txt"
if not exist "%WinDir%\System32\regsvr32.exe" echo regsvr32.exe: ABSENT -- Msutb/MsCtfMonitor COM self-registration SKIPPED >> "%WinDir%\Temp\MICPE-startnet.log"
if not exist "%WinDir%\System32\regsvr32.exe" echo regsvr32.exe: ABSENT -- Msutb/MsCtfMonitor COM self-registration SKIPPED >> "%WinDir%\Temp\prep-verdict.txt"
if exist "%WinDir%\System32\regsvr32.exe" if not exist "%WinDir%\System32\Msutb.dll" echo Msutb.dll: ABSENT -- regsvr32 Msutb.dll SKIPPED >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\regsvr32.exe" if not exist "%WinDir%\System32\Msutb.dll" echo Msutb.dll: ABSENT -- regsvr32 Msutb.dll SKIPPED >> "%WinDir%\Temp\prep-verdict.txt"
if exist "%WinDir%\System32\regsvr32.exe" if not exist "%WinDir%\System32\MsCtfMonitor.dll" echo MsCtfMonitor.dll: ABSENT -- regsvr32 MsCtfMonitor.dll SKIPPED >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\regsvr32.exe" if not exist "%WinDir%\System32\MsCtfMonitor.dll" echo MsCtfMonitor.dll: ABSENT -- regsvr32 MsCtfMonitor.dll SKIPPED >> "%WinDir%\Temp\prep-verdict.txt"
rem content-gates-repair-44 (Word/Excel user environment): mkdir
rem fallback for the writable Office user directory tree. The tree
rem is pre-created in boot.wim at build time (Build-MICPE.ps1,
rem final-image asserted via MICPE-USERDIR.txt placeholders); this
rem block only re-creates anything missing at runtime and files a
rem verdict per directory, so a missing tree is visible evidence,
rem never a silent Word self-exit (run 168 section 23: APPDATA
rem empty, APPDATA-DIR MISSING). mkdir on an existing dir is a
rem no-op with a harmless errorlevel; the verdict reads existence
rem AFTER the mkdir, so PRESENT means the runtime tree is there.
if not exist "X:\Users\Default\AppData\Roaming\Microsoft\Office" mkdir "X:\Users\Default\AppData\Roaming\Microsoft\Office" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if not exist "X:\Users\Default\AppData\Roaming\Microsoft\Templates" mkdir "X:\Users\Default\AppData\Roaming\Microsoft\Templates" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if not exist "X:\Users\Default\Documents" mkdir "X:\Users\Default\Documents" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if not exist "X:\Users\Default\Desktop" mkdir "X:\Users\Default\Desktop" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if not exist "X:\Users\Default\AppData\Local\Microsoft\Office" mkdir "X:\Users\Default\AppData\Local\Microsoft\Office" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "X:\Users\Default\AppData\Roaming\Microsoft\Office" (echo USERDIR Office-Roaming: PRESENT >> "%WinDir%\Temp\prep-verdict.txt") else (echo USERDIR Office-Roaming: MISSING >> "%WinDir%\Temp\prep-verdict.txt")
if exist "X:\Users\Default\AppData\Roaming\Microsoft\Templates" (echo USERDIR Templates: PRESENT >> "%WinDir%\Temp\prep-verdict.txt") else (echo USERDIR Templates: MISSING >> "%WinDir%\Temp\prep-verdict.txt")
if exist "X:\Users\Default\AppData\Local\Microsoft\Office" (echo USERDIR Office-Local: PRESENT >> "%WinDir%\Temp\prep-verdict.txt") else (echo USERDIR Office-Local: MISSING >> "%WinDir%\Temp\prep-verdict.txt")
echo USERENV APPDATA=%APPDATA% USERPROFILE=%USERPROFILE% >> "%WinDir%\Temp\prep-verdict.txt"
rem content-gates-repair-45: [END prep-verdict] moved to after the
rem sc-start exits + CMREG verdict below, so those lines land INSIDE
rem the verdict file (run 172: CMREG-HOSTED/sc-start were only in the
rem startnet log and were never captured). input-probe section 12
rem types this file back; the probe starts after prep finishes, so
rem the file is complete by then.
rem content-gates-repair-7 R7-IME-3 (H1 control): start the Text Input
rem Management Service BEFORE ctfmon, so the TF_InitSystem handshake
rem cannot race a service that has not come up yet. sc.exe prints
rem nothing usable in this PE, so this line produces no readable
rem evidence of its own -- the verdict comes from the R1 CTFMON-ALIVE /
rem CTFMON-DEAD lines and the R4 exit-code probe.
if exist "%WinDir%\System32\sc.exe" sc start TextInputManagementService >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" echo sc-start-TextInputManagementService-exit=%ERRORLEVEL% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\sc.exe" echo sc-start-TextInputManagementService-exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
rem content-gates-repair-44 (IME): start CoreMessagingRegistrar
rem BEFORE ctfmon. ctfmon's TextInputFramework creates its text
rem input server through CoreMessaging/CoreUI clients that connect
rem to the registrar's ALPC endpoint. Real-PE evidence (2026-12-13,
rem run 168 image) showed the service key present from the base
rem (Start=2) yet ctfmon fail-fasted (run 168 CTFDBG-FAULT
rem TextInputFramework+0x9CBB7) -- hosting was never proven. The
rem key copy + ServiceDll/group/descriptor readbacks now land
rem unconditionally (Edit-MICPEHives.ps1); this explicit start
rem mirrors the TIMS line above so the endpoint is up before
rem ctfmon's first TextInputServerCreate (Start=2 should also
rem auto-start it; belt and braces). sc.exe was mute in this PE
rem because sc.exe.mui was missing (repair-44 adds it); the
rem exit-code line below separates mute-but-started from failed,
rem and the CMREG-HOSTED verdict (tasklist /svc shape) stays the
rem hosting evidence -- never sc output alone.
if exist "%WinDir%\System32\sc.exe" sc start CoreMessagingRegistrar >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem repair-53: sppsvc auto-start does not fire in this PE
rem (trigger-start service; run 181 STOPPED, run 182 manual
rem sc start worked with exit 0). Start it here so the
rem licensing RPC endpoint is up before any Office probe.
rem repair-60: SPP HWID/token-store init may query WMI;
rem start Winmgmt before the SPP services.
rem repair-63: run 192 sppsvc WIN32_EXIT_CODE 5
rem (ACCESS_DENIED) at token-store init -- sppsvc runs as
rem NetworkService and the builder-precreated store dirs
rem do not grant it write. Grant at runtime before starting
rem the SPP services.
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\spp\store" /grant "NT AUTHORITY\NETWORK SERVICE:(OI)(CI)F" /T >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\icacls.exe" icacls "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform" /grant "NT AUTHORITY\NETWORK SERVICE:(OI)(CI)F" /T >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\icacls.exe" icacls "%ProgramData%\Microsoft\Crypto\Keys" /grant "NT AUTHORITY\NETWORK SERVICE:(OI)(CI)F" /T >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem repair-65: run 195 one SPP service still exit 5 --
rem token-store DPAPI machine keys live in Crypto\RSA\
rem MachineKeys (CAPI), not only CNG Crypto\Keys.
if exist "%WinDir%\System32\icacls.exe" icacls "%ProgramData%\Microsoft\Crypto\RSA\MachineKeys" /grant "NT AUTHORITY\NETWORK SERVICE:(OI)(CI)F" /T >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" sc start Winmgmt >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem Repair-134: grant root\cimv2 namespace access before the
rem SPP services start (run 268: provider-backed WMI classes
rem return WBEM_E_ACCESS_DENIED, SPP HWID generation rides
rem them; intrinsic __Namespace enumeration succeeds).
if exist "%WinDir%\System32\wmi-sec.vbs" cscript //nologo "%WinDir%\System32\wmi-sec.vbs" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo wmi-sec exit=%ERRORLEVEL% >> "%WinDir%\Temp\MICPE-startnet.log"
echo wmi-sec exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
rem Repair-135: register the CIMWin32 provider now so SPP
rem HWID generation at sppsvc first start finds the classes.
if exist "%WinDir%\System32\wbem\mofcomp.exe" if exist "%WinDir%\System32\wbem\cimwin32.mof" "%WinDir%\System32\wbem\mofcomp.exe" "%WinDir%\System32\wbem\cimwin32.mof" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo wmi-mofcomp-cimwin32 exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
if exist "%WinDir%\System32\sc.exe" sc start KeyIso >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" if exist "%WinDir%\System32\wbem\mofcomp.exe" "%WinDir%\System32\wbem\mofcomp.exe" "%WinDir%\System32\wbem\sppwmi.mof" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem repair-114: register the Office SPP WMI provider too (OSPP.VBS
rem /dstatus rides it; it was staged but never mofcomp'd).
if exist "%WinDir%\System32\wbem\mofcomp.exe" if exist "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.MOF" "%WinDir%\System32\wbem\mofcomp.exe" "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.MOF" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
sc start sppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" sc start osppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem repair-58: osppsvc stuck START_PENDING in run 187 and the
rem probe-time license install raced it. Start CryptSvc
rem (plugin-manifest signature validation), give osppsvc time
rem to finish token-store init, then install the Office
rem licenses here so the token store is populated long before
rem the Word launch.
if exist "%WinDir%\System32\sc.exe" sc start CryptSvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
ping -n 16 127.0.0.1 >nul 2>&1
rem repair-155: run 291 SLOpen itself returns 0xC0020036 --
rem sppsvc is RUNNING but its licensing core never
rem initialized the token store, and every client route
rem (WMI enumeration, class-path ExecMethod 0x8004102F,
rem CreateInstanceEnum, SLC) is refused at that gate.
rem sppsvc's first start above races CryptSvc (started
rem after it); if token-store init latches its failure at
rem service start, a restart with CryptSvc already up is
rem the discriminating retry. The RUNNING wait below and
rem the SPP-TOKENS verdict then judge the retry.
sc stop sppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
ping -n 4 127.0.0.1 >nul 2>&1
sc start sppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo sppsvc-restart155 done >> "%WinDir%\Temp\MICPE-startnet.log"
for %%F in ("%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\Licenses\*.xrm-ms") do cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /inslic:"%%F" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /dstatus >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" echo sc-start-CoreMessagingRegistrar-exit=%ERRORLEVEL% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\sc.exe" echo sc-start-CoreMessagingRegistrar-exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
if exist "%WinDir%\System32\ctfmon.exe" start "" "%WinDir%\System32\ctfmon.exe"
rem content-gates-repair-14 C: ctfmon early-death forensics. The S10
rem snapshots start ~8s after this line, so the first 8 seconds were
rem invisible -- and a process that dies in under a second leaves no
rem trace there (run 132: DEAD at all four snapshots, msctf never
rem loaded). Three records, all in the startnet log (the verifier
rem re-types it as startnet-log-2.png, so these lines are readable):
rem (1) launch timestamp; (2) the tasklist row itself, which carries
rem ctfmon's PID while it lives (empty = already dead at +0s);
rem (3) whether TextInputManagementService is hosted under a svchost
rem at launch -- tasklist /svc is the proven mapping (S5 of the
rem probe uses it for Audiosrv); sc query is NOT used here because
rem it prints nothing usable in this PE (run 111 audio.png: `sc
rem query audiosrv` zero output + errorlevel 0), so a sc-based
rem boolean would read NOT-RUNNING even for a running service.
echo CTFMON-EARLY-START %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist | find /I "ctfmon.exe" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
tasklist /svc | find /I "TextInputManagementService" >nul && echo TIMS-HOSTED %TIME% >> "%WinDir%\Temp\MICPE-startnet.log" || echo TIMS-NOT-HOSTED %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
rem content-gates-repair-5 FIX-IME-5A: visible ctfmon survival evidence.
rem Run 119 proved "tasklist / find" prints NOTHING when ctfmon is dead,
rem so absence was invisible until a human read a screenshot.
rem Content-gates-repair-6 FIX-IME-6B: the /FI form that was supposed to
rem fix that is systemically unusable in this PE -- run 120 proved
rem `tasklist /FI` prints "zh/zh" on all four channels
rem (prep +5s/+35s, probe S10, verifier), so the /FI lines are replaced
rem by a dump of the FULL tasklist table into the startnet log: the
rem table itself is the visible evidence (ctfmon line present = alive,
rem whole table present with no ctfmon line = dead). Two checkpoints:
rem +5s (same wait as before) and ~+35s after the probe is launched
rem (repair-28: the probe runs detached, so this check no longer waits
rem for the probe to return), so the death window is bracketed instead
rem of a single point.
rem Dependency presence is logged first: if a direct-chain DLL is missing
rem the loader popup (or its absence) is on record, not guessed offline.
if exist "%WinDir%\System32\MsCtfMonitor.dll" (echo ctfmon-dep MsCtfMonitor.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep MsCtfMonitor.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
if exist "%WinDir%\System32\msutb.dll" (echo ctfmon-dep msutb.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep msutb.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
if exist "%WinDir%\System32\msctf.dll" (echo ctfmon-dep msctf.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep msctf.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
if exist "%WinDir%\System32\InputService.dll" (echo ctfmon-dep InputService.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep InputService.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
if exist "%WinDir%\System32\TabSvc.dll" (echo ctfmon-dep TabSvc.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep TabSvc.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
rem ctfmon must be verified alive, not just started (diag-ime.md S6 P0-3):
rem run 111 had no evidence ctfmon ever lived. The bare 5s wait that
rem used to sit here (ping -n 6) is replaced by the repair-14 C early
rem loop below: five ~1s ticks, each filing an ALIVE/DEAD boolean, so
rem the death window is bracketed to ~1s instead of one point at +5s.
rem The msctf check (tasklist /m, the slow call) runs on ticks 1, 3
rem and 5 only -- every tick would triple the loop cost for ~2s of
rem extra granularity, and the 50ms-native watch replay (S19 of the
rem probe) is the fine instrument. Each tick carries its own %TIME%
rem line, so the loop's real span is visible even though tasklist
rem time stretches it past 5s; the +5s check after the loop therefore
rem lands at loop end (timestamped), and the probe's S10 SNAP-0
rem lands later than the old ~+8s -- align via the %TIME% stamps
rem (CTFMON-EARLY-START vs [CTFMON-SNAPSHOT +0s]), not the labels.
rem Log-only: a dead ctfmon must not block the startup chain.
ping -n 2 127.0.0.1 >nul 2>&1
echo CTFMON-EARLY-TICK-1 %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-EARLY-ALIVE-1 >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-EARLY-DEAD-1 >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-EARLY-MSCTF-1 >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-EARLY-NOMSCTF-1 >> "%WinDir%\Temp\MICPE-startnet.log"
ping -n 2 127.0.0.1 >nul 2>&1
echo CTFMON-EARLY-TICK-2 %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-EARLY-ALIVE-2 >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-EARLY-DEAD-2 >> "%WinDir%\Temp\MICPE-startnet.log"
ping -n 2 127.0.0.1 >nul 2>&1
echo CTFMON-EARLY-TICK-3 %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-EARLY-ALIVE-3 >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-EARLY-DEAD-3 >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-EARLY-MSCTF-3 >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-EARLY-NOMSCTF-3 >> "%WinDir%\Temp\MICPE-startnet.log"
ping -n 2 127.0.0.1 >nul 2>&1
echo CTFMON-EARLY-TICK-4 %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-EARLY-ALIVE-4 >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-EARLY-DEAD-4 >> "%WinDir%\Temp\MICPE-startnet.log"
ping -n 2 127.0.0.1 >nul 2>&1
echo CTFMON-EARLY-TICK-5 %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-EARLY-ALIVE-5 >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-EARLY-DEAD-5 >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-EARLY-MSCTF-5 >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-EARLY-NOMSCTF-5 >> "%WinDir%\Temp\MICPE-startnet.log"
tasklist | find /I "ctfmon.exe" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem content-gates-repair-44 (IME): CoreMessagingRegistrar hosted
rem verdict at the +5s checkpoint (the registrar had the early
rem tick loop to come up). tasklist /svc is the proven mapping in
rem this PE; sc query prints nothing usable (run 111) and would
rem read NOT-HOSTED for a running service. HOSTED here + ctfmon
rem alive past its old ~9.6s death point is the repair-44 IME
rem service-side evidence; NOT-HOSTED with a dead ctfmon keeps
rem the service-start link as the open suspect.
tasklist /svc | find /I "CoreMessagingRegistrar" >nul && (echo CMREG-HOSTED %TIME% >> "%WinDir%\Temp\MICPE-startnet.log" & echo CMREG-HOSTED %TIME% >> "%WinDir%\Temp\prep-verdict.txt") || (echo CMREG-NOT-HOSTED %TIME% >> "%WinDir%\Temp\MICPE-startnet.log" & echo CMREG-NOT-HOSTED %TIME% >> "%WinDir%\Temp\prep-verdict.txt")
echo ctfmon +5s check done %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
rem content-gates-repair-6 FIX-IME-6B: full tasklist table, not /FI (see
rem FIX-IME-5A note above -- /FI is unusable in this PE).
tasklist >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem content-gates-repair-7 R7-IME-1: one-line verdict AFTER the full
rem table, so it sits at the log tail and survives in the last frame
rem (run 121: the +5s/+35s check-done markers were pushed out of frame
rem by the tables above them). find hit = ALIVE, miss = DEAD; a DEAD
rem line is valid negative evidence, not a failure of this line.
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-ALIVE %TIME% >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-DEAD %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
rem Audio: start the endpoint builder before the audio service (Audiosrv
rem depends on AudioEndpointBuilder). No sc query here: sc.exe prints
rem nothing in this PE (run 111 audio.png, run 108 probe-page-03 S4),
rem so startup is fire-and-log only; verification is reg/tasklist/pnputil
rem in qemu_verify.py, not sc. (diag-audio-probe.md S1.8 R-A1)
if exist "%WinDir%\System32\sc.exe" sc start AudioEndpointBuilder >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" echo sc-start-AudioEndpointBuilder-exit=%ERRORLEVEL% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\sc.exe" echo sc-start-AudioEndpointBuilder-exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
if exist "%WinDir%\System32\sc.exe" sc start Audiosrv >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" echo sc-start-Audiosrv-exit=%ERRORLEVEL% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\sc.exe" echo sc-start-Audiosrv-exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
rem content-gates-repair-5 FIX-WORD-1: start the event log service before
rem input-probe runs, so its S11 SideBySide export (and the verifier's
rem post-Word export) can actually open the Application log. Run 119
rem proved wevtutil itself runs but cannot open the log (system cannot
rem find the file) because the service never started / no log file
rem exists yet. Fire-and-log only: sc.exe prints nothing usable here,
rem the wevtutil output itself is the proof.
if exist "%WinDir%\System32\sc.exe" sc start EventLog >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" echo sc-start-EventLog-exit=%ERRORLEVEL% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\sc.exe" echo sc-start-EventLog-exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
echo [END prep-verdict] >> "%WinDir%\Temp\prep-verdict.txt"
rem Input runtime probe (diag-audio-probe.md S2.2): the display pager must
rem start DETACHED (it waits for [END input-probe] then pages 20
rem lines/page, 5s/page, and must not block the startup chain). Repair-28:
rem the probe ITSELF now also starts DETACHED -- it is a diagnostic tool
rem and must never gate the shell. Runs 146-149 proved the old shape
rem fatal: prep.cmd blocked on the synchronous `call input-probe.cmd`,
rem so the shell (the next LaunchApps item) never got its turn while
rem the probe + 129-page paging ran past the 12-min boot window, and
rem run 149 BIOS showed no desktop in ~20 min of observation although
rem the probe had finished (PROBE-END paged). The probe now runs
rem concurrently with the desktop; the pager pages it on the desktop
rem and the verifier waits for PROBE-END + the probe console to close
rem before the interaction suite, so a slow probe only delays the
rem gates, never the desktop. Order matters: show first (detached),
rem probe second (detached). A detached DISPLAY console / detached
rem probe is not a detached shell (run 49 lesson does not apply:
rem the shell is still the last LaunchApps item and holds the session
rem open).
rem Content-gates-repair-34: the probe console starts MINIMIZED
rem (`start /min`). Z-order puts the later-started window on top, so
rem the probe console (started second) covered the pager for the
rem whole probe run -- run 150 UEFI shot 348 frames with ZERO
rem distinct pages and run 155 BIOS shot 245 probe-tail frames with
rem probe_pages=[] and no PROBE-PAGE header in any of them, because
rem the pager was paging behind the probe console the entire time.
rem Minimized, the probe console is only a taskbar icon and cannot
rem cover anything; the pager (started first, normal window) is
rem then the visible window, and the probe's own output goes to the
rem log file anyway, so nothing is lost. This holds even when the
rem probe itself is stuck: the pager keeps paging its partial log
rem + segments digest, so the stuck point stays readable.
rem repair-67: the probe no longer auto-starts at boot (user
rem real-PE report 2026-12-14: probe windows on the desktop,
rem slow boot). CI triggers micpe-probe-run.cmd after the
rem desktop appears; normal boots never show a probe window.
rem repair-69: give sppsvc a bounded head start before the
rem probe measures SLOpen (run 202 SPPRUN timeout).
for /L %%i in (1,1,45) do (
  sc query sppsvc | find "RUNNING" >nul && goto sppdone
  ping -n 3 127.0.0.1 >nul
)
:sppdone
sc query sppsvc | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
rem repair-73: Office licensing routes through osppsvc, not
rem sppsvc (run 207: SPPRUN running yet SLOpen still
rem 0xC0000022). Give osppsvc the same bounded head start and
rem record both states.
for /L %%i in (1,1,45) do (
  sc query osppsvc | find "RUNNING" >nul && goto osppdone
  ping -n 3 127.0.0.1 >nul
)
:osppdone
rem repair-78: restart osppsvc once sppsvc is RUNNING
rem (run 212: sppsvc running, osppsvc exit 2 from its
rem early start), then record /dstatus.
sc stop osppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
sc start osppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
ping -n 6 127.0.0.1 >nul
if exist "%WinDir%\System32\cscript.exe" cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /dstatus >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc query osppsvc | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
findstr /I /C:"OSPP" /C:"inslic" /C:"LICENSE" "%WinDir%\Temp\MICPE-startnet.log" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
rem repair-76: SPP state into prep-verdict (run 210 lost the
rem SPPRUN/SLOpen evidence to pager races; prep-verdict is the
rem reliably captured frame). Service states + token store.
sc queryex sppsvc | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc queryex sppsvc | find "WIN32_EXIT_CODE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc queryex osppsvc | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc queryex osppsvc | find "WIN32_EXIT_CODE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
dir /b "%WinDir%\System32\spp\store\2.0" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
if exist "%WinDir%\System32\spp\store\2.0\tokens.dat" (echo SPP-TOKENS: PRESENT >> "%WinDir%\Temp\prep-verdict.txt") else (echo SPP-TOKENS: ABSENT >> "%WinDir%\Temp\prep-verdict.txt")
if exist "%WinDir%\System32\spp\store\2.0\tokens.dat" (echo SPP-TOKENS-AFTER-RESTART155: PRESENT >> "%WinDir%\Temp\prep-verdict.txt") else (echo SPP-TOKENS-AFTER-RESTART155: ABSENT >> "%WinDir%\Temp\prep-verdict.txt")
echo prep-done %DATE% %TIME% > "%WinDir%\Temp\prep-done.flag"
rem content-gates-repair-5 FIX-IME-5B: second ctfmon survival checkpoint
rem (~+35s after the probe is LAUNCHED -- repair-28: the probe runs
rem detached, so this check no longer waits for the probe to return;
rem it brackets ctfmon survival from launch, and probe S10/S19 cover
rem the death window in detail). Together with the +5s check above
rem this brackets the death window: alive at +5s but dead here means it
rem died in between; dead at both means it never survived startup.
rem content-gates-repair-6 FIX-IME-6B: full tasklist table, not /FI.
tasklist >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
tasklist | find /I "ctfmon.exe" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem content-gates-repair-7 R7-IME-1: verdict after the table (same tail
rem reason as the +5s check above).
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-ALIVE %TIME% >> "%WinDir%\Temp\MICPE-startnet.log" || echo CTFMON-DEAD %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
rem content-gates-repair-7 W-8: the +35s marker used to be echoed BEFORE
rem the table dump, so the 25-40 line table pushed it out of the last
rem frame (run 121 startnet-log-2.png). It now goes after the table,
rem second-to-last in the log, so it is in frame with `prep done`.
echo ctfmon +35s check done %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
if not exist "%WinDir%\System32\MICPE\MICPE-Shell\MICPE-Shell.exe" (
  echo MICPE-Shell.exe missing; dropping to cmd for diagnosis >> "%WinDir%\Temp\MICPE-startnet.log"
  echo MICPE-Shell.exe missing; dropping to cmd for diagnosis
  rem Foreground interactive cmd: this script blocks here, so the
  rem [LaunchApps] chain never advances to the missing shell entry and
  rem the session stays alive for diagnosis. Exiting this cmd lets the
  rem chain advance and the session end.
  cmd.exe
  goto :EOF
)
echo MICPE startnet: prep done, shell is the last LaunchApps item >> "%WinDir%\Temp\MICPE-startnet.log"
:EOF
