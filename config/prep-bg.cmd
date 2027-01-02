@echo off
rem repair-156: background licensing prep, launched DETACHED by
rem prep.cmd after the shell-critical steps. Everything here may
rem wait on services/WMI/SPP; a wait-type hang (VMware, run 291
rem image: Windows spinner, cursor, then nothing at CPU 0) must
rem never gate the desktop. Every service start/stop is bounded:
rem launched detached, then polled for at most ~20s, then the
rem script proceeds regardless and records the STATE line.
rem Step markers go to the startnet log and the console so a
rem hang point is readable from a screenshot or the log tail.
echo [STEP156] prep-bg begin %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
echo PREPBG-BEGIN %TIME% >> "%WinDir%\Temp\prep-verdict.txt"
rem dwm215: early DWM census (Manual tier only) at prep-bg
rem begin, before audio/EventLog/SPP delays; read-only
rem 208/211/213 capped session<=1, no dwm launch arms.
rem Captures dwm proc/token before winlogon respawn loop
rem explodes sessions (run542 sessions 1..26+, census
rem truncated). Late full probe below unchanged.
set DWM215TIER=
if exist "%WinDir%\System32\MICPE\dwm-tier.txt" set /p DWM215TIER=<"%WinDir%\System32\MICPE\dwm-tier.txt"
if /I "%DWM215TIER%"=="Manual" (
  echo DWM215-EARLY-START %TIME% >> "%WinDir%\Temp\prep-verdict.txt"
  if exist "%WinDir%\System32\com-probe.exe" "%WinDir%\System32\com-probe.exe" dwm215 > "%WinDir%\Temp\com-probe-dwm215-early.txt" 2>&1
  echo DWM215-EARLY-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
  findstr /I "DWM215 DWM208-VERDICT DWM211-VERDICT DWM213-VERDICT DWM213-PROC DWM208-PROC" "%WinDir%\Temp\com-probe-dwm215-early.txt" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
  echo DWM215-EARLY-DONE %TIME% >> "%WinDir%\Temp\prep-verdict.txt"
)
rem repair-161 (moved from prep.cmd, bounded): audio + event log.
echo [STEP156] audio-start %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
start /b sc start AudioEndpointBuilder >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query AudioEndpointBuilder | find "RUNNING" >nul && goto aeb156done & ping -n 2 127.0.0.1 >nul )
:aeb156done
sc query AudioEndpointBuilder | find "STATE" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo sc-start-AudioEndpointBuilder-exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
start /b sc start Audiosrv >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query Audiosrv | find "RUNNING" >nul && goto aud156done & ping -n 2 127.0.0.1 >nul )
:aud156done
sc query Audiosrv | find "STATE" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo sc-start-Audiosrv-exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
rem repair-166: user VMware forensics -- EventLog RUNNING
rem but winevt\Logs holds ZERO .evtx files and gli System
rem reports file-not-found: the service never created its
rem channel files (Logs dir ACL in the PE base denies the
rem LocalService account the service runs as). Grant the
rem dir, restart the service bounded, and verdict whether
rem System.evtx materializes.
if not exist "%WinDir%\System32\winevt\Logs" mkdir "%WinDir%\System32\winevt\Logs" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem repair-193: SID-form grants (localized account names may not
rem resolve under icacls on a zh-CN PE; run 339 Logs stayed empty
rem and every EvtQuery failed gle=2). *S-1-5-19 = LocalService
rem (the EventLog service account), *S-1-5-18 = SYSTEM.
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\winevt\Logs" /grant "*S-1-5-19:(OI)(CI)F" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-6:(OI)(CI)F" /grant "*S-1-1-0:(OI)(CI)F" /T >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\winevt" /grant "*S-1-5-6:(OI)(CI)F" /grant "*S-1-1-0:(OI)(CI)F" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo EVTLOG193-ICACLS-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\winevt\Logs" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc qc EventLog >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc query EventLog | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
wevtutil gl System >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo EVTLOG193-GL-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
rem repair-194: run 341 gl exit=2 with icacls exit=0. Force the
rem channel open (sl /e:true) and capture gli + service state.
wevtutil sl System /e:true >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo EVTLOG194-SL-SYSTEM-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
wevtutil sl Application /e:true >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo EVTLOG194-SL-APP-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
wevtutil gli System >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo EVTLOG194-GLI-SYSTEM-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
rem repair-195: write-restricted service token needs restricted-SID
rem grants (applied above); restart EventLog after the grant and
rem capture STATE + channel-open verdicts.
rem repair-208r (EVT209): grant LocalService SeRestorePrivilege +
rem SeTakeOwnershipPrivilege via LSA BEFORE the restart, so the
rem rebuilt service token (filtered to the build-time extended
rem RequiredPrivileges) can create .evtx files with the
rem ChannelAccess owner. Runtime LSA only: the 208q offline
rem SECURITY-hive edit black-screened run 378.
if exist "%WinDir%\System32\com-probe.exe" "%WinDir%\System32\com-probe.exe" evt-grant209 >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo EVT209-GRANT-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
sc stop EventLog >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query EventLog | find "STOPPED" >nul && goto evl195stop & ping -n 2 127.0.0.1 >nul )
:evl195stop
sc start EventLog >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query EventLog | find "RUNNING" >nul && goto evl195run & ping -n 2 127.0.0.1 >nul )
:evl195run
sc query EventLog | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo EVTLOG195-RESTART-DONE >> "%WinDir%\Temp\prep-verdict.txt"
wevtutil gli System >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo EVTLOG195-GLI-AFTER-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
dir "%WinDir%\System32\winevt\Logs" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo PB195-EVTLOG-DONE >> "%WinDir%\Temp\prep-verdict.txt"
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\winevt\Logs" | findstr /I "S-1-5" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
start /b sc stop EventLog >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query EventLog | find "STOPPED" >nul && goto evlstop166done & ping -n 2 127.0.0.1 >nul )
:evlstop166done
start /b sc start EventLog >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query EventLog | find "RUNNING" >nul && goto evl156done & ping -n 2 127.0.0.1 >nul )
:evl156done
sc query EventLog | find "STATE" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo sc-start-EventLog-exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
ping -n 11 127.0.0.1 >nul
rem repair-193: clearing a channel forces the service to open (and
rem create) its log file; record the outcome either way.
wevtutil cl System >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo EVTLOG193-CL-SYSTEM-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
wevtutil cl Application >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo EVTLOG193-CL-APP-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
ping -n 6 127.0.0.1 >nul
dir "%WinDir%\System32\winevt\Logs" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
if exist "%WinDir%\System32\winevt\Logs\System.evtx" (echo EVTLOG166-EVTX-PRESENT >> "%WinDir%\Temp\prep-verdict.txt") else (echo EVTLOG166-EVTX-ABSENT >> "%WinDir%\Temp\prep-verdict.txt")
wevtutil qe System /c:1 /f:text >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo EVTLOG193-QE-SYSTEM-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
rem repair-60/134/135 (moved): Winmgmt + namespace grant +
rem CIMWin32 provider registration before the SPP services.
start /b sc start Winmgmt >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,15) do ( sc query Winmgmt | find "RUNNING" >nul && goto winmgmt156done & ping -n 2 127.0.0.1 >nul )
:winmgmt156done
sc query Winmgmt | find "STATE" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo [STEP156] wmi-sec %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\wmi-sec.vbs" cscript //nologo "%WinDir%\System32\wmi-sec.vbs" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo wmi-sec exit=%ERRORLEVEL% >> "%WinDir%\Temp\MICPE-startnet.log"
echo wmi-sec exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
echo [STEP156] mofcomp-cimwin32 %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\wbem\mofcomp.exe" if exist "%WinDir%\System32\wbem\cimwin32.mof" "%WinDir%\System32\wbem\mofcomp.exe" "%WinDir%\System32\wbem\cimwin32.mof" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo wmi-mofcomp-cimwin32 exit=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
echo [STEP156] mofcomp-sppwmi %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
start /b sc start KeyIso >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query KeyIso | find "RUNNING" >nul && goto keyiso156done & ping -n 2 127.0.0.1 >nul )
:keyiso156done
if exist "%WinDir%\System32\sc.exe" if exist "%WinDir%\System32\wbem\mofcomp.exe" "%WinDir%\System32\wbem\mofcomp.exe" "%WinDir%\System32\wbem\sppwmi.mof" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo [STEP156] mofcomp-osppwmi %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\wbem\mofcomp.exe" if exist "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.MOF" "%WinDir%\System32\wbem\mofcomp.exe" "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.MOF" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo [STEP156] sppsvc-start %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
start /b sc start sppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,15) do ( sc query sppsvc | find "RUNNING" >nul && goto sppsvc156done & ping -n 2 127.0.0.1 >nul )
:sppsvc156done
sc query sppsvc | find "STATE" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo [STEP156] osppsvc-start %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
start /b sc start osppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,15) do ( sc query osppsvc | find "RUNNING" >nul && goto osppsvc156done & ping -n 2 127.0.0.1 >nul )
:osppsvc156done
sc query osppsvc | find "STATE" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo [STEP156] cryptsvc-start %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
start /b sc start CryptSvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query CryptSvc | find "RUNNING" >nul && goto crypt156done & ping -n 2 127.0.0.1 >nul )
:crypt156done
ping -n 16 127.0.0.1 >nul 2>&1
rem repair-155 (moved, bounded): restart sppsvc with CryptSvc up.
echo [STEP156] sppsvc-restart155 %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
start /b sc stop sppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query sppsvc | find "STOPPED" >nul && goto sppstop156done & ping -n 2 127.0.0.1 >nul )
:sppstop156done
ping -n 4 127.0.0.1 >nul 2>&1
start /b sc start sppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,15) do ( sc query sppsvc | find "RUNNING" >nul && goto spprestart156done & ping -n 2 127.0.0.1 >nul )
:spprestart156done
echo sppsvc-restart155 done >> "%WinDir%\Temp\MICPE-startnet.log"
rem repair-58 (moved): install Office licenses; marker per file
rem so a blocking inslic is identifiable in the log tail.
echo [STEP156] inslic %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
rem repair-208: inslic fast-fail. Run 350 verdict: the inslic
rem block burned 92s while SPP-TOKENS stayed ABSENT (store not
rem initialized, licenses cannot land). Skip the loop when the
rem token store is absent; one dstatus below still records SPP
rem state for the Word conviction chain.
if exist "%WinDir%\System32\spp\store\2.0\tokens.dat" (
  for %%F in ("%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\Licenses\*.xrm-ms") do (
    echo [STEP156] inslic %%~nxF %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
    cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /inslic:"%%F" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
  )
) else (
  echo INSLIC208-SKIP-STORE-DOWN %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
  echo INSLIC208-SKIP-STORE-DOWN >> "%WinDir%\Temp\prep-verdict.txt"
)
rem repair-208ah (SPP216): run 394 SPP215 -- sppsvc restart
rem alone did not clear SLOpen 0xC0020036; ClipSVC and
rem LicenseManager were both STOPPED (state=1) and
rem tokens.dat had ballooned to 2,768,912 B. Start ClipSVC
rem then LicenseManager BEFORE the 208ag sppsvc/osppsvc
rem restart below, so the trusted store activates with its
rem licensing neighbours up. Bounded polls only; a failed
rem start is logged to startnet + prep-verdict, never blocks.
echo [STEP208ah] spp216-clip-lic-start %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
rem repair-208ai (SPP217): run 395 prep log shows ClipSVC DID
rem reach RUNNING here (PID present) and was STOPPED only by
rem probe time -- started-then-exited/idle-stopped, not a
rem start failure. Record the real sc start gle (synchronous
rem sc start, next-line %ERRORLEVEL%), the service config
rem (sc qc: start type / binary / dependencies) and the full
rem queryex (exit codes + PID) so the exit is attributable.
rem prep-bg is detached; a slow sc start delays only prep-bg.
sc qc ClipSVC >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
sc start ClipSVC >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
set SPP217GLE=%ERRORLEVEL%
echo SPP217-PREP-CLIPSVC-START-GLE=%SPP217GLE% %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
echo SPP217-PREP-CLIPSVC-START-GLE=%SPP217GLE% >> "%WinDir%\Temp\prep-verdict.txt"
for /L %%i in (1,1,10) do ( sc query ClipSVC | find "RUNNING" >nul && goto cliprun208ah & ping -n 2 127.0.0.1 >nul )
:cliprun208ah
sc queryex ClipSVC >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
sc query ClipSVC | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo SPP216-PREP-CLIPSVC-DONE %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
sc qc LicenseManager >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
sc start LicenseManager >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
set SPP217GLE=%ERRORLEVEL%
echo SPP217-PREP-LICENSEMANAGER-START-GLE=%SPP217GLE% %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
echo SPP217-PREP-LICENSEMANAGER-START-GLE=%SPP217GLE% >> "%WinDir%\Temp\prep-verdict.txt"
for /L %%i in (1,1,10) do ( sc query LicenseManager | find "RUNNING" >nul && goto licrun208ah & ping -n 2 127.0.0.1 >nul )
:licrun208ah
sc queryex LicenseManager >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
sc query LicenseManager | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo SPP216-PREP-LICENSEMANAGER-DONE %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
echo SPP216-PREP-CLIP-LIC-DONE >> "%WinDir%\Temp\prep-verdict.txt"
rem repair-208ag (SPP215): run 393 tokens.dat now generates
rem (size=16452) yet SLOpen stays 0xC0020036 -- sppsvc may be
rem holding its pre-store uninitialized state. Restart sppsvc
rem and osppsvc once after inslic so both re-read the store.
rem Bounded polls only; a failed restart is logged, never
rem blocks prep-bg or the shell (detached chain, repair-156).
echo [STEP208ag] spp-restart208ag %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
start /b sc stop sppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query sppsvc | find "STOPPED" >nul && goto sppstop208ag & ping -n 2 127.0.0.1 >nul )
:sppstop208ag
start /b sc start sppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,15) do ( sc query sppsvc | find "RUNNING" >nul && goto spprun208ag & ping -n 2 127.0.0.1 >nul )
:spprun208ag
sc query sppsvc | find "STATE" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
start /b sc stop osppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query osppsvc | find "STOPPED" >nul && goto osppstop208ag & ping -n 2 127.0.0.1 >nul )
:osppstop208ag
start /b sc start osppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,15) do ( sc query osppsvc | find "RUNNING" >nul && goto ospprun208ag & ping -n 2 127.0.0.1 >nul )
:ospprun208ag
sc query osppsvc | find "STATE" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
echo SPP215-PREP-RESTART208AG-DONE %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
echo SPP215-PREP-RESTART208AG-DONE >> "%WinDir%\Temp\prep-verdict.txt"
echo [STEP156] dstatus %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /dstatus >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem repair-69/73 (moved): bounded RUNNING head starts.
for /L %%i in (1,1,45) do (
  sc query sppsvc | find "RUNNING" >nul && goto sppdone
  ping -n 3 127.0.0.1 >nul
)
:sppdone
sc query sppsvc | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
for /L %%i in (1,1,45) do (
  sc query osppsvc | find "RUNNING" >nul && goto osppdone
  ping -n 3 127.0.0.1 >nul
)
:osppdone
rem repair-78 (moved, bounded): restart osppsvc once sppsvc runs.
echo [STEP156] osppsvc-restart %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
start /b sc stop osppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query osppsvc | find "STOPPED" >nul && goto osppstop156done & ping -n 2 127.0.0.1 >nul )
:osppstop156done
start /b sc start osppsvc >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,15) do ( sc query osppsvc | find "RUNNING" >nul && goto ospprestart156done & ping -n 2 127.0.0.1 >nul )
:ospprestart156done
ping -n 6 127.0.0.1 >nul
if exist "%WinDir%\System32\cscript.exe" cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /dstatus >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc query osppsvc | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
findstr /I /C:"OSPP" /C:"inslic" /C:"LICENSE" "%WinDir%\Temp\MICPE-startnet.log" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
rem repair-76 (moved): SPP state into prep-verdict.
sc queryex sppsvc | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc queryex sppsvc | find "WIN32_EXIT_CODE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc queryex osppsvc | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
sc queryex osppsvc | find "WIN32_EXIT_CODE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
dir /b "%WinDir%\System32\spp\store\2.0" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
if exist "%WinDir%\System32\spp\store\2.0\tokens.dat" (echo SPP-TOKENS: PRESENT >> "%WinDir%\Temp\prep-verdict.txt") else (echo SPP-TOKENS: ABSENT >> "%WinDir%\Temp\prep-verdict.txt")
if exist "%WinDir%\System32\spp\store\2.0\tokens.dat" (echo SPP-TOKENS-AFTER-RESTART155: PRESENT >> "%WinDir%\Temp\prep-verdict.txt") else (echo SPP-TOKENS-AFTER-RESTART155: ABSENT >> "%WinDir%\Temp\prep-verdict.txt")
echo [STEP156] prep-bg done %TIME% >> "%WinDir%\Temp\MICPE-startnet.log"
rem repair-178: install the HID keyboard driver packages
rem (bounded, detached) BEFORE the TIMS restart below, so
rem TabSvc sees a keyboard-class device arrival if its ALPC
rem port creation is device-gated. pnputil may be absent in
rem the PE base; drvload is the fallback. Result lines land
rem in prep-verdict (HID178).
if exist "%WinDir%\System32\pnputil.exe" (start /b pnputil /add-driver "%WinDir%\INF\keyboard.inf" /install >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1) else (echo HID178-PNPUTIL-ABSENT >> "%WinDir%\Temp\prep-verdict.txt")
if exist "%WinDir%\System32\pnputil.exe" (start /b pnputil /add-driver "%WinDir%\INF\input.inf" /install >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1)
ping -n 6 127.0.0.1 >nul
sc query kbdhid | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo HID178-DONE >> "%WinDir%\Temp\prep-verdict.txt"
rem repair-172: restart TextInputManagementService once the
rem service/PnP stack has settled. Run 308 ALPC167: the TabSvc
rem ALPC ports (Input\Public.AlpcPort\Server) do not exist in
rem QEMU (0xC000003A) although the same image composes Chinese
rem in VMware; a late bounded restart separates start-order
rem from a deterministic TabSvc init failure. Verdicts land in
rem prep-verdict.txt (TIMS172 lines).
start /b sc stop TextInputManagementService >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,10) do ( sc query TextInputManagementService | find "STOPPED" >nul && goto tims172stop & ping -n 2 127.0.0.1 >nul )
:tims172stop
start /b sc start TextInputManagementService >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,15) do ( sc query TextInputManagementService | find "RUNNING" >nul && goto tims172run & ping -n 2 127.0.0.1 >nul )
:tims172run
sc query TextInputManagementService | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo TIMS172-RESTART-DONE >> "%WinDir%\Temp\prep-verdict.txt"
echo PB195-TIMS-DONE >> "%WinDir%\Temp\prep-verdict.txt"
rem repair-190: event-log rescue loop (detached, unbounded by
rem design; each pass is bounded copies). Started before the
rem Manual DWM start so a dwm/winlogon hang still leaves logs.
start /b cmd /c "%WinDir%\System32\evtx-rescue.cmd"
echo DWM190-RESCUE-STARTED >> "%WinDir%\Temp\prep-verdict.txt"
rem repair-193: rescue self-test (run 339 harness disk stayed
rem empty -- prove drive visibility + one synchronous copy).
rem repair-194: runs 339/341 saw no C-H drive at all; capture
rem mountvol/diskpart state and try assigning a letter.
mountvol >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo list volume > "%WinDir%\Temp\rescue194-dp.txt"
diskpart /s "%WinDir%\Temp\rescue194-dp.txt" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo RESCUE194-DISKPART-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
for %%D in (C D E F G H) do if exist %%D:\ echo RESCUE193-DRIVE-%%D >> "%WinDir%\Temp\prep-verdict.txt"
for %%D in (C D E F G H) do if exist %%D:\ (
  mkdir %%D:\MICPE-LOGS 2>nul
  copy /y "%WinDir%\Temp\prep-verdict.txt" %%D:\MICPE-LOGS\prep-verdict.txt >nul 2>&1
  echo RESCUE193-COPY-%%D-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
  dir %%D:\MICPE-LOGS >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
)
rem repair-190 Manual tier: start dwm.exe after the shell is up.
rem OneCoreNoBootDWM keeps the base original, so winlogon never
rem gates logon on DWM; a failure here kills only dwm.exe and its
rem exit + Application-log fault stay readable. Bounded waits.
set DWM190TIER=
if exist "%WinDir%\System32\MICPE\dwm-tier.txt" set /p DWM190TIER=<"%WinDir%\System32\MICPE\dwm-tier.txt"
echo DWM190-TIER=%DWM190TIER% >> "%WinDir%\Temp\prep-verdict.txt"
if /I "%DWM190TIER%"=="Manual" call :dwm190manual
echo prep-bg-done %DATE% %TIME% > "%WinDir%\Temp\prep-bg-done.flag"
goto :eof
:dwm190manual
start /b sc start Themes >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
for /L %%i in (1,1,15) do ( sc query Themes | find "RUNNING" >nul && goto themes190done & ping -n 2 127.0.0.1 >nul )
:themes190done
sc query Themes | find "STATE" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
if exist "%WinDir%\System32\dwminit.dll" (echo DWM190-DWMINIT-IN-SYSTEM32=1 >> "%WinDir%\Temp\prep-verdict.txt") else (echo DWM190-DWMINIT-IN-SYSTEM32=0 >> "%WinDir%\Temp\prep-verdict.txt")
echo DWM190-MANUAL-START %TIME% >> "%WinDir%\Temp\prep-verdict.txt"
echo DWM214-MANUAL-DISABLED winlogon-chain-only >> "%WinDir%\Temp\prep-verdict.txt"
ping -n 16 127.0.0.1 >nul
tasklist | findstr /I "dwm.exe" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo DWM190-MANUAL-TASKLIST-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\prep-verdict.txt"
if exist "%WinDir%\System32\com-probe.exe" "%WinDir%\System32\com-probe.exe" > "%WinDir%\Temp\com-probe-dwm190.txt" 2>&1
findstr /I "DWM190 DWM204 DWM205 DWM206 DWM207 DWM208 DWM210 DWM211 DWM213 DWM215" "%WinDir%\Temp\com-probe-dwm190.txt" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
wevtutil qe Application /c:20 /rd:true /f:text > "%WinDir%\Temp\dwm190-app.txt" 2>&1
findstr /I /C:"dwm" /C:"1000" /C:"1001" "%WinDir%\Temp\dwm190-app.txt" >> "%WinDir%\Temp\prep-verdict.txt" 2>&1
echo DWM190-MANUAL-DONE >> "%WinDir%\Temp\prep-verdict.txt"
goto :eof
