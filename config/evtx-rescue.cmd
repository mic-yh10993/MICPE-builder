@echo off
rem repair-190: event-log rescue loop, launched detached by
rem prep-bg.cmd. A winlogon/DWM hang loses the RAM-disk evtx on
rem reboot, so copy System/Application logs (plus prep verdicts)
rem to every writable non-X: volume every ~60s. No persistent
rem volume = silent no-op (never blocks, never formats anything;
rem CI pre-formats its harness disk, a user second disk or shared
rem folder works as-is).
:rescue190loop
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
  if exist %%D:\ (
    mkdir %%D:\MICPE-LOGS 2>nul
    copy /y "%WinDir%\System32\winevt\Logs\System.evtx" %%D:\MICPE-LOGS\System.evtx >nul 2>&1
    copy /y "%WinDir%\System32\winevt\Logs\Application.evtx" %%D:\MICPE-LOGS\Application.evtx >nul 2>&1
    copy /y "%WinDir%\Temp\prep-verdict.txt" %%D:\MICPE-LOGS\prep-verdict.txt >nul 2>&1
    copy /y "%WinDir%\Temp\MICPE-startnet.log" %%D:\MICPE-LOGS\MICPE-startnet.log >nul 2>&1
    copy /y "%WinDir%\Temp\com-probe-dwm190.txt" %%D:\MICPE-LOGS\com-probe-dwm190.txt >nul 2>&1
    copy /y "%WinDir%\Temp\com-probe-spp186.txt" %%D:\MICPE-LOGS\com-probe-spp186.txt >nul 2>&1
    rem repair-207: shell diagnostics (user VMware run 350: the
    rem shell hang's key evidence, micpe-open.log tail, never
    rem reached the rescue volume). The shell writes to its
    rem %TEMP% (profile Temp); copy from both Temp locations.
    copy /y "%WinDir%\Temp\micpe-open.log" %%D:\MICPE-LOGS\micpe-open.log >nul 2>&1
    copy /y "%WinDir%\Temp\micpe-crash.log" %%D:\MICPE-LOGS\micpe-crash.log >nul 2>&1
    copy /y "%WinDir%\Temp\micpe-watchdog.log" %%D:\MICPE-LOGS\micpe-watchdog.log >nul 2>&1
    copy /y "%USERPROFILE%\AppData\Local\Temp\micpe-open.log" %%D:\MICPE-LOGS\micpe-open.log >nul 2>&1
    copy /y "%USERPROFILE%\AppData\Local\Temp\micpe-crash.log" %%D:\MICPE-LOGS\micpe-crash.log >nul 2>&1
    copy /y "%USERPROFILE%\AppData\Local\Temp\micpe-watchdog.log" %%D:\MICPE-LOGS\micpe-watchdog.log >nul 2>&1
    copy /y "%WinDir%\Temp\input-probe.log" %%D:\MICPE-LOGS\input-probe.log >nul 2>&1
    rem repair-208bh: SPP241 trigger verdicts + browser
    rem extraction evidence.
    copy /y "%WinDir%\Temp\input-probe-verdicts.log" %%D:\MICPE-LOGS\input-probe-verdicts.log >nul 2>&1
    copy /y "%WinDir%\Temp\micpe-browser.log" %%D:\MICPE-LOGS\micpe-browser.log >nul 2>&1
    copy /y "%WinDir%\Temp\micpe-browser-ready.txt" %%D:\MICPE-LOGS\micpe-browser-ready.txt >nul 2>&1
    copy /y "%WinDir%\Temp\mso99-probe.txt" %%D:\MICPE-LOGS\mso99-probe.txt >nul 2>&1
    rem repair-208bj: Directory association census +
    rem theme broadcast evidence.
    copy /y "%WinDir%\Temp\directory-assoc208.txt" %%D:\MICPE-LOGS\directory-assoc208.txt >nul 2>&1
    rem repair-209 batch1 compat smoke evidence.
    copy /y "%WinDir%\Temp\compat209.txt" %%D:\MICPE-LOGS\compat209.txt >nul 2>&1
    copy /y "%WinDir%\Temp\setup209.txt" %%D:\MICPE-LOGS\setup209.txt >nul 2>&1
    rem repair-209 batch5 service/network starter evidence.
    copy /y "%WinDir%\Temp\batch5-net.log" %%D:\MICPE-LOGS\batch5-net.log >nul 2>&1
    copy /y "%WinDir%\Temp\theme208.log" %%D:\MICPE-LOGS\theme208.log >nul 2>&1
    rem repair-208bk: browser MOZ_LOG/console/errorlevel.
    copy /y "%WinDir%\Temp\micpe-browser-console.log" %%D:\MICPE-LOGS\micpe-browser-console.log >nul 2>&1
    copy /y "%WinDir%\Temp\micpe-browser-errorlevel.txt" %%D:\MICPE-LOGS\micpe-browser-errorlevel.txt >nul 2>&1
    copy /y "%WinDir%\Temp\micpe-browser-moz.log" %%D:\MICPE-LOGS\micpe-browser-moz.log >nul 2>&1
    rem repair-208: com-probe full text (DWM203/EVT203 verdicts
    rem live here; run 357 console frames were polluted and the
    rem text never reached the rescue volume).
    copy /y "%WinDir%\Temp\com-probe.txt" %%D:\MICPE-LOGS\com-probe.txt >nul 2>&1
    copy /y "%WinDir%\Temp\com-probe-dwm190b.txt" %%D:\MICPE-LOGS\com-probe-dwm190b.txt >nul 2>&1
    rem repair-208aj: x86/media218/G0/SPP218 evidence. Run 396
    rem com-probe-x86.txt never reached rescue: this copy list
    rem lacked it, the verifier's direct copy only targeted
    rem C:, and the late dwm stage that runs the x86 probe
    rem was truncated. The verifier now also runs media218
    rem early; this loop is the guarantee either way.
    copy /y "%WinDir%\Temp\com-probe-x86.txt" %%D:\MICPE-LOGS\com-probe-x86.txt >nul 2>&1
    copy /y "%WinDir%\Temp\com-probe-media219.txt" %%D:\MICPE-LOGS\com-probe-media219.txt >nul 2>&1
    copy /y "%WinDir%\Temp\wmp219.txt" %%D:\MICPE-LOGS\wmp219.txt >nul 2>&1
    copy /y "%WinDir%\Temp\com-probe-media220.txt" %%D:\MICPE-LOGS\com-probe-media220.txt >nul 2>&1
    copy /y "%WinDir%\Temp\wmp220.txt" %%D:\MICPE-LOGS\wmp220.txt >nul 2>&1
    copy /y "%WinDir%\Temp\com-probe-media221.txt" %%D:\MICPE-LOGS\com-probe-media221.txt >nul 2>&1
    copy /y "%WinDir%\Temp\wmp221.txt" %%D:\MICPE-LOGS\wmp221.txt >nul 2>&1
    rem repair-208be: CLIP236 ClipSVC state sequence.
    copy /y "%WinDir%\Temp\clip236.txt" %%D:\MICPE-LOGS\clip236.txt >nul 2>&1
    rem repair-208aj (SPP218): SPP217 falsified ClipSVC-not-
    rem running; export the SPP provider events (Application
    rem log) and the Security-SPP operational channel state
    rem every loop so the store-validation verdict is in
    rem rescue even if the late verifier stages truncate.
    wevtutil qe Application /q:"*[System[Provider[@Name='Microsoft-Windows-Security-SPP']]]" /c:50 /f:text /rd:true > %%D:\MICPE-LOGS\spp-events218.txt 2>&1
    wevtutil gl Microsoft-Windows-Security-SPP/Operational > %%D:\MICPE-LOGS\spp-channel218.txt 2>&1
    wevtutil qe Microsoft-Windows-Security-SPP/Operational /c:50 /f:text /rd:true >> %%D:\MICPE-LOGS\spp-channel218.txt 2>&1
    copy /y "%WinDir%\Temp\shell-watch.log" %%D:\MICPE-LOGS\shell-watch.log >nul 2>&1
    copy /y "%WinDir%\Temp\pecmd208.log" %%D:\MICPE-LOGS\pecmd208.log >nul 2>&1
    copy /y "%WinDir%\Temp\sas-fired.log" %%D:\MICPE-LOGS\sas-fired.log >nul 2>&1
    rem repair-208h: new-folder dir listing text (gate reads
    rem rescued text instead of garbled console OCR).
    copy /y "%WinDir%\Temp\newfolder-dir.txt" %%D:\MICPE-LOGS\newfolder-dir.txt >nul 2>&1
    copy /y "%USERPROFILE%\AppData\Local\Temp\newfolder-dir.txt" %%D:\MICPE-LOGS\newfolder-dir.txt >nul 2>&1
    rem repair-208j: shortcut listing text (gate reads rescued
    rem text instead of garbled console OCR).
    copy /y "%WinDir%\Temp\shortcuts-list.txt" %%D:\MICPE-LOGS\shortcuts-list.txt >nul 2>&1
    rem repair-208m (EVT206): the service's own view of its
    rem channels/publishers, captured once for the EVT206
    rem discriminator (synthesized channels still unopenable).
    if not exist %%D:\MICPE-LOGS\wevtutil-el.txt wevtutil el > %%D:\MICPE-LOGS\wevtutil-el.txt 2>&1
    if not exist %%D:\MICPE-LOGS\wevtutil-gl-system.txt wevtutil gl System > %%D:\MICPE-LOGS\wevtutil-gl-system.txt 2>&1
    if not exist %%D:\MICPE-LOGS\wevtutil-ep.txt wevtutil ep > %%D:\MICPE-LOGS\wevtutil-ep.txt 2>&1
    if not exist %%D:\MICPE-LOGS\wevtutil-gl-setup.txt wevtutil gl Setup > %%D:\MICPE-LOGS\wevtutil-gl-setup.txt 2>&1
    if not exist %%D:\MICPE-LOGS\wevtutil-gl-kboot.txt wevtutil gl Microsoft-Windows-Kernel-Boot/Operational > %%D:\MICPE-LOGS\wevtutil-gl-kboot.txt 2>&1
    if not exist %%D:\MICPE-LOGS\sc-eventlog.txt sc qc EventLog > %%D:\MICPE-LOGS\sc-eventlog.txt 2>&1
  )
)
ping -n 61 127.0.0.1 >nul
goto rescue190loop
