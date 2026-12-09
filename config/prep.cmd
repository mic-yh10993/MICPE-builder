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
echo [END prep-verdict] >> "%WinDir%\Temp\prep-verdict.txt"
rem content-gates-repair-7 R7-IME-3 (H1 control): start the Text Input
rem Management Service BEFORE ctfmon, so the TF_InitSystem handshake
rem cannot race a service that has not come up yet. sc.exe prints
rem nothing usable in this PE, so this line produces no readable
rem evidence of its own -- the verdict comes from the R1 CTFMON-ALIVE /
rem CTFMON-DEAD lines and the R4 exit-code probe.
if exist "%WinDir%\System32\sc.exe" sc start TextInputManagementService >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\ctfmon.exe" start "" "%WinDir%\System32\ctfmon.exe"
rem content-gates-repair-5 FIX-IME-5A: visible ctfmon survival evidence.
rem Run 119 proved "tasklist | find" prints NOTHING when ctfmon is dead,
rem so absence was invisible until a human read a screenshot.
rem Content-gates-repair-6 FIX-IME-6B: the /FI form that was supposed to
rem fix that is systemically unusable in this PE -- run 120 proved
rem `tasklist /FI` prints "无法识别搜索/筛选器" on all four channels
rem (prep +5s/+35s, probe §10, verifier), so the /FI lines are replaced
rem by a dump of the FULL tasklist table into the startnet log: the
rem table itself is the visible evidence (ctfmon line present = alive,
rem whole table present with no ctfmon line = dead). Two checkpoints:
rem +5s (same wait as before) and ~+35s after input-probe returns, so
rem the death window is bracketed instead of a single point.
rem Dependency presence is logged first: if a direct-chain DLL is missing
rem the loader popup (or its absence) is on record, not guessed offline.
if exist "%WinDir%\System32\MsCtfMonitor.dll" (echo ctfmon-dep MsCtfMonitor.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep MsCtfMonitor.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
if exist "%WinDir%\System32\msutb.dll" (echo ctfmon-dep msutb.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep msutb.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
if exist "%WinDir%\System32\msctf.dll" (echo ctfmon-dep msctf.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep msctf.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
if exist "%WinDir%\System32\InputService.dll" (echo ctfmon-dep InputService.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep InputService.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
if exist "%WinDir%\System32\TabSvc.dll" (echo ctfmon-dep TabSvc.dll: PRESENT >> "%WinDir%\Temp\MICPE-startnet.log") else (echo ctfmon-dep TabSvc.dll: ABSENT >> "%WinDir%\Temp\MICPE-startnet.log")
rem ctfmon must be verified alive, not just started (diag-ime.md §6 P0-3):
rem run 111 had no evidence ctfmon ever lived. Wait 5s for it to init,
rem then log the tasklist match (find.exe exists in this PE; findstr.exe
rem does not). Log-only: a dead ctfmon must not block the startup chain.
ping -n 6 127.0.0.1 >nul 2>&1
tasklist | find /I "ctfmon.exe" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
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
rem nothing in this PE (run 111 audio.png, run 108 probe-page-03 §4),
rem so startup is fire-and-log only; verification is reg/tasklist/pnputil
rem in qemu_verify.py, not sc. (diag-audio-probe.md §1.8 R-A1)
if exist "%WinDir%\System32\sc.exe" sc start AudioEndpointBuilder >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" sc start Audiosrv >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem content-gates-repair-5 FIX-WORD-1: start the event log service before
rem input-probe runs, so its §11 SideBySide export (and the verifier's
rem post-Word export) can actually open the Application log. Run 119
rem proved wevtutil itself runs but cannot open the log ("system cannot
rem find the file") because the service never started / no log file
rem exists yet. Fire-and-log only: sc.exe prints nothing usable here,
rem the wevtutil output itself is the proof.
if exist "%WinDir%\System32\sc.exe" sc start EventLog >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem Input runtime probe (diag-audio-probe.md §2.2): the display pager must
rem start DETACHED (it waits 75s then pages 20 lines/page, 25s/page, and
rem must not block the startup chain); the probe itself runs synchronously
rem via call so it finishes and writes its log before the shell starts.
rem Order matters: show first (detached), probe second (sync). A detached
rem DISPLAY console is not a detached shell (run 49 lesson does not apply:
rem the shell is still the last LaunchApps item and holds the session open).
if exist "%WinDir%\System32\input-probe-show.cmd" start "" "%WinDir%\System32\input-probe-show.cmd"
if exist "%WinDir%\System32\input-probe.cmd" call "%WinDir%\System32\input-probe.cmd"
rem content-gates-repair-5 FIX-IME-5B: second ctfmon survival checkpoint
rem (~+35s, after input-probe returns). Together with the +5s check above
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
