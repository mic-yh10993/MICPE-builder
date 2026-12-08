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
rem content-gates-repair-4 FIX-IME-1B: self-register the two COM DLLs
rem ctfmon needs (MsCtfMonitor task handler + language-bar classes).
rem WimBuilder2 does exactly this at PE startup; MICPE never did, so the
rem 3 CLSIDs were absent from the image and ctfmon exited within 5s
rem (run 118). Guarded both ways: regsvr32.exe itself is NOT confirmed
rem present in this PE (not in any file list), so a missing regsvr32 or
rem DLL must be visible in the startnet log, never silent. Log-only:
rem a failed registration must not block the startup chain.
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\Msutb.dll" "%WinDir%\System32\regsvr32.exe" /S "%WinDir%\System32\Msutb.dll" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\MsCtfMonitor.dll" "%WinDir%\System32\regsvr32.exe" /S "%WinDir%\System32\MsCtfMonitor.dll" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if not exist "%WinDir%\System32\regsvr32.exe" echo regsvr32.exe: ABSENT -- Msutb/MsCtfMonitor COM self-registration SKIPPED >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\regsvr32.exe" if not exist "%WinDir%\System32\Msutb.dll" echo Msutb.dll: ABSENT -- regsvr32 Msutb.dll SKIPPED >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\regsvr32.exe" if not exist "%WinDir%\System32\MsCtfMonitor.dll" echo MsCtfMonitor.dll: ABSENT -- regsvr32 MsCtfMonitor.dll SKIPPED >> "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\ctfmon.exe" start "" "%WinDir%\System32\ctfmon.exe"
rem ctfmon must be verified alive, not just started (diag-ime.md §6 P0-3):
rem run 111 had no evidence ctfmon ever lived. Wait 5s for it to init,
rem then log the tasklist match (find.exe exists in this PE; findstr.exe
rem does not). Log-only: a dead ctfmon must not block the startup chain.
ping -n 6 127.0.0.1 >nul 2>&1
tasklist | find /I "ctfmon.exe" >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem Audio: start the endpoint builder before the audio service (Audiosrv
rem depends on AudioEndpointBuilder). No sc query here: sc.exe prints
rem nothing in this PE (run 111 audio.png, run 108 probe-page-03 §4),
rem so startup is fire-and-log only; verification is reg/tasklist/pnputil
rem in qemu_verify.py, not sc. (diag-audio-probe.md §1.8 R-A1)
if exist "%WinDir%\System32\sc.exe" sc start AudioEndpointBuilder >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
if exist "%WinDir%\System32\sc.exe" sc start Audiosrv >> "%WinDir%\Temp\MICPE-startnet.log" 2>&1
rem Input runtime probe (diag-audio-probe.md §2.2): the display pager must
rem start DETACHED (it waits 75s then pages 20 lines/page, 25s/page, and
rem must not block the startup chain); the probe itself runs synchronously
rem via call so it finishes and writes its log before the shell starts.
rem Order matters: show first (detached), probe second (sync). A detached
rem DISPLAY console is not a detached shell (run 49 lesson does not apply:
rem the shell is still the last LaunchApps item and holds the session open).
if exist "%WinDir%\System32\input-probe-show.cmd" start "" "%WinDir%\System32\input-probe-show.cmd"
if exist "%WinDir%\System32\input-probe.cmd" call "%WinDir%\System32\input-probe.cmd"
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
