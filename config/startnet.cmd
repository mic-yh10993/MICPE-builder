@echo off
rem MICPE native WinPE startup chain (no PECMD).
rem winpeshl.ini [LaunchApps] runs wpeinit.exe first, then this script via
rem cmd /c startnet.cmd. Apps in [LaunchApps] run in order and each waits
rem for the previous one to terminate (Microsoft Learn, Winpeshl.ini
rem Reference), so wpeinit has finished by the time this runs.
rem
rem ctfmon: the IME TIP only loads once ctfmon.exe runs (builder-26 lesson:
rem typing stayed Latin with no candidate window until ctfmon was started
rem explicitly). Started detached; the shell does not depend on it.
rem
rem LOGO: PECMD's LOGO splash has no native equivalent in this chain; boot
rem shows this console briefly until the shell draws the desktop. Known gap,
rem accepted for this round (see README).
rem
rem LINK: the shell release's PECMD.ini contains no LINK lines (only IFEX
rem hard-call links + SHEL), and the shell draws its own desktop icons;
rem Office Start-menu .lnk files are baked into the image at build time
rem (Build-MICPE.ps1), so no shortcut generation is needed here.
rem
rem Shell exit semantics: the shell is started in the foreground, so this
rem script waits for it. When the shell exits, startnet.cmd ends and WinPE
rem restarts, matching PECMD SHEL semantics. (Exit path not yet verified
rem in QEMU; the QEMU gate only proves startup.)
echo MICPE startnet: %DATE% %TIME% > "%WinDir%\Temp\MICPE-startnet.log"
if exist "%WinDir%\System32\ctfmon.exe" start "" "%WinDir%\System32\ctfmon.exe"
if not exist "%WinDir%\System32\MICPE\MICPE-Shell\MICPE-Shell.exe" (
  echo MICPE-Shell.exe missing; dropping to cmd for diagnosis >> "%WinDir%\Temp\MICPE-startnet.log"
  echo MICPE-Shell.exe missing; dropping to cmd for diagnosis
  cmd.exe
  goto :EOF
)
echo MICPE startnet: launching MICPE-Shell.exe >> "%WinDir%\Temp\MICPE-startnet.log"
"%WinDir%\System32\MICPE\MICPE-Shell\MICPE-Shell.exe"
echo MICPE startnet: shell exited with errorlevel %ERRORLEVEL% >> "%WinDir%\Temp\MICPE-startnet.log"
:EOF
