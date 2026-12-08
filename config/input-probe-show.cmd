@echo off
rem MICPE input-probe screen display - DIAGNOSTIC ONLY, bisect/input-screen-probe.
rem
rem Why this exists: the probe log (X:\Windows\Temp\input-probe.log) cannot
rem come back over COM1 (run 104: serial.log empty, PROBE-MARKER 0 times;
rem WinPE serial may be unenumerated) and QMP keyboard/mouse input is dead
rem in the guest below win32k (run 48052788507: both input-send-event and
rem HMP sendkey typed into a bare cmd with zero echo; mouse drag also dead),
rem so qemu_verify.py cannot open a cmd and type the log. The prep console
rem itself is not visible during boot either (run 104 BIOS frames 006-007
rem are pure black while prep runs). This script is therefore started
rem DETACHED from prep.cmd (start "" ...) so its own console window survives
rem the shell starting and stays visible on the desktop; it waits 75s for
rem the desktop to settle, then pages the log 12 lines at a time, 25s per
rem page (the qemu_verify probe loop screenshots every ~19s, so a 25s page
rem is guaranteed at least one frame), and closes itself after the last
rem page plus a 30s hold on the PROBE-END page.
rem
rem Paging is done with findstr /N line numbers and a per-line subroutine
rem call: no delayed expansion anywhere (so '!' in setupapi "!!!" lines
rem survives), and the echo happens inside the FOR body (so '&' in PnP
rem device IDs like ACPI\PNP0303\4&... is not re-parsed as a separator).
setlocal
set "LOG=%WinDir%\Temp\input-probe.log"
ping -n 76 127.0.0.1 >nul 2>&1
if not exist "%LOG%" (
  echo INPUT-PROBE.LOG MISSING
  ping -n 61 127.0.0.1 >nul 2>&1
  endlocal
  exit /b 0
)
set LINES=0
for /f %%L in ('findstr /N "^" "%LOG%"') do set /a LINES+=1
set /a PAGES=(LINES+11)/12
if %PAGES% LSS 1 set PAGES=1
set PAGE=1
set /a PAGE_END=12
cls
echo === PROBE-PAGE 1/%PAGES% ===
for /f "tokens=1* delims=:" %%N in ('findstr /N "^" "%LOG%"') do (
  echo(%%O
  call :maybe_break %%N
)
echo === PROBE-END ===
ping -n 31 127.0.0.1 >nul 2>&1
endlocal
exit /b 0

:maybe_break
if "%~1"=="%PAGE_END%" if %~1 LSS %LINES% (
  set /a PAGE+=1
  set /a PAGE_END+=12
  ping -n 26 127.0.0.1 >nul 2>&1
  cls
  echo === PROBE-PAGE %PAGE%/%PAGES% ===
)
exit /b 0
