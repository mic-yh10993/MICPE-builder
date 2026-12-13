@echo off
rem MICPE shell launch wrapper (content-gates-repair-46).
rem
rem Run 173: MICPE-Shell.exe (v0.5.0 PExplorer core) exited within
rem seconds of launch on both firmwares; it was the last winpeshl
rem LaunchApps item, so the chain ended and WinPE rebooted (QEMU
rem exit 0, guest-reset) with zero shell evidence captured. This
rem wrapper is now the last LaunchApps item instead:
rem   1. launches the shell with -winpe (the core's PE mode:
rem      forces startup_desktop, sets _isWinPE; without it desktop
rem      creation depends on GetShellWindow()==0),
rem   2. waits for it (start /wait) and records exit code + times,
rem   3. on exit dumps tasklist + recent Application errors
rem      (WER fault module/offset) to shell-watch.log,
rem   4. types the log to this console (the verifier's boot frames
rem      OCR it) and HOLDS the session open, so a dead shell no
rem      longer takes the whole attempt down with it.
rem A healthy shell never returns from start /wait, so the hold
rem loop is unreachable in the good case.
set SHLOG=%WinDir%\Temp\shell-watch.log
echo SHELLWATCH start %DATE% %TIME% >> "%SHLOG%"
echo SHELLWATCH launch: MICPE-Shell.exe -winpe >> "%SHLOG%"
start /wait "" "%WinDir%\System32\MICPE\MICPE-Shell\MICPE-Shell.exe" -winpe
echo SHELLWATCH exit=%ERRORLEVEL% %DATE% %TIME% >> "%SHLOG%"
tasklist >> "%SHLOG%" 2>&1
if exist "%WinDir%\System32\wevtutil.exe" wevtutil qe Application /c:20 /rd:true /f:text >> "%SHLOG%" 2>&1
echo SHELLWATCH holding session for diagnosis >> "%SHLOG%"
type "%SHLOG%"
:hold
ping -n 30 127.0.0.1 >nul 2>&1
echo SHELLWATCH-HOLD %TIME%
goto :hold
