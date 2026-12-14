@echo off
rem MICPE CI probe trigger (repair-67). Started by the QEMU
rem verifier via the Run dialog AFTER the desktop appears.
rem Waits for prep (post-shell service setup) to finish so
rem probe sections read settled state, then starts the
rem display pager and the probe detached, exactly as prep
rem used to do at boot.
set /a WAITED=0
:waitprep
if exist "%WinDir%\Temp\prep-done.flag" goto runprobe
if %WAITED% GEQ 48 goto runprobe
ping -n 6 127.0.0.1 >nul 2>&1
set /a WAITED+=1
goto waitprep
:runprobe
if exist "%WinDir%\System32\input-probe-show.cmd" start "" "%WinDir%\System32\input-probe-show.cmd"
if exist "%WinDir%\System32\input-probe.cmd" start /min "" "%WinDir%\System32\input-probe.cmd"
exit
