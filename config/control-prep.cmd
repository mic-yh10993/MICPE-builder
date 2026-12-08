@echo off
rem Stock WinPE CONTROL prep - DIAGNOSTIC ONLY, bisect/input-control-probe.
rem Copied from MICPE config/prep.cmd with the MICPE-Shell.exe existence
rem check and all shell-related lines removed. What stays: start ctfmon
rem detached, start input-probe-show.cmd detached, call input-probe.cmd
rem synchronously. This script then EXITS; winpeshl.ini advances to the
rem LAST LaunchApps item, a foreground cmd.exe, which holds the WinPE
rem session open (run 49 lesson: session lifetime is tied to the last
rem LaunchApps item). No drivers added, no hive touched, no MICPE-Shell.
echo control startnet: %DATE% %TIME% > "%WinDir%\Temp\control-startnet.log"
if exist "%WinDir%\System32\ctfmon.exe" start "" "%WinDir%\System32\ctfmon.exe"
rem Diagnostic only: delayed log display (75s delay, 20 lines/page, 25s/page).
if exist "%WinDir%\System32\input-probe-show.cmd" start "" "%WinDir%\System32\input-probe-show.cmd"
rem Diagnostic only: input runtime probe, runs synchronously and must return.
if exist "%WinDir%\System32\input-probe.cmd" call "%WinDir%\System32\input-probe.cmd"
echo control startnet: prep done, foreground cmd.exe is the last LaunchApps item >> "%WinDir%\Temp\control-startnet.log"
:EOF
