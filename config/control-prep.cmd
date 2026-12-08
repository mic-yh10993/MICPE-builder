@echo off
rem Stock WinPE CONTROL prep - DIAGNOSTIC ONLY, bisect/input-control-probe.
rem Copied from MICPE config/prep.cmd with the MICPE-Shell.exe existence
rem check and all shell-related lines removed. What stays: start ctfmon
rem detached, start input-probe-show.cmd detached, call input-probe.cmd
rem synchronously. This script then EXITS; winpeshl.ini advances to the
rem LAST LaunchApps item, the input-probe-show.cmd pager itself in the
rem foreground, which holds the WinPE session open while it pages the probe
rem log (run 49 lesson: session lifetime is tied to the last LaunchApps
rem item; run 2 lesson: a foreground cmd.exe as the last item covers the
rem detached pager console, so the pager itself must be the last item).
rem When the pager finishes and exits, the session ends and WinPE reboots;
rem the pages are already captured by then. No drivers added, no hive
rem touched, no MICPE-Shell.
echo control startnet: %DATE% %TIME% > "%WinDir%\Temp\control-startnet.log"
if exist "%WinDir%\System32\ctfmon.exe" start "" "%WinDir%\System32\ctfmon.exe"
rem Diagnostic only: input runtime probe, runs synchronously and must return.
rem The pager is NOT started detached here any more (run 2 lesson above);
rem it runs as the last LaunchApps item, after this script exits.
if exist "%WinDir%\System32\input-probe.cmd" call "%WinDir%\System32\input-probe.cmd"
echo control startnet: prep done, probe pager is the last LaunchApps item >> "%WinDir%\Temp\control-startnet.log"
:EOF
