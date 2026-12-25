@echo off
rem MICPE browser launcher (repair-208bi): SkyKakapo tier2
rem files are loose in the WIM (run 421 archive extraction
rem exhausted the X: RAM-disk scratch; user approved the
rem ~118 MiB WIM growth). No extraction chain: log the
rem launch, write the ready marker, start the exe with the
rem caller's args (shortcut / default-browser verb).
set SKYDIR=%ProgramFiles%\SkyKakapo
set SKYEXE=%SKYDIR%\skykakapo.exe
echo micpe-browser launch %DATE% %TIME% args=%* >> "%WinDir%\Temp\micpe-browser.log"
if not exist "%SKYEXE%" echo micpe-browser MISSING exe >> "%WinDir%\Temp\micpe-browser.log"
if not exist "%SKYEXE%" exit /b 1
echo ready %DATE% %TIME% > "%WinDir%\Temp\micpe-browser-ready.txt"
echo micpe-browser ready loose-in-wim >> "%WinDir%\Temp\micpe-browser.log"
start "" "%SKYEXE%" %*
exit /b 0
