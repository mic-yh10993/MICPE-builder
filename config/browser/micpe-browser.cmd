@echo off
rem MICPE browser launcher (repair-208bh): SkyKakapo tier2
rem archive ships in the WIM (79 MiB) instead of 312 MiB of
rem loose files; PECMD runs --extract-only async right after
rem SHEL, and any launch path (shortcut / default-browser
rem verb) funnels through here so a click during extraction
rem waits instead of failing. Extraction target is the RAM
rem disk (X:), profile lands in PortableData beside the exe.
set SKYDIR=%ProgramFiles%\SkyKakapo
set SKYEXE=%SKYDIR%\skykakapo.exe
if exist "%SKYEXE%" goto ready
mkdir "%WinDir%\Temp\micpe-browser-extract.lock" 2>nul
if errorlevel 1 goto waitloop
echo micpe-browser extract start %DATE% %TIME% >> "%WinDir%\Temp\micpe-browser.log"
"%ProgramFiles%\MICPE-Tools\7-zip\7z.exe" x -y -o"%ProgramFiles%" "%SKYDIR%\skykakapo-tier2.7z" >> "%WinDir%\Temp\micpe-browser.log" 2>&1
echo micpe-browser extract done rc=%ERRORLEVEL% %DATE% %TIME% >> "%WinDir%\Temp\micpe-browser.log"
rmdir "%WinDir%\Temp\micpe-browser-extract.lock" 2>nul
goto ready
:waitloop
for /l %%i in (1,1,180) do (
  if exist "%SKYEXE%" goto ready
  ping -n 2 127.0.0.1 >nul
)
:ready
if not exist "%SKYEXE%" exit /b 1
echo ready %DATE% %TIME% > "%WinDir%\Temp\micpe-browser-ready.txt"
if "%~1"=="--extract-only" exit /b 0
start "" "%SKYEXE%" %*
exit /b 0
