@echo off
rem MICPE browser launcher (repair-208bj): SkyKakapo
rem files loose in WIM (208bi). Run 422 start still
rem failed "not enough memory" both paths (QEMU 4GB,
rem X: ~500MB free, not scratch). This launcher is the
rem discriminator: direct exe invocation (no start),
rem errorlevel, process census via tasklist|findstr
rem (tasklist /m and /fi broken in PE), PortableData
rem write-surface test, DLL presence census, and a
rem second arm with an explicit %TEMP% profile when
rem arm 1 leaves no process. Arms decide: exe cannot
rem start (errorlevel) / child cannot start (parent
rem exits, no census) / profile write fails (arm2
rem works) / missing DLL (census + errorlevel).
rem All evidence to micpe-browser.log (rescue).
rem Repair-208bk: run 423 proved exe starts, DLLs present,
rem profile writes OK, arm2 profile fully initializes then
rem main/child exit during startup (.startup-incomplete
rem remains); errorlevel echoes were lost to a log sharing
rem violation (exe inherits the BLOG handle). Now: exe
rem stdout/stderr to its own console file, errorlevel to
rem its own file (typed into BLOG after), MOZ_LOG to a
rem dedicated file, -console on arm2, crashes/minidump
rem census after each arm. MOZ_LOG modules are startup-
rem layer (appshell/thread/IPC/child); unknown module
rem names are ignored by Gecko, never fatal.
set SKYDIR=%ProgramFiles%\SkyKakapo
set SKYEXE=%SKYDIR%\skykakapo.exe
set BLOG=%WinDir%\Temp\micpe-browser.log
set BCON=%WinDir%\Temp\micpe-browser-console.log
set BERR=%WinDir%\Temp\micpe-browser-errorlevel.txt
set MOZ_LOG=timestamp,sync,nsAppShell:5,nsThread:5,ChildProcess:5,IPC:5,nsXPCOM:5
set MOZ_LOG_FILE=%WinDir%\Temp\micpe-browser-moz.log
echo BROWSER208-MOZLOG %MOZ_LOG% file=%MOZ_LOG_FILE% >> "%BLOG%"
echo micpe-browser launch %DATE% %TIME% args=%* >> "%BLOG%"
if not exist "%SKYEXE%" echo micpe-browser MISSING exe >> "%BLOG%"
if not exist "%SKYEXE%" exit /b 1
echo ready %DATE% %TIME% > "%WinDir%\Temp\micpe-browser-ready.txt"
echo micpe-browser ready loose-in-wim >> "%BLOG%"
echo BROWSER208-CENSUS-BEGIN >> "%BLOG%"
dir "%SKYDIR%" >> "%BLOG%" 2>&1
for %%F in (skykakapo.exe xul.dll mozglue.dll nss3.dll tmemutil.dll msvcp140.dll libEGL.dll libGLESv2.dll) do dir "%SKYDIR%\%%F" >> "%BLOG%" 2>&1
for %%F in (D3DCompiler_47.dll d3d11.dll dxgi.dll d2d1.dll dwrite.dll d3d10warp.dll) do dir "%WinDir%\System32\%%F" >> "%BLOG%" 2>&1
type "%SKYDIR%\tmemutil.ini" >> "%BLOG%" 2>&1
tasklist | findstr /I "skykakapo" >> "%BLOG%" 2>&1
echo BROWSER208-WRITE-TEST portabledata >> "%BLOG%"
mkdir "%SKYDIR%\PortableData" 2>> "%BLOG%"
echo mkdir-portabledata errorlevel=%errorlevel% >> "%BLOG%"
echo micpe-write-test > "%SKYDIR%\PortableData\micpe-write-test.txt" 2>> "%BLOG%"
echo write-portabledata errorlevel=%errorlevel% >> "%BLOG%"
type "%SKYDIR%\PortableData\micpe-write-test.txt" >> "%BLOG%" 2>&1
echo micpe-write-test > "%TEMP%\micpe-write-test.txt" 2>> "%BLOG%"
echo write-temp errorlevel=%errorlevel% >> "%BLOG%"
echo micpe-write-test > "%USERPROFILE%\micpe-write-test.txt" 2>> "%BLOG%"
echo write-profile errorlevel=%errorlevel% >> "%BLOG%"
dir "%SKYDIR%\PortableData" >> "%BLOG%" 2>&1
echo BROWSER208-DIRECT arm1 %DATE% %TIME% >> "%BLOG%"
"%SKYEXE%" %* >> "%BCON%" 2>&1
echo BROWSER208-DIRECT arm1 errorlevel=%errorlevel% > "%BERR%"
type "%BERR%" >> "%BLOG%" 2>&1
ping -n 16 127.0.0.1 >nul
tasklist | findstr /I skykakapo >> "%BLOG%" 2>&1
echo BROWSER208-CENSUS arm1 findstr-errorlevel=%errorlevel% >> "%BLOG%"
dir "%SKYDIR%\PortableData" >> "%BLOG%" 2>&1
echo BROWSER208-CRASHES arm1 >> "%BLOG%"
dir /s /b "%SKYDIR%\PortableData\*.dmp" >> "%BLOG%" 2>&1
dir /s /b "%APPDATA%\Mozilla\Firefox\Crash Reports" >> "%BLOG%" 2>&1
dir "%WinDir%\Temp\micpe-browser-moz*" >> "%BLOG%" 2>&1
tasklist | findstr /I skykakapo >nul 2>&1
if not errorlevel 1 goto running
echo BROWSER208-DIRECT arm2 temp-profile %DATE% %TIME% >> "%BLOG%"
mkdir "%TEMP%\micpe-sky-profile" 2>nul
"%SKYEXE%" -profile "%TEMP%\micpe-sky-profile" -no-remote -console %* >> "%BCON%" 2>&1
echo BROWSER208-DIRECT arm2 errorlevel=%errorlevel% > "%BERR%"
type "%BERR%" >> "%BLOG%" 2>&1
ping -n 16 127.0.0.1 >nul
tasklist | findstr /I skykakapo >> "%BLOG%" 2>&1
echo BROWSER208-CENSUS arm2 findstr-errorlevel=%errorlevel% >> "%BLOG%"
dir "%TEMP%\micpe-sky-profile" >> "%BLOG%" 2>&1
echo BROWSER208-CRASHES arm2 >> "%BLOG%"
dir /s /b "%TEMP%\micpe-sky-profile\crashes" >> "%BLOG%" 2>&1
dir /s /b "%TEMP%\micpe-sky-profile\minidumps" >> "%BLOG%" 2>&1
dir /s /b "%TEMP%\micpe-sky-profile\*.dmp" >> "%BLOG%" 2>&1
dir /s /b "%APPDATA%\Mozilla\Firefox\Crash Reports" >> "%BLOG%" 2>&1
dir "%WinDir%\Temp\micpe-browser-moz*" >> "%BLOG%" 2>&1
echo BROWSER208-CONSOLE-TAIL >> "%BLOG%"
type "%BCON%" >> "%BLOG%" 2>&1
tasklist | findstr /I skykakapo >nul 2>&1
if not errorlevel 1 goto running
echo BROWSER208-FAILED no-process both-arms >> "%BLOG%"
exit /b 2
:running
echo BROWSER208-RUNNING %DATE% %TIME% >> "%BLOG%"
exit /b 0
