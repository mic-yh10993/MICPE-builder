@echo off
setlocal EnableDelayedExpansion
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
set SKYPROFILE=
rem parallel-c official Firefox: same layout, firefox.exe,
rem temporary profile under %TEMP% (no persistence, disk
rem cache off in micpe.cfg so scratch cannot grow).
if exist "%SKYDIR%\firefox.exe" (
set SKYEXE=%SKYDIR%\firefox.exe
mkdir "%TEMP%\micpe-ff-profile" 2>nul
set SKYPROFILE=-profile "%TEMP%\micpe-ff-profile"
)
set BLOG=%WinDir%\Temp\micpe-browser.log
set BCON=%WinDir%\Temp\micpe-browser-console.log
set BERR=%WinDir%\Temp\micpe-browser-errorlevel.txt
set MOZ_LOG=timestamp,sync,nsAppShell:5,nsThread:5,ChildProcess:5,IPC:5,nsXPCOM:5
set MOZ_LOG_FILE=%WinDir%\Temp\micpe-browser-moz.log
echo BROWSER208-MOZLOG %MOZ_LOG% file=%MOZ_LOG_FILE% >> "%BLOG%"
rem parallel-c discriminator variants (2026-12-31): selected
rem by MICPEBROWSERVARIANT env (workflow input via
rem qemu_verify console prefix; unset = baseline, the
rem user-shortcut path). Each variant changes ONE layer:
rem sandbox-off = child-process sandbox env off;
rem env-temp = HOME/APPDATA/LOCALAPPDATA/TEMP redirected
rem to a fresh Temp tree; safe-mode = -safe-mode both
rem arms; headless = --headless --screenshot arm0 first
rem (engine vs GUI/session layer), GUI arms still run.
if not defined MICPEBROWSERVARIANT set MICPEBROWSERVARIANT=baseline
echo BROWSER208-VARIANT %MICPEBROWSERVARIANT% >> "%BLOG%"
set SKYARGS=
if /i "%MICPEBROWSERVARIANT%"=="sandbox-off" (
set MOZ_DISABLE_CONTENT_SANDBOX=1
set MOZ_DISABLE_GMP_SANDBOX=1
set MOZ_DISABLE_RDD_SANDBOX=1
set MOZ_DISABLE_GPU_SANDBOX=1
set MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1
set MOZ_DISABLE_UTILITY_SANDBOX=1
echo BROWSER208-SANDBOX-OFF env-set >> "%BLOG%"
)
if /i "%MICPEBROWSERVARIANT%"=="env-temp" (
mkdir "%WinDir%\Temp\micpe-sky-home\AppData\Roaming" 2>nul
mkdir "%WinDir%\Temp\micpe-sky-home\AppData\Local\Temp" 2>nul
set HOME=%WinDir%\Temp\micpe-sky-home
set APPDATA=%WinDir%\Temp\micpe-sky-home\AppData\Roaming
set LOCALAPPDATA=%WinDir%\Temp\micpe-sky-home\AppData\Local
set TEMP=%WinDir%\Temp\micpe-sky-home\AppData\Local\Temp
set TMP=!TEMP!
echo BROWSER208-ENV-TEMP home=!HOME! >> "%BLOG%"
)
if /i not "%MICPEBROWSERVARIANT%"=="baseline" set SKYARGS=-no-deelevate -new-instance
if /i "%MICPEBROWSERVARIANT%"=="safe-mode" set SKYARGS=-no-deelevate -new-instance -safe-mode
if /i "%MICPEBROWSERVARIANT%"=="deelevate" set SKYARGS=-no-deelevate -new-instance -MOZ_LOG=all:5,sync,timestamp -MOZ_LOG_FILE=%WinDir%\Temp\micpe-mozlog
rem parallel-c swrender (2027-01-01): rendering-layer
rem discriminator. micpe.cfg already locks layers accel
rem off + webrender software, but GPU process / D2D /
rem WebGL may still init and die in PE (no DWM, basic
rem display). This variant hard-disables every GPU path
rem via profile user.js (written before launch, both
rem headless and GUI profiles) + env, and disables the
rem crash reporter to test whether ConnectToPipe 0x5
rem (run470 headless console) is the crashhelper pipe.
rem Pipe census before/after via PE-internal tools
rem (dir + cscript/FSO; whoami/powershell absent).
if /i "%MICPEBROWSERVARIANT%"=="swrender" (
set MOZ_DISABLE_GPU_SANDBOX=1
set MOZ_CRASHREPORTER_DISABLE=1
set MOZ_ENABLE_WAYLAND=0
echo BROWSER208-SWRENDER env-set crashreporter-off gpu-sandbox-off >> "%BLOG%"
)
rem parallel-c nowr (2027-01-01): single-variable vs
rem run493 swrender baseline. Same env/user.js coverage
rem as swrender, only the compositing path changes:
rem WebRender fully off (force-disabled=true,
rem software=false, layers accel stays disabled) so
rem rendering avoids the SWGL framebuffer path.
rem micpe.cfg lockPref(gfx.webrender.software,true)
rem would veto user.js, so :nowrcfg rewrites the cfg
rem on X: before any launch (backup + readback logged).
if /i "%MICPEBROWSERVARIANT%"=="nowr" (
set MOZ_DISABLE_GPU_SANDBOX=1
set MOZ_CRASHREPORTER_DISABLE=1
set MOZ_ENABLE_WAYLAND=0
echo BROWSER208-NOWR env-set crashreporter-off gpu-sandbox-off >> "%BLOG%"
)
if /i "%MICPEBROWSERVARIANT%"=="nowr" call :nowrcfg
echo BROWSER208-ENV userprofile=%USERPROFILE% appdata=%APPDATA% temp=%TEMP% session=%SESSIONNAME% username=%USERNAME% computer=%COMPUTERNAME% >> "%BLOG%"
rem parallel-c run476 follow-up: engine self-proof.
rem Census alone could not tell official firefox162 from
rem SkyKakapo (same dir, firefox.exe name); application.ini
rem Version/BuildID + platform.ini are authoritative.
echo BROWSER208-ENGINE exe=%SKYEXE% dir=%SKYDIR% >> "%BLOG%"
findstr /I "Version BuildID Name Vendor" "%SKYDIR%\application.ini" >> "%BLOG%" 2>&1
echo BROWSER208-ENGINE-APPINI-END errorlevel=%errorlevel% >> "%BLOG%"
type "%SKYDIR%\platform.ini" >> "%BLOG%" 2>&1
type "%SKYDIR%\distribution\policies.json" >> "%BLOG%" 2>&1
findstr /I "webrender layers.acceleration gfx." "%SKYDIR%\micpe.cfg" >> "%BLOG%" 2>&1
echo micpe-browser launch %DATE% %TIME% args=%* >> "%BLOG%"
if not exist "%SKYEXE%" echo micpe-browser MISSING exe >> "%BLOG%"
if not exist "%SKYEXE%" exit /b 1
echo ready %DATE% %TIME% > "%WinDir%\Temp\micpe-browser-ready.txt"
echo micpe-browser ready loose-in-wim >> "%BLOG%"
echo BROWSER208-CENSUS-BEGIN >> "%BLOG%"
dir "%SKYDIR%" >> "%BLOG%" 2>&1
for %%F in (skykakapo.exe firefox.exe xul.dll mozglue.dll nss3.dll tmemutil.dll msvcp140.dll libEGL.dll libGLESv2.dll) do dir "%SKYDIR%\%%F" >> "%BLOG%" 2>&1
for %%F in (D3DCompiler_47.dll d3d11.dll dxgi.dll d2d1.dll dwrite.dll d3d10warp.dll opengl32.dll glu32.dll dcomp.dll dwmapi.dll uxtheme.dll win32u.dll dxcore.dll d3d12.dll ddraw.dll) do dir "%WinDir%\System32\%%F" >> "%BLOG%" 2>&1
rem SWGL framebuffer + desktop-session layer census:
rem RenderCompositorSWGL failed mapping default
rem framebuffer (run470/476) with no DWM in PE; record
rem session processes, DWM/theme services and the
rem Winlogon/GraphicsDrivers registry surface so the
rem framebuffer failure can be tied to a layer.
echo BROWSER208-SESSION-CENSUS %DATE% %TIME% >> "%BLOG%"
tasklist | findstr /I "dwm.exe winlogon.exe csrss.exe smss.exe fontdrvhost.exe conhost.exe winpeshl.exe pecmd" >> "%BLOG%" 2>&1
tasklist /v | findstr /I "firefox skykakapo dwm winlogon csrss" >> "%BLOG%" 2>&1
echo BROWSER208-SESSION-TASKLISTV-END errorlevel=%errorlevel% >> "%BLOG%"
for %%F in (qwinsta.exe query.exe whoami.exe cscript.exe) do dir "%WinDir%\System32\%%F" >> "%BLOG%" 2>&1
if exist "%WinDir%\System32\qwinsta.exe" qwinsta >> "%BLOG%" 2>&1
if exist "%WinDir%\System32\query.exe" query session >> "%BLOG%" 2>&1
sc query Themes >> "%BLOG%" 2>&1
sc query UxSms >> "%BLOG%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell >> "%BLOG%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows\DWM" >> "%BLOG%" 2>&1
reg query "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" >> "%BLOG%" 2>&1
echo BROWSER208-SESSION-CENSUS-END >> "%BLOG%"
type "%SKYDIR%\tmemutil.ini" >> "%BLOG%" 2>&1
tasklist | findstr /I "skykakapo firefox" >> "%BLOG%" 2>&1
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
rem parallel-c: headless arm0 ALWAYS first (core-render
rem evidence independent of GUI/session/occlusion), own
rem temp profile. Foreground bounded wait (run467 re-judge:
rem background start /min lost the exit code, so a headless
rem crash could not be told from a background kill / still
rem running at census). Direct foreground invocation gives
rem the real errorlevel + console tail; a watchdog cmd caps
rem it at ~90s (headless runs before any GUI arm, so the
rem image-name kill cannot hit a GUI process; the done-flag
rem disarms the watchdog when headless exits on its own,
rem and the timeout-marker proves the watchdog fired).
echo BROWSER208-HEADLESS arm0 %DATE% %TIME% >> "%BLOG%"
mkdir "%TEMP%\micpe-ff-headless" 2>nul
if /i "%MICPEBROWSERVARIANT%"=="swrender" call :swrenderjs "%TEMP%\micpe-ff-headless"
if /i "%MICPEBROWSERVARIANT%"=="nowr" call :nowrjs "%TEMP%\micpe-ff-headless"
if /i "%MICPEBROWSERVARIANT%"=="swrender" call :pipecensus before-headless
if /i "%MICPEBROWSERVARIANT%"=="nowr" call :pipecensus before-headless
del "%TEMP%\micpe-headless-done.txt" 2>nul
del "%TEMP%\micpe-headless-timeout.txt" 2>nul
rem watchdog paths unquoted on purpose: %TEMP% has no
rem spaces in PE and nested quotes break cmd /c parsing.
start /min "micpe-headless-watchdog" cmd /c "ping -n 91 127.0.0.1 >nul & if not exist %TEMP%\micpe-headless-done.txt echo timeout > %TEMP%\micpe-headless-timeout.txt & if not exist %TEMP%\micpe-headless-done.txt taskkill /f /im firefox.exe & if not exist %TEMP%\micpe-headless-done.txt taskkill /f /im skykakapo.exe"
"%SKYEXE%" -profile "%TEMP%\micpe-ff-headless" -no-remote %SKYARGS% --headless --screenshot="%WinDir%\Temp\micpe-browser-headless.png" --window-size=1280,800 %* >> "%BCON%" 2>&1
set HLERR=%errorlevel%
echo done > "%TEMP%\micpe-headless-done.txt"
echo BROWSER208-HEADLESS-DONE errorlevel=%HLERR% %DATE% %TIME% >> "%BLOG%"
if exist "%TEMP%\micpe-headless-timeout.txt" echo BROWSER208-HEADLESS-TIMEOUT-KILLED watchdog-90s >> "%BLOG%"
dir "%WinDir%\Temp\micpe-browser-headless.png" >> "%BLOG%" 2>&1
echo BROWSER208-HEADLESS-CONSOLE-TAIL >> "%BLOG%"
type "%BCON%" >> "%BLOG%" 2>&1
echo BROWSER208-HEADLESS-CONSOLE-END >> "%BLOG%"
if /i "%MICPEBROWSERVARIANT%"=="swrender" call :pipecensus after-headless
if /i "%MICPEBROWSERVARIANT%"=="nowr" call :pipecensus after-headless
if /i "%MICPEBROWSERVARIANT%"=="swrender" call :swrenderjs "%TEMP%\micpe-ff-profile"
if /i "%MICPEBROWSERVARIANT%"=="nowr" call :nowrjs "%TEMP%\micpe-ff-profile"
echo BROWSER208-DIRECT arm1 %DATE% %TIME% >> "%BLOG%"
"%SKYEXE%" %SKYARGS% %SKYPROFILE% %* >> "%BCON%" 2>&1
echo BROWSER208-DIRECT arm1 errorlevel=%errorlevel% > "%BERR%"
type "%BERR%" >> "%BLOG%" 2>&1
ping -n 16 127.0.0.1 >nul
tasklist | findstr /I "skykakapo firefox" >> "%BLOG%" 2>&1
echo BROWSER208-CENSUS arm1 findstr-errorlevel=%errorlevel% >> "%BLOG%"
dir "%SKYDIR%\PortableData" >> "%BLOG%" 2>&1
echo BROWSER208-CRASHES arm1 >> "%BLOG%"
dir /s /b "%SKYDIR%\PortableData\*.dmp" >> "%BLOG%" 2>&1
dir /s /b "%APPDATA%\Mozilla\Firefox\Crash Reports" >> "%BLOG%" 2>&1
dir "%WinDir%\Temp\micpe-browser-moz*" >> "%BLOG%" 2>&1
tasklist | findstr /I "skykakapo firefox" >nul 2>&1
if not errorlevel 1 goto running
echo BROWSER208-DIRECT arm2 temp-profile %DATE% %TIME% >> "%BLOG%"
mkdir "%TEMP%\micpe-sky-profile" 2>nul
"%SKYEXE%" -profile "%TEMP%\micpe-sky-profile" -no-remote -console %SKYARGS% %* >> "%BCON%" 2>&1
echo BROWSER208-DIRECT arm2 errorlevel=%errorlevel% > "%BERR%"
type "%BERR%" >> "%BLOG%" 2>&1
ping -n 16 127.0.0.1 >nul
tasklist | findstr /I "skykakapo firefox" >> "%BLOG%" 2>&1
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
tasklist | findstr /I "skykakapo firefox" >nul 2>&1
if not errorlevel 1 goto running
dir "%WinDir%\Temp\micpe-browser-headless.png" >> "%BLOG%" 2>&1
echo BROWSER208-FAILED no-process both-arms >> "%BLOG%"
call :mozcat
exit /b 2
:running
dir "%WinDir%\Temp\micpe-browser-headless.png" >> "%BLOG%" 2>&1
echo BROWSER208-RUNNING %DATE% %TIME% >> "%BLOG%"
call :mozcat
exit /b 0
:mozcat
rem MOZ_LOG_FILE is a prefix: real files are
rem <prefix>-main.<pid>.moz_log etc. Concat into the
rem exact rescue name so extraction cannot miss them.
for %%F in ("%WinDir%\Temp\micpe-mozlog*") do type "%%F" >> "%WinDir%\Temp\micpe-browser-moz.log" 2>nul
dir "%WinDir%\Temp\micpe-mozlog*" >> "%BLOG%" 2>&1
exit /b 0

:swrenderjs
rem %~1 = profile dir; hard software-render prefs.
mkdir "%~1" 2>nul
> "%~1\user.js" echo user_pref("layers.acceleration.disabled", true);
>> "%~1\user.js" echo user_pref("layers.acceleration.force-enabled", false);
>> "%~1\user.js" echo user_pref("gfx.webrender.software", true);
>> "%~1\user.js" echo user_pref("gfx.webrender.all", false);
>> "%~1\user.js" echo user_pref("gfx.webrender.force-disabled", false);
>> "%~1\user.js" echo user_pref("gfx.direct2d.disabled", true);
>> "%~1\user.js" echo user_pref("gfx.direct2d.force-enabled", false);
>> "%~1\user.js" echo user_pref("gfx.canvas.accelerated", false);
>> "%~1\user.js" echo user_pref("gfx.canvas.accelerated.force-enabled", false);
>> "%~1\user.js" echo user_pref("webgl.disabled", true);
>> "%~1\user.js" echo user_pref("webgl.force-enabled", false);
>> "%~1\user.js" echo user_pref("media.hardware-video-decoding.enabled", false);
>> "%~1\user.js" echo user_pref("media.ffmpeg.vaapi.enabled", false);
>> "%~1\user.js" echo user_pref("layers.gpu-process.enabled", false);
>> "%~1\user.js" echo user_pref("layers.gpu-process.force-enabled", false);
>> "%~1\user.js" echo user_pref("gfx.webrender.compositor", false);
>> "%~1\user.js" echo user_pref("widget.windows.compositor", false);
echo BROWSER208-SWRENDER userjs-written %~1 >> "%BLOG%"
type "%~1\user.js" >> "%BLOG%" 2>&1
exit /b 0
:nowrcfg
rem Rewrite %SKYDIR%\micpe.cfg on writable X: before
rem any launch: drop the webrender.software lockPref
rem (true would veto user.js) and re-lock software
rem false + force-disabled true. layers.acceleration
rem .disabled lockPref stays untouched (true). Backup
rem + before/after findstr readback to BLOG prove the
rem rewrite actually landed; copyback errorlevel is
rem logged so a read-only cfg cannot read as success.
echo BROWSER208-NOWR cfg-rewrite-begin cfg=%SKYDIR%\micpe.cfg >> "%BLOG%"
findstr /I "webrender layers.acceleration" "%SKYDIR%\micpe.cfg" >> "%BLOG%" 2>&1
echo BROWSER208-NOWR cfg-before-end errorlevel=%errorlevel% >> "%BLOG%"
copy /y "%SKYDIR%\micpe.cfg" "%WinDir%\Temp\micpe-cfg-before-nowr.txt" >> "%BLOG%" 2>&1
echo BROWSER208-NOWR cfg-backup errorlevel=%errorlevel% >> "%BLOG%"
findstr /V /C:"gfx.webrender.software" /C:"gfx.webrender.force-disabled" "%SKYDIR%\micpe.cfg" > "%TEMP%\micpe-nowr.cfg"
echo BROWSER208-NOWR cfg-filter errorlevel=%errorlevel% >> "%BLOG%"
>> "%TEMP%\micpe-nowr.cfg" echo lockPref("gfx.webrender.software", false);
>> "%TEMP%\micpe-nowr.cfg" echo lockPref("gfx.webrender.force-disabled", true);
copy /y "%TEMP%\micpe-nowr.cfg" "%SKYDIR%\micpe.cfg" >> "%BLOG%" 2>&1
echo BROWSER208-NOWR cfg-copyback errorlevel=%errorlevel% >> "%BLOG%"
echo BROWSER208-NOWR cfg-readback-begin >> "%BLOG%"
findstr /I "webrender layers.acceleration" "%SKYDIR%\micpe.cfg" >> "%BLOG%" 2>&1
echo BROWSER208-NOWR cfg-readback-end errorlevel=%errorlevel% >> "%BLOG%"
exit /b 0
:nowrjs
rem %~1 = profile dir; swrender prefs with only the
rem WebRender pair flipped (software false,
rem force-disabled true). Same coverage as swrender:
rem headless + ff-profile profiles only.
mkdir "%~1" 2>nul
> "%~1\user.js" echo user_pref("layers.acceleration.disabled", true);
>> "%~1\user.js" echo user_pref("layers.acceleration.force-enabled", false);
>> "%~1\user.js" echo user_pref("gfx.webrender.software", false);
>> "%~1\user.js" echo user_pref("gfx.webrender.all", false);
>> "%~1\user.js" echo user_pref("gfx.webrender.force-disabled", true);
>> "%~1\user.js" echo user_pref("gfx.direct2d.disabled", true);
>> "%~1\user.js" echo user_pref("gfx.direct2d.force-enabled", false);
>> "%~1\user.js" echo user_pref("gfx.canvas.accelerated", false);
>> "%~1\user.js" echo user_pref("gfx.canvas.accelerated.force-enabled", false);
>> "%~1\user.js" echo user_pref("webgl.disabled", true);
>> "%~1\user.js" echo user_pref("webgl.force-enabled", false);
>> "%~1\user.js" echo user_pref("media.hardware-video-decoding.enabled", false);
>> "%~1\user.js" echo user_pref("media.ffmpeg.vaapi.enabled", false);
>> "%~1\user.js" echo user_pref("layers.gpu-process.enabled", false);
>> "%~1\user.js" echo user_pref("layers.gpu-process.force-enabled", false);
>> "%~1\user.js" echo user_pref("gfx.webrender.compositor", false);
>> "%~1\user.js" echo user_pref("widget.windows.compositor", false);
echo BROWSER208-NOWR userjs-written %~1 >> "%BLOG%"
type "%~1\user.js" >> "%BLOG%" 2>&1
exit /b 0
:pipecensus
rem %~1 = label; named-pipe census for ConnectToPipe
rem 0x5 attribution. Run476 proved whoami/powershell
rem are ABSENT in this PE (9009 x4), so enumerate
rem \\.\pipe\ with PE-internal tools only: cmd dir
rem (FindFirstFile on the pipe namespace) plus a
rem cscript/VBScript FSO fallback (cscript+vbscript
rem verified in-image). Each arm logs its own
rem errorlevel so a failed enumeration cannot read
rem as an empty pipe list.
echo BROWSER208-PIPE-CENSUS %~1 %DATE% %TIME% >> "%BLOG%"
echo BROWSER208-PIPE-IDENTITY username=%USERNAME% session=%SESSIONNAME% userprofile=%USERPROFILE% >> "%BLOG%"
dir \\.\pipe\ >> "%BLOG%" 2>&1
echo BROWSER208-PIPE-DIR-END %~1 errorlevel=%errorlevel% >> "%BLOG%"
set PIPEVBS=%TEMP%\micpe-pipe-census.vbs
> "%PIPEVBS%" echo On Error Resume Next
>> "%PIPEVBS%" echo Set fso = CreateObject("Scripting.FileSystemObject")
>> "%PIPEVBS%" echo WScript.Echo "PIPE-FSO create err=" ^& Err.Number ^& " " ^& Err.Description
>> "%PIPEVBS%" echo Err.Clear
>> "%PIPEVBS%" echo Set fld = fso.GetFolder("\\.\pipe")
>> "%PIPEVBS%" echo WScript.Echo "PIPE-FSO getfolder err=" ^& Err.Number ^& " " ^& Err.Description
>> "%PIPEVBS%" echo If Err.Number = 0 Then
>> "%PIPEVBS%" echo   n = 0
>> "%PIPEVBS%" echo   For Each it In fld.Files
>> "%PIPEVBS%" echo     WScript.Echo "PIPE-FSO file " ^& it.Name
>> "%PIPEVBS%" echo     n = n + 1
>> "%PIPEVBS%" echo   Next
>> "%PIPEVBS%" echo   For Each it In fld.SubFolders
>> "%PIPEVBS%" echo     WScript.Echo "PIPE-FSO sub " ^& it.Name
>> "%PIPEVBS%" echo     n = n + 1
>> "%PIPEVBS%" echo   Next
>> "%PIPEVBS%" echo   WScript.Echo "PIPE-FSO count=" ^& n
>> "%PIPEVBS%" echo End If
if exist "%WinDir%\System32\cscript.exe" cscript //nologo "%PIPEVBS%" >> "%BLOG%" 2>&1
echo BROWSER208-PIPE-FSO-END %~1 errorlevel=%errorlevel% >> "%BLOG%"
tasklist /v | findstr /I "firefox skykakapo" >> "%BLOG%" 2>&1
echo BROWSER208-PIPE-CENSUS-END %~1 errorlevel=%errorlevel% >> "%BLOG%"
exit /b 0
