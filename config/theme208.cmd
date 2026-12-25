@echo off
rem repair-208bi theme208: deterministic dark/light switch
rem for the verifier's dark-face producer. Run 421 Settings
rem UI clicks never landed the dark pick (all dark frames
rem light). This writes the same state Settings writes:
rem MICPEShellthemes.mic JS_THEME/mode + JS_TASKBAR/theme,
rem Personalize Apps/SystemUsesLightTheme, style.txt
rem (Normal=dark, Road=light). Surfaces opened afterwards
rem re-read the file (1s cache); repair-208bj also
rem broadcasts WM_SETTINGCHANGE/WM_THEMECHANGED via
rem com-probe theme208bcast so the core (Start/taskbar)
rem reloads; producer reopens Start after a wait.
set MODE=%~1
if "%MODE%"=="dark" goto go
if "%MODE%"=="light" goto go
echo theme208 usage: theme208 dark^|light
exit /b 2
:go
set THEMES=%WinDir%\System32\MICPE\MICPE-Shell\MICPEShellthemes.mic
set JS=%WinDir%\Temp\theme208.js
echo var fso=new ActiveXObject("Scripting.FileSystemObject");> "%JS%"
echo var p=WScript.Arguments(0),mode=WScript.Arguments(1);>> "%JS%"
echo var t=fso.OpenTextFile(p,1).ReadAll();>> "%JS%"
echo t=t.replace(/"mode"\s*:\s*"(light^|dark)"/g,'"mode": "'+mode+'"');>> "%JS%"
echo t=t.replace(/"theme"\s*:\s*"(light^|dark)"/g,'"theme": "'+mode+'"');>> "%JS%"
echo var o=fso.CreateTextFile(p,true);o.Write(t);o.Close();>> "%JS%"
echo WScript.Echo("theme208 file mode="+mode);>> "%JS%"
cscript //nologo "%JS%" "%THEMES%" %MODE%
if "%MODE%"=="dark" set LV=0
if "%MODE%"=="light" set LV=1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" /v AppsUseLightTheme /t REG_DWORD /d %LV% /f >nul
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" /v SystemUsesLightTheme /t REG_DWORD /d %LV% /f >nul
mkdir "%ProgramData%\MICPE-Shell" 2>nul
if "%MODE%"=="dark" echo normal> "%ProgramData%\MICPE-Shell\style.txt"
if "%MODE%"=="light" echo road> "%ProgramData%\MICPE-Shell\style.txt"
rem Repair-208bj: broadcast the reload. Run 422
rem settings/explorer went dark from the file but
rem Start/taskbar (core) stayed light -- no signal
rem reached the core. com-probe sends WM_SETTINGCHANGE
rem ImmersiveColorSet + WM_THEMECHANGED broadcast.
if exist "%WinDir%\System32\com-probe.exe" "%WinDir%\System32\com-probe.exe" theme208bcast >> "%WinDir%\Temp\theme208.log" 2>&1
echo theme208 done %MODE% %DATE% %TIME% >> "%WinDir%\Temp\theme208.log"
echo theme208 done %MODE%
exit /b 0
