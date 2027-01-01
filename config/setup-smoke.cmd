@echo off
rem MICPE-setup smoke (builder line B, 2027-01-01): bounded,
rem log-only. Census DISM/BCDBoot closure presence, then GUI
rem presence + bounded launch/alive + guardrail log check.
rem Preferred GUI interface (line A): MICPE-setup.exe /smoke
rem writes %WinDir%\Temp\micpe-setup-smoke.log with guardrail
rem lines (PE-drive ban etc.) and exits 0 without blocking.
rem Fallback: launch, alive-after-10s, taskkill (DiskGenius leg
rem pattern from compat-smoke.cmd).
setlocal EnableDelayedExpansion
set "LOG=%WinDir%\Temp\setup209.txt"
echo SETUP209-BEGIN %DATE% %TIME% > "%LOG%"
for %%F in (dism.exe bcdboot.exe bcdedit.exe wimgapi.dll dismapi.dll wimserv.exe bootsect.exe) do (
  if exist "%WinDir%\System32\%%F" (echo SETUP209-CENSUS %%F=present >> "%LOG%") else (echo SETUP209-CENSUS %%F=ABSENT >> "%LOG%")
)
for %%D in (Dism Boot\PCAT Boot\EFI) do (
  if exist "%WinDir%\System32\%%D" (echo SETUP209-CENSUS dir-System32\%%D=present >> "%LOG%") else if exist "%WinDir%\%%D" (echo SETUP209-CENSUS dir-%%D=present >> "%LOG%") else (echo SETUP209-CENSUS dir-%%D=ABSENT >> "%LOG%")
)
if exist "%WinDir%\Boot\PCAT\bootmgr" (echo SETUP209-CENSUS bootmgr=present >> "%LOG%") else (echo SETUP209-CENSUS bootmgr=ABSENT >> "%LOG%")
if exist "%WinDir%\Boot\EFI\bootmgfw.efi" (echo SETUP209-CENSUS bootmgfw.efi=present >> "%LOG%") else (echo SETUP209-CENSUS bootmgfw.efi=ABSENT >> "%LOG%")
set "GUI=%ProgramFiles%\MICPE-Setup\MICPE-setup.exe"
if not exist "%GUI%" (
  echo SETUP209-GUI ABSENT-PLACEHOLDER >> "%LOG%"
  goto done
)
echo SETUP209-GUI present >> "%LOG%"
if exist "%WinDir%\Temp\micpe-setup-smoke.log" del "%WinDir%\Temp\micpe-setup-smoke.log"
start "setup209-gui" /min cmd /c ""%GUI%" /smoke"
set WAITED=0
:waitloop
if exist "%WinDir%\Temp\micpe-setup-smoke.log" goto smokelog
tasklist | find /I "MICPE-setup.exe" >nul
if errorlevel 1 goto exited
if !WAITED! GEQ 10 goto alive
ping -n 2 127.0.0.1 >nul
set /a WAITED+=1
goto waitloop
:smokelog
echo SETUP209-GUI SMOKE-LOG-BEGIN >> "%LOG%"
type "%WinDir%\Temp\micpe-setup-smoke.log" >> "%LOG%"
echo SETUP209-GUI SMOKE-LOG-END >> "%LOG%"
goto done
:alive
echo SETUP209-GUI ALIVE-AFTER-10S no-smoke-log >> "%LOG%"
taskkill /IM MICPE-setup.exe /F >> "%LOG%" 2>&1
goto done
:exited
echo SETUP209-GUI EXITED-EARLY waited=!WAITED!s no-smoke-log >> "%LOG%"
:done
echo SETUP209-DONE %TIME% >> "%LOG%"
endlocal
exit /b 0
