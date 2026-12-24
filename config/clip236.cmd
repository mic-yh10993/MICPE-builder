@echo off
rem repair-208be CLIP236: ClipSVC-before-Word discriminator.
rem Run 416: ClipSVC stopped at probe time (after content
rem stages), start attempt then stayed RUNNING through the
rem poll -- but whether it was running at the Word launch
rem moment was unjudged. The verifier now runs "clip236 pre"
rem in the office cmd BEFORE ldr-snaps/winword, and
rem "clip236 post" after the Word settled/closed frames, so
rem the Word (6) frame is read against a known ClipSVC state
rem sequence (before/start/after-start/after-word + times).
set L=%WinDir%\Temp\clip236.txt
if "%1"=="post" goto post
echo CLIP236-BEFORE %DATE% %TIME% > "%L%"
sc queryex ClipSVC >> "%L%" 2>&1
echo CLIP236-START %TIME% >> "%L%"
sc start ClipSVC >> "%L%" 2>&1
ping -n 6 127.0.0.1 >nul
echo CLIP236-AFTER-START %TIME% >> "%L%"
sc queryex ClipSVC >> "%L%" 2>&1
sc queryex LicenseManager >> "%L%" 2>&1
sc queryex sppsvc >> "%L%" 2>&1
sc queryex osppsvc >> "%L%" 2>&1
type "%L%"
goto end
:post
echo CLIP236-AFTER-WORD %DATE% %TIME% >> "%L%"
sc queryex ClipSVC >> "%L%" 2>&1
sc queryex LicenseManager >> "%L%" 2>&1
sc queryex osppsvc >> "%L%" 2>&1
dir "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform" >> "%L%" 2>&1
type "%L%"
:end
copy /y "%L%" C:\MICPE-LOGS\clip236.txt >nul 2>&1
copy /y "%L%" D:\MICPE-LOGS\clip236.txt >nul 2>&1
