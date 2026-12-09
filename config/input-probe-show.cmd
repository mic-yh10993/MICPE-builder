@echo off
rem MICPE input-probe screen display - DIAGNOSTIC ONLY, bisect/input-screen-probe.
rem
rem Why this exists: the probe log (X:\Windows\Temp\input-probe.log) cannot
rem come back over COM1 (run 104: serial.log empty, PROBE-MARKER 0 times;
rem WinPE serial may be unenumerated) and QMP keyboard/mouse input is dead
rem in the guest below win32k (run 48052788507: both input-send-event and
rem HMP sendkey typed into a bare cmd with zero echo; mouse drag also dead),
rem so qemu_verify.py cannot open a cmd and type the log. The prep console
rem itself is not visible during boot either (run 104 BIOS frames 006-007
rem are pure black while prep runs). This script is therefore started
rem DETACHED from prep.cmd (start "" ...) so its own console window survives
rem the shell starting and stays visible on the desktop; it waits for the
rem probe to finish writing the log (polls for [END input-probe], capped
rem at 300s), then pages the log 20 lines at a time, 5s per
rem page (content-gates-repair-12 C: run 130 paged 117 pages at 8s =
rem 15m17s of the 40-min attempt budget and the content gates never ran;
rem the qemu_verify probe loop screenshots every ~3s now -- sleep(2) plus
rem ~1.3s screendump+OCR measured on run 130 -- so a 5s page still gets
rem at least one frame), and closes itself after the last page plus a
rem 15s hold on the PROBE-END page. Only sections 0-16 are paged: the
rem channel only, run 114 lesson -- paging it took ~40 minutes and covered
rem every interaction screenshot).
rem
rem Tooling rule: this PE has NO findstr.exe (run 105 probe-page-03
rem photographed "'findstr' 不是内部或外部命令"; the final image file
rem list confirms findstr.exe absent while find.exe / more.com / reg.exe /
rem sc.exe / ping.exe are present). So this script uses ONLY cmd builtins
rem (for / type / set / call / cls / echo / ping): line counting and paging
rem go through 'type' + for /f, the page break is tested in a per-line
rem subroutine (parsed fresh per call, so %vars% are current), and the echo
rem happens inside the FOR body (so '&' in PnP device IDs like
rem ACPI\PNP0303\4&... is not re-parsed as a separator). No delayed
rem expansion anywhere (so '!' in setupapi "!!!" lines survives).
setlocal
set "LOG=%WinDir%\Temp\input-probe.log"
rem Wait for the probe to finish writing the log instead of a fixed 75s:
rem prep.cmd starts this pager and the probe at the same time, and the
rem probe alone spans more than 75s (run 131: section 10 alone spans
rem 44s), so paging a still-growing log loses page-boundary lines
rem (round-13 E: the msctf.dll boolean row never reached any page).
rem Poll every ~10s for the [END input-probe] marker, cap 300s so a hung
rem probe still pages a partial log instead of blocking the attempt.
rem find.exe is present in the image (findstr.exe is not); the marker is
rem the literal line input-probe.cmd echoes at its end.
set WAITED=0
:wait_probe_end
if not exist "%LOG%" goto :wait_tick
find "[END input-probe]" "%LOG%" >nul 2>&1
if %errorlevel%==0 goto :probe_done
:wait_tick
ping -n 11 127.0.0.1 >nul 2>&1
set /a WAITED+=10
if %WAITED% GEQ 300 goto :probe_done
goto :wait_probe_end
:probe_done
if not exist "%LOG%" (
  echo INPUT-PROBE.LOG MISSING
  endlocal
  exit /b 0
)
set LINES=0
for /f "delims=" %%L in ('type "%LOG%"') do set /a LINES+=1
set /a PAGES=(LINES+19)/20
if %PAGES% LSS 1 set PAGES=1
set PAGE=1
set COUNT=0
cls
echo === PROBE-PAGE 1/%PAGES% ===
for /f "delims=" %%L in ('type "%LOG%"') do (
  echo(%%L
  set /a COUNT+=1
  call :maybe_break
)
echo === PROBE-END ===
ping -n 16 127.0.0.1 >nul 2>&1
endlocal
exit

:maybe_break
set /a R=COUNT %% 20
if %R%==0 if %COUNT% LSS %LINES% call :nextpage
exit /b 0

:nextpage
ping -n 6 127.0.0.1 >nul 2>&1
cls
set /a PAGE+=1
echo === PROBE-PAGE %PAGE%/%PAGES% ===
exit /b 0
