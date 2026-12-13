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
rem at 300s), then waits for the shell process before paging (repair-14
rem E: paging before the desktop exists loses the first ~16 pages --
rem run 132 BIOS frame-016 already shows PROBE-PAGE 16/98), then pages
rem the log 20 lines at a time, 3s per
rem page (content-gates-repair-29: run 150 paged 132 pages at 5s =
rem 11 min and the interaction suite started at ~21 min, so Word/IME
rem never got scheduled inside the 40-min attempt budget; the
rem qemu_verify probe loop polls every ~2.3s now -- sleep(1) plus
rem ~1.3s screendump+OCR measured on run 130 -- so a 3s page still gets
rem at least one frame), and closes itself after the last page plus a
rem 15s hold on the PROBE-END page. Only sections 0-16 are paged: the
rem channel only, run 114 lesson -- paging it took ~40 minutes and covered
rem every interaction screenshot).
rem
rem Tooling rule (historical, run 105): this PE had NO findstr.exe
rem (probe-page-03 photographed "'findstr' 不是内部或外部命令";
rem find.exe / more.com / reg.exe / sc.exe / ping.exe were present).
rem Repair-44 adds findstr.exe to the image for real-hardware
rem diagnosis, but this script still uses ONLY cmd builtins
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
set END_EXPIRED=0
:wait_probe_end
if not exist "%LOG%" goto :wait_tick
find "[END input-probe]" "%LOG%" >nul 2>&1
if %errorlevel%==0 goto :probe_done
:wait_tick
ping -n 11 127.0.0.1 >nul 2>&1
set /a WAITED+=10
if %WAITED% GEQ 300 set END_EXPIRED=1
if %WAITED% GEQ 300 goto :probe_done
goto :wait_probe_end
:probe_done
if not exist "%LOG%" (
  echo INPUT-PROBE.LOG MISSING
  endlocal
  exit /b 0
)
rem Content-gates-repair-14 E: do NOT page before the desktop exists.
rem The pager starts paging the moment [END input-probe] appears, but
rem the shell only paints the desktop ~80s later (run 132: BIOS
rem frame-016, the first desktop candidate, already shows PROBE-PAGE
rem 16/98; UEFI lost pages 1-23 the same way), so the first ~16 pages
rem are paged "in the dark" and no host capture can ever see them --
rem the console has no desktop to draw on yet. Wait here for the shell
rem process (MICPE-Shell.exe is the last LaunchApps item; its process
rem starting means the desktop is imminent), polling tasklist every
rem ~5s, capped at 240s so a missing shell (prep.cmd's diagnosis-cmd
rem fallback) still pages a partial log instead of blocking the
rem attempt. find.exe is present in the image (findstr.exe is not).
rem The host-side half (qemu_verify.py captures from the boot loop)
rem covers the remaining verifier lag; together the first captured
rem page should be ~1-3, not 24.
rem Repair-27: skip this wait ONLY when the [END input-probe] wait
rem expired above (END_EXPIRED=1). Then the probe is hung (or
rem pathologically slow). Repair-28: the shell no longer waits for the
rem probe (prep.cmd starts it detached), so by the time the 300s
rem [END] wait expires the shell is already up -- this skip now just
rem avoids a redundant poll loop, it is no longer a rescue from a
rem deadlock (run 146/147/148: probe_pages=[] under the old sync
rem call). When [END input-probe] DID arrive, this wait is unchanged.
if "%END_EXPIRED%"=="1" goto :shell_ready
set SHELLWAITED=0
:wait_shell
tasklist 2>nul | find /I "MICPE-Shell.exe" >nul 2>&1
if %errorlevel%==0 goto :shell_ready
rem Repair-46: the shell-launch wrapper records SHELLWATCH exit=
rem when the shell dies; page immediately then instead of burning
rem the 240s cap (run 173 lost the attempt before the cap).
if exist "%WinDir%\Temp\shell-watch.log" find /I "SHELLWATCH exit=" "%WinDir%\Temp\shell-watch.log" >nul 2>&1
if %errorlevel%==0 goto :shell_ready
ping -n 6 127.0.0.1 >nul 2>&1
set /a SHELLWAITED+=5
if %SHELLWAITED% GEQ 240 goto :shell_ready
goto :wait_shell
:shell_ready
rem Repair-27: page the segment digest FIRST (one screen: the
rem deciding lines of every section that completed), then the full
rem log below. A hung probe's verdicts live only in the digest;
rem paging the log from page 1 at 5s/page never reaches them before
rem the attempt ends (run 146/147/148). The header carries PROBE-PAGE
rem so the verifier records the frame; the recorder's page-number
rem regex does not match the SEGMENTS n/m form, so every screen is
rem always kept (a duplicate shot or two is harmless).
rem content-gates-repair-45: page the one-page verdicts file FIRST
rem (<=20 deciding lines, 8s dwell). Run 172 lost mso-probe/section-23/
rem CMREG evidence to pager truncation; verdicts is the guaranteed
rem first screen. Header shape matches SEGMENTS/TAIL (unnumbered for
rem the recorder's page regex, always kept).
set "VERDICTS=%WinDir%\Temp\input-probe-verdicts.log"
if not exist "%VERDICTS%" goto :verdicts_done
cls
echo === PROBE-PAGE VERDICTS 1/1 ===
type "%VERDICTS%"
ping -n 9 127.0.0.1 >nul 2>&1
cls
:verdicts_done
set "SEGMENTS=%WinDir%\Temp\input-probe-segments.log"
rem Repair-43: page the digest 20 lines per screen like
rem every other pager pass. The old single `type` + 5s
rem dwell photographed a mid-scroll frame and lost the
rem final screen entirely (run 165: the digest had grown
rem past one console screen, so only its tail was ever
rem visible and the host poll caught it scrolling). The
rem header keeps the word SEGMENTS between PROBE-PAGE
rem and the page numbers, so the verifier's recorder
rem still treats it as unnumbered and always keeps it
rem (same shape as the TAIL headers below). Counting
rem with for /f is exact here: no skip= is involved, the
rem count only sizes the page total for the echoed
rem (non-empty) lines the loop below prints.
if not exist "%SEGMENTS%" goto :segments_done
set SEGLINES=0
for /f "delims=" %%L in ('type "%SEGMENTS%"') do set /a SEGLINES+=1
set /a SEGPAGES=(SEGLINES+19)/20
if %SEGPAGES% LSS 1 set SEGPAGES=1
set SEGPAGE=1
set SEGCOUNT=0
echo === PROBE-PAGE SEGMENTS 1/%SEGPAGES% ===
for /f "delims=" %%L in ('type "%SEGMENTS%"') do (
  echo(%%L
  set /a SEGCOUNT+=1
  call :seg_break
)
ping -n 4 127.0.0.1 >nul 2>&1
cls
:segments_done
rem Repair-42 (widened by repair-43, see below): page the
rem log TAIL right after the segments digest, BEFORE paging from
rem page 1. The deciding sections (§20 Word tail, §23
rem verdicts, [END input-probe]) sit at the log's end, and
rem full paging truncates exactly there when the probe
rem loop's reserve bites (run 164 BIOS: 96/173 pages, the
rem ldr-snaps full-text tail never captured). Tail-first
rem guarantees the end of the log is photographed inside
rem the first minute of paging; the full pass below still
rem pages everything for completeness. The TAIL header
rem carries no page number, so the verifier's recorder
rem always keeps these frames (same as SEGMENTS). skip=
rem takes the computed count because the options string
rem expands before FOR runs; echo inside the FOR body
rem keeps '&' safe, no delayed expansion keeps '!' safe.
rem Repair-43: count PHYSICAL lines for the tail skip.
rem Repair-42 counted LINES with for /f (which skips
rem empty lines) but skip= skips physical lines, so the
rem 60-line window landed early by the log's empty-line
rem count and missed the §23 verdict lines on both
rem firmwares (run 165: BIOS window ended at §22, UEFI
rem mid-census). find /c /v "" counts every physical
rem line; piped through type it prints just the number.
rem The window also grows 60 -> 120 lines (6 screens):
rem §23's poll lines, doc-control lines and post-exit
rem state plus the §20 tail header span more than 60
rem lines, and the wider window keeps them together
rem even if a section grows. LINES (the for /f count)
rem is kept for the full pass below, whose page total
rem and break test count echoed lines, not physical
rem ones. If the find count ever fails PLINES stays 0
rem and the tail pass is skipped -- full paging still
rem runs, so the failure degrades to repair-41 shape,
rem never to no evidence.
set LINES=0
for /f "delims=" %%L in ('type "%LOG%"') do set /a LINES+=1
set PLINES=0
for /f %%N in ('type "%LOG%" ^| find /c /v ""') do set PLINES=%%N
if %PLINES% LEQ 120 goto :full_paging
set /a TSKIP=PLINES-120
set TCOUNT=0
set TPAGE=1
echo === PROBE-PAGE TAIL 1/6 ===
for /f "skip=%TSKIP% delims=" %%L in ('type "%LOG%"') do (
  echo(%%L
  set /a TCOUNT+=1
  call :tail_break
)
ping -n 4 127.0.0.1 >nul 2>&1
cls
:full_paging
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

:seg_break
set /a SR=SEGCOUNT %% 20
if %SR%==0 if %SEGCOUNT% LSS %SEGLINES% call :seg_next
exit /b 0

:seg_next
rem Repair-45: segments dwell 6s (was 3s) -- the digest is capped
rem at <=4 pages now, and run 172's sparse capture recorded only
rem 3 of 19 segment pages at 3s dwell.
ping -n 7 127.0.0.1 >nul 2>&1
cls
set /a SEGPAGE+=1
echo === PROBE-PAGE SEGMENTS %SEGPAGE%/%SEGPAGES% ===
exit /b 0

:tail_break
set /a TR=TCOUNT %% 20
if %TR%==0 if %TCOUNT% LSS 120 call :tail_next
exit /b 0

:tail_next
ping -n 4 127.0.0.1 >nul 2>&1
cls
set /a TPAGE+=1
echo === PROBE-PAGE TAIL %TPAGE%/6 ===
exit /b 0

:nextpage
rem Repair-29: 3s dwell (was 5s / ping -n 6) -- run 150 paged 132
rem pages at 5s = 11 min and the interaction suite started at ~21 min,
rem so Word/IME never got scheduled inside the 40-min budget.
ping -n 4 127.0.0.1 >nul 2>&1
cls
set /a PAGE+=1
echo === PROBE-PAGE %PAGE%/%PAGES% ===
exit /b 0
