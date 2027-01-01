@echo off
rem MICPE input runtime probe - DIAGNOSTIC ONLY, bisect/input-runtime-probe.
rem Called synchronously from prep.cmd AFTER ctfmon starts and BEFORE the
rem shell-existence check, so it runs before MICPE-Shell.exe starts.
rem It MUST return quickly and MUST NEVER block the startup chain: every
rem section records its own failure and the script keeps going; the only
rem exit is exit /b 0 at the bottom. No interactive cmd, no pause.
rem
rem Output: everything is appended to %WinDir%\Temp\input-probe.log first,
rem then the whole file is typed to COM1. QEMU maps COM1 to a file with
rem -serial file:... so the log comes back in the qemu-verify artifact as
rem bios/serial.log and uefi/serial.log. The COM1 baud is raised to 115200
rem first so the dump drains fast; a short ping wait after the type lets
rem the UART finish transmitting before prep.cmd exits and the shell starts.
rem Total budget: under 30 seconds.
rem
rem Screen channel (bisect/input-screen-probe): COM1 came back empty in
rem run 104, so the log is ALSO paged on a detached console by
rem config/input-probe-show.cmd (started from prep.cmd, 75s delay, 20
rem lines/page, 5s/page -- content-gates-repair-12 C, was 8s/page) and
rem screenshotted + OCRed by qemu_verify.py.
rem Section 4 keeps STATE lines only (screen pages are 20 lines); section 8
rem is new (Serial runtime state + PNP0501, the COM1-vs-probe distinction).
rem bisect/input-control-probe adds section 0 (tool presence) and section 9
rem (HKLM\SYSTEM\Select + Services\ACPI / Services\pci Start + Enum
rem top-level list, no /s). Section 10 (content-gates-repair-2) adds audio
rem Render endpoints + SCM/svchost liveness (the prep startnet log it
rem used to type is gone since repair-12 C -- the verifier re-types it
rem as startnet-log-2.png). The
rem Enum /s appendix lives in a SEPARATE file (input-probe-appendix.log)
rem for the serial channel only, so the screen pager stops at [END
rem input-probe]. Existing sections 1-8 semantics unchanged.
rem content-gates-repair-3: section 5 no longer queries Enum subkeys for
rem Win32 services (they have none -- driver-only key); it uses
rem tasklist /svc service-to-process mapping instead.
rem Run 108 correction: section 0 first used `where`, but where.exe is
rem absent from this WinPE (all three calls printed 'where' zh
rem zh), so section 0 now uses `if exist` file checks instead; section 4
rem gains one UNFILTERED `sc query i8042prt` because the STATE/FAILED
rem filters came back blank in run 108 and the raw output is needed to tell
rem "sc.exe absent" from "SCM has no such service".
rem content-gates-repair-12 D: S10 snapshots gain a post-start trace
rem (tasklist /m LOADED/NOTLOADED booleans + wmic parentage per
rem snapshot); S17 is the VBScript TIP cross-check. S16 JScript was
rem believed to be the raw-HRESULT source (repair-14 B, run 132: it
rem is NOT -- JScript maps every activation failure to 0x800A01AD);
rem VBScript reports a failed CreateObject as 429, not the HRESULT.
rem content-gates-repair-13 B: S18 is the native COM probe
rem (com-probe.exe): CoCreateInstance from native code, raw HRESULT per
rem CLSID -- S16/S17 stay as the script-engine cross-checks, S18 is the
rem authoritative source now that run 131 proved the engines mask the code.
rem content-gates-repair-14 C: S19 is the native ctfmon watch replay
rem (ctfmon-watch.exe): it re-launches ctfmon suspended, resumes it, and
rem polls its module list every 50ms, so a msctf.dll that loads only
rem transiently before the process dies is still recorded with its
rem first-seen time. S10's snapshots start ~8s after prep.cmd starts
rem ctfmon (later still since repair-14 C's prep early loop precedes
rem them -- align via %TIME% stamps, not the SNAP labels); S19 is the
rem instrument for the first 8 seconds. Repair-23 B adds a second
rem replay after the watch in the same section: ctfmon-dbg.exe
rem re-launches ctfmon under a debugger (DEBUG_PROCESS) and records
rem the exception event (code + fault address + module), because
rem Report.wer is dead as a fault-module source (run 144: two queue
rem entries, both UTF-16LE, both NOFAULT after a correct-encoding
rem read) and a WerFault module snapshot cannot name the faulting
rem module.
rem content-gates-repair-14 D: S18 also runs the audio-client path
rem (com-probe.exe, after the four in-proc CLSIDs, before the TIP):
rem enumerator -> default endpoint -> Activate IAudioClient ->
rem GetMixFormat -> Initialize -> Start, one AUD-CLIENT line per step
rem with the raw HRESULT, plus an audiodg census (Toolhelp) before the
rem first call, after Start and after Stop. Run 132 proved activation
rem S_OK while sndvol still exits at once, so the breakpoint is
rem downstream of activation; run 136 then proved the whole audio
rem path green (every step S_OK, audiodg present pid=1284 after
rem Start), so the breakpoint is sndvol's own startup -- S21
rem (repair-17 C sndvol-watch) is the test that names it; the S18
rem stdout/file type-back below carries the
rem AUD-CLIENT and AUDIODG lines with no new wiring.
rem content-gates-repair-23 A: S23 is the blank-dialog census
rem (dlg-watch.exe): run 144 has Word/Excel at STATUS TIMEOUT with
rem a blank modal dialog (no title, no visible text, one button)
rem that OCR cannot name and the loader trace cannot see. S20's
rem ldr-snaps run uses --kill-on-timeout, so its Word is dead by
rem the time S20 ends -- S23 launches WINWORD.EXE plain (the
rem office gate's own launch shape), waits ~25s for the dialog,
rem runs the census, types the verdict file back, and terminates
rem the Word it launched (wmic terminate + tasklist verify) so the
rem office stage that follows the probe starts clean. Worst case
rem ~40s (25s dialog wait + census + two cleanup attempts).
setlocal
set "LOG=%WinDir%\Temp\input-probe.log"
set "SEGMENTS=%WinDir%\Temp\input-probe-segments.log"
set "VERDICTS=%WinDir%\Temp\input-probe-verdicts.log"
set "CS=HKLM\SYSTEM\CurrentControlSet"
set "DEVLOG=%WinDir%\INF\setupapi.dev.log"
echo PROBE-MARKER > COM1
mode COM1: BAUD=115200 PARITY=n DATA=8 STOP=1 >nul 2>&1
echo [BEGIN input-probe] %DATE% %TIME% > "%LOG%"
rem Repair-27: segment digest -- one block per instrumented section
rem (S19/S21/S22), appended as each section completes, so a hung probe
rem still reports where it got to. The pager pages this file FIRST
rem (see input-probe-show.cmd). Overwrite here: a fresh boot gets a
rem fresh digest, never a stale one from a previous run.
echo --- input-probe segments digest (one block per instrumented section; the pager pages this file first) --- > "%SEGMENTS%"
rem content-gates-repair-45 evidence-channel caps (run 172: the log
rem paged 192 pages, capture stopped at ~150, and mso-probe/section-23/
rem CMREG/DISCRIM evidence fell outside the budget; segments itself
rem flooded to 19 pages from unbounded section-20 finds). Discipline
rem from here on: every raw dump carries a count line plus capped
rem head/tail samples (:r45sample at file end); segments writes at
rem most ~10 lines per section and NEVER an unbounded find; the
rem verdicts file below holds <=20 deciding lines total and is paged
rem FIRST (input-probe-show.cmd), so the discriminators survive any
rem later truncation. VERDICTS-END missing = probe never finished.
echo === VERDICTS %DATE% %TIME% === > "%VERDICTS%"
rem Parallel line B SPP248: CLEAN FIRST LAUNCH census.
rem Run 469 SPP247 saw WINWORD sole visible window #32770
rem "Microsoft Word" safe-mode prompt (last start failed,
rem Yes/No, focus No), no OpusApp main window -- but that
rem boot had already launched+terminated Word several
rem times (SPP242 com-probe, SPP246 x3, SPP247 itself), so
rem the prompt may be probe-kill resiliency, not the (6)
rem root. SPP248 runs FIRST in the probe, before SPP241
rem dstatus and before any Word launch/terminate this
rem boot: prove WINWORD absent, census Resiliency keys
rem read-only, launch WINWORD /q exactly once, dlg-watch
rem census (class/title/child text/focus) at t10/t30/t60/
rem t90, then terminate the one Word it launched and
rem re-census Resiliency (does the kill write it?).
rem No license-install surface touched.
set "MSO99LOG=%WinDir%\Temp\mso99-probe.txt"
set "OFF16=%ProgramFiles%\Office2016\Office16"
echo SPP248-BEGIN %DATE% %TIME% > "%MSO99LOG%"
echo SPP253-ENTRY %DATE% %TIME% >> "%MSO99LOG%"
echo SPP252-ENTRY %DATE% %TIME% >> "%MSO99LOG%"
echo SPP251-ENTRY %DATE% %TIME% >> "%MSO99LOG%"
echo SPP251-ENTRY >> "%VERDICTS%"
echo SPP248-ENTRY >> "%VERDICTS%"
tasklist | find /I "WINWORD.EXE" >nul 2>&1
set SPP248PRE=%errorlevel%
if %SPP248PRE% GEQ 1 echo SPP248-PRE winword-absent=1 >> "%MSO99LOG%"
if %SPP248PRE% EQU 0 echo SPP248-PRE winword-absent=0 >> "%MSO99LOG%"
tasklist /v | find /I "WINWORD.EXE" >> "%MSO99LOG%" 2>&1
echo SPP248-RESILIENCY-PRE-BEGIN >> "%MSO99LOG%"
reg query "HKCU\Software\Microsoft\Office\16.0\Word\Resiliency" /s >> "%MSO99LOG%" 2>&1
echo SPP248-RESILIENCY-PRE-END exit=%errorlevel% >> "%MSO99LOG%"
reg query "HKCU\Software\Microsoft\Office\16.0\Word\Options" /v FirstRun >> "%MSO99LOG%" 2>&1
rem SPP249 pre-launch file surface (same clean launch):
rem AppData/Templates/Local/ProgramData Office trees.
call :spp249_dirs pre
if not exist "%OFF16%\WINWORD.EXE" echo SPP248-LAUNCH winword-present=0 >> "%MSO99LOG%"
if exist "%OFF16%\WINWORD.EXE" echo SPP248-LAUNCH %TIME% winword-present=1 >> "%MSO99LOG%"
rem SPP253: com-probe launches the same single clean
rem WINWORD /q and polls 100ms module-table diff +
rem window/dialog moment + exit code for 30s (no debug
rem API), leaving Word alive for SPP249/t60/t90 below.
rem Fallback to the old start+wait only if com-probe is
rem absent or its CreateProcess failed (exit 2).
if exist "%OFF16%\WINWORD.EXE" if exist "%WinDir%\System32\com-probe.exe" call :spp253_launch
if exist "%OFF16%\WINWORD.EXE" if not exist "%WinDir%\System32\com-probe.exe" start "" "%OFF16%\WINWORD.EXE" /q
if exist "%OFF16%\WINWORD.EXE" if not exist "%WinDir%\System32\com-probe.exe" ping -n 31 127.0.0.1 >nul 2>&1
call :spp248_census t30
rem SPP249: full module list + import closure while the
rem (6) dialog is up (com-probe spp249, read-only).
echo SPP249-ENTRY %TIME% >> "%MSO99LOG%"
if exist "%WinDir%\System32\com-probe.exe" "%WinDir%\System32\com-probe.exe" spp249 >> "%MSO99LOG%" 2>&1
echo SPP249-EXIT exit=%errorlevel% >> "%MSO99LOG%"
ping -n 31 127.0.0.1 >nul 2>&1
call :spp248_census t60
ping -n 31 127.0.0.1 >nul 2>&1
call :spp248_census t90
rem SPP253 close phase: WM_CLOSE the dialog/main window
rem and poll 100ms diffs to the natural exit code;
rem taskkill only as fallback if Word is still listed.
if exist "%WinDir%\System32\com-probe.exe" call :spp253_close
tasklist | find /I "WINWORD.EXE" >nul 2>&1
if %errorlevel% EQU 0 taskkill /F /IM WINWORD.EXE >> "%MSO99LOG%" 2>&1
ping -n 3 127.0.0.1 >nul 2>&1
tasklist | find /I "WINWORD.EXE" >nul 2>&1
set SPP248POST=%errorlevel%
if %SPP248POST% GEQ 1 echo SPP248-POST winword-absent=1 >> "%MSO99LOG%"
if %SPP248POST% EQU 0 echo SPP248-POST winword-absent=0 >> "%MSO99LOG%"
echo SPP248-RESILIENCY-POST-BEGIN >> "%MSO99LOG%"
reg query "HKCU\Software\Microsoft\Office\16.0\Word\Resiliency" /s >> "%MSO99LOG%" 2>&1
echo SPP248-RESILIENCY-POST-END exit=%errorlevel% >> "%MSO99LOG%"
rem SPP249 post: named registry surface (read-only,
rem non-license keys only) + file trees again + events.
call :spp249_dirs post
for %%K in ("HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Word\InstallRoot" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\InstallRoot" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\General" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\FilesPaths" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\LanguageResources" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\Proofing Tools" "HKCU\Software\Microsoft\Office\16.0\Word\Options" "HKCU\Software\Microsoft\Office\16.0\Word\Data" "HKCU\Software\Microsoft\Office\16.0\Common\General" "HKCU\Software\Microsoft\Office\16.0\Common\LanguageResources" "HKCR\.docx" "HKCR\Word.Document.12" "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\WINWORD.EXE" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\WINWORD.EXE") do call :spp249_reg %%K
for %%K in ("HKLM\SOFTWARE\Microsoft\Office\16.0\Word\InstallRoot" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\Proofing Tools\2052" "HKLM\SOFTWARE\Classes\Word.Document.12\shell\Open\command" "HKLM\SOFTWARE\WOW6432Node\Classes\Word.Document.12\shell\Open\command") do call :spp249_reg %%K
call :spp249_file "%APPDATA%\Microsoft\Templates\Normal.dotm"
call :spp249_file "%ProgramFiles%\Office2016\Office16\2052\WINWORDINTL.DLL"
call :spp249_file "%ProgramFiles(x86)%\Common Files\Microsoft Shared\Office16\MSOXMLMF.DLL"
call :spp249_file "%ProgramFiles(x86)%\Common Files\Microsoft Shared\Office16\MSOINTL.DLL"
call :spp249_file "%ProgramFiles(x86)%\Common Files\Microsoft Shared\Office16\OART.DLL"
if exist "%WinDir%\System32\wevtutil.exe" "%WinDir%\System32\wevtutil.exe" qe Application /c:40 /f:text /rd:true > "%WinDir%\Temp\spp249-events.txt" 2>&1
if exist "%WinDir%\Temp\spp249-events.txt" findstr /I /C:"WINWORD" /C:"Office" /C:"SideBySide" "%WinDir%\Temp\spp249-events.txt" >> "%MSO99LOG%" 2>&1
for %%F in (prntvpt.dll t2embed.dll davclnt.dll hlink.dll Csi.dll msipc.dll SLWGA.dll WSCAPI.dll) do call :spp249_file "%WinDir%\SysWOW64\%%F"
echo SPP249-CMD-DONE %TIME% >> "%MSO99LOG%"
echo SPP253-DONE %TIME% >> "%MSO99LOG%"
echo SPP252-DONE %TIME% >> "%MSO99LOG%"
echo SPP251-DONE %TIME% >> "%MSO99LOG%"
echo SPP248-DONE %TIME% >> "%MSO99LOG%"
findstr /C:"SPP248-" "%MSO99LOG%" >> "%VERDICTS%" 2>&1
findstr /C:"SPP253-BEGIN" /C:"SPP253-LAUNCH" /C:"SPP253-DIALOG" /C:"SPP253-CHILD" /C:"SPP253-OPUSAPP" /C:"SPP253-EXIT" /C:"SPP253-SUMMARY" /C:"SPP253-CLOSE" /C:"SPP253-DONE" "%MSO99LOG%" >> "%VERDICTS%" 2>&1
findstr /C:"SPP252-" "%MSO99LOG%" >> "%VERDICTS%" 2>&1
findstr /C:"SPP251-" "%MSO99LOG%" >> "%VERDICTS%" 2>&1
findstr /C:"SPP249-MODS" /C:"SPP249-IMPORTS" /C:"SPP249-REG" /C:"SPP249-FILE" /C:"SPP249-DIRS" /C:"SPP249-CMD-DONE" "%MSO99LOG%" >> "%VERDICTS%" 2>&1
rem Repair-208bi SPP241 (moved to probe head, before
rem com-probe section 18; run 421 verdicts never rescued
rem and the late section timed out): osppsvc trigger
rem discriminator with the data key baked (osppsvc resident
rem from prep; SPP237/239 baked-skip). Arrival census
rem decides whether prep/Word already triggered the plugin;
rem ospp.vbs /dstatus is the WMI Product-query trigger;
rem closing census records plugin modules + store. Service
rem is left running (heal-kept).
echo SPP241-ENTRY >> "%VERDICTS%"
sc queryex osppsvc >> "%VERDICTS%" 2>&1
tasklist | findstr /I osppsvc >> "%VERDICTS%" 2>&1
dir "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform" >> "%VERDICTS%" 2>&1
if exist "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform\tokens.dat" echo SPP241-ARRIVAL tokens-dat-exists=1 >> "%VERDICTS%"
if not exist "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform\tokens.dat" echo SPP241-ARRIVAL tokens-dat-exists=0 >> "%VERDICTS%"
echo SPP241-DSTATUS-BEGIN >> "%VERDICTS%"
if exist "%WinDir%\System32\cscript.exe" cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /dstatus >> "%VERDICTS%" 2>&1
echo SPP241-DSTATUS-END exit=%errorlevel% >> "%VERDICTS%"
ping -n 6 127.0.0.1 >nul
sc queryex osppsvc >> "%VERDICTS%" 2>&1
tasklist | findstr /I osppsvc >> "%VERDICTS%" 2>&1
dir "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform" >> "%VERDICTS%" 2>&1
if exist "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform\tokens.dat" echo SPP241-FINAL tokens-dat-exists=1 heal-kept >> "%VERDICTS%"
if not exist "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform\tokens.dat" echo SPP241-FINAL tokens-dat-exists=0 heal-kept >> "%VERDICTS%"
echo SPP241-DONE >> "%VERDICTS%"
rem Repair-208bi MSO99: Word AV in MSO99LWIN32CLIENT.DLL
rem offset 0xD9A1 (run 421, SLOpen hr=0 both paths, licensing
rem client now loads). Census only, no guessing: file
rem presence/size/version/hash, Office registration views,
rem service states, module hosts, Application fault events,
rem ldr-snaps Word lines if present. Full text to
rem mso99-probe.txt (rescue), deciding lines to verdicts.
set "MSO99LOG=%WinDir%\Temp\mso99-probe.txt"
echo MSO99-BEGIN %DATE% %TIME% >> "%MSO99LOG%"
echo MSO99-ENTRY >> "%VERDICTS%"
for %%F in ("%ProgramFiles%\Office2016\Office16\MSO99LWIN32CLIENT.DLL" "%ProgramFiles(x86)%\Common Files\Microsoft Shared\Office16\MSO99LWIN32CLIENT.DLL" "%ProgramFiles%\Common Files\Microsoft Shared\Office16\MSO99LWIN32CLIENT.DLL" "%WinDir%\SysWOW64\MSO99LWIN32CLIENT.DLL") do dir "%%~F" >> "%MSO99LOG%" 2>&1
for %%F in ("%ProgramFiles%\Office2016\Office16\MSO99LWIN32CLIENT.DLL" "%ProgramFiles%\Office2016\Office16\MSO.DLL" "%ProgramFiles%\Office2016\Office16\WINWORD.EXE") do if exist "%%~F" echo MSO99-FILE %%~F size=%%~zF >> "%VERDICTS%"
if exist "%WinDir%\System32\certutil.exe" certutil -hashfile "%ProgramFiles%\Office2016\Office16\MSO99LWIN32CLIENT.DLL" SHA256 >> "%MSO99LOG%" 2>&1
if exist "%WinDir%\System32\wbem\wmic.exe" "%WinDir%\System32\wbem\wmic.exe" datafile where "name='X:\\Program Files\\Office2016\\Office16\\MSO99LWIN32CLIENT.DLL'" get Version,FileSize /value >> "%MSO99LOG%" 2>&1
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\InstallRoot" >> "%MSO99LOG%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot" >> "%MSO99LOG%" 2>&1
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\Licensing" >> "%MSO99LOG%" 2>&1
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\OfficeSoftwareProtectionPlatform\data" >> "%MSO99LOG%" 2>&1
sc queryex osppsvc >> "%MSO99LOG%" 2>&1
sc queryex sppsvc >> "%MSO99LOG%" 2>&1
sc queryex ClipSVC >> "%MSO99LOG%" 2>&1
rem Repair-208bj SPP242: module census via com-probe
rem Toolhelp (tasklist /m filter broken in PE, run 422),
rem MSO99 version/SHA256, Licensing empty-key causal arms
rem (created only if absent, deleted after, restore
rem census), ClipSVC config/deps/start-attempt/restore.
if exist "%WinDir%\System32\com-probe.exe" "%WinDir%\System32\com-probe.exe" spp242 >> "%MSO99LOG%" 2>&1
echo SPP242-EXIT exit=%errorlevel% >> "%MSO99LOG%"
findstr /C:"SPP242-MODS osppsvc" /C:"SPP242-WORD" /C:"SPP242-LICEXP" /C:"SPP242-MSO99VER" /C:"SPP242-MSO99SHA256" /C:"ClipSVC" /C:"SPP242-DONE" "%MSO99LOG%" >> "%VERDICTS%" 2>&1
rem Parallel line B SPP246: NON-license Word (6) census.
rem No license-install surface. File landing,
rem DLL presence closure, registry closure, WER dump,
rem bounded launch exit/alive for Word/Excel/PowerPoint.
echo SPP246-BEGIN >> "%MSO99LOG%"
set "OFF16=%ProgramFiles%\Office2016\Office16"
for %%F in (WINWORD.EXE EXCEL.EXE POWERPNT.EXE MSO.DLL MSO99LWIN32CLIENT.DLL WWLIB.DLL VCRUNTIME140.DLL MSVCP140.DLL MSVCR100.DLL) do if exist "%OFF16%\%%F" (for %%G in ("%OFF16%\%%F") do echo SPP246-FILE %%F present=1 size=%%~zG >> "%MSO99LOG%") else echo SPP246-FILE %%F present=0 >> "%MSO99LOG%"
dir "%OFF16%" >> "%MSO99LOG%" 2>&1
for %%F in (vcruntime140.dll msvcp140.dll msvcr100.dll msvcp100.dll ucrtbase.dll api-ms-win-crt-runtime-l1-1-0.dll gdiplus.dll comdlg32.dll riched20.dll msftedit.dll oledlg.dll) do if exist "%WinDir%\SysWOW64\%%F" (echo SPP246-SYSWOW64 %%F present=1 >> "%MSO99LOG%") else echo SPP246-SYSWOW64 %%F present=0 >> "%MSO99LOG%"
for %%D in ("%APPDATA%\Microsoft\Office" "%APPDATA%\Microsoft\Templates" "%LOCALAPPDATA%\Microsoft\Office" "%ProgramData%\Microsoft\Office") do (if exist "%%~D" (echo SPP246-DIR %%~D exists=1 >> "%MSO99LOG%" & dir "%%~D" >> "%MSO99LOG%" 2>&1) else echo SPP246-DIR %%~D exists=0 >> "%MSO99LOG%")
echo probe246> "%WinDir%\Temp\spp246-write-test.txt" 2>nul
if exist "%WinDir%\Temp\spp246-write-test.txt" echo SPP246-TEMP-WRITE ok=1 >> "%MSO99LOG%"
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Word\InstallRoot" >> "%MSO99LOG%" 2>&1
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\InstallRoot" >> "%MSO99LOG%" 2>&1
reg query "HKCU\Software\Microsoft\Office\16.0\Word\Options" >> "%MSO99LOG%" 2>&1
reg query "HKCR\Word.Document.12\shell\Open\command" >> "%MSO99LOG%" 2>&1
reg query "HKLM\SOFTWARE\Classes\Wow6432Node\Word.Document.12\shell\Open\command" >> "%MSO99LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\WINWORD.EXE" /v DumpFolder /t REG_EXPAND_SZ /d "%WinDir%\Temp\spp246-dumps" /f >> "%MSO99LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\WINWORD.EXE" /v DumpType /t REG_DWORD /d 1 /f >> "%MSO99LOG%" 2>&1
if not exist "%WinDir%\Temp\spp246-dumps" mkdir "%WinDir%\Temp\spp246-dumps" 2>nul
for %%A in (WINWORD EXCEL POWERPNT) do call :spp246_launch %%A
dir "%WinDir%\Temp\spp246-dumps" >> "%MSO99LOG%" 2>&1
for %%F in ("%WinDir%\Temp\spp246-dumps\*.dmp") do echo SPP246-DUMP %%~nxF size=%%~zF >> "%MSO99LOG%"
reg delete "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\WINWORD.EXE" /f >> "%MSO99LOG%" 2>&1
echo SPP246-DONE >> "%MSO99LOG%"
findstr /C:"SPP246-FILE" /C:"SPP246-SYSWOW64" /C:"SPP246-DIR" /C:"SPP246-LAUNCH" /C:"SPP246-DUMP" /C:"SPP246-DONE" "%MSO99LOG%" >> "%VERDICTS%" 2>&1
rem Parallel line B SPP247: Common Files MSO/MSO99 landing,
rem registry queries WITH key-name echo (SPP246 missing-key
rem identity was unjudged), Word window title/dialog text
rem census while Word alive (tasklist /v + dlg-watch).
echo SPP247-BEGIN >> "%MSO99LOG%"
call :spp247_dir "%ProgramFiles%\Common Files\Microsoft Shared\Office16"
call :spp247_dir "%ProgramFiles(x86)%\Common Files\Microsoft Shared\Office16"
call :spp247_dir "%ProgramFiles%\Common Files\Microsoft Shared\Office15"
call :spp247_dir "%ProgramFiles(x86)%\Common Files\Microsoft Shared\Office15"
call :spp247_dir "%ProgramFiles%\Office2016\Common Files\Microsoft Shared\Office16"
call :spp247_reg "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Word\InstallRoot"
call :spp247_reg "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\InstallRoot"
call :spp247_reg "HKLM\SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot"
call :spp247_reg "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\Licensing"
call :spp247_reg "HKLM\SOFTWARE\WOW6432Node\Microsoft\OfficeSoftwareProtectionPlatform\data"
call :spp247_reg "HKCU\Software\Microsoft\Office\16.0\Word\Options"
call :spp247_reg "HKCR\Word.Document.12\shell\Open\command"
call :spp247_reg "HKLM\SOFTWARE\Classes\Wow6432Node\Word.Document.12\shell\Open\command"
call :spp247_reg "HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\General"
call :spp247_reg "HKCU\Software\Microsoft\Office\16.0\Common\General"
echo SPP247-WORDWIN-BEGIN >> "%MSO99LOG%"
start "" "%OFF16%\WINWORD.EXE" /q
for /L %%I in (1,1,10) do ping -n 3 127.0.0.1 >nul 2>&1
tasklist /v | find /I "WINWORD.EXE" >> "%MSO99LOG%" 2>&1
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" >> "%MSO99LOG%" 2>&1
echo SPP247-DLGWATCH-EXIT exit=%errorlevel% >> "%MSO99LOG%"
taskkill /F /IM WINWORD.EXE >> "%MSO99LOG%" 2>&1
ping -n 3 127.0.0.1 >nul 2>&1
echo SPP247-DONE >> "%MSO99LOG%"
findstr /C:"SPP247-CF" /C:"SPP247-REG" /C:"SPP247-WORDWIN" /C:"SPP247-DLGWATCH" /C:"DLGWATCH-CANDIDATE" /C:"SPP247-DONE" "%MSO99LOG%" >> "%VERDICTS%" 2>&1
goto :spp246_after
:spp248_census
echo SPP248-CENSUS %~1 %TIME% >> "%MSO99LOG%"
tasklist /v | find /I "WINWORD.EXE" >> "%MSO99LOG%" 2>&1
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" >> "%MSO99LOG%" 2>&1
echo SPP248-DLGWATCH %~1 exit=%errorlevel% >> "%MSO99LOG%"
goto :eof
:spp253_launch
"%WinDir%\System32\com-probe.exe" spp253 >> "%MSO99LOG%" 2>&1
set SPP253RC=%errorlevel%
echo SPP253-PROBE-EXIT phase=launch exit=%SPP253RC% >> "%MSO99LOG%"
if %SPP253RC% EQU 2 start "" "%OFF16%\WINWORD.EXE" /q
if %SPP253RC% EQU 2 ping -n 31 127.0.0.1 >nul 2>&1
goto :eof
:spp253_close
"%WinDir%\System32\com-probe.exe" spp253 close >> "%MSO99LOG%" 2>&1
echo SPP253-PROBE-EXIT phase=close exit=%errorlevel% >> "%MSO99LOG%"
goto :eof
:spp249_reg
echo SPP249-REG-BEGIN key=%~1 >> "%MSO99LOG%"
reg query "%~1" >> "%MSO99LOG%" 2>&1
echo SPP249-REG-END key=%~1 exit=%errorlevel% >> "%MSO99LOG%"
goto :eof
:spp249_dirs
echo SPP249-DIRS %~1 %TIME% >> "%MSO99LOG%"
for %%D in ("%APPDATA%\Microsoft\Office" "%APPDATA%\Microsoft\Templates" "%LOCALAPPDATA%\Microsoft\Office" "%ProgramData%\Microsoft\Office") do (if exist "%%~D" (echo SPP249-DIR %~1 %%~D exists=1 >> "%MSO99LOG%" & dir /s /b "%%~D" >> "%MSO99LOG%" 2>&1) else echo SPP249-DIR %~1 %%~D exists=0 >> "%MSO99LOG%")
echo SPP249-DIRS-END %~1 >> "%MSO99LOG%"
goto :eof
:spp249_file
if exist "%~1" echo SPP249-FILE %~1 present=1 >> "%MSO99LOG%"
if not exist "%~1" echo SPP249-FILE %~1 present=0 >> "%MSO99LOG%"
goto :eof
:spp247_dir
echo SPP247-CF-DIR %~1 >> "%MSO99LOG%"
if not exist "%~1" echo SPP247-CF %~1 exists=0 >> "%MSO99LOG%"
if not exist "%~1" goto :eof
echo SPP247-CF %~1 exists=1 >> "%MSO99LOG%"
dir "%~1" >> "%MSO99LOG%" 2>&1
for %%F in (MSO.DLL MSO99LWIN32CLIENT.DLL MSOXMLMF.DLL MSOINTL.DLL OART.DLL) do if exist "%~1\%%F" echo SPP247-CF-FILE %~1\%%F present=1 >> "%MSO99LOG%"
for %%F in (MSO.DLL MSO99LWIN32CLIENT.DLL MSOXMLMF.DLL MSOINTL.DLL OART.DLL) do if not exist "%~1\%%F" echo SPP247-CF-FILE %~1\%%F present=0 >> "%MSO99LOG%"
goto :eof
:spp247_reg
echo SPP247-REG-BEGIN key=%~1 >> "%MSO99LOG%"
reg query "%~1" >> "%MSO99LOG%" 2>&1
echo SPP247-REG-END key=%~1 exit=%errorlevel% >> "%MSO99LOG%"
goto :eof
:spp246_launch
set "SPP246APP=%~1"
if not exist "%OFF16%\%SPP246APP%.EXE" (echo SPP246-LAUNCH %SPP246APP% present=0 >> "%MSO99LOG%" & goto :eof)
start "" "%OFF16%\%SPP246APP%.EXE" /q
set SPP246ALIVE=0
for /L %%I in (1,1,15) do (ping -n 2 127.0.0.1 >nul 2>&1 & tasklist | find /I "%SPP246APP%.EXE" >nul 2>&1 && set SPP246ALIVE=1)
echo SPP246-LAUNCH %SPP246APP% alive_after_15s=%SPP246ALIVE% >> "%MSO99LOG%"
tasklist /v | find /I "%SPP246APP%.EXE" >> "%MSO99LOG%" 2>&1
taskkill /F /IM %SPP246APP%.EXE >> "%MSO99LOG%" 2>&1
ping -n 3 127.0.0.1 >nul 2>&1
goto :eof
:spp246_after
if exist "%WinDir%\System32\wevtutil.exe" "%WinDir%\System32\wevtutil.exe" qe Application /c:80 /f:text /rd:true > "%WinDir%\Temp\mso99-events.txt" 2>&1
if exist "%WinDir%\Temp\mso99-events.txt" findstr /I /C:"MSO99" /C:"WINWORD" /C:"0xD9A1" "%WinDir%\Temp\mso99-events.txt" >> "%MSO99LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-winword.txt" findstr /I /C:"MSO99" /C:"FAULT" /C:"Exception" "%WinDir%\Temp\ldr-snaps-winword.txt" >> "%MSO99LOG%" 2>&1
dir "%ProgramFiles%\Office2016\Office16\2052" >> "%MSO99LOG%" 2>&1
dir "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform" >> "%MSO99LOG%" 2>&1
echo MSO99-DONE >> "%MSO99LOG%"
echo MSO99-DONE >> "%VERDICTS%"
rem Repair-208bj Directory association census: run 422
rem iconprobe folder open failed with no registered
rem class both paths (Run + console start). Census the
rem Directory/Folder shell verbs, class defaults, shell
rem registration surface and explorer.exe aliases.
rem Full text to directory-assoc208.txt (rescue).
set "DIRLOG=%WinDir%\Temp\directory-assoc208.txt"
echo DIR208-BEGIN %DATE% %TIME% > "%DIRLOG%"
echo DIR208-ENTRY >> "%VERDICTS%"
reg query "HKCR\Directory" >> "%DIRLOG%" 2>&1
reg query "HKCR\Directory\shell" /s >> "%DIRLOG%" 2>&1
reg query "HKCR\Folder" >> "%DIRLOG%" 2>&1
reg query "HKCR\Folder\shell" /s >> "%DIRLOG%" 2>&1
reg query "HKLM\SOFTWARE\Classes\Directory\shell\open\command" >> "%DIRLOG%" 2>&1
reg query "HKCU\Software\Classes\Directory\shell\open\command" >> "%DIRLOG%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell >> "%DIRLOG%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\explorer.exe" >> "%DIRLOG%" 2>&1
dir "%WinDir%\explorer.exe" >> "%DIRLOG%" 2>&1
dir "%WinDir%\System32\explorer.exe" >> "%DIRLOG%" 2>&1
dir "%WinDir%\System32\MICPE\MICPE-Shell" >> "%DIRLOG%" 2>&1
rem repair-208bl file-type open census (wav/image/start
rem no-registered-class family): resolved ProgIds + verbs
rem for media/image/exe/lnk so any remaining
rem DelegateExecute is named in rescue text.
for %%E in (.wav .mp3 .jpg .png .exe .lnk) do reg query "HKCR\%%E" >> "%DIRLOG%" 2>&1
for %%P in (WMP11.AssocFile.WAV PhotoViewer.FileAssoc.Tiff jpegfile pngfile exefile lnkfile) do reg query "HKCR\%%P\shell" /s >> "%DIRLOG%" 2>&1
dir "%ProgramFiles%\MICPE-Tools\comdlg32.dll" "%ProgramFiles%\MICPE-Tools\GhostCGI\comdlg32.dll" "%ProgramFiles%\MICPE-Tools\WimTools\comdlg32.dll" "%WinDir%\SysWOW64\oledlg.dll" "%WinDir%\SysWOW64\mfc42.dll" "%WinDir%\SysWOW64\comdlg32.dll" >> "%DIRLOG%" 2>&1
echo DIR208-DONE >> "%DIRLOG%"
echo DIR208-DONE >> "%VERDICTS%"
rem repair-209 batch1 fixed compat smoke: 95-file census +
rem DiskGenius bounded launch/exit code (compat209.txt,
rem rescued). Runs early, before the interaction hard cap.
if exist "%WinDir%\System32\compat-smoke.cmd" call "%WinDir%\System32\compat-smoke.cmd"
if exist "%WinDir%\Temp\compat209.txt" type "%WinDir%\Temp\compat209.txt" >> "%VERDICTS%"
echo WinDir=%WinDir% >> "%LOG%"
echo --- 0 tool presence (if exist; where.exe is absent in this PE, run 108) --- >> "%LOG%"
echo [BEGIN tools] >> "%LOG%"
if exist "%WinDir%\System32\sc.exe" (echo sc.exe: PRESENT) else (echo sc.exe: ABSENT) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\reg.exe" (echo reg.exe: PRESENT) else (echo reg.exe: ABSENT) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\find.exe" (echo find.exe: PRESENT) else (echo find.exe: ABSENT) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\where.exe" (echo where.exe: PRESENT) else (echo where.exe: ABSENT) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\mode.com" (echo mode.com: PRESENT) else (echo mode.com: ABSENT) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\more.com" (echo more.com: PRESENT) else (echo more.com: ABSENT) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ctfmon.exe" (echo ctfmon.exe: PRESENT) else (echo ctfmon.exe: ABSENT) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wevtutil.exe" (echo wevtutil.exe: PRESENT) else (echo wevtutil.exe: ABSENT) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\cscript.exe" (echo cscript.exe: PRESENT) else (echo cscript.exe: ABSENT) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\vbscript.dll" (echo vbscript.dll: PRESENT) else (echo vbscript.dll: ABSENT) >> "%LOG%" 2>&1
echo [END tools] >> "%LOG%"
echo --- 1 ACPI Enum top level --- >> "%LOG%"
echo [BEGIN acpi-enum] >> "%LOG%"
reg query "%CS%\Enum\ACPI" >> "%LOG%" 2>&1
echo [END acpi-enum] >> "%LOG%"
echo --- 2 PS2 devnodes --- >> "%LOG%"
echo [BEGIN ps2-devnodes] >> "%LOG%"
reg query "%CS%\Enum\ACPI\PNP0303" /s >> "%LOG%" 2>&1
reg query "%CS%\Enum\ACPI\PNP0F03" /s >> "%LOG%" 2>&1
reg query "%CS%\Enum\ACPI\PNP0F13" /s >> "%LOG%" 2>&1
echo [END ps2-devnodes] >> "%LOG%"
echo --- 3 HID and USB Enum --- >> "%LOG%"
echo [BEGIN hid-usb-enum] >> "%LOG%"
reg query "%CS%\Enum\HID" /s >> "%LOG%" 2>&1
reg query "%CS%\Enum\USB" /s >> "%LOG%" 2>&1
reg query "%CS%\Enum\USB" /s 2>&1 | find /I "VID_0627" >> "%LOG%" 2>&1
echo [END hid-usb-enum] >> "%LOG%"
echo --- 4 input service states (STATE lines only; screen pages are 20 lines) --- >> "%LOG%"
echo [BEGIN service-states] >> "%LOG%"
echo i8042prt: >> "%LOG%"
sc query i8042prt 2>&1 | find /I "STATE" >> "%LOG%" 2>&1
sc query i8042prt 2>&1 | find /I "FAILED" >> "%LOG%" 2>&1
echo kbdclass: >> "%LOG%"
sc query kbdclass 2>&1 | find /I "STATE" >> "%LOG%" 2>&1
sc query kbdclass 2>&1 | find /I "FAILED" >> "%LOG%" 2>&1
echo mouclass: >> "%LOG%"
sc query mouclass 2>&1 | find /I "STATE" >> "%LOG%" 2>&1
sc query mouclass 2>&1 | find /I "FAILED" >> "%LOG%" 2>&1
echo HidUsb: >> "%LOG%"
sc query HidUsb 2>&1 | find /I "STATE" >> "%LOG%" 2>&1
sc query HidUsb 2>&1 | find /I "FAILED" >> "%LOG%" 2>&1
echo kbdhid: >> "%LOG%"
sc query kbdhid 2>&1 | find /I "STATE" >> "%LOG%" 2>&1
sc query kbdhid 2>&1 | find /I "FAILED" >> "%LOG%" 2>&1
echo mouhid: >> "%LOG%"
sc query mouhid 2>&1 | find /I "STATE" >> "%LOG%" 2>&1
sc query mouhid 2>&1 | find /I "FAILED" >> "%LOG%" 2>&1
echo --- raw sc query, unfiltered (run 108: STATE/FAILED filters came back blank) --- >> "%LOG%"
sc query i8042prt >> "%LOG%" 2>&1
echo [END service-states] >> "%LOG%"
echo --- 5 service-to-process mapping (tasklist /svc) + driver Enum subkeys --- >> "%LOG%"
echo [BEGIN service-enum-keys] >> "%LOG%"
rem content-gates-repair-3 correction: Win32 services have NO Enum subkey
rem (that key is driver-only). The old reg queries for
rem TextInputManagementService / Audiosrv / AudioEndpointBuilder / RpcSs
rem always printed "not found" even for healthy running services -- RpcSs
rem proves it: services.exe is alive, so RpcSs is running, yet its Enum
rem still does not exist. Those 4 lines proved nothing. Evidence is now
rem tasklist /svc: a service listed under a svchost PID is hosted and
rem running; absent means the sc start in prep.cmd did not take effect
rem (or the service never started). Do NOT read an absent mapping as
rem success -- that is exactly what the old Enum lines did.
tasklist /svc | find /I "TextInputManagementService" >> "%LOG%" 2>&1
rem repair-167: which processes host the IME server/client DLLs
tasklist /m InputService.dll >> "%LOG%" 2>&1
tasklist /m TabSvc.dll >> "%LOG%" 2>&1
tasklist /m msctf.dll >> "%LOG%" 2>&1
rem repair-176: TIMS service state + module hosts as verdicts
sc queryex TextInputManagementService | find "STATE" >> "%VERDICTS%" 2>&1
sc queryex TextInputManagementService | find "PID" >> "%VERDICTS%" 2>&1
tasklist /m TabSvc.dll | find /I "svchost" >> "%VERDICTS%" 2>&1
tasklist /m InputService.dll | find /I "ctfmon" >> "%VERDICTS%" 2>&1
echo TIMS176-DONE >> "%VERDICTS%"
tasklist /svc | find /I "Audiosrv" >> "%LOG%" 2>&1
tasklist /svc | find /I "AudioEndpointBuilder" >> "%LOG%" 2>&1
tasklist /svc | find /I "RpcSs" >> "%LOG%" 2>&1
reg query "%CS%\Services\i8042prt\Enum" >> "%LOG%" 2>&1
reg query "%CS%\Services\kbdclass\Enum" >> "%LOG%" 2>&1
reg query "%CS%\Services\mouclass\Enum" >> "%LOG%" 2>&1
reg query "%CS%\Services\HidUsb\Enum" >> "%LOG%" 2>&1
reg query "%CS%\Services\kbdhid\Enum" >> "%LOG%" 2>&1
reg query "%CS%\Services\mouhid\Enum" >> "%LOG%" 2>&1
echo [END service-enum-keys] >> "%LOG%"
echo --- 6 keyboard and mouse class keys, UpperFilters LowerFilters --- >> "%LOG%"
echo [BEGIN class-keys] >> "%LOG%"
reg query "%CS%\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}" >> "%LOG%" 2>&1
reg query "%CS%\Control\Class\{4d36e96f-e325-11ce-bfc1-08002be10318}" >> "%LOG%" 2>&1
echo [END class-keys] >> "%LOG%"
echo --- 7 setupapi device install log --- >> "%LOG%"
echo [BEGIN setupapi-log] >> "%LOG%"
if exist "%DEVLOG%" (echo setupapi.dev.log: EXISTS >> "%LOG%") else (echo setupapi.dev.log: MISSING >> "%LOG%")
if exist "%WinDir%\INF\setupapi.offline.log" (echo setupapi.offline.log: EXISTS >> "%LOG%") else (echo setupapi.offline.log: MISSING >> "%LOG%")
set DEVCOUNT=0
if exist "%DEVLOG%" for /f "tokens=3" %%N in ('find /c /v "" ^< "%DEVLOG%"') do set DEVCOUNT=%%N
if exist "%DEVLOG%" (
  echo setupapi.dev.log lines: %DEVCOUNT% >> "%LOG%"
  echo --- setupapi.dev.log filtered i8042 kbdclass mouclass hidusb hidclass PNP0303 PNP0F03 VID_0627 hdaudio wdmaudio wave AudioEndpoint --- >> "%LOG%"
  call :r45sample "%DEVLOG%" "i8042" setupapi-i8042
  call :r45sample "%DEVLOG%" "kbdclass" setupapi-kbdclass
  call :r45sample "%DEVLOG%" "mouclass" setupapi-mouclass
  call :r45sample "%DEVLOG%" "hidusb" setupapi-hidusb
  call :r45sample "%DEVLOG%" "hidclass" setupapi-hidclass
  call :r45sample "%DEVLOG%" "PNP0303" setupapi-PNP0303
  call :r45sample "%DEVLOG%" "PNP0F03" setupapi-PNP0F03
  call :r45sample "%DEVLOG%" "VID_0627" setupapi-VID_0627
  rem content-gates-repair-4 FIX-AUD-1: audio install lines were never
  rem filtered, so the old tail-40 section only showed the NIC install.
  rem These four filters + the !!! error lines below are the evidence
  rem for whether the HDAudio functional driver actually started.
  rem Content-gates-repair-12 C: the tail-40 dump itself is deleted --
  rem 40 lines = 2 pager pages for NIC-install noise (run 130: the
  rem probe paged 117 pages at 8s and the content gates never ran);
  rem the filters + !!! lines + the line count above are the record.
  call :r45sample "%DEVLOG%" "hdaudio" setupapi-hdaudio
  call :r45sample "%DEVLOG%" "wdmaudio" setupapi-wdmaudio
  call :r45sample "%DEVLOG%" "wave" setupapi-wave
  call :r45sample "%DEVLOG%" "AudioEndpoint" setupapi-AudioEndpoint
  echo --- setupapi.dev.log error marker lines --- >> "%LOG%"
  find "!!!" "%DEVLOG%" >> "%LOG%" 2>&1
)
echo [END setupapi-log] >> "%LOG%"
echo --- 8 Serial runtime state + PNP0501 (COM1 may be dead in WinPE) --- >> "%LOG%"
echo [BEGIN serial-state] >> "%LOG%"
mode COM1 >> "%LOG%" 2>&1
echo Serial: >> "%LOG%"
sc query Serial 2>&1 | find /I "STATE" >> "%LOG%" 2>&1
sc query Serial 2>&1 | find /I "FAILED" >> "%LOG%" 2>&1
reg query "%CS%\Services\Serial\Enum" >> "%LOG%" 2>&1
reg query "%CS%\Enum\ACPI\PNP0501" /s >> "%LOG%" 2>&1
echo [END serial-state] >> "%LOG%"
echo --- 9 Select + ACPI/pci Start + Enum top-level list --- >> "%LOG%"
echo [BEGIN select-services-enumtop] >> "%LOG%"
reg query HKLM\SYSTEM\Select >> "%LOG%" 2>&1
reg query "%CS%\Services\ACPI" /v Start >> "%LOG%" 2>&1
reg query "%CS%\Services\pci" /v Start >> "%LOG%" 2>&1
reg query "%CS%\Enum" >> "%LOG%" 2>&1
echo [END select-services-enumtop] >> "%LOG%"
echo --- 10 audio endpoints + startnet log (content-gates-repair-2) --- >> "%LOG%"
echo [BEGIN audio-endpoints-startnet] >> "%LOG%"
rem Render endpoints (SOFTWARE hive) + SCM/svchost liveness. The prep
rem startnet log is NOT typed here anymore (repair-12 C): the verifier
rem re-types it as startnet-log-2.png during interactions, with the
rem +35s lines this copy never had.
rem content-gates-repair-3: whether those sc start lines actually took
rem effect is proven by the tasklist /svc mapping in section 5 above
rem (Audiosrv / AudioEndpointBuilder listed under a svchost PID = hosted
rem and running; absent = sc start silently failed). The raw sc output
rem is in the startnet log the verifier re-types as startnet-log-2.png
rem (repair-12 C: no longer typed in this section) -- read it together
rem with section 5, never alone: sc.exe prints nothing usable in this PE.
rem Repair-45 cap: the full /s Properties tree cost pages without
rem adding discrimination (section 18 AUD-CLIENT is the audio-chain
rem authority); keep DeviceState lines + the endpoint key count.
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render" /s 2>&1 | find /I "DeviceState" >> "%LOG%" 2>&1
echo Render endpoint key count: >> "%LOG%"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render" 2>&1 | find /I /C "{" >> "%LOG%" 2>&1
rem content-gates-repair-4 FIX-IME-2: ctfmon/ChsIME liveness belongs in
rem the probe log, not only in the startnet log -- run 118 proved the
rem "log has 1 line" signal was only found by a human reading a
rem screenshot. FIX-AUD-1: the Render query above is now /s so
rem DeviceState and the Properties subkeys are on record (run 118 only
rem showed the bare endpoint key header: an empty shell key).
tasklist | find /I "ctfmon" >> "%LOG%" 2>&1
rem content-gates-repair-5 FIX-IME-5C: the find line above prints nothing
rem when ctfmon is dead, so absence was invisible in the probe log.
rem Content-gates-repair-6 FIX-IME-6B: the /FI form that was supposed to
rem fix that is systemically unusable in this PE -- run 120 proved
rem `tasklist /FI` prints "zh/zh" on all four channels.
rem The ctfmon check below is now the FULL tasklist table (the table
rem itself is the visible evidence). The audiodg /FI line after it is
rem NOT touched here -- it belongs to the audio worker's anchor.
tasklist >> "%LOG%" 2>&1
rem content-gates-repair-7 W-7: FIX-IME-6C concluded (run 121 probe
rem p.48/68, eyeballed): lowercase /FI fails identically -- "zh" -- case is not the cause. /FI is unusable on all channels; full tables above/below are the evidence. The two /FI lines are deleted, not kept as an experiment.
rem content-gates-repair-6 FIX-AUD-6B: /FI is systemically unusable in
rem this PE (run 120: every /FI line printed cannot recognize the
rem filter), and find prints nothing when a process is dead -- so a
rem bare full-table dump is the only visible evidence of whether
rem audiodg (or anything else) is actually resident. Keep the find
rem lines: they are the cheap greps, this is the record.
rem Content-gates-repair-12 C: the second full table this fix added is
rem deleted -- it ran back-to-back with the FIX-IME-5C table above
rem (same second, same processes, ~2 pager pages of pure duplicate);
rem the one table above is the record for both fixes.
tasklist | find /I "ChsIME" >> "%LOG%" 2>&1
tasklist | find "services" >> "%LOG%" 2>&1
tasklist | find "svchost" >> "%LOG%" 2>&1
rem content-gates-repair-10: ctfmon TIMED snapshots. Stop proving death
rem (run 126: ChsIME exits 0, ctfmon 255 is its own self-exit, the
rem watchdog never actually fired) -- instead record WHAT ctfmon does
rem after starting: a full tasklist table + ctfmon/ChsIME find lines
rem at four points, each stamped with %TIME% so the coordinator can
rem align them with prep.cmd's "+5s check done %TIME%" line. Offsets
rem are probe-relative (this section runs ~+8s after prep.cmd starts
rem ctfmon): SNAP-0 ~ctfmon+8s, SNAP-5 ~+13s, SNAP-10 ~+18s,
rem SNAP-20 ~+28s; prep.cmd's +35s check brackets the far end. The
rem questions each snapshot answers: is ctfmon still listed, did
rem ChsIME.exe ever appear (TIP load attempt), and what else
rem started/stopped between snapshots. NOTE (repair-14 C): these
rem offsets are probe-relative AND pre-date the prep.cmd early loop,
rem which now sits between the ctfmon start and this section -- SNAP-0
rem lands later than the old ~+8s by the loop's real span. Align with
rem the %TIME% stamps (prep's CTFMON-EARLY-START vs the snapshot
rem headers below), not with these nominal offsets. RE-QUALIFICATION (diag S2.5):
rem ChsIME exit 0 is no longer read as a fault -- a LocalServer TIP
rem with no activation request arriving exits 0 cleanly, which may be
rem NORMAL. The ChsIME find lines below are therefore only an
rem OBSERVATION of whether the TIP was ever launched, NOT the TIP
rem verdict; the verdict is S16's COM-activation HRESULT
rem (TIP-CHSIME-OK/ERR). Full tables, never /FI (see FIX-IME-6B
rem above). Cost: ~20s of ping waits + 4 tables in the log (~8 extra
rem probe pages); the probe budget note at the top of this file is
rem diagnostic, not a startup gate -- prep.cmd's shell start waits
rem for this probe either way.
echo [CTFMON-SNAPSHOT +0s] %DATE% %TIME% >> "%LOG%" 2>&1
tasklist | find /I "ctfmon" >> "%LOG%" 2>&1
tasklist | find /I "ChsIME" >> "%LOG%" 2>&1
rem content-gates-repair-13 E: existence booleans. The bare find lines
rem above print nothing when the process is dead, so a dead ctfmon /
rem ChsIME was invisible (run 119 lesson); the full table below is the
rem record, but these two lines make alive/dead visible in one line
rem per snapshot, so the coordinator can see WHERE ctfmon died in
rem time (ALIVE at +0s, DEAD at +5s = died between them). Full
rem tables only, never /FI (FIX-IME-6B).
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-ALIVE-SNAP-+0s >> "%LOG%" || echo CTFMON-DEAD-SNAP-+0s >> "%LOG%"
tasklist | find /I "ChsIME.exe" >nul && echo CHSIME-SEEN-SNAP-+0s >> "%LOG%" || echo CHSIME-ABSENT-SNAP-+0s >> "%LOG%"
tasklist >> "%LOG%" 2>&1
rem content-gates-repair-12 D: post-start trace, per snapshot. The
rem table + find lines above only prove LISTING; these lines prove
rem what ctfmon DID: (a) which CTF DLLs it loaded -- tasklist /m
rem lists the processes that loaded a DLL; the andand / // line prints
rem one explicit boolean per DLL (CTFMON-LOADED-xxx.dll /
rem CTFMON-NOTLOADED-xxx.dll) so a negative is visible, never a
rem silent empty find (run 119). The four DLLs are the CTF stack
rem prep.cmd already dep-checks (msctf, msutb, MsCtfMonitor,
rem InputService): LOADED = ctfmon got that far into CTF init;
rem all four NOTLOADED at all four snapshots = it never loaded any
rem CTF code before exiting. (b) parentage -- wmic (full path,
rem R9-IME-1: bare wmic is not found in this PE) prints ProcessId /
rem ParentProcessId / CommandLine: ChsIME whose ParentProcessId is
rem ctfmon's PID and whose CommandLine holds -Embedding = ctfmon
rem spawned the TIP itself; any other parent = something else did;
rem "No Instance(s) Available." = dead at this snapshot. The
rem unfiltered tasklist /m tables run only at SNAP-0 (earliest point,
rem proves the /m switch itself works); the boolean lines run at all
rem four snapshots. No /FI anywhere (FIX-IME-6B); no new waits.
echo [WMIC ctfmon SNAP-+0s] >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wbem\wmic.exe" "%WinDir%\System32\wbem\wmic.exe" process where name='ctfmon.exe' get ProcessId,ParentProcessId,CommandLine /format:list >> "%LOG%" 2>&1
if not exist "%WinDir%\System32\wbem\wmic.exe" echo wmic.exe: ABSENT -- ctfmon parentage untestable >> "%LOG%"
echo [WMIC ChsIME SNAP-+0s] >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wbem\wmic.exe" "%WinDir%\System32\wbem\wmic.exe" process where name='ChsIME.exe' get ProcessId,ParentProcessId,CommandLine /format:list >> "%LOG%" 2>&1
if not exist "%WinDir%\System32\wbem\wmic.exe" echo wmic.exe: ABSENT -- ChsIME parentage untestable >> "%LOG%"
echo R45-MCOUNT-msctf.dll: >> "%LOG%"
tasklist /m msctf.dll 2>&1 | find /I /C ".exe" >> "%LOG%" 2>&1
echo R45-MCOUNT-msutb.dll: >> "%LOG%"
tasklist /m msutb.dll 2>&1 | find /I /C ".exe" >> "%LOG%" 2>&1
echo R45-MCOUNT-MsCtfMonitor.dll: >> "%LOG%"
tasklist /m MsCtfMonitor.dll 2>&1 | find /I /C ".exe" >> "%LOG%" 2>&1
echo R45-MCOUNT-InputService.dll: >> "%LOG%"
tasklist /m InputService.dll 2>&1 | find /I /C ".exe" >> "%LOG%" 2>&1
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-msctf.dll >> "%LOG%" || echo CTFMON-NOTLOADED-msctf.dll >> "%LOG%"
tasklist /m msutb.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-msutb.dll >> "%LOG%" || echo CTFMON-NOTLOADED-msutb.dll >> "%LOG%"
tasklist /m MsCtfMonitor.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-MsCtfMonitor.dll >> "%LOG%" || echo CTFMON-NOTLOADED-MsCtfMonitor.dll >> "%LOG%"
tasklist /m InputService.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-InputService.dll >> "%LOG%" || echo CTFMON-NOTLOADED-InputService.dll >> "%LOG%"
rem content-gates-repair-13 E: msctf.dll reshoot + loader census. Run 131
rem lost the msctf.dll boolean at all four snapshots on the pager
rem channel (its three sibling lines reached probe pages 64/73, the
rem msctf line is on neither adjacent page -- a page-boundary loss,
rem not an OCR misread: the pixels show no such line). This second
rem msctf check, four lines later under its own RESHOOT tag, lands
rem on a different page position, and the verifier reads it back
rem with find for its own frame (ime-msctf-reshoot.png). The loader
rem count below answers the next question: did ANY process load
rem msctf.dll (count > 0, ctfmon just never got it) or none at all.
rem find /C counts ".exe" rows of the /m table; 0 also reads when
rem /m itself is broken -- the SNAP-0 unfiltered tables above are
rem the /m-works control for that case.
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-RESHOOT-msctf.dll-LOADED-SNAP-+0s >> "%LOG%" || echo CTFMON-RESHOOT-msctf.dll-NOTLOADED-SNAP-+0s >> "%LOG%"
echo MSCTF-LOADERS-SNAP-+0s: >> "%LOG%" 2>&1
tasklist /m msctf.dll 2>&1 | find /C ".exe" >> "%LOG%" 2>&1
ping -n 6 127.0.0.1 >nul 2>&1
echo [CTFMON-SNAPSHOT +5s] %DATE% %TIME% >> "%LOG%" 2>&1
tasklist | find /I "ctfmon" >> "%LOG%" 2>&1
tasklist | find /I "ChsIME" >> "%LOG%" 2>&1
rem content-gates-repair-13 E: existence booleans, same as SNAP-0.
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-ALIVE-SNAP-+5s >> "%LOG%" || echo CTFMON-DEAD-SNAP-+5s >> "%LOG%"
tasklist | find /I "ChsIME.exe" >nul && echo CHSIME-SEEN-SNAP-+5s >> "%LOG%" || echo CHSIME-ABSENT-SNAP-+5s >> "%LOG%"
rem Repair-45 cap: no full tasklist table at SNAP+5s (SNAP+0s and
rem SNAP+20s keep theirs as the first/last record); the find lines,
rem ALIVE/DEAD booleans, /m booleans and wmic lines below are the
rem deciding rows for this snapshot.
rem content-gates-repair-12 D: post-start trace, same block as SNAP-0
rem (unfiltered tasklist /m tables only at SNAP-0; booleans + wmic
rem at all four snapshots). See the SNAP-0 comment for the reading.
echo [WMIC ctfmon SNAP-+5s] >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wbem\wmic.exe" "%WinDir%\System32\wbem\wmic.exe" process where name='ctfmon.exe' get ProcessId,ParentProcessId,CommandLine /format:list >> "%LOG%" 2>&1
if not exist "%WinDir%\System32\wbem\wmic.exe" echo wmic.exe: ABSENT -- ctfmon parentage untestable >> "%LOG%"
echo [WMIC ChsIME SNAP-+5s] >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wbem\wmic.exe" "%WinDir%\System32\wbem\wmic.exe" process where name='ChsIME.exe' get ProcessId,ParentProcessId,CommandLine /format:list >> "%LOG%" 2>&1
if not exist "%WinDir%\System32\wbem\wmic.exe" echo wmic.exe: ABSENT -- ChsIME parentage untestable >> "%LOG%"
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-msctf.dll >> "%LOG%" || echo CTFMON-NOTLOADED-msctf.dll >> "%LOG%"
tasklist /m msutb.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-msutb.dll >> "%LOG%" || echo CTFMON-NOTLOADED-msutb.dll >> "%LOG%"
tasklist /m MsCtfMonitor.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-MsCtfMonitor.dll >> "%LOG%" || echo CTFMON-NOTLOADED-MsCtfMonitor.dll >> "%LOG%"
tasklist /m InputService.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-InputService.dll >> "%LOG%" || echo CTFMON-NOTLOADED-InputService.dll >> "%LOG%"
rem content-gates-repair-13 E: msctf.dll reshoot + loader census, same
rem as SNAP-0 (own RESHOOT tag, different page position; loader
rem count tells whether ANY process loaded msctf.dll).
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-RESHOOT-msctf.dll-LOADED-SNAP-+5s >> "%LOG%" || echo CTFMON-RESHOOT-msctf.dll-NOTLOADED-SNAP-+5s >> "%LOG%"
echo MSCTF-LOADERS-SNAP-+5s: >> "%LOG%" 2>&1
tasklist /m msctf.dll 2>&1 | find /C ".exe" >> "%LOG%" 2>&1
ping -n 6 127.0.0.1 >nul 2>&1
echo [CTFMON-SNAPSHOT +10s] %DATE% %TIME% >> "%LOG%" 2>&1
tasklist | find /I "ctfmon" >> "%LOG%" 2>&1
tasklist | find /I "ChsIME" >> "%LOG%" 2>&1
rem content-gates-repair-13 E: existence booleans, same as SNAP-0.
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-ALIVE-SNAP-+10s >> "%LOG%" || echo CTFMON-DEAD-SNAP-+10s >> "%LOG%"
tasklist | find /I "ChsIME.exe" >nul && echo CHSIME-SEEN-SNAP-+10s >> "%LOG%" || echo CHSIME-ABSENT-SNAP-+10s >> "%LOG%"
rem Repair-45 cap: no full tasklist table at SNAP+10s (SNAP+0s and
rem SNAP+20s keep theirs as the first/last record); the find lines,
rem ALIVE/DEAD booleans, /m booleans and wmic lines below are the
rem deciding rows for this snapshot.
rem content-gates-repair-12 D: post-start trace, same block as SNAP-0
rem (unfiltered tasklist /m tables only at SNAP-0; booleans + wmic
rem at all four snapshots). See the SNAP-0 comment for the reading.
echo [WMIC ctfmon SNAP-+10s] >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wbem\wmic.exe" "%WinDir%\System32\wbem\wmic.exe" process where name='ctfmon.exe' get ProcessId,ParentProcessId,CommandLine /format:list >> "%LOG%" 2>&1
if not exist "%WinDir%\System32\wbem\wmic.exe" echo wmic.exe: ABSENT -- ctfmon parentage untestable >> "%LOG%"
echo [WMIC ChsIME SNAP-+10s] >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wbem\wmic.exe" "%WinDir%\System32\wbem\wmic.exe" process where name='ChsIME.exe' get ProcessId,ParentProcessId,CommandLine /format:list >> "%LOG%" 2>&1
if not exist "%WinDir%\System32\wbem\wmic.exe" echo wmic.exe: ABSENT -- ChsIME parentage untestable >> "%LOG%"
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-msctf.dll >> "%LOG%" || echo CTFMON-NOTLOADED-msctf.dll >> "%LOG%"
tasklist /m msutb.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-msutb.dll >> "%LOG%" || echo CTFMON-NOTLOADED-msutb.dll >> "%LOG%"
tasklist /m MsCtfMonitor.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-MsCtfMonitor.dll >> "%LOG%" || echo CTFMON-NOTLOADED-MsCtfMonitor.dll >> "%LOG%"
tasklist /m InputService.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-InputService.dll >> "%LOG%" || echo CTFMON-NOTLOADED-InputService.dll >> "%LOG%"
rem content-gates-repair-13 E: msctf.dll reshoot + loader census, same
rem as SNAP-0 (own RESHOOT tag, different page position; loader
rem count tells whether ANY process loaded msctf.dll).
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-RESHOOT-msctf.dll-LOADED-SNAP-+10s >> "%LOG%" || echo CTFMON-RESHOOT-msctf.dll-NOTLOADED-SNAP-+10s >> "%LOG%"
echo MSCTF-LOADERS-SNAP-+10s: >> "%LOG%" 2>&1
tasklist /m msctf.dll 2>&1 | find /C ".exe" >> "%LOG%" 2>&1
ping -n 11 127.0.0.1 >nul 2>&1
echo [CTFMON-SNAPSHOT +20s] %DATE% %TIME% >> "%LOG%" 2>&1
tasklist | find /I "ctfmon" >> "%LOG%" 2>&1
tasklist | find /I "ChsIME" >> "%LOG%" 2>&1
rem content-gates-repair-13 E: existence booleans, same as SNAP-0.
tasklist | find /I "ctfmon.exe" >nul && echo CTFMON-ALIVE-SNAP-+20s >> "%LOG%" || echo CTFMON-DEAD-SNAP-+20s >> "%LOG%"
tasklist | find /I "ChsIME.exe" >nul && echo CHSIME-SEEN-SNAP-+20s >> "%LOG%" || echo CHSIME-ABSENT-SNAP-+20s >> "%LOG%"
tasklist >> "%LOG%" 2>&1
rem content-gates-repair-12 D: post-start trace, same block as SNAP-0
rem (unfiltered tasklist /m tables only at SNAP-0; booleans + wmic
rem at all four snapshots). See the SNAP-0 comment for the reading.
echo [WMIC ctfmon SNAP-+20s] >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wbem\wmic.exe" "%WinDir%\System32\wbem\wmic.exe" process where name='ctfmon.exe' get ProcessId,ParentProcessId,CommandLine /format:list >> "%LOG%" 2>&1
if not exist "%WinDir%\System32\wbem\wmic.exe" echo wmic.exe: ABSENT -- ctfmon parentage untestable >> "%LOG%"
echo [WMIC ChsIME SNAP-+20s] >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wbem\wmic.exe" "%WinDir%\System32\wbem\wmic.exe" process where name='ChsIME.exe' get ProcessId,ParentProcessId,CommandLine /format:list >> "%LOG%" 2>&1
if not exist "%WinDir%\System32\wbem\wmic.exe" echo wmic.exe: ABSENT -- ChsIME parentage untestable >> "%LOG%"
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-msctf.dll >> "%LOG%" || echo CTFMON-NOTLOADED-msctf.dll >> "%LOG%"
tasklist /m msutb.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-msutb.dll >> "%LOG%" || echo CTFMON-NOTLOADED-msutb.dll >> "%LOG%"
tasklist /m MsCtfMonitor.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-MsCtfMonitor.dll >> "%LOG%" || echo CTFMON-NOTLOADED-MsCtfMonitor.dll >> "%LOG%"
tasklist /m InputService.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-LOADED-InputService.dll >> "%LOG%" || echo CTFMON-NOTLOADED-InputService.dll >> "%LOG%"
rem content-gates-repair-13 E: msctf.dll reshoot + loader census, same
rem as SNAP-0 (own RESHOOT tag, different page position; loader
rem count tells whether ANY process loaded msctf.dll).
tasklist /m msctf.dll 2>&1 | find /I "ctfmon.exe" >nul && echo CTFMON-RESHOOT-msctf.dll-LOADED-SNAP-+20s >> "%LOG%" || echo CTFMON-RESHOOT-msctf.dll-NOTLOADED-SNAP-+20s >> "%LOG%"
echo MSCTF-LOADERS-SNAP-+20s: >> "%LOG%" 2>&1
tasklist /m msctf.dll 2>&1 | find /C ".exe" >> "%LOG%" 2>&1
echo [END ctfmon-snapshots] >> "%LOG%" 2>&1
rem Content-gates-repair-12 C: the startnet-log dump is deleted -- it
rem typed the same file the verifier re-types as startnet-log-2.png
rem during interactions (FIX-IME-6D), and the verifier's copy is newer
rem (it holds the +35s lines, which are written only after this probe
rem returns, so this copy never had them). Cost saved: ~2-4 pager
rem pages. If an attempt ends between the probe and the re-type, the
rem startnet log has no record -- that window is ~2 min and the
rem re-type stage carries a 120s cap reserve, so it is near-certain.
echo [END audio-endpoints-startnet] >> "%LOG%"
echo --- 11 SideBySide events, Application log (content-gates-repair-4 Word diagnosis) --- >> "%LOG%"
echo [BEGIN sidebyside-events] >> "%LOG%"
rem The 14001 dialog names the Application event log, but no probe ever
rem dumped it (run 118: SideBySide/14001/wevtutil 0 hits in 36 probe
rem pages; sxstrace recorded only 64-bit processes). SideBySide events
rem ID 33/59 name the exact missing assembly (name, version, arch,
rem publicKeyToken) -- the one fact that decides whether the 6.0.1.0
rem redirect experiment or a policy route is even relevant.
rem LIMIT: this probe runs at startup, BEFORE Word is launched, so this
rem export can only hold boot-time SideBySide events. The decisive
rem post-Word export is in scripts/qemu_verify.py (Word gate, right
rem after the sxstrace find steps). Both use the same filter.
rem wevtutil.exe is NOT confirmed present in this PE (in install.wim,
rem in no file list, 0 hits in build-118.log): guarded, and an ABSENT
rem line makes a missing tool visible instead of silent.
if exist "%WinDir%\System32\wevtutil.exe" (wevtutil qe Application /c:20 /f:text /q:"*[System[Provider[@Name='Microsoft-Windows-SideBySide'] and (EventID=33 or EventID=59)]]" >> "%LOG%" 2>&1) else (echo wevtutil.exe: ABSENT -- SideBySide event export skipped >> "%LOG%")
rem content-gates-repair-6 FIX-WORD-3: run 120 proved wevtutil el lists
rem channels but qe Application fails "system cannot find the file" --
rem the Application channel has no backing file. List the .evtx files
rem actually on disk so the next round knows which channels exist.
rem Same guard style as the wevtutil line above; the quoted paths
rem contain no parentheses, so the paren-block form is safe.
if exist "%WinDir%\System32\winevt\Logs" (dir "%WinDir%\System32\winevt\Logs" >> "%LOG%" 2>&1) else (echo winevt\Logs: ABSENT -- no .evtx backing files >> "%LOG%")
echo [END sidebyside-events] >> "%LOG%"
echo --- 12 prep regsvr32 verdict file (content-gates-repair-8 R8-IME-1) --- >> "%LOG%"
rem repair-156: SPP licensing prep runs detached (prep-bg.cmd)
rem so a wait-type hang there cannot gate the desktop; wait
rem bounded for its done flag before reading the verdict file
rem so the SPP lines are present. Timeout is evidence, not a
rem probe failure: PREPBG-WAIT-TIMEOUT156 means bg hung.
for /L %%i in (1,1,120) do (
  if exist "%WinDir%\Temp\prep-bg-done.flag" goto prepbg156done
  ping -n 2 127.0.0.1 >nul
)
echo PREPBG-WAIT-TIMEOUT156 >> "%LOG%"
goto prepbg156read
:prepbg156done
echo PREPBG-WAIT-DONE156 >> "%LOG%"
:prepbg156read
echo [BEGIN prep-verdict-readback] >> "%LOG%"
rem Run 122 lost the regsvr32 exit codes: prep.cmd wrote them only into
rem the startnet log, and section 10 types that log under two full
rem tasklist tables, so the two exit lines scrolled out of every frame.
rem prep.cmd now ALSO writes them to %WinDir%\Temp\prep-verdict.txt (a
rem file with nothing else in it); this section types that file back
rem here, a few lines just before [END input-probe], so the verdict sits
rem on one pager page of its own and in the serial dump of this log.
rem The readback is the evidence source for the R7 Component Categories
rem condition (NOTES.md R7-IME-7): any non-zero exit in this section
rem means the next round copies the two keys; two zeros means it does
rem not. A MISSING line is itself the verdict that prep.cmd never
rem recorded the codes -- do not read it as "exit 0".
if exist "%WinDir%\Temp\prep-verdict.txt" (type "%WinDir%\Temp\prep-verdict.txt") else (echo prep-verdict.txt: MISSING -- regsvr32 exit codes not recorded) >> "%LOG%" 2>&1
rem Repair-45: CMREG + sc-start verdicts ride segments AND verdicts
rem (run 172: they lived only in the startnet log and were never
rem captured; prep.cmd now double-writes them into prep-verdict.txt).
if exist "%WinDir%\Temp\prep-verdict.txt" find /I "CMREG" "%WinDir%\Temp\prep-verdict.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\prep-verdict.txt" find /I "sc-start-CoreMessagingRegistrar" "%WinDir%\Temp\prep-verdict.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\prep-verdict.txt" find /I "CMREG" "%WinDir%\Temp\prep-verdict.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\prep-verdict.txt" find /I "sc-start-CoreMessagingRegistrar" "%WinDir%\Temp\prep-verdict.txt" >> "%VERDICTS%" 2>&1
if not exist "%WinDir%\Temp\prep-verdict.txt" echo CMREG prep-verdict: MISSING >> "%VERDICTS%"
echo [END prep-verdict-readback] >> "%LOG%"
echo --- 13 native beep + audiodg spawn (content-gates-repair-8) --- >> "%LOG%"
echo [BEGIN native-beep] >> "%LOG%"
rem Two cmd-native beeps -- PowerShell is ABSENT in this PE (run 122
rem guard line), so the old [console]::Beep(440,500) route can never
rem run, and run 121's beep evidence was void anyway (the comma was
rem never typed). (1) `type` the BEL file the build baked in
rem (%WinDir%\Temp\bel.txt, one 0x07 byte + CRLF): conhost sounds the
rem console bell when BEL reaches a console, and since Windows 7 that
rem bell is re-routed to the default sound device (MS Beep-driver
rem blog) -- a real audio stream. The type is UNREDIRECTED on purpose:
rem BEL must reach the prep console to sound; redirected to the log it
rem would be a silent byte in a file. (2) rundll32
rem user32.dll,MessageBeep: MessageBeep plays a waveform sound and
rem falls back to Beep on the default sound device (MSDN
rem MessageBeep). Guarded both ways: rundll32.exe is NOT confirmed
rem in this PE (0 hits in build-122.log), so an ABSENT line is the
rem record, never a silent skip. Both lines use the bare
rem `if exist X command` form (no paren block): the MessageBeep
rem argument contains a comma, which cmd's block parser mangles.
rem After both, a find + a FULL tasklist table: a resident audiodg is
rem the spawn-positive (AudioSrv spawns it only when a stream
rem starts); the find prints nothing if it already exited, the table
rem is the record.
if exist "%WinDir%\Temp\bel.txt" type "%WinDir%\Temp\bel.txt"
if not exist "%WinDir%\Temp\bel.txt" echo bel.txt: ABSENT -- BEL beep skipped >> "%LOG%"
if exist "%WinDir%\System32\rundll32.exe" rundll32 user32.dll,MessageBeep
if not exist "%WinDir%\System32\rundll32.exe" echo rundll32.exe: ABSENT -- MessageBeep skipped >> "%LOG%"
ping -n 4 127.0.0.1 >nul 2>&1
tasklist | find /I "audiodg" >> "%LOG%" 2>&1
rem Repair-45 cap: boolean instead of a second full table (section 10
rem already records full tables; audiodg residency is the question).
tasklist | find /I "audiodg.exe" >nul && echo AUDIODG-RESIDENT-BEEP >> "%LOG%" || echo AUDIODG-ABSENT-BEEP >> "%LOG%"
echo [END native-beep] >> "%LOG%"
echo --- 14 native COM enum, VBScript, no PowerShell (content-gates-repair-9) --- >> "%LOG%"
echo [BEGIN audio-com-enum-probe] >> "%LOG%"
rem Repair-9 C: P-COM-2 wakes up natively. PowerShell is ABSENT in this
rem PE, so the verifier's PowerShell CreateInstance line is a dormant
rem no-op -- but cscript.exe + vbscript.dll ARE in the image (offline
rem verified in micpe-image-123/boot.wim: System32\cscript.exe,
rem wscript.exe, vbscript.dll, jscript.dll, mshta.exe, scrobj.dll all
rem present; their non-api-ms imports all resolve; VBScript CLSID
rem {B54F3741-5B07-11cf-A4B0-00AA004A55E8} InprocServer32 =
rem X:\Windows\System32\vbscript.dll, ThreadingModel Both; the
rem MMDeviceEnumerator CLSID {BCDE0395-E52F-467C-8E3D-C4579291692E}
rem InprocServer32 = %SystemRoot%\System32\MMDevApi.dll). The probe
rem below CoCreates the enumerator from VBScript, lists the active
rem Render endpoints (id + state) and the default Render endpoint id,
rem and writes them to %WinDir%\Temp\audio-com-enum.txt, which this
rem section then types back into the probe log (prep-verdict pattern).
rem No new file is baked into the image: Build-MICPE.ps1 copies only
rem enumerated config files, so the .vbs is generated here with echo
rem lines (the same trick prep.cmd uses for its verdict file). The
rem echo lines are BARE lines, never inside a paren block, and the
rem script text itself contains no cmd metacharacters: no and (no string
rem concatenation -- every datum is its own WriteLine), no < > / %,
rem no <> (comparisons are "= 0"), and the one counted loop is written
rem so no digit sits directly before a redirect. The braced CLSID
rem never goes through QMP typing (repair-8: QEMU rejects bare
rem brace_left / brace_right qcodes) -- it travels inside this file.
rem The run is guarded both ways: cscript absent = ABSENT line, no
rem error; a run that produces no verdict file = MISSING line, never
rem read as success. cscript's own exit code is logged on the line
rem right after the call.
rem content-gates-repair-12 E: HRESULT DECODE. Every Err.Number this
rem script prints is now followed by a Hex(Err.Number) line plus a
rem HRESULT-NAME line (Sub WriteHresultName below). One fact governs
rem how to read it: VBScript maps ANY CreateObject failure to runtime
rem error 429 ("ActiveX component can't create object") -- Microsoft
rem lists unregistered class AND missing/broken DLL as causes of the
rem SAME 429, so 429 cannot distinguish them. In the CREATE-ENUM-ERR
rem branch the expected hex is therefore "1AD" and the name reads
rem VBSCRIPT-429-CREATE-FAILED: the raw HRESULT is NOT recoverable
rem from VBScript there, and the authoritative discriminator is
rem section 18 (com-probe.exe, native CoCreateInstance). CORRECTION
rem (repair-14 B, run 132): section 15 segment C JScript does NOT
rem preserve the raw HRESULT either -- it maps every activation
rem failure to the uniform engine code 0x800A01AD (-2146827859),
rem even for CLSIDs the native probe activates S_OK. No script hex
rem line names the COM HRESULT. The
rem decode CAN fire in the other three ERR branches: a method call on
rem an already-created object (EnumAudioEndpoints, GetId,
rem GetDefaultAudioEndpoint) reports its real COM HRESULT in
rem Err.Number, so ENUM-ERR / ENDPOINT-ERR / DEFAULT-ERR with
rem 80040154 / 8007007E / 800706BA name the breakpoint. The decode
rem is a Select Case (not If/ElseIf) so the existing test's If/End If
rem count for this script (4) is unchanged.
set "VBS=%WinDir%\Temp\audio-com-enum.vbs"
set "ENUM=%WinDir%\Temp\audio-com-enum.txt"
echo On Error Resume Next > "%VBS%"
echo Dim fso, f >> "%VBS%"
echo Set fso = CreateObject("Scripting.FileSystemObject") >> "%VBS%"
echo Set f = fso.CreateTextFile(WScript.Arguments(0), True) >> "%VBS%"
echo f.WriteLine "[BEGIN audio-com-enum]" >> "%VBS%"
echo Sub WriteHresultName(n) >> "%VBS%"
echo Dim h2 >> "%VBS%"
echo h2 = Hex(n) >> "%VBS%"
echo f.WriteLine "HRESULT-HEX" >> "%VBS%"
echo f.WriteLine h2 >> "%VBS%"
echo Select Case h2 >> "%VBS%"
echo Case "1AD" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "VBSCRIPT-429-CREATE-FAILED" >> "%VBS%"
echo Case "80040154" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "REGDB_E_CLASSNOTREG" >> "%VBS%"
echo Case "80040111" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "CLASS_E_CLASSNOTAVAILABLE" >> "%VBS%"
echo Case "800401F3" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "CO_E_CLASSSTRING" >> "%VBS%"
echo Case "800401F0" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "CO_E_NOTINITIALIZED" >> "%VBS%"
echo Case "8007007E" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "ERROR_MOD_NOT_FOUND" >> "%VBS%"
echo Case "800706BA" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "RPC_S_SERVER_UNAVAILABLE" >> "%VBS%"
echo Case "80070005" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "E_ACCESSDENIED" >> "%VBS%"
echo Case "80004005" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "E_FAIL" >> "%VBS%"
echo Case "80080005" >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "CO_E_SERVER_EXEC_FAILURE" >> "%VBS%"
echo Case Else >> "%VBS%"
echo f.WriteLine "HRESULT-NAME" >> "%VBS%"
echo f.WriteLine "HRESULT-UNKNOWN" >> "%VBS%"
echo End Select >> "%VBS%"
echo End Sub >> "%VBS%"
echo Dim devEnum >> "%VBS%"
echo Set devEnum = CreateObject("{BCDE0395-E52F-467C-8E3D-C4579291692E}") >> "%VBS%"
echo If Err.Number = 0 Then >> "%VBS%"
echo Dim col >> "%VBS%"
echo Set col = devEnum.EnumAudioEndpoints(0, 1) >> "%VBS%"
echo If Err.Number = 0 Then >> "%VBS%"
echo f.WriteLine "RENDER-ACTIVE-COUNT" >> "%VBS%"
echo f.WriteLine col.Count >> "%VBS%"
echo Dim i, dev >> "%VBS%"
echo For i = 0 To col.Count - 1 >> "%VBS%"
echo Set dev = col.Item(i) >> "%VBS%"
echo If Err.Number = 0 Then >> "%VBS%"
echo f.WriteLine "ENDPOINT" >> "%VBS%"
echo f.WriteLine dev.GetId >> "%VBS%"
echo f.WriteLine dev.GetState >> "%VBS%"
echo Else >> "%VBS%"
echo f.WriteLine "ENDPOINT-ERR" >> "%VBS%"
echo f.WriteLine Err.Number >> "%VBS%"
echo WriteHresultName Err.Number >> "%VBS%"
echo Err.Clear >> "%VBS%"
echo End If >> "%VBS%"
echo Next >> "%VBS%"
echo Else >> "%VBS%"
echo f.WriteLine "ENUM-ERR" >> "%VBS%"
echo f.WriteLine Err.Number >> "%VBS%"
echo WriteHresultName Err.Number >> "%VBS%"
echo f.WriteLine Err.Description >> "%VBS%"
echo Err.Clear >> "%VBS%"
echo End If >> "%VBS%"
echo Dim defEp >> "%VBS%"
echo Set defEp = devEnum.GetDefaultAudioEndpoint(0, 1) >> "%VBS%"
echo If Err.Number = 0 Then >> "%VBS%"
echo f.WriteLine "DEFAULT-RENDER-ID" >> "%VBS%"
echo f.WriteLine defEp.GetId >> "%VBS%"
echo Else >> "%VBS%"
echo f.WriteLine "DEFAULT-ERR" >> "%VBS%"
echo f.WriteLine Err.Number >> "%VBS%"
echo WriteHresultName Err.Number >> "%VBS%"
echo f.WriteLine Err.Description >> "%VBS%"
echo Err.Clear >> "%VBS%"
echo End If >> "%VBS%"
echo Else >> "%VBS%"
echo f.WriteLine "CREATE-ENUM-ERR" >> "%VBS%"
echo f.WriteLine Err.Number >> "%VBS%"
echo WriteHresultName Err.Number >> "%VBS%"
echo f.WriteLine Err.Description >> "%VBS%"
echo Err.Clear >> "%VBS%"
echo End If >> "%VBS%"
echo f.WriteLine "[END audio-com-enum]" >> "%VBS%"
echo f.Close >> "%VBS%"
if not exist "%WinDir%\System32\vbscript.dll" echo vbscript.dll: ABSENT -- VBScript engine missing, cscript cannot run >> "%LOG%"
if exist "%WinDir%\System32\cscript.exe" cscript //nologo "%VBS%" "%ENUM%" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\cscript.exe" echo cscript audio-com-enum exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\cscript.exe" echo cscript.exe: ABSENT -- native COM enum skipped >> "%LOG%"
if exist "%ENUM%" type "%ENUM%" >> "%LOG%" 2>&1
if not exist "%ENUM%" echo audio-com-enum.txt: MISSING -- native COM enum produced no verdict file >> "%LOG%"
echo [END audio-com-enum-probe] >> "%LOG%"
echo --- 15 MMDevAPI DllGetClassObject path, segmented probe, no PowerShell (content-gates-repair-10) --- >> "%LOG%"
echo [BEGIN audio-mmdevapi-probe] >> "%LOG%"
rem Repair-9 C proved the breakpoint is INSIDE COM activation: VBScript
rem CoCreate of the MMDeviceEnumerator CLSID string fails 429, while the
rem same script's Scripting.FileSystemObject creation succeeds -- general
rem COM works, this class does not. This section is the SEGMENTED probe
rem (diag-round10-offline.md S3.5): three segments that separate load
rem failure from object-construction failure, because VBScript's 429
rem masks the raw HRESULT (do not re-run the S14 probe: 429 is known).
rem Segment A -- LOAD: regsvr32 /s MMDevAPI.dll loads the DLL and calls
rem DllRegisterServer; its exit code IS the HRESULT. Exit 0 = the DLL
rem LOADS and its registration entry point runs, so the break is past
rem load -- inside DllGetClassObject / the class factory, or in object
rem construction after load (RPC to AudioEndpointBuilder, apiset
rem target). Non-zero = the DLL itself fails to load (a missing
rem import); the msvcp_win.dll presence line below then decides it.
rem CORRECTION to the first draft of this section (diag S3.2):
rem MMDevAPI.dll HAS delay imports -- AudioSes.DLL, OLEAUT32, RPCRT4,
rem DEVOBJ.dll, PROPSYS.dll (named DLLs, all in System32 per the
rem run-123 System32 listing) plus apiset forwarders (ext-ms-win-audiocore-pal-*,
rem api-ms-win-devices-*, ext-ms-win-session-winsta) whose hosts are
rem resolved through the apisets schema, NOT yet verified (S3.4c).
rem Static imports are msvcp_win.dll + ntdll.dll + api-ms only.
rem Segment B -- ACTIVATION (VBScript): FSO control + the same
rem CreateObject, now also printing Hex(Err.Number) beside the decimal.
rem FSO-OK + CREATE-ENUM-ERR 429 in the SAME script run re-proves
rem general COM works while this class fails, so a 429 here cannot be
rem blamed on the scripting host. VBScript maps most CoCreate failures
rem to 429, so this segment alone cannot name the HRESULT.
rem Segment C -- ACTIVATION (JScript, engine-mapped code, NOT the raw
rem HRESULT): run 132 proved JScript's ActiveXObject ALSO maps every
rem activation failure to the uniform 0x800A01AD (-2146827859), even
rem for CLSIDs the native probe (section 18) activates S_OK -- so
rem .number here names the engine failure, not the COM HRESULT.
rem (VBScript hides it behind 429.) cscript //E:JScript runs it;
rem jscript.dll was verified present in micpe-image-123. The three
rem codes the diag names: 0x80040154 unregistered / 0x8007007E module
rem not found / 0x800706BA RPC server unavailable -- each points at a
rem different breakpoint. Branch table: A=0 + C=0x800706BA = enumerator
rem object construction cannot reach AudioEndpointBuilder's RPC
rem (most likely, diag S3.5.1); A=0 + C=0x80040154 = registration
rem (contradicts the hive evidence -- recheck); A non-zero =
rem load failure (read the regsvr32 HRESULT + the msvcp_win line).
rem PowerShell [Activator]::CreateInstance (diag S3.5 step 2) is NOT
rem used: powershell.exe is ABSENT in this PE (established since run
rem 122); no script host preserves the raw HRESULT for activation
rem failures (repair-14 B, run 132) -- only section 18 does.
rem Re-registering is idempotent: DllRegisterServer rewrites the same
rem keys the image already carries (verified in the shipped SOFTWARE
rem hive, Build-MICPE.ps1 audio readback). Same echo-line rules as S14:
rem bare lines, no cmd metacharacters in the script text; the JScript
rem segment additionally avoids and / % and any < > (hex comes from
rem .toString(16) on the negative number, giving "-80040154" form --
rem no >>> shift, which would need > in an echo line).
set "VBS2=%WinDir%\Temp\audio-mmdevapi.vbs"
set "MMD=%WinDir%\Temp\audio-mmdevapi-probe.txt"
if exist "%WinDir%\System32\MMDevAPI.dll" (echo MMDevAPI.dll: PRESENT) else (echo MMDevAPI.dll: ABSENT -- DllGetClassObject path has no DLL) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\msvcp_win.dll" (echo msvcp_win.dll: PRESENT) else (echo msvcp_win.dll: ABSENT -- MMDevAPI.dll static import missing) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\regsvr32.exe" (echo regsvr32.exe: PRESENT) else (echo regsvr32.exe: ABSENT -- DllRegisterServer path untestable) >> "%LOG%" 2>&1
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\MMDevAPI.dll" "%WinDir%\System32\regsvr32.exe" /S "%WinDir%\System32\MMDevAPI.dll" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\MMDevAPI.dll" echo regsvr32 MMDevAPI.dll exit=%errorlevel% >> "%LOG%"
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\MMDevAPI.dll" echo regsvr32 MMDevAPI.dll exit=%errorlevel% >> "%MMD%"
if not exist "%WinDir%\System32\regsvr32.exe" echo regsvr32 MMDevAPI.dll: SKIPPED -- regsvr32.exe ABSENT >> "%LOG%"
if not exist "%WinDir%\System32\MMDevAPI.dll" echo regsvr32 MMDevAPI.dll: SKIPPED -- MMDevAPI.dll ABSENT >> "%LOG%"
echo On Error Resume Next > "%VBS2%"
echo Dim fso2, g >> "%VBS2%"
echo Set fso2 = CreateObject("Scripting.FileSystemObject") >> "%VBS2%"
echo Set g = fso2.OpenTextFile(WScript.Arguments(0), 8, True) >> "%VBS2%"
rem OpenTextFile append (8), not CreateTextFile: the regsvr32 exit line
rem above is already in %MMD% when this script runs, and must survive.
echo g.WriteLine "[BEGIN audio-mmdevapi]" >> "%VBS2%"
echo If Err.Number = 0 Then >> "%VBS2%"
echo g.WriteLine "FSO-OK" >> "%VBS2%"
echo Else >> "%VBS2%"
echo g.WriteLine "FSO-ERR" >> "%VBS2%"
echo g.WriteLine Err.Number >> "%VBS2%"
echo g.WriteLine Hex(Err.Number) >> "%VBS2%"
echo Err.Clear >> "%VBS2%"
echo End If >> "%VBS2%"
echo Dim devEnum2 >> "%VBS2%"
echo Set devEnum2 = CreateObject("{BCDE0395-E52F-467C-8E3D-C4579291692E}") >> "%VBS2%"
echo If Err.Number = 0 Then >> "%VBS2%"
echo g.WriteLine "CREATE-ENUM-OK" >> "%VBS2%"
echo Else >> "%VBS2%"
echo g.WriteLine "CREATE-ENUM-ERR" >> "%VBS2%"
echo g.WriteLine Err.Number >> "%VBS2%"
echo g.WriteLine Hex(Err.Number) >> "%VBS2%"
echo g.WriteLine Err.Description >> "%VBS2%"
echo Err.Clear >> "%VBS2%"
echo End If >> "%VBS2%"
echo g.WriteLine "[END audio-mmdevapi]" >> "%VBS2%"
echo g.Close >> "%VBS2%"
if not exist "%WinDir%\System32\vbscript.dll" echo vbscript.dll: ABSENT -- VBScript engine missing, cscript cannot run >> "%LOG%"
if exist "%WinDir%\System32\cscript.exe" cscript //nologo "%VBS2%" "%MMD%" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\cscript.exe" echo cscript audio-mmdevapi exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\cscript.exe" echo cscript.exe: ABSENT -- MMDevAPI COM control skipped >> "%LOG%"
rem Segment C -- JScript activation (diag S3.5 step 2, PowerShell
rem form replaced: powershell.exe is ABSENT in this PE). JScript's
rem ActiveXObject throws an Error whose .number is the ENGINE-mapped
rem 0x800A01AD for activation failures, unlike VBScript's 429 --
rem neither is the raw HRESULT (repair-14 B, run 132; see S18).
rem Same verdict file, appended after the VBScript segment; same echo-line rules (no and / % < > -- note the
rem hex line uses .toString(16) on the negative number, "-80040154"
rem form, so no >>> shift and no > anywhere in the echoed text).
rem content-gates-repair-12 E: the catch now ALSO writes a
rem HRESULT-NAME line decoding that hex (same table as the section 14
rem VBScript Sub, JScript hex is lowercase), so the CI log names the
rem breakpoint without a lookup table. If C reports 0x8007007E, the
rem first suspect from the repair-12 E offline check is the
rem psm-appnotify delay-load host twinapi.appcore.dll, absent from
rem DWM-off images (only in dwm-files.txt); see report-e-audio-com.
set "JS=%WinDir%\Temp\audio-mmdevapi.js"
echo var fso3 = new ActiveXObject("Scripting.FileSystemObject"); > "%JS%"
echo var h = fso3.OpenTextFile(WScript.Arguments(0), 8, true); >> "%JS%"
echo h.WriteLine("[BEGIN audio-mmdevapi-js]"); >> "%JS%"
echo try { >> "%JS%"
echo var e2 = new ActiveXObject("{BCDE0395-E52F-467C-8E3D-C4579291692E}"); >> "%JS%"
echo h.WriteLine("CREATE-ENUM-OK"); >> "%JS%"
echo } catch(e) { >> "%JS%"
echo h.WriteLine("CREATE-ENUM-ERR"); >> "%JS%"
echo h.WriteLine(e.number); >> "%JS%"
echo h.WriteLine(e.number.toString(16)); >> "%JS%"
echo h.WriteLine(e.description); >> "%JS%"
echo var hx = e.number.toString(16); >> "%JS%"
echo if (hx == "-80040154") { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("REGDB_E_CLASSNOTREG"); >> "%JS%"
echo } else if (hx == "-80040111") { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("CLASS_E_CLASSNOTAVAILABLE"); >> "%JS%"
echo } else if (hx == "-800401f3") { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("CO_E_CLASSSTRING"); >> "%JS%"
echo } else if (hx == "-800401f0") { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("CO_E_NOTINITIALIZED"); >> "%JS%"
echo } else if (hx == "-8007007e") { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("ERROR_MOD_NOT_FOUND"); >> "%JS%"
echo } else if (hx == "-800706ba") { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("RPC_S_SERVER_UNAVAILABLE"); >> "%JS%"
echo } else if (hx == "-80070005") { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("E_ACCESSDENIED"); >> "%JS%"
echo } else if (hx == "-80004005") { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("E_FAIL"); >> "%JS%"
echo } else if (hx == "-80080005") { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("CO_E_SERVER_EXEC_FAILURE"); >> "%JS%"
echo } else { >> "%JS%"
echo h.WriteLine("HRESULT-NAME"); >> "%JS%"
echo h.WriteLine("HRESULT-UNKNOWN"); >> "%JS%"
echo } >> "%JS%"
echo } >> "%JS%"
echo h.WriteLine("[END audio-mmdevapi-js]"); >> "%JS%"
echo h.Close(); >> "%JS%"
if not exist "%WinDir%\System32\jscript.dll" echo jscript.dll: ABSENT -- JScript engine missing, raw HRESULT segment skipped >> "%LOG%"
if exist "%WinDir%\System32\cscript.exe" if exist "%WinDir%\System32\jscript.dll" cscript //E:JScript //nologo "%JS%" "%MMD%" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\cscript.exe" if exist "%WinDir%\System32\jscript.dll" echo cscript audio-mmdevapi-js exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\jscript.dll" echo audio-mmdevapi-js: SKIPPED -- jscript.dll ABSENT >> "%LOG%"
if exist "%MMD%" type "%MMD%" >> "%LOG%" 2>&1
if not exist "%MMD%" echo audio-mmdevapi-probe.txt: MISSING -- MMDevAPI probe produced no verdict file >> "%LOG%"
echo [END audio-mmdevapi-probe] >> "%LOG%"
echo --- 16 IME COM activation, JScript engine-mapped code, no PowerShell (content-gates-repair-10) --- >> "%LOG%"
echo [BEGIN ime-com-activation-probe] >> "%LOG%"
rem Repair-10 / diag-round10-offline.md S2.5-2.6: ChsIME exit 0 is
rem RE-QUALIFIED -- a LocalServer TIP with no activation request
rem arriving exits 0 cleanly, which may be NORMAL behaviour, not a
rem fault. "Direct-start ChsIME, is it in tasklist" is therefore NO
rem LONGER the TIP-alive criterion (run 126's CHSIME-EXIT=0 proves
rem nothing either way). Test COM activation itself instead: JScript
rem ActiveXObject on the 4 CLSIDs below, each reporting its
rem ENGINE-mapped code (.number decimal + .toString(16) hex +
rem description). CORRECTION (repair-14 B, run 132): the hex is NOT
rem the raw COM HRESULT -- every activation failure here reports the
rem uniform 0x800A01AD (-2146827859), even for CLSIDs the native
rem probe (S18) activates S_OK. The raw HRESULT lives only in S18.
rem The 3 ctfmon CLSIDs (diag S2.6.1 -- DoMsCtfMonitor instantiates
rem {01575CFE...} first): {01575CFE-9A55-4003-A5E1-F38D1EBDCBE1}
rem MsCtfMonitor task handler, {3318360C-1AFC-4D09-A86B-9F9CB6DCEB9C}
rem ClassicLangBar, {540D8A8B-1C3F-4E32-8132-530F6A502090} Language
rem bar. The TIP: {81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E} LocalServer32
rem = ChsIME.exe -- CoCreate here is the real activation path ctfmon
rem uses (not a bare command-line start). Branch table (repair-14 B:
rem the COM-code readings below are STALE -- run 132 proved S16
rem reports the uniform engine code 0x800A01AD for every activation
rem failure, so a COM code here can never appear; read the COM
rem verdict from S18's COM-PROBE lines instead): TIP
rem 0x80040154 REGDB_E_CLASSNOTREG = registration problem (but the
rem hive evidence says the key is present -- recheck); TIP OK = the
rem TIP CAN activate, and any later exit is TIP internal init, not
rem activation; ctfmon CLSID 0x8007007E = its DLL fails to load
rem (contradicts the offline file-chain evidence -- recheck).
rem FSO control first: general COM works in this script run. NOTE:
rem creating the language-bar objects in-process may show UI (the
rem language bar); the probe runs at boot in the probe console, so
rem any popup is visible evidence in the probe pages, not a silent
rem failure. PowerShell [Activator]::CreateInstance is NOT used:
rem powershell.exe is ABSENT in this PE; and no script host preserves
rem the raw HRESULT for activation failures (repair-14 B, run 132) --
rem VBScript reports 429, JScript reports 0x800A01AD. Same echo-line
rem rules as S15 segment C (no and / % < >).
set "JS16=%WinDir%\Temp\ime-com-activation.js"
set "IMEACT=%WinDir%\Temp\ime-com-activation.txt"
echo var fso4 = new ActiveXObject("Scripting.FileSystemObject"); > "%JS16%"
echo var k = fso4.CreateTextFile(WScript.Arguments(0), true); >> "%JS16%"
echo k.WriteLine("[BEGIN ime-com-activation]"); >> "%JS16%"
echo try { >> "%JS16%"
echo var f0 = new ActiveXObject("Scripting.FileSystemObject"); >> "%JS16%"
echo k.WriteLine("FSO-OK"); >> "%JS16%"
echo } catch(e) { >> "%JS16%"
echo k.WriteLine("FSO-ERR"); >> "%JS16%"
echo k.WriteLine(e.number); >> "%JS16%"
echo k.WriteLine(e.number.toString(16)); >> "%JS16%"
echo k.WriteLine(e.description); >> "%JS16%"
echo } >> "%JS16%"
echo try { >> "%JS16%"
echo var o1 = new ActiveXObject("{01575CFE-9A55-4003-A5E1-F38D1EBDCBE1}"); >> "%JS16%"
echo k.WriteLine("MSCTFMON-TASK-OK"); >> "%JS16%"
echo } catch(e) { >> "%JS16%"
echo k.WriteLine("MSCTFMON-TASK-ERR"); >> "%JS16%"
echo k.WriteLine(e.number); >> "%JS16%"
echo k.WriteLine(e.number.toString(16)); >> "%JS16%"
echo k.WriteLine(e.description); >> "%JS16%"
echo } >> "%JS16%"
echo try { >> "%JS16%"
echo var o2 = new ActiveXObject("{3318360C-1AFC-4D09-A86B-9F9CB6DCEB9C}"); >> "%JS16%"
echo k.WriteLine("CLASSIC-LANGBAR-OK"); >> "%JS16%"
echo } catch(e) { >> "%JS16%"
echo k.WriteLine("CLASSIC-LANGBAR-ERR"); >> "%JS16%"
echo k.WriteLine(e.number); >> "%JS16%"
echo k.WriteLine(e.number.toString(16)); >> "%JS16%"
echo k.WriteLine(e.description); >> "%JS16%"
echo } >> "%JS16%"
echo try { >> "%JS16%"
echo var o3 = new ActiveXObject("{540D8A8B-1C3F-4E32-8132-530F6A502090}"); >> "%JS16%"
echo k.WriteLine("LANGBAR-OK"); >> "%JS16%"
echo } catch(e) { >> "%JS16%"
echo k.WriteLine("LANGBAR-ERR"); >> "%JS16%"
echo k.WriteLine(e.number); >> "%JS16%"
echo k.WriteLine(e.number.toString(16)); >> "%JS16%"
echo k.WriteLine(e.description); >> "%JS16%"
echo } >> "%JS16%"
echo try { >> "%JS16%"
echo var o4 = new ActiveXObject("{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}"); >> "%JS16%"
echo k.WriteLine("TIP-CHSIME-OK"); >> "%JS16%"
echo } catch(e) { >> "%JS16%"
echo k.WriteLine("TIP-CHSIME-ERR"); >> "%JS16%"
echo k.WriteLine(e.number); >> "%JS16%"
echo k.WriteLine(e.number.toString(16)); >> "%JS16%"
echo k.WriteLine(e.description); >> "%JS16%"
echo } >> "%JS16%"
echo k.WriteLine("[END ime-com-activation]"); >> "%JS16%"
echo k.Close(); >> "%JS16%"
if not exist "%WinDir%\System32\jscript.dll" echo jscript.dll: ABSENT -- JScript engine missing, IME COM activation skipped >> "%LOG%"
if exist "%WinDir%\System32\cscript.exe" if exist "%WinDir%\System32\jscript.dll" cscript //E:JScript //nologo "%JS16%" "%IMEACT%" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\cscript.exe" if exist "%WinDir%\System32\jscript.dll" echo cscript ime-com-activation exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\cscript.exe" echo cscript.exe: ABSENT -- IME COM activation skipped >> "%LOG%"
if exist "%IMEACT%" type "%IMEACT%" >> "%LOG%" 2>&1
if not exist "%IMEACT%" echo ime-com-activation.txt: MISSING -- IME COM activation produced no verdict file >> "%LOG%"
echo [END ime-com-activation-probe] >> "%LOG%"
echo --- 17 IME TIP VBScript cross-check, raw Err.Number (content-gates-repair-12 D) --- >> "%LOG%"
echo [BEGIN ime-tip-vbs-probe] >> "%LOG%"
rem Repair-12 D: S16 JScript was believed to be the HRESULT source;
rem CORRECTION (repair-14 B, run 132): it is NOT -- JScript maps
rem every activation failure to the uniform 0x800A01AD, so this
rem section is the INDEPENDENT cross-check from the other script
rem host on the TIP CLSID only, and the raw HRESULT lives in S18.
rem CORRECTION to the round-12 brief's premise (VBScript's
rem Err.Number IS the HRESULT): for a failed CreateObject VBScript
rem surfaces 429 ("ActiveX component can't create object") -- the
rem same masking S15 segment B vs C was believed to prove for audio
rem (VBScript 429 vs JScript supposedly preserving the raw HRESULT on
rem the same CLSID), but run 132 proved BOTH hosts mask. So a TIP-VBS-ERR 429
rem here does NOT name the HRESULT: read the raw code from S18's COM-PROBE-TIP
rem line instead. What this segment DOES prove,
rem in the same script run: FSO-OK = general COM works here, so a
rem TIP-VBS-ERR cannot be blamed on the scripting host; TIP-VBS-OK
rem = the TIP CoCreates from VBScript too. Branch table: FSO-OK +
rem TIP-VBS-OK = TIP activates from both hosts; FSO-OK + TIP-VBS-ERR
rem 429 = TIP activation fails from the script host (raw HRESULT is
rem S18's COM-PROBE TIP-ChsIME line, not S16's hex); FSO-ERR =
rem the host itself is broken and S17 proves nothing about the TIP.
rem Same echo-line rules as S14/S15/S16 (bare lines, no cmd
rem metacharacters in the script text: no and / % < > -- the braced
rem CLSID never goes through QMP typing, it travels inside this
rem file). No new file is baked into the image: the .vbs is
rem generated here with echo lines, the S14 pattern.
set "VBS17=%WinDir%\Temp\ime-tip-vbs.vbs"
set "TIPVBS=%WinDir%\Temp\ime-tip-vbs.txt"
echo On Error Resume Next > "%VBS17%"
echo Dim fso17, q >> "%VBS17%"
echo Set fso17 = CreateObject("Scripting.FileSystemObject") >> "%VBS17%"
echo Set q = fso17.CreateTextFile(WScript.Arguments(0), True) >> "%VBS17%"
echo q.WriteLine "[BEGIN ime-tip-vbs]" >> "%VBS17%"
echo Dim fCtl >> "%VBS17%"
echo Set fCtl = CreateObject("Scripting.FileSystemObject") >> "%VBS17%"
echo If Err.Number = 0 Then >> "%VBS17%"
echo q.WriteLine "FSO-OK" >> "%VBS17%"
echo Else >> "%VBS17%"
echo q.WriteLine "FSO-ERR" >> "%VBS17%"
echo q.WriteLine Err.Number >> "%VBS17%"
echo q.WriteLine Hex(Err.Number) >> "%VBS17%"
echo q.WriteLine Err.Description >> "%VBS17%"
echo Err.Clear >> "%VBS17%"
echo End If >> "%VBS17%"
echo Dim tip >> "%VBS17%"
echo Set tip = CreateObject("{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}") >> "%VBS17%"
echo If Err.Number = 0 Then >> "%VBS17%"
echo q.WriteLine "TIP-VBS-OK" >> "%VBS17%"
echo Else >> "%VBS17%"
echo q.WriteLine "TIP-VBS-ERR" >> "%VBS17%"
echo q.WriteLine Err.Number >> "%VBS17%"
echo q.WriteLine Hex(Err.Number) >> "%VBS17%"
echo q.WriteLine Err.Description >> "%VBS17%"
echo Err.Clear >> "%VBS17%"
echo End If >> "%VBS17%"
echo q.WriteLine "[END ime-tip-vbs]" >> "%VBS17%"
echo q.Close >> "%VBS17%"
if not exist "%WinDir%\System32\vbscript.dll" echo vbscript.dll: ABSENT -- VBScript engine missing, TIP cross-check skipped >> "%LOG%"
if exist "%WinDir%\System32\cscript.exe" cscript //nologo "%VBS17%" "%TIPVBS%" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\cscript.exe" echo cscript ime-tip-vbs exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\cscript.exe" echo cscript.exe: ABSENT -- TIP VBScript cross-check skipped >> "%LOG%"
if exist "%TIPVBS%" type "%TIPVBS%" >> "%LOG%" 2>&1
if not exist "%TIPVBS%" echo ime-tip-vbs.txt: MISSING -- TIP VBScript cross-check produced no verdict file >> "%LOG%"
echo [END ime-tip-vbs-probe] >> "%LOG%"
echo --- 18 COM native probe, raw HRESULTs (content-gates-repair-13 B) --- >> "%LOG%"
echo [BEGIN com-probe] >> "%LOG%"
rem Repair-13 B: com-probe.exe calls CoCreateInstance directly from
rem native code (5 CLSIDs: MMDeviceEnumerator in-proc, 3 ctfmon in-proc,
rem Pinyin TIP local server) and prints the RAW HRESULT per CLSID to
rem stdout and to %WinDir%\Temp\com-probe.txt. This is the probe run 131
rem proved necessary: VBScript masks a failed CreateObject as 429 and
rem JScript/PowerShell surface 0x800A01AD, so no script engine can name
rem the real failure. Repair-14 B adds two arms (same exe, same run):
rem COM-PROBE-IDISPATCH lines activate every CLSID a second time
rem requesting IID_IDispatch -- the interface script engines actually
rem ask for -- and a COM-PROBE-DWM line reports DwmIsCompositionEnabled
rem at probe time (LanguageBar E_FAIL follow-up, run 132). Exit code is
rem always 0 by design (a failing CLSID is data, not a process failure);
rem the verdict is the COM-PROBE lines.
rem Repair-14 D: the same exe also walks the audio-client path between
rem the in-proc CLSIDs and the TIP (AUD-CLIENT lines: ENUMERATOR,
rem DEFAULT-ENDPOINT, ACTIVATE, MIX-FORMAT, INITIALIZE, START, STOP --
rem one raw HRESULT per step -- plus AUDIODG-BEFORE /
rem AUDIODG-AFTER-START / AUDIODG-AFTER-STOP census lines and an
rem AUD-CLIENT-SUMMARY). Run 132 proved
rem the enumerator activates (S_OK) while sndvol still exits at once,
rem so the breakpoint is downstream of
rem activation. Repair-17 C correction (run 136, CI 48423309987):
rem the audio path is fully green -- every AUD-CLIENT step S_OK,
rem AUDIODG-AFTER-START present pid=1284, AUDIODG-AFTER-STOP still
rem present pid=1284 -- so "audiodg never spawns" is refuted for a
rem real WASAPI client and the breakpoint is sndvol's own startup,
rem instrumented by the new S21 sndvol-watch. A failed
rem audio step is data too: the exe still exits 0 and the summary
rem names the step it reached.
rem The exe is compiled in CI (build.yml) and staged to System32 by
rem Build-MICPE.ps1, which throws if it is missing -- so ABSENT here
rem means the image was built without it, never a silent skip.
rem Stdout is appended to the log AND the file is typed back, so the
rem lines survive even if the file write itself fails.
set "COMPROBE=%WinDir%\Temp\com-probe.txt"
rem Repair-130: SPP WMI provider registration retry. Run 264:
rem WMI connect OK but SoftwareLicensingService query returned
rem WBEM_E_PROVIDER_LOAD_FAILURE (0x80041013); prep's mofcomp
rem runs before winmgmt/repository are ready and errors. Retry
rem both MOFs here (winmgmt up) before com-probe re-queries.
echo SPP-MOFCOMP-RETRY-BEGIN >> "%VERDICTS%"
sc start winmgmt >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wbem\mofcomp.exe" "%WinDir%\System32\wbem\mofcomp.exe" "%WinDir%\System32\wbem\sppwmi.mof" >> "%LOG%" 2>&1
echo SPP-MOFCOMP-SPPWMI exit=%errorlevel% >> "%VERDICTS%"
if exist "%WinDir%\System32\wbem\mofcomp.exe" if exist "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.MOF" "%WinDir%\System32\wbem\mofcomp.exe" "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.MOF" >> "%LOG%" 2>&1
echo SPP-MOFCOMP-OSPPWMI exit=%errorlevel% >> "%VERDICTS%"
echo SPP-MOFCOMP-RETRY-END >> "%VERDICTS%"
rem Repair-133: WMI HWID classes returned WBEM_E_ACCESS_DENIED
rem (run 267). Record the wbem repository/MOF surface and retry
rem the CIMWin32 registration before com-probe re-queries.
echo WMI-SURFACE-BEGIN >> "%VERDICTS%"
dir "%WinDir%\System32\wbem\Repository" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\System32\wbem\cimwin32.mof" echo WMI-CIMWIN32-MOF PRESENT >> "%VERDICTS%"
if not exist "%WinDir%\System32\wbem\cimwin32.mof" echo WMI-CIMWIN32-MOF ABSENT >> "%VERDICTS%"
if exist "%WinDir%\System32\wbem\mofcomp.exe" if exist "%WinDir%\System32\wbem\cimwin32.mof" "%WinDir%\System32\wbem\mofcomp.exe" "%WinDir%\System32\wbem\cimwin32.mof" >> "%LOG%" 2>&1
echo WMI-MOFCOMP-CIMWIN32 exit=%errorlevel% >> "%VERDICTS%"
echo WMI-SURFACE-END >> "%VERDICTS%"
if exist "%WinDir%\System32\com-probe.exe" "%WinDir%\System32\com-probe.exe" >> "%LOG%" 2>&1
rem Repair-141: typed-frame capture of the WMI lines kept
rem losing focus (runs 274/276); fold them into the probe
rem verdicts, which the probe-tail pages type reliably.
echo WMI-EVIDENCE-BEGIN >> "%VERDICTS%"
findstr /I "WMI-SEC wmi-sec wmi-mofcomp" "%WinDir%\Temp\prep-verdict.txt" >> "%VERDICTS%" 2>&1
findstr /I "COM-PROBE-WMI COM-PROBE-SPP" "%WinDir%\Temp\com-probe.txt" >> "%VERDICTS%" 2>&1
echo SPP-STORE-AFTER-INSTALL145-BEGIN >> "%VERDICTS%"
dir "%WinDir%\System32\spp\store" >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\store\2.0" >> "%VERDICTS%" 2>&1
echo SPP-STORE-AFTER-INSTALL145-END >> "%VERDICTS%"
rem Repair-154: SPP event evidence. Run 290: WMI enumeration
rem returns 0xC0020036 and tokens.dat never appears, but
rem sppsvc's own store-init failure reason was invisible
rem (wevtutil by provider name failed -- EventLog source +
rem WINEVT publisher keys were not in the image; both now
rem copied at build). Dump the provider registration check
rem and the newest SPP events right after com-probe's
rem InstallLicense attempts, so the events cover prep's
rem sppsvc start and this probe's install routes.
echo SPP-EVENTS154-BEGIN >> "%VERDICTS%"
rem repair-179: gp output to its own file (frame typing
rem shows it); provider-Name query variant; deeper
rem unfiltered fallback (run 324: GUID query still errors,
rem newest-25 fallback held no SPP events).
if exist "%WinDir%\System32\wevtutil.exe" "%WinDir%\System32\wevtutil.exe" gp Microsoft-Windows-Security-SPP > "%WinDir%\Temp\spp-gp179.txt" 2>&1
if exist "%WinDir%\Temp\spp-gp179.txt" type "%WinDir%\Temp\spp-gp179.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\System32\wevtutil.exe" "%WinDir%\System32\wevtutil.exe" qe Application /q:"*[System[Provider[@Name='Microsoft-Windows-Security-SPP']]]" /c:8 /f:text /rd:true >> "%WinDir%\Temp\spp-events154.txt" 2>&1
rem repair-178: /f:xml queries fail (file-not-found) while
rem /f:text works (EVTLOG164-APP-OK); dump text instead.
if exist "%WinDir%\System32\wevtutil.exe" "%WinDir%\System32\wevtutil.exe" qe Application /q:"*[System[Provider[@Guid='{e23b33b0-c8c9-472c-a5f9-f2bdfea0f156}']]]" /c:8 /f:text /rd:true > "%WinDir%\Temp\spp-events154.txt" 2>&1
if exist "%WinDir%\Temp\spp-events154.txt" type "%WinDir%\Temp\spp-events154.txt" >> "%VERDICTS%" 2>&1
rem repair-159: run 292 frame could not show whether the SPP
rem provider query returned events or an error. Fallback dump:
rem newest 25 Application events unfiltered + SPP findstr, so
rem "no SPP events at all" vs "query broken" separates.
if exist "%WinDir%\System32\wevtutil.exe" "%WinDir%\System32\wevtutil.exe" qe Application /c:200 /f:text /rd:true > "%WinDir%\Temp\app-events159.txt" 2>&1
echo SPP-EVENTS159-BEGIN >> "%VERDICTS%"
if exist "%WinDir%\Temp\app-events159.txt" findstr /I /C:"Security-SPP" /C:"sppsvc" /C:"Software Protection" /C:"许可证" "%WinDir%\Temp\app-events159.txt" >> "%VERDICTS%" 2>&1
rem repair-180: matched SPP lines + provider messageFile
rem into one small file the frame can show whole.
echo SPP-MATCH179-BEGIN > "%WinDir%\Temp\spp-match179.txt"
if exist "%WinDir%\Temp\spp-gp179.txt" findstr /I /C:"messageFile" /C:"resourceFile" /C:"parameterFile" "%WinDir%\Temp\spp-gp179.txt" >> "%WinDir%\Temp\spp-match179.txt" 2>&1
if exist "%WinDir%\Temp\spp-events154.txt" type "%WinDir%\Temp\spp-events154.txt" >> "%WinDir%\Temp\spp-match179.txt" 2>&1
if exist "%WinDir%\Temp\app-events159.txt" findstr /I /C:"Security-SPP" /C:"sppsvc" /C:"Software Protection" /C:"许可证" "%WinDir%\Temp\app-events159.txt" >> "%WinDir%\Temp\spp-match179.txt" 2>&1
rem repair-181: separate query-syntax vs rendering vs
rem no-events: numeric EventID filter, xml unfiltered,
rem and a total Application event count.
if exist "%WinDir%\System32\wevtutil.exe" "%WinDir%\System32\wevtutil.exe" qe Application /q:"*[System[EventID=1000]]" /c:2 /f:text /rd:true >> "%WinDir%\Temp\spp-match179.txt" 2>&1
echo SPP181-NUMERIC-DONE >> "%WinDir%\Temp\spp-match179.txt"
rem repair-182: xml body flooded the match file off-frame;
rem record only the query outcome.
if exist "%WinDir%\System32\wevtutil.exe" "%WinDir%\System32\wevtutil.exe" qe Application /c:2 /f:xml /rd:true >nul 2>> "%WinDir%\Temp\spp-match179.txt"
echo SPP181-XML-EXIT=%ERRORLEVEL% >> "%WinDir%\Temp\spp-match179.txt"
if exist "%WinDir%\Temp\app-events159.txt" find /C "Event ID" "%WinDir%\Temp\app-events159.txt" >> "%WinDir%\Temp\spp-match179.txt" 2>&1
echo SPP-MATCH179-END >> "%WinDir%\Temp\spp-match179.txt"
echo SPP-EVENTS179-DONE >> "%VERDICTS%"
echo SPP-EVENTS159-END >> "%VERDICTS%"
rem repair-164: EventLog health discrimination. User VMware
rem forensics (run 291 image): wevtutil qe System hangs with
rem no output -- the EventLog channel/service itself is a
rem boot-wait suspect (services blocking on ReportEvent RPC
rem into a hung EventLog). Bounded probes: service state,
rem channel files, and one-event queries per channel with a
rem kill-after-10s guard so the probe itself never hangs.
echo EVTLOG164-BEGIN >> "%VERDICTS%"
sc queryex eventlog | find "STATE" >> "%VERDICTS%" 2>&1
sc queryex eventlog | find "WIN32_EXIT_CODE" >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\winevt\Logs" >> "%VERDICTS%" 2>&1
start /b cmd /c "wevtutil qe System /c:1 /f:text > %WinDir%\Temp\evt-sys164.txt 2>&1"
ping -n 11 127.0.0.1 >nul
tasklist | find /I "wevtutil.exe" >nul && (echo EVTLOG164-SYS-HANG >> "%VERDICTS%" & taskkill /im wevtutil.exe /f >nul 2>&1) || echo EVTLOG164-SYS-OK >> "%VERDICTS%"
if exist "%WinDir%\Temp\evt-sys164.txt" type "%WinDir%\Temp\evt-sys164.txt" >> "%VERDICTS%" 2>&1
start /b cmd /c "wevtutil qe Application /c:1 /f:text > %WinDir%\Temp\evt-app164.txt 2>&1"
ping -n 11 127.0.0.1 >nul
tasklist | find /I "wevtutil.exe" >nul && (echo EVTLOG164-APP-HANG >> "%VERDICTS%" & taskkill /im wevtutil.exe /f >nul 2>&1) || echo EVTLOG164-APP-OK >> "%VERDICTS%"
if exist "%WinDir%\Temp\evt-app164.txt" type "%WinDir%\Temp\evt-app164.txt" >> "%VERDICTS%" 2>&1
start /b cmd /c "wevtutil gli System > %WinDir%\Temp\evt-gli164.txt 2>&1"
ping -n 11 127.0.0.1 >nul
tasklist | find /I "wevtutil.exe" >nul && (echo EVTLOG164-GLI-HANG >> "%VERDICTS%" & taskkill /im wevtutil.exe /f >nul 2>&1) || echo EVTLOG164-GLI-OK >> "%VERDICTS%"
if exist "%WinDir%\Temp\evt-gli164.txt" type "%WinDir%\Temp\evt-gli164.txt" >> "%VERDICTS%" 2>&1
echo EVTLOG164-END >> "%VERDICTS%"
if not exist "%WinDir%\System32\wevtutil.exe" echo SPP-EVENTS154 wevtutil ABSENT >> "%VERDICTS%"
echo SPP-EVENTS154-END >> "%VERDICTS%"
rem Repair-155: sppsvc init inputs census. SLOpen returns
rem 0xC0020036 (run 291) -- the licensing core never
rem initialized. Verify the rebuild inputs are actually in
rem the image (issuance + Professional SKU license files)
rem and dump the registry values sppsvc binds by
rem (MachineGuid, SoftwareProtectionPlatform key).
echo SPP-FILES155-BEGIN >> "%VERDICTS%"
dir /b "%WinDir%\System32\spp\tokens\issuance" >> "%VERDICTS%" 2>&1
dir /b "%WinDir%\System32\spp\tokens\skus\Professional" >> "%VERDICTS%" 2>&1
dir /b "%WinDir%\System32\spp\tokens\pkeyconfig" >> "%VERDICTS%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid >> "%VERDICTS%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform" >> "%VERDICTS%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v EditionID >> "%VERDICTS%" 2>&1
echo SPP-FILES155-END >> "%VERDICTS%"
echo WMI-EVIDENCE-END >> "%VERDICTS%"
if exist "%WinDir%\System32\com-probe.exe" echo com-probe.exe exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\com-probe.exe" echo com-probe.exe: ABSENT -- native COM probe not in image, raw HRESULTs unavailable >> "%LOG%"
if exist "%COMPROBE%" type "%COMPROBE%" >> "%LOG%" 2>&1
if not exist "%COMPROBE%" echo com-probe.txt: MISSING -- native COM probe produced no verdict file >> "%LOG%"
echo [END com-probe] >> "%LOG%"
rem Repair-43 C: SEGMENT 18 digest -- the LanguageBar forensics
rem lines (registry read-back, module census, direct activation
rem split, TF_CreateLangBarMgr) plus both twins' verdicts, so the
rem paged segments frame carries the E_FAIL mechanism evidence
rem even when the full LOG tail is truncated.
echo === SEGMENT 18 DONE %TIME% === >> "%SEGMENTS%"
if exist "%COMPROBE%" find /I "COM-PROBE LanguageBar" "%COMPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%COMPROBE%" find /I "COM-PROBE ClassicLangBar" "%COMPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%COMPROBE%" find /I "COM-PROBE-REG" "%COMPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%COMPROBE%" find /I "COM-PROBE-MODS" "%COMPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%COMPROBE%" find /I "COM-PROBE-DIRECT" "%COMPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%COMPROBE%" find /I "COM-PROBE-TF-LANGBARMGR" "%COMPROBE%" >> "%SEGMENTS%" 2>&1
rem Repair-45: TIPBAR three-piece was missing from the digest (run 172
rem needed a dedicated frame to see it); segments + verdicts carry it.
if exist "%COMPROBE%" find /I "COM-PROBE-TIPBAR" "%COMPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%COMPROBE%" find /I "CtfActivated-OpenEvent" "%COMPROBE%" >> "%VERDICTS%" 2>&1
if exist "%COMPROBE%" find /I "LanguageBar-after-tipbar" "%COMPROBE%" >> "%VERDICTS%" 2>&1
if not exist "%COMPROBE%" echo TIPBAR com-probe: MISSING >> "%VERDICTS%"
if not exist "%COMPROBE%" echo SEGMENT-18 com-probe.txt: MISSING >> "%SEGMENTS%"
echo --- 19 ctfmon watch replay, first-8-seconds forensics (content-gates-repair-14 C) --- >> "%LOG%"
echo [BEGIN ctfmon-watch] >> "%LOG%"
rem Repair-14 C: the S10 snapshots start ~8s after prep.cmd starts
rem ctfmon, and run 132 has ctfmon DEAD at all four with msctf.dll
rem never loaded -- the first 8 seconds are invisible, and a process
rem that dies in under a second leaves no trace there. This section
rem replays ctfmon startup under a native watch: ctfmon-watch.exe
rem launches ctfmon.exe suspended, resumes it, and polls its module
rem list every 50ms (first-seen time per DLL) plus lifetime and exit
rem code, to %WinDir%\Temp\ctfmon-watch.txt. The watch is the fine
rem instrument; prep.cmd's 5-tick early loop is the coarse record of
rem the FIRST instance, this replay is the fine record of a second
rem launch in the same PE state (services up, regsvr32 done).
rem Offline import-table facts behind the watch list: ctfmon.exe
rem statically imports ONLY KERNEL32/msvcrt/ntdll/MsCtfMonitor.dll
rem (DoMsCtfMonitor) -- msctf.dll is a DELAY-load of MsCtfMonitor.dll
rem and msutb.dll, so it can only appear once DoMsCtfMonitor runs far
rem enough to touch it. A CTFWATCH-MODULE msctf.dll FIRST-SEEN line
rem therefore means CTF init reached the delay-load; NEVER + a short
rem lifetime means it died before that touch.
rem Guards (same proven line shapes as S18, no parenthesised blocks:
rem %errorlevel% inside a block expands at parse time, not after the
rem exe runs). The exit-echo line below relies on the SAME parse-time
rem rule in its favour, exactly like S17's cscript pair: the whole
rem line is expanded BEFORE its own `tasklist / find` runs, so the
rem %errorlevel% it prints is the previous line's value -- the watch
rem exe's exit code -- not the find's. Do not "fix" this by moving
rem the echo into a block or onto the run line. If a ctfmon is still
rem listed, the replay is SKIPPED --
rem a second launch next to a live instance would be ambiguous, and
rem the live instance's modules are already covered by S10. The
rem MISSING line below is annotated for that case: SKIPPED means no
rem verdict file is expected. Exit code is always 0 by design (a
rem dead ctfmon is data, not a probe failure); the verdict is the
rem CTFWATCH lines. The exe is compiled in CI (build.yml) and staged
rem to System32 by Build-MICPE.ps1, which throws if it is missing --
rem so ABSENT here means the image was built without it, never a
rem silent skip. Stdout is appended to the log AND the file is typed
rem back, so the lines survive even if the file write itself fails.
rem Repair-17 B: the watch now also takes the 0-4.2s exit-path
rem forensics run 136 made necessary (msctf +79ms, ole32/InputService
rem +172ms, dwmapi NEVER, exit 255 at 4204ms -- the framework loads,
rem so the death is AFTER load, not before it): thread timeline
rem (CTFWATCH-THREADS, 100ms snapshots; CTFWATCH-THREAD-EXIT MAIN
rem if the main thread signals while the process still lives),
rem window establishment (CTFWATCH-WINDOW per class via
rem EnumThreadWindows -- message-only windows included -- with
rem VISIBLE/HIDDEN), TIP spawn (CTFWATCH-CHILD for any child of the
rem replayed ctfmon plus ChsIME.exe under any parent, ppid printed
rem so a leftover ChsIME from prep reads apart from a fresh spawn),
rem in-proc TIP DLLs (CTFWATCH-MODULE-EXTRA for any module outside
rem the watch list), the last module list before death
rem (CTFWATCH-FINAL-MODULES), and the exit line now carries
rem MAIN-THREAD-CODE / THREADS-FINAL / WINDOWS / CHILDREN. The step
rem record is a module/window/thread timeline, not a call trace --
rem the watch stays an outside observer (no injection, no debugger),
rem so a step it cannot see is reported as unlocated, never guessed.
rem No wiring change: the new lines flow through the same stdout +
rem verdict-file type-back as the module lines.
rem Repair-20 B: run 141 (head a0873cb) has the replay dying exit 255
rem at 4360ms with the framework loaded -- but at +891ms TWO children
rem of the replay appeared in the same 200ms child scan: a second
rem ctfmon.exe pid=1804 and WerFault.exe pid=1660, both ppid=2020. A
rem WerFault whose parent is the replayed ctfmon is the shape of a
rem crash being reported, not of a clean self-exit. The watch now
rem follows that lead: WerFault.exe is watched under ANY parent
rem (same precedent as ChsIME.exe -- the faulting process might be
rem the second ctfmon, not the replay), with first-seen / last-seen
rem ticks and a PRESENT-AT-DEATH flag (CTFWATCH-WERFAULT; NOT-SEEN
rem when no WerFault ever appeared), and after the replay dies it
rem lists %ProgramData%\Microsoft\Windows\WER\ReportQueue and
rem ReportArchive and reads each entry's Report.wer for Fault /
rem Exception Code lines (CTFWATCH-WER-QUEUE-FAULT /
rem CTFWATCH-WER-ARCHIVE-FAULT). A missing directory is a
rem CTFWATCH-WER-QUEUE ABSENT line with the error code -- WER never
rem ran, or no queue exists in this PE, is evidence, never a silent
rem skip. Repair-21 B: run 142 kept the lead (WerFault pid=1620
rem +515ms, queue PRESENT ENTRIES=2) but both entries read NOFAULT
rem under the repair-20 ANSI read -- Report.wer is UTF-16 LE on
rem most systems, so the ANSI read could never match "Fault". The
rem watch now reads Report.wer by bytes, decides the encoding from
rem the BOM (UTF-16LE / UTF-16BE / UTF-8 / ANSI), prints it per
rem entry (CTFWATCH-WER-QUEUE-ENCODING), extracts Fault Module
rem Name= on its own line (CTFWATCH-WER-QUEUE-FAULT-MODULE), and
rem emits NOFAULT only after a full correct-encoding scan.
rem Deliberately NOT done: reading WerFault's command line
rem out of its PEB (its -p pid would only repeat the ppid the CHILD
rem line already prints, for NtQueryInformationProcess + PEB-read
rem risk in CI's first compile); and no module-unload diff (the
rem final module list already proves nothing was permanently
rem unloaded by death). No wiring change: the new lines flow
rem through the same stdout + verdict-file type-back.
rem The replay costs at most 30s (the watch's own cap) and only when
rem prep's ctfmon is dead; a live ctfmon skips it in ~1s.
set "CTFWATCH=%WinDir%\Temp\ctfmon-watch.txt"
tasklist | find /I "ctfmon.exe" >nul && echo ctfmon-watch: SKIPPED-ALREADY-ALIVE -- prep ctfmon still listed, replay would be ambiguous >> "%LOG%"
tasklist | find /I "ctfmon.exe" >nul || if exist "%WinDir%\System32\ctfmon-watch.exe" "%WinDir%\System32\ctfmon-watch.exe" >> "%LOG%" 2>&1
tasklist | find /I "ctfmon.exe" >nul || if exist "%WinDir%\System32\ctfmon-watch.exe" echo ctfmon-watch.exe exit=%errorlevel% >> "%LOG%"
tasklist | find /I "ctfmon.exe" >nul || if not exist "%WinDir%\System32\ctfmon-watch.exe" echo ctfmon-watch.exe: ABSENT -- native ctfmon watch not in image, replay unavailable >> "%LOG%"
if exist "%CTFWATCH%" type "%CTFWATCH%" >> "%LOG%" 2>&1
if not exist "%CTFWATCH%" echo ctfmon-watch.txt: MISSING -- native ctfmon watch produced no verdict file (expected when SKIPPED-ALREADY-ALIVE above) >> "%LOG%"
echo [END ctfmon-watch] >> "%LOG%"
rem Repair-23 B: a second S19 replay, under a debugger
rem (ctfmon-dbg.exe) -- Report.wer is dead as a fault-module source
rem (run 144: two queue entries, both UTF-16LE, both NOFAULT after a
rem correct-encoding read), and snapshotting WerFault's own modules
rem cannot name the faulting module (faultrep.dll is not it), so the
rem fault module is taken straight from the fault: the debugger
rem catches the exception event (code + fault address) and resolves
rem the address to a module while the process is frozen.
rem DEBUG_PROCESS (not DEBUG_ONLY_THIS_PROCESS): run 144 has a second
rem ctfmon.exe pid=504 ppid=1084 at +937ms next to WerFault pid=892,
rem so the faulting process may be the child, not the replay -- debug
rem events carry the pid, so attribution stays exact. While debugged,
rem WER does not run for the replayed processes, so no fresh WerFault
rem / WER entry is expected from THIS replay -- the watch replay above
rem stays the WerFault/WER source. Zero non-breakpoint exceptions +
rem exit 255 under the debugger is itself the verdict: a self-exit,
rem not a crash (read with the watch run's MAIN-THREAD-CODE=255).
rem Same guards and line shapes as the watch block above; the dbg run
rem costs at most 15s and only when prep's ctfmon is dead.
echo [BEGIN ctfmon-dbg] >> "%LOG%"
set "CTFDBG=%WinDir%\Temp\ctfmon-dbg.txt"
tasklist | find /I "ctfmon.exe" >nul && echo ctfmon-dbg: SKIPPED-ALREADY-ALIVE -- prep ctfmon still listed, replay would be ambiguous >> "%LOG%"
rem repair-53: force a fresh ctfmon under the debugger. Runs
rem 181/182: prep ctfmon stays listed (watch/dbg skipped) yet
rem never activates (CtfActivated err=2, MsCtfMonitor not
rem loaded), so the TAIL evidence never lands. ctfmon-dbg
rem detaches leaving ctfmon alive, so killing first is safe
rem for the later IME stage.
taskkill /F /IM ctfmon.exe >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ctfmon-dbg.exe" "%WinDir%\System32\ctfmon-dbg.exe" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ctfmon-dbg.exe" echo ctfmon-dbg.exe exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\ctfmon-dbg.exe" echo ctfmon-dbg.exe: ABSENT -- native ctfmon debugger not in image, exception capture unavailable >> "%LOG%"
if exist "%CTFDBG%" type "%CTFDBG%" >> "%LOG%" 2>&1
if not exist "%CTFDBG%" echo ctfmon-dbg.txt: MISSING -- native ctfmon debugger produced no verdict file (expected when SKIPPED-ALREADY-ALIVE above) >> "%LOG%"
echo [END ctfmon-dbg] >> "%LOG%"
rem Repair-27: segment digest -- type back S19 NOW, not at the end.
rem Run 146/147/148: the probe hung after S19 and the verdicts never
rem reached any frame, because the pager only pages after [END
rem input-probe] + the shell wait. Each instrumented section appends
rem its deciding lines to input-probe-segments.log as it completes;
rem the pager pages that file FIRST. The last block present is the
rem last section that completed -- the hang position, readable from
rem the frames even when the probe never ends. find.exe only
rem (findstr.exe does not exist in this PE, run 105); one literal
rem per pass (find.exe takes one literal per invocation).
echo === SEGMENT 19 DONE %TIME% === >> "%SEGMENTS%"
if exist "%CTFWATCH%" find /I "CTFWATCH-EXIT" "%CTFWATCH%" >> "%SEGMENTS%" 2>&1
if exist "%CTFWATCH%" find /I "CTFWATCH-WERFAULT" "%CTFWATCH%" >> "%SEGMENTS%" 2>&1
if exist "%CTFWATCH%" find /I "CTFWATCH-WER-QUEUE-FAULT-MODULE" "%CTFWATCH%" >> "%SEGMENTS%" 2>&1
if not exist "%CTFWATCH%" echo SEGMENT-19 ctfmon-watch.txt: MISSING >> "%SEGMENTS%"
if exist "%CTFDBG%" find /I "CTFDBG-EXIT" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-EXCEPTIONS" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-NO-EXCEPTION" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
rem Repair-43 C: the abnormal-termination evidence (fault verdict,
rem exception detail, stack candidates, last-loaded modules,
rem elapsed lifetime, debug-string tail) rides the segments digest
rem -- run 165's paged OCR never carried the exception line whole.
if exist "%CTFDBG%" find /I "CTFDBG-FAULT" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
rem Repair-45: FAILFAST (hr + source line) was missing from the digest
rem find list; it is the ctfmon discriminator, segments + verdicts now.
rem repair-48: previous-version Pinyin policy readback (the classic
rem candidate window path depends on it; run 176 ctfmon died in
rem InputService uiclient/mtfclient, so the policy state is evidence).
reg query "HKLM\SOFTWARE\Policies\Microsoft\InputMethod\Settings\CHS" /v ConfigureImeVersion >> "%SEGMENTS%" 2>&1
rem repair-49: input-service runtime states (run 177: ctfmon still
rem dies in InputService InsertVKey with mtfclient/uiclient
rem failures; TabSvc registration is complete offline, so whether
rem the service actually runs is the open question).
sc queryex TextInputManagementService > "%WinDir%\Temp\svc-tim.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-tim.txt" >> "%SEGMENTS%" 2>&1
sc queryex CoreMessagingRegistrar > "%WinDir%\Temp\svc-cmr.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-cmr.txt" >> "%SEGMENTS%" 2>&1
sc queryex sppsvc > "%WinDir%\Temp\svc-spp.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-spp.txt" >> "%SEGMENTS%" 2>&1
reg query "HKCU\Control Panel\International" /v LocaleName >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-TAIL" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "uiclient" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "mtfclient" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "InsertVKey" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-TRAYPOINT" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-DESKTOP" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
rem repair-49: shell namespace registration readbacks (This PC
rem double-click selects but opens nothing, run 177; the desktop
rem icon is a .lnk into the shell namespace).
reg query "HKLM\SOFTWARE\Classes\CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}\InprocServer32" >> "%VERDICTS%" 2>&1
reg query "HKLM\SOFTWARE\Classes\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\InprocServer32" >> "%VERDICTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-FAILFAST" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-FAILFAST" "%CTFDBG%" >> "%VERDICTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-EXIT" "%CTFDBG%" >> "%VERDICTS%" 2>&1
if not exist "%CTFDBG%" echo CTFDBG verdicts: MISSING >> "%VERDICTS%"
if exist "%CTFDBG%" find /I "CTFDBG-EXCEPTION" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-STACK" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-LAST-MODULES" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-ELAPSED-MS" "%CTFDBG%" >> "%SEGMENTS%" 2>&1
rem Repair-45 cap: CTFDBG-TAIL (8 lines) stays in the LOG type-back
rem above, not in segments (digest budget); FAULT/FAILFAST/ELAPSED
rem lines above carry the discrimination.
if not exist "%CTFDBG%" echo SEGMENT-19 ctfmon-dbg.txt: MISSING >> "%SEGMENTS%"
rem Repair-45: section 20b physically moved BEFORE section 20 (run 172:
rem the section-20 raw dumps pushed it past the pager budget; mso-probe
rem has no dependency on ldr-snaps). Section number and BEGIN/END
rem markers unchanged.
echo --- 20b mso localized-library discrimination probe (content-gates-repair-44) --- >> "%LOG%"
echo [BEGIN mso-probe] >> "%LOG%"
rem Repair-44: run 168's Excel failfast (MSO99LWIN32CLIENT.DLL
rem +0xC82EF, write to 0, second-chance) is convicted offline as
rem the __fastfail stub reached only when MsoGimmeLocalizedLibrary
rem (MSO99L ordinal 1060, token=2) returns NULL -- the localized
rem library found neither at its expected location nor via the
rem installer component lookup (MsoFGimmeComponentFull), under
rem Mso20 ordinal 1483 (install-form verdict) not in {3,4} and
rem MsoGetHinstIntl()==0 (MSO99L-C82EF.md). This round stages
rem MSOINTL/MSOINTL30 into the application-directory language
rem subdirs and seeds the HKLM Office installation registration;
rem mso-probe.exe is the discrimination instrument: it prints
rem the ordinal 1483 verdict, the ordinal 1060 result and the
rem composed wzPath, and captures the MSO trace (called on
rem token / wzPath= / wzGuid= / file found/not found) through a
rem debug-string listener. Verdict reading: wzPath hits an
rem existing file and ordinal 1060 returns a handle = placement
rem closed the chain; wzPath composed but load still fails =
rem MSOINTL's own dependencies are next; ordinal 1483 in {3,4}
rem = the installation seeds were recognized. Guards follow the
rem section 19 line shapes (bare if exist, no paren blocks).
rem repair-56: fresh-start both SPP services immediately
rem before mso-probe measures SLOpen (run 185: osppsvc was
rem STOPPED by probe time, SLOpen still 0xC0000022).
if exist "%WinDir%\System32\sc.exe" sc start sppsvc >> "%LOG%" 2>&1
if exist "%WinDir%\System32\sc.exe" sc start osppsvc >> "%LOG%" 2>&1
rem repair-64: wait for sppsvc to reach RUNNING before
rem mso-probe measures SLOpen (run 193: ACL grant landed,
rem exit codes 0, but SLOpen still 0xC0000022 while the
rem service was START_PENDING at probe time).
set SPPRUN=timeout
for /L %%i in (1,1,60) do (
  sc query sppsvc | find "RUNNING" >nul && set SPPRUN=running && goto spprun
  ping -n 3 127.0.0.1 >nul
)
rem repair-69: poll window 60x~2s=120s (run 202 SPPRUN timeout at 60s)
:spprun
echo SPPRUN-RESULT %SPPRUN% >> "%LOG%"
rem repair-66: SPP hardware binding queries WMI; bounded
rem wmic evidence (hang = empty file + wmic still running).
start /b "" "%WinDir%\System32\wbem\wmic.exe" csproduct get uuid > "%WinDir%\Temp\wmic-uuid.txt" 2>&1
ping -n 11 127.0.0.1 >nul
type "%WinDir%\Temp\wmic-uuid.txt" >> "%LOG%" 2>&1
type "%WinDir%\Temp\wmic-uuid.txt" >> "%VERDICTS%" 2>&1
find "SPPRUN-RESULT" "%LOG%" >> "%VERDICTS%" 2>&1
sc start osppsvc >> "%LOG%" 2>&1
sc queryex osppsvc >> "%VERDICTS%" 2>&1
find "SLOpen" "%LOG%" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\prep-verdict.txt" find "SPP-TOKENS" "%WinDir%\Temp\prep-verdict.txt" >> "%VERDICTS%" 2>&1
tasklist /m >> "%VERDICTS%" 2>&1
dir "%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform" /s /b >> "%VERDICTS%" 2>&1
sc queryex TextInputManagementService >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\store" /s /b >> "%VERDICTS%" 2>&1
dir "%ProgramData%\Microsoft\Crypto\RSA\MachineKeys" >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\Microsoft\Protect" >> "%VERDICTS%" 2>&1
sc queryex CryptSvc >> "%VERDICTS%" 2>&1
sc queryex VaultSvc >> "%VERDICTS%" 2>&1
for /f %%N in ('dir "%ProgramData%\Microsoft\Crypto\RSA\MachineKeys" /b 2^>nul ^| find /c /v ""') do echo MACHINEKEYS-COUNT=%%N >> "%VERDICTS%"
dir "%WinDir%\Temp\ospp-dstatus.txt" >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\tokens\issuance" /b >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\tokens\pkeyconfig" /b >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\store\2.0\cache" /b >> "%VERDICTS%" 2>&1
"%WinDir%\System32\wbem\wmic.exe" path Win32_ComputerSystemProduct get UUID /value >> "%VERDICTS%" 2>&1
echo HWID-CSPRODUCT-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\wbem\wmic.exe" csproduct get uuid > "%WinDir%\Temp\hwid.txt" 2>&1
"%WinDir%\System32\wbem\wmic.exe" bios get serialnumber >> "%WinDir%\Temp\hwid.txt" 2>&1
"%WinDir%\System32\wbem\wmic.exe" baseboard get serialnumber >> "%WinDir%\Temp\hwid.txt" 2>&1
type "%WinDir%\Temp\hwid.txt" >> "%VERDICTS%" 2>&1
echo HWID-BIOS-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\wbem\wmic.exe" bios get serialnumber >> "%VERDICTS%" 2>&1
echo HWID-BASEBOARD-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\wbem\wmic.exe" baseboard get serialnumber >> "%VERDICTS%" 2>&1
echo TASKLIST-CRYPTXML-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\tasklist.exe" /m CRYPTXML.dll >> "%VERDICTS%" 2>&1
echo TASKLIST-XMLLITE-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\tasklist.exe" /m XmlLite.dll >> "%VERDICTS%" 2>&1
echo SLMGR-DLV-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\cscript.exe" //nologo "%WinDir%\System32\slmgr.vbs" /dlv > "%WinDir%\Temp\slmgr-dlv.txt" 2>&1
type "%WinDir%\Temp\slmgr-dlv.txt" >> "%VERDICTS%" 2>&1
rem repair-120: SPP event discrimination. slmgr still
rem 0xC0020036 and tokens.dat ABSENT through run 254 with
rem DPAPI/CNG/policy/certstore/HWID layers cleared; read
rem the Security-SPP provider events for sppsvc's own
rem failure reason, then force a product-key binding with
rem the generic Pro KMS client key and re-read the store.
echo SPP-EVENTS-BEGIN >> "%VERDICTS%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil qe Application /c:30 /f:text /q:"*[System[Provider[@Name='Microsoft-Windows-Security-SPP']]]" > "%WinDir%\Temp\spp-events.txt" 2>&1
if not exist "%WinDir%\System32\wevtutil.exe" echo wevtutil.exe: ABSENT -- SPP event export skipped > "%WinDir%\Temp\spp-events.txt"
type "%WinDir%\Temp\spp-events.txt" >> "%VERDICTS%" 2>&1
echo SPP-EVENTS-END >> "%VERDICTS%"
echo SPP-IPK-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\cscript.exe" //nologo "%WinDir%\System32\slmgr.vbs" /ipk W269N-WFGWX-YVC9B-4J6C9-T83GX > "%WinDir%\Temp\slmgr-ipk.txt" 2>&1
type "%WinDir%\Temp\slmgr-ipk.txt" >> "%VERDICTS%" 2>&1
ping -n 11 127.0.0.1 >nul 2>&1
if exist "%WinDir%\System32\spp\store\2.0\tokens.dat" (echo SPP-STORE-AFTER-IPK tokens.dat PRESENT) else (echo SPP-STORE-AFTER-IPK tokens.dat ABSENT) >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\store" /s /b >> "%VERDICTS%" 2>&1
echo SPP-IPK-END >> "%VERDICTS%"
rem repair-122: force license reinstallation from the
rem tokens tree and re-read the store; dump store ACLs.
echo SPP-RILC-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\cscript.exe" //nologo "%WinDir%\System32\slmgr.vbs" /rilc > "%WinDir%\Temp\slmgr-rilc.txt" 2>&1
type "%WinDir%\Temp\slmgr-rilc.txt" >> "%VERDICTS%" 2>&1
ping -n 11 127.0.0.1 >nul 2>&1
if exist "%WinDir%\System32\spp\store\2.0\tokens.dat" (echo SPP-STORE-AFTER-RILC tokens.dat PRESENT) else (echo SPP-STORE-AFTER-RILC tokens.dat ABSENT) >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\store" /s /b >> "%VERDICTS%" 2>&1
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\spp\store\2.0" >> "%VERDICTS%" 2>&1
sc qc sppsvc >> "%VERDICTS%" 2>&1
echo SPP-RILC-END >> "%VERDICTS%"
echo TASKLIST-BCRYPT-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\tasklist.exe" /m bcrypt.dll >> "%VERDICTS%" 2>&1
rem repair-111: SPP retry discrimination. Run 245 proved the QEMU
rem SMBIOS carried an all-zero UUID and empty serials; the guest now
rem gets real SMBIOS values, so restart sppsvc/osppsvc once and
rem re-read the store + service states to see whether HWID raw
rem material was the missing init input.
echo SPP-RETRY-BEGIN >> "%VERDICTS%"
sc stop sppsvc >> "%VERDICTS%" 2>&1
ping -n 6 127.0.0.1 >nul 2>&1
sc start sppsvc >> "%VERDICTS%" 2>&1
ping -n 11 127.0.0.1 >nul 2>&1
sc queryex sppsvc >> "%VERDICTS%" 2>&1
sc start osppsvc >> "%VERDICTS%" 2>&1
echo OSPP-CATCH-BEGIN >> "%VERDICTS%"
"%WinDir%\System32\tasklist.exe" /m >> "%WinDir%\Temp\ospp-catch.txt" 2>&1
findstr /I "OSPPSVC OSPPOBJS" "%WinDir%\Temp\ospp-catch.txt" >> "%VERDICTS%" 2>&1
ping -n 11 127.0.0.1 >nul 2>&1
sc queryex osppsvc >> "%VERDICTS%" 2>&1
sc queryex CryptSvc >> "%VERDICTS%" 2>&1
sc queryex KeyIso >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\store\2.0" >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\store\2.0\cache" /b >> "%VERDICTS%" 2>&1
echo OSPP-TOKENS-BEGIN >> "%VERDICTS%"
dir "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform" >> "%VERDICTS%" 2>&1
echo SPP-RETRY-END >> "%VERDICTS%"
rem repair-112: SPP dependency + RPC endpoint discrimination.
rem Run 246 filled the SMBIOS HWID raw material and sppsvc still
rem never created tokens.dat, so read the service config and the
rem RPC/DCOM services the SLOpen path rides on, then force one
rem license install to see whether the RPC endpoint answers.
echo SPP-DEPS-BEGIN >> "%VERDICTS%"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v EditionID >> "%VERDICTS%" 2>&1
reg query "HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions" /v ProductPolicy >> "%VERDICTS%" 2>&1
dir "%WinDir%\System32\spp\tokens\skus\Professional" /b >> "%VERDICTS%" 2>&1
sc qc sppsvc >> "%VERDICTS%" 2>&1
sc qc osppsvc >> "%VERDICTS%" 2>&1
sc queryex RpcSs >> "%VERDICTS%" 2>&1
sc queryex DcomLaunch >> "%VERDICTS%" 2>&1
if exist "%WinDir%\System32\spp\store\2.0\tokens.dat" echo SPP-TOKENS-DAT PRESENT >> "%VERDICTS%"
if not exist "%WinDir%\System32\spp\store\2.0\tokens.dat" echo SPP-TOKENS-DAT ABSENT >> "%VERDICTS%"
for %%F in ("%WinDir%\System32\spp\tokens\issuance\*.xrm-ms") do (
    echo SPP-ILC-FILE %%~nxF >> "%VERDICTS%"
    "%WinDir%\System32\cscript.exe" //nologo "%WinDir%\System32\slmgr.vbs" /ilc "%%F" > "%WinDir%\Temp\slmgr-ilc.txt" 2>&1
    type "%WinDir%\Temp\slmgr-ilc.txt" >> "%VERDICTS%" 2>&1
    goto spp_ilc_done
)
:spp_ilc_done
dir "%WinDir%\System32\spp\store\2.0" >> "%VERDICTS%" 2>&1
echo SPP-DEPS-END >> "%VERDICTS%"
rem repair-113: osppsvc exit-2 discrimination. The service exits
rem before any module census can catch it (run 247 OSPP-CATCH), so
rem read its plugin dependency files, its token-store tree, and
rem its foreground exit behaviour directly.
echo OSPP-DEPS-BEGIN >> "%VERDICTS%"
dir "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform" /s /b >> "%VERDICTS%" 2>&1
for %%D in (DNSAPI.dll WS2_32.dll IPHLPAPI.dll OLEAUT32.dll) do (
    if exist "%WinDir%\System32\%%D" echo OSPPDEP %%D PRESENT >> "%VERDICTS%"
    if not exist "%WinDir%\System32\%%D" echo OSPPDEP %%D ABSENT >> "%VERDICTS%"
)
if exist "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPOBJS.DLL" echo OSPPDEP OSPPOBJS.DLL PRESENT >> "%VERDICTS%"
if not exist "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPOBJS.DLL" echo OSPPDEP OSPPOBJS.DLL ABSENT >> "%VERDICTS%"
"%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPSVC.EXE" >> "%VERDICTS%" 2>&1
echo OSPPSVC-FG-EXIT %errorlevel% >> "%VERDICTS%"
echo OSPP-DEPS-END >> "%VERDICTS%"
rem repair-114: Office SPP store + WMI provider discrimination.
echo OSPP-STORE-BEGIN >> "%VERDICTS%"
echo ALLUSERSPROFILE=%ALLUSERSPROFILE% >> "%VERDICTS%"
dir "%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform" /s /b >> "%VERDICTS%" 2>&1
"%WinDir%\System32\cscript.exe" //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /dstatus > "%WinDir%\Temp\ospp-dstatus-full.txt" 2>&1
type "%WinDir%\Temp\ospp-dstatus-full.txt" >> "%VERDICTS%" 2>&1
echo OSPP-STORE-END >> "%VERDICTS%"
echo THEMEKEYS-BEGIN >> "%VERDICTS%"
findstr /I "JS_TASKBAR JS_STARTMENU JS_THEME" "%WinDir%\System32\MICPE\MICPE-Shell\MICPEShellthemes.mic" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\System32\cscript.exe" cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /dstatus > "%WinDir%\Temp\ospp-dstatus.txt" 2>&1
findstr /C:"ERROR CODE" "%WinDir%\Temp\ospp-dstatus.txt" >> "%VERDICTS%" 2>&1
findstr /C:"LICENSE NAME" "%WinDir%\Temp\ospp-dstatus.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-excel.txt" find "XLLEX" "%WinDir%\Temp\ldr-snaps-excel.txt" >> "%VERDICTS%" 2>&1
tasklist | find "wmic" >> "%LOG%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform\Plugins" /s >> "%LOG%" 2>&1
dir "%WinDir%\System32\wbem\cimwin32.dll" >> "%LOG%" 2>&1
sc queryex sppsvc >> "%LOG%" 2>&1
sc queryex osppsvc >> "%LOG%" 2>&1
set "MSOPROBE=%WinDir%\Temp\mso-probe.txt"
if exist "%WinDir%\System32\mso-probe.exe" "%WinDir%\System32\mso-probe.exe" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\mso-probe.exe" echo mso-probe.exe exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\mso-probe.exe" echo mso-probe.exe: ABSENT -- Mso discrimination probe not in image, ordinal 1483/1060 verdicts unavailable >> "%LOG%"
if exist "%MSOPROBE%" type "%MSOPROBE%" >> "%LOG%" 2>&1
if not exist "%MSOPROBE%" echo mso-probe.txt: MISSING -- Mso discrimination probe produced no verdict file >> "%LOG%"
rem Repair-45: capped digest (the old wzPath find was unbounded) --
rem the v2 VERDICT line plus the chain-language lines are the
rem discrimination; full trace stays in the LOG type-back above.
if exist "%MSOPROBE%" find /I "MSOPROBE-VERDICT" "%MSOPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-SLC" "%MSOPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-SLC" "%MSOPROBE%" >> "%VERDICTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-LOCALE" "%MSOPROBE%" >> "%VERDICTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-LANG1247" "%MSOPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-ORD1060 langsrc=chain" "%MSOPROBE%" >> "%SEGMENTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-ORD1483 phase=post" "%MSOPROBE%" >> "%VERDICTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-VERDICT" "%MSOPROBE%" >> "%VERDICTS%" 2>&1
if not exist "%MSOPROBE%" echo SEGMENT-20 mso-probe.txt: MISSING >> "%SEGMENTS%"
if not exist "%MSOPROBE%" echo MSOPROBE verdicts: MISSING >> "%VERDICTS%"
echo [END mso-probe] >> "%LOG%"
rem Repair-49 (20c): shell file-window open capture. Run 177: the
rem This PC double-click selects the icon but no window opens
rem (PExplorer separate-mode launch + FileExplorerWindow creation
rem is silent from outside). ldr-snaps IS a debugger: launching
rem the shell core with the MyComputer CLSID argument captures
rem its OutputDebugString LOG lines (OpenShellFolders /
rem FileExplorerWindow failure names) plus loader failures.
echo --- 20c loader-snaps shell-open capture (repair-49) --- >> "%LOG%"
echo [BEGIN ldr-snaps-shellopen] >> "%LOG%"
if exist "%WinDir%\System32\ldr-snaps.exe" "%WinDir%\System32\ldr-snaps.exe" --timeout 20000 --kill-on-timeout "%WinDir%\System32\MICPE\MICPE-Shell\MICPE-Shell.exe" "::{20D04FE0-3AEA-1069-A2D8-08002B30309D}" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ldr-snaps.exe" echo ldr-snaps-shellopen exit=%errorlevel% >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" type "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" find /I "LDRSNAPS-FAULT" "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" find /I "LDRSNAPS-EXIT" "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" find /I "LDRSNAPS-ELAPSED" "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell-full.txt" find /I "Exception" "%WinDir%\Temp\ldr-snaps-micpe-shell-full.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell-full.txt" find /I "OpenShellFolders" "%WinDir%\Temp\ldr-snaps-micpe-shell-full.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell-full.txt" find /I "FileExplorer" "%WinDir%\Temp\ldr-snaps-micpe-shell-full.txt" >> "%VERDICTS%" 2>&1
rem repair-127: ChsIME server-process loader capture. The TIP
rem factory refuses ITfTextInputProcessor server-side (run
rem 261); ldr-snaps on ChsIME.exe -Embedding names the DS
rem engine DLL loads/failures inside the server process.
echo --- 20d loader-snaps chsime capture (repair-127) --- >> "%LOG%"
echo [BEGIN ldr-snaps-chsime] >> "%LOG%"
if exist "%WinDir%\System32\ldr-snaps.exe" "%WinDir%\System32\ldr-snaps.exe" --timeout 15000 --kill-on-timeout "%WinDir%\System32\InputMethod\CHS\ChsIME.exe" -Embedding >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ldr-snaps.exe" echo ldr-snaps-chsime exit=%errorlevel% >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-chsime.txt" type "%WinDir%\Temp\ldr-snaps-chsime.txt" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-chsime.txt" find /I "LDRSNAPS-LAST-MODULES" "%WinDir%\Temp\ldr-snaps-chsime.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-chsime.txt" find /I "LDRSNAPS-FAULT" "%WinDir%\Temp\ldr-snaps-chsime.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-chsime.txt" find /I "LDRSNAPS-EXIT" "%WinDir%\Temp\ldr-snaps-chsime.txt" >> "%VERDICTS%" 2>&1
echo [END ldr-snaps-chsime] >> "%LOG%"
rem repair-130: ctfmon server-process loader capture. Run 264:
rem CTFMON-RESHOOT shows msctf.dll NOTLOADED in ctfmon at +20s;
rem name which modules ctfmon actually loads (MsCtfMonitor /
rem MSUTB delay-load chain) and its debug strings.
echo --- 20e loader-snaps ctfmon capture (repair-130) --- >> "%LOG%"
echo [BEGIN ldr-snaps-ctfmon] >> "%LOG%"
if exist "%WinDir%\System32\ldr-snaps.exe" "%WinDir%\System32\ldr-snaps.exe" --timeout 15000 --kill-on-timeout "%WinDir%\System32\ctfmon.exe" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ldr-snaps.exe" echo ldr-snaps-ctfmon exit=%errorlevel% >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-ctfmon.txt" type "%WinDir%\Temp\ldr-snaps-ctfmon.txt" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-ctfmon.txt" find /I "LDRSNAPS-LAST-MODULES" "%WinDir%\Temp\ldr-snaps-ctfmon.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-ctfmon.txt" find /I "LDRSNAPS-DEBUGSTRINGS" "%WinDir%\Temp\ldr-snaps-ctfmon.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-ctfmon.txt" find /I "LDRSNAPS-FAULT" "%WinDir%\Temp\ldr-snaps-ctfmon.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-ctfmon.txt" find /I "LDRSNAPS-EXIT" "%WinDir%\Temp\ldr-snaps-ctfmon.txt" >> "%VERDICTS%" 2>&1
echo [END ldr-snaps-ctfmon] >> "%LOG%"
rem repair-67: ShellExecute IDList discrimination (user
rem real-PE: This PC click no reaction). rundll32
rem ShellExec_RunDLL opens the namespace through the same
rem ShellExecuteEx(IDList) route the desktop double-click
rem uses; process census before/after decides whether a
rem new shell instance/window appeared.
tasklist | find /I "MICPE-Shell" > "%WinDir%\Temp\shellopen-before.txt" 2>&1
rundll32 shell32.dll,ShellExec_RunDLL ::{20D04FE0-3AEA-1069-A2D8-08002B30309D} >> "%LOG%" 2>&1
ping -n 6 127.0.0.1 >nul 2>&1
tasklist | find /I "MICPE-Shell" > "%WinDir%\Temp\shellopen-after.txt" 2>&1
echo SHELLEXEC-BEFORE >> "%VERDICTS%"
type "%WinDir%\Temp\shellopen-before.txt" >> "%VERDICTS%" 2>&1
rem repair-67: PhotoView decode discrimination (wallpaper
rem pure blue on real PE, files present): ldr-snaps capture
rem of PhotoView opening wallpaper.jpg names decode-chain
rem DLL failures if the image stack is broken in PE.
if exist "%WinDir%\System32\ldr-snaps.exe" "%WinDir%\System32\ldr-snaps.exe" --timeout 15000 --kill-on-timeout "%WinDir%\System32\MICPE\MICPE-Shell\MICPE-PhotoView.exe" "%WinDir%\System32\MICPE\MICPE-Shell\wallpaper.jpg" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-photoview.txt" find /I "LDRSNAPS-FAULT" "%WinDir%\Temp\ldr-snaps-micpe-photoview.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-photoview.txt" find /I "LDRSNAPS-EXIT" "%WinDir%\Temp\ldr-snaps-micpe-photoview.txt" >> "%VERDICTS%" 2>&1
echo SHELLEXEC-AFTER >> "%VERDICTS%"
type "%WinDir%\Temp\shellopen-after.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\com-probe.txt" find /I "COM-PROBE-FILEDIALOG" "%WinDir%\Temp\com-probe.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\com-probe.txt" find /I "COM-PROBE-ICON" "%WinDir%\Temp\com-probe.txt" >> "%VERDICTS%" 2>&1
echo [END ldr-snaps-shellopen] >> "%LOG%"
echo --- 20 loader-snaps Word capture, missing-DLL name (content-gates-repair-17 A) --- >> "%LOG%"
echo [BEGIN ldr-snaps-word] >> "%LOG%"
rem Repair-17 A: run 136 still has Word/Excel/charmap all at 0xc0000135
rem on both firmwares with the H1 shim staged (Office16\gdiplus.dll
rem forwarder, 630 exports, SHA256 read back) -- the static chain
rem EXCEL.EXE -^> oart.dll -^> gdiplus.dll is known, but what the
rem LOADER does at runtime is not: either it never reaches the
rem app-dir shim (KnownDLL hypothesis -- gdiplus.dll IS a KnownDLL
rem in the base PE SYSTEM hive, so the loader may short-circuit the
rem search before the shim is ever probed) or it fails on a DIFFERENT
rem DLL entirely. The IFEO GlobalFlag=2 (FLG_SHOW_LDR_SNAPS, written
rem offline into the SOFTWARE hive by Edit-MICPEHives.ps1, read back
rem by Build-MICPE.ps1) makes the loader emit its trace via DbgPrint
rem -- but DbgPrint output is DISCARDED with no debugger attached,
rem and this PE has none (no DebugView, no gflags.exe), so the flag
rem alone captures nothing. ldr-snaps.exe IS the debugger: it
rem launches WINWORD.EXE with DEBUG_ONLY_THIS_PROCESS and the kernel
rem delivers the DbgPrint lines to it as debug-string events, which
rem it writes to %WinDir%\Temp\ldr-snaps-winword.txt (summary) and
rem ldr-snaps-winword-full.txt (every line, capped 10000 --
rem repair-31: was 2000, which cut off the tail of run 152's
rem 3604-line trace where the fatal load sits). The reg
rem query below proves the flag landed at runtime: if the verdict
rem file reports zero debug strings, that line decides whether the
rem flag was missing (read it) or the delivery failed (flag present,
rem still zero). Full path to WINWORD.EXE (no PATH dependence -- this
rem is a file, not QMP typing). --kill-on-timeout: at boot a Word
rem that actually OPENS must not survive into shell startup, so the
rem tool terminates it at the 30s cap; the verifier relaunches Word
rem later for the gate. Typical cost is ~5s (fast 0xc0000135 death);
rem worst case is the 30s cap. Guards follow the S19 line shapes
rem (bare `if exist`, no paren blocks: %errorlevel% in a block
rem expands at parse time). The tool's exit code is always 0 by
rem design (a dead Word is data); the verdict is the LDRSNAPS
rem lines. Stdout is appended to the log AND the file is typed back,
rem so the lines survive even if the file write itself fails.
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\WINWORD.EXE" /v GlobalFlag >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ldr-snaps.exe" "%WinDir%\System32\ldr-snaps.exe" --timeout 30000 --kill-on-timeout "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ldr-snaps.exe" echo ldr-snaps.exe exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\ldr-snaps.exe" echo ldr-snaps.exe: ABSENT -- loader-snaps capture not in image, missing-DLL name unproven >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-winword.txt" type "%WinDir%\Temp\ldr-snaps-winword.txt" >> "%LOG%" 2>&1
if not exist "%WinDir%\Temp\ldr-snaps-winword.txt" echo ldr-snaps-winword.txt: MISSING -- loader-snaps capture produced no verdict file >> "%LOG%"
rem content-gates-repair-21 (worker-a): the 10000-line full log was
rem never typed back (run 142 diag: it sat in
rem %WinDir%\Temp\ldr-snaps-winword-full.txt only, so the summary
rem could not say whether the loader ever logged msvcp_win, or
rem where Word's exit-1 death sits in the load order). Full paste
rem would flood probe-pages.txt (20-line screen pages), so type
rem back only the deciding subset, with find.exe -- findstr.exe
rem does NOT exist in this PE (run 105 probe-page-03), one literal
rem per pass: the msvcp_win lines (the DLL run 142 names as the
rem next missing one), the FAIL lines, and the LdrpLoadDll load
rem lines (load order: which DLL was being loaded when Word died).
rem The two count lines after the passes say how many lines each
rem matched, so a reader can tell whether the type-back was
rem complete. A zero msvcp_win count is itself data (the loader
rem never logged the name). Guards follow the S19 line shapes
rem (bare `if exist`, no paren blocks: %errorlevel% in a block
rem expands at parse time).
rem Repair-42: the load-order pass now takes ENTER lines only
rem ("LdrpLoadDllInternal - ENTER" carries the DLL name; the
rem RETURN statuses of failures are already covered by the
rem FAIL / 0xc0000135 passes below). Run 164's log ran to 173
rem pager pages and BIOS capture truncated at 96 -- the
rem ENTER+RETURN pairs were most of those pages, and the
rem truncation ate exactly this section. ENTER-only keeps the
rem load order and roughly halves the pass.
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" echo --- ldr-snaps-winword-full filtered回打 (msvcp_win / FAIL / LdrpLoadDll ENTER / 0xc0000139 / 0xc0000135 / mso.dll / oartgrfserver only; full file capped 10000 lines) --- >> "%LOG%"
rem Repair-45 cap: count + head5/tail5 samples (:r45sample), never an
rem unbounded find (run 172: these passes were ~40 pager pages and
rem pushed sections 20b/23 past the capture budget). ENTER keeps its
rem load-order tail (last 15) -- the deciding end.
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" call :r45sample "%WinDir%\Temp\ldr-snaps-winword-full.txt" "FAIL" word-FAIL
set WENT=0
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" find /I "LdrpLoadDllInternal - ENTER" "%WinDir%\Temp\ldr-snaps-winword-full.txt" > "%WinDir%\Temp\r45-enter.txt" 2>nul
if exist "%WinDir%\Temp\r45-enter.txt" for /f %%N in ('type "%WinDir%\Temp\r45-enter.txt" ^| find /c /v ""') do set WENT=%%N
echo R45-SAMPLE word-ENTER count=%WENT% tail15 >> "%LOG%"
set /a WESKIP=WENT-15
if %WENT% LEQ 15 if exist "%WinDir%\Temp\r45-enter.txt" type "%WinDir%\Temp\r45-enter.txt" >> "%LOG%"
if %WENT% GTR 15 if exist "%WinDir%\Temp\r45-enter.txt" for /f "skip=%WESKIP% delims=" %%L in ('type "%WinDir%\Temp\r45-enter.txt"') do echo(%%L >> "%LOG%"
rem Repair-31: run 152's fatal loader line reads `"Unknown" failed
rem with status: 0xc0000139.` -- the loader itself names the failing
rem DLL "Unknown", so the name is NOT in that line; it has to come
rem from the load order around it (the LdrpLoadDll pass above shows
rem which DLL was being loaded when Word died). This pass surfaces
rem the fatal-status line itself, from the full log whose cap was
rem raised to 10000 so the tail is no longer cut off.
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" call :r45sample "%WinDir%\Temp\ldr-snaps-winword-full.txt" "0xc0000139" word-0139
rem Repair-36: name mso.dll's failing import. Run 154-157 all die
rem the same way (DEBUGSTRINGS 4217, LOADED-COUNT 45): mso.dll
rem ENTER then RETURN 0xc0000135 with NO nested DLL ENTER between
rem (run 156 probe-page-300), and all 20 static imports are
rem excluded offline (CRT pair in SysWOW64, 11 api-ms-win-crt-*
rem already loaded via WWLIB, KERNEL32/ole32/RPCRT4 RETURN 0x0,
rem 4 client DLLs in Common Files RETURN 0x0, manifest CC
rem optional, delay imports do not load at static-load time).
rem So the failure happens before any nested LdrpLoadDllInternal
rem -- in name resolution / search / activation-context probing,
rem whose snaps lines (LdrpResolveDllName, LdrpSearchPath,
rem LdrpPreprocessDllName, LdrpFindDllActivationContext,
rem LdrpReportError) sit in the full log but no pass above
rem surfaces them: they contain neither LdrpLoadDll nor FAIL.
rem Two more passes: every 0xc0000135 line (the failing status,
rem whichever function logged it -- a ReportError/SearchPath
rem line names the DLL that was not found) and every mso.dll
rem line (all snaps functions, not just LdrpLoadDllInternal).
rem The 0xc0000135 lines also go to the segments digest, which
rem the pager pages FIRST, so the naming evidence survives even
rem if tail paging is truncated by the probe-loop reserve.
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" call :r45sample "%WinDir%\Temp\ldr-snaps-winword-full.txt" "0xc0000135" word-0135
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" call :r45sample "%WinDir%\Temp\ldr-snaps-winword-full.txt" "mso.dll" word-mso
rem Repair-43: run 165's last load attempt before the
rem shutdown sequence is LoadLibrary oartgrfserver.dll
rem failing 0xc0000135 (the file is absent from the
rem trimmed Office package; OART.DLL lazy-loads it by
rem name and has a fallback path, so guilt is unproven).
rem The oartgrfserver lines sit mid-file, where full
rem paging truncated in run 165 -- a dedicated pass
rem puts every mention (search path, status, caller
rem context lines that name it) in the log and the
rem digest regardless of paging.
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" call :r45sample "%WinDir%\Temp\ldr-snaps-winword-full.txt" "oartgrfserver" word-oart
echo === SEGMENT 20 DONE %TIME% === >> "%SEGMENTS%"
rem repair-68: SPP result + shell open log into the segments digest
rem (pager first pages; run 201 verdicts-tail copies were not captured).
find "SPPRUN-RESULT" "%LOG%" >> "%SEGMENTS%" 2>&1
rem repair-70: Security-SPP provider events (sppsvc init
rem failure reason; run 203 STATE 1 STOPPED at segment 19).
rem repair-72: the XPath provider name did not match the
rem registered provider, wevtutil refused the query (run 206
rem frame: cannot open event query, spp-events.txt absent).
rem Dump the Application tail plain and filter SPP lines.
wevtutil qe Application /c:60 /rd:true /f:text > "%WinDir%\Temp\app-events.txt" 2>&1
if exist "%WinDir%\Temp\app-events.txt" findstr /I /C:"Security-SPP" /C:"Software Protection" /C:"sppsvc" "%WinDir%\Temp\app-events.txt" > "%WinDir%\Temp\spp-events.txt" 2>&1
if exist "%WinDir%\Temp\spp-events.txt" type "%WinDir%\Temp\spp-events.txt" >> "%SEGMENTS%" 2>&1
if not exist "%WinDir%\Temp\spp-events.txt" echo SPP-EVENTS MISSING >> "%SEGMENTS%"
sc qc sppsvc >> "%SEGMENTS%" 2>&1
dir "%WinDir%\System32\spp\store\2.0" >> "%SEGMENTS%" 2>&1
rem repair-73: osppsvc is the Office licensing route; event
rem query still refused in run 207, so record channel state.
sc queryex osppsvc >> "%SEGMENTS%" 2>&1
sc queryex TextInputManagementService >> "%SEGMENTS%" 2>&1
sc queryex TabSvc >> "%SEGMENTS%" 2>&1
tasklist /m msctf.dll >> "%SEGMENTS%" 2>&1
wevtutil el | find /C /V "" >> "%SEGMENTS%" 2>&1
dir "%WinDir%\System32\winevt\Logs" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\MICPE-startnet.log" find /I "OSPP" "%WinDir%\Temp\MICPE-startnet.log" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\MICPE-startnet.log" find /I "LICENSE STATUS" "%WinDir%\Temp\MICPE-startnet.log" >> "%SEGMENTS%" 2>&1
rem repair-74: XLLEX placement census (Excel dialog persists
rem through root/1033/2052 copies; verify every staged copy).
dir "X:\Program Files\Office2016\Office16\XLLEX.DLL" >> "%SEGMENTS%" 2>&1
dir "X:\Program Files (x86)\Common Files\Microsoft Shared\Office16\2052\XLLEX.DLL" >> "%SEGMENTS%" 2>&1
dir "X:\Program Files (x86)\Common Files\Microsoft Shared\Office16\XLLEX.DLL" >> "%SEGMENTS%" 2>&1
find "SLOpen" "%LOG%" >> "%SEGMENTS%" 2>&1
if exist "%TEMP%\micpe-open.log" type "%TEMP%\micpe-open.log" >> "%SEGMENTS%" 2>&1
if not exist "%TEMP%\micpe-open.log" echo MICPE-OPEN-LOG MISSING >> "%SEGMENTS%"
rem Repair-45: segments gets counts, not the raw lines (run 172: the
rem unbounded 0xc0000135 find flooded segments to 19 pages and buried
rem the mso-probe lines behind it).
echo SEG20-0135-COUNT: >> "%SEGMENTS%"
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" find /I /C "0xc0000135" "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%SEGMENTS%" 2>&1
echo SEG20-OART-COUNT: >> "%SEGMENTS%"
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" find /I /C "oartgrfserver" "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%SEGMENTS%" 2>&1
rem Repair-40: run 161 dies 0xC0000005 with the faulting module
rem unnamed -- the debug-string trace ends at the gdiplus SxS
rem redirect lines, which are only the last loader activity.
rem ldr-snaps now records EXCEPTION_DEBUG_EVENTs against a
rem CREATE_PROCESS/LOAD_DLL module table and emits
rem LDRSNAPS-EXCEPTION / LDRSNAPS-STACK / LDRSNAPS-FAULT lines
rem into the verdict file (typed back above). The FAULT line
rem names the unhandled exception's module+offset; send it and
rem the EXCEPTION/STACK lines to the segments digest, which
rem the pager pages FIRST, so the fault evidence survives even
rem if tail paging is truncated by the probe-loop reserve
rem (run 161 BIOS tail capture stopped at 142/168 pages).
if exist "%WinDir%\Temp\ldr-snaps-winword.txt" find /I "LDRSNAPS-FAULT" "%WinDir%\Temp\ldr-snaps-winword.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-winword.txt" find /I "LDRSNAPS-EXCEPTION" "%WinDir%\Temp\ldr-snaps-winword.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-winword.txt" find /I "LDRSNAPS-STACK" "%WinDir%\Temp\ldr-snaps-winword.txt" >> "%SEGMENTS%" 2>&1
rem Repair-42: run 164's Word self-exits clean (STATUS OK,
rem EXIT-0, FAULT NONE) -- the deciding evidence is the exit
rem tail: lifetime, last-loaded modules, final debug strings.
rem ldr-snaps now emits LDRSNAPS-ELAPSED-MS /
rem LDRSNAPS-LAST-MODULES / LDRSNAPS-TAIL into the verdict
rem file; send them to the segments digest (paged FIRST) and
rem type back the full file's last 80 lines verbatim into
rem the log, so the exit tail survives even if full paging
rem truncates again. The tail type-back uses for /f skip=
rem with a computed count (the options string expands before
rem FOR runs); echo inside the FOR body keeps 'and' in lines
rem from re-parsing as a separator, and no delayed expansion
rem keeps '!' intact. Lines starting with ';' are skipped by
rem for /f's default eol -- loader/Office lines start with
rem timestamps or text, never ';', so nothing deciding is
rem lost that way.
if exist "%WinDir%\Temp\ldr-snaps-winword.txt" find /I "LDRSNAPS-ELAPSED-MS" "%WinDir%\Temp\ldr-snaps-winword.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-winword.txt" find /I "LDRSNAPS-LAST-MODULES" "%WinDir%\Temp\ldr-snaps-winword.txt" >> "%SEGMENTS%" 2>&1
rem Repair-45 cap: LDRSNAPS-TAIL stays in the LOG (40-line tail below),
rem not segments; FAULT rides verdicts as the one-line summary.
if exist "%WinDir%\Temp\ldr-snaps-winword.txt" find /I "LDRSNAPS-FAULT" "%WinDir%\Temp\ldr-snaps-winword.txt" >> "%VERDICTS%" 2>&1
rem Repair-43: count PHYSICAL lines for the skip below.
rem The repair-42 for /f count skipped empty (and
rem ';'-leading) lines while skip= skips physical
rem lines, so the 80-line window landed early by that
rem many lines -- the same defect that shifted the
rem pager's TAIL window off the S23 verdicts in run
rem 165. find /c /v "" counts every physical line and
rem prints just the number when fed through a pipe.
rem If the count ever fails FUL stays 0 and the LEQ 80
rem branch types the whole file -- degraded, never
rem empty evidence.
set FUL=0
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" for /f %%N in ('type "%WinDir%\Temp\ldr-snaps-winword-full.txt" ^| find /c /v ""') do set FUL=%%N
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" echo --- ldr-snaps-winword-full TAIL (last 40 lines verbatim, of %FUL%) --- >> "%LOG%"
set /a FSKIP=FUL-40
if %FUL% LEQ 40 if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" type "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%LOG%" 2>&1
if %FUL% GTR 40 if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" for /f "skip=%FSKIP% delims=" %%L in ('type "%WinDir%\Temp\ldr-snaps-winword-full.txt"') do echo(%%L >> "%LOG%"
if not exist "%WinDir%\Temp\ldr-snaps-winword.txt" echo SEGMENT-20 ldr-snaps-winword.txt: MISSING >> "%SEGMENTS%"
if not exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" echo SEGMENT-20 ldr-snaps-winword-full.txt: MISSING >> "%SEGMENTS%"
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" echo ldr-snaps-winword-full.txt: filtered回打 done -- match counts below (msvcp_win, then LdrpLoadDll ENTER, then 0xc0000139, then 0xc0000135, then mso.dll, then oartgrfserver) >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" find /I /C "msvcp_win" "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" find /I /C "LdrpLoadDllInternal - ENTER" "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" find /I /C "0xc0000139" "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" find /I /C "0xc0000135" "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" find /I /C "mso.dll" "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" find /I /C "oartgrfserver" "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%LOG%" 2>&1
if not exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" echo ldr-snaps-winword-full.txt: MISSING -- full loader trace not produced, filtered回打 skipped >> "%LOG%"
echo [END ldr-snaps-word] >> "%LOG%"
rem Repair-43: Excel control under the same capture.
rem Run 165 narrowed Word's clean self-exit to two
rem candidates: (A) oartgrfserver.dll missing (last load
rem attempt fails, shutdown follows; OART has a
rem fallback, so unproven) and (B) TSF/CTF session init
rem failure (both apps late-load msctf.dll; ctfmon dies
rem the same way). Excel is the discriminator's control:
rem it also self-exits (run 165: EXIT-0, 3547ms, 47
rem DLLs), but its full trace was never typed back --
rem only the verdict summary reached a frame, via the
rem verifier's office-stage run. Whether Excel also
rem attempts oartgrfserver before shutting down is
rem exactly the shared-cause test, and it lives in the
rem full file's tail. This block mirrors the Word
rem capture at boot (same --kill-on-timeout so a healthy
rem Excel cannot survive into shell startup; typical
rem cost ~4s at run 165's lifetime, worst case the 30s
rem cap), types back the deciding passes (FAIL /
rem 0xc0000135 / oartgrfserver -- the load-order ENTER
rem pass is Word-only; Excel's tail carries its last
rem attempts), the full file's last 80 lines verbatim
rem with the repair-43 physical-line skip, and sends
rem ELAPSED-MS / LAST-MODULES / TAIL plus the
rem 0xc0000135 / oartgrfserver lines to the segments
rem digest. The verifier's office-stage Excel run still
rem overwrites these files later for its own frame; the
rem boot type-back here is already in the log by then.
echo [BEGIN ldr-snaps-excel] >> "%LOG%"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\EXCEL.EXE" /v GlobalFlag >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ldr-snaps.exe" "%WinDir%\System32\ldr-snaps.exe" --timeout 30000 --kill-on-timeout "%ProgramFiles%\Office2016\Office16\EXCEL.EXE" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ldr-snaps.exe" echo ldr-snaps.exe excel exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\ldr-snaps.exe" echo ldr-snaps.exe: ABSENT -- Excel loader-snaps capture not in image >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-excel.txt" type "%WinDir%\Temp\ldr-snaps-excel.txt" >> "%LOG%" 2>&1
if not exist "%WinDir%\Temp\ldr-snaps-excel.txt" echo ldr-snaps-excel.txt: MISSING -- Excel loader-snaps capture produced no verdict file >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" echo --- ldr-snaps-excel-full filtered回打 (FAIL / 0xc0000135 / oartgrfserver only; full file capped 10000 lines) --- >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" call :r45sample "%WinDir%\Temp\ldr-snaps-excel-full.txt" "FAIL" excel-FAIL
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" call :r45sample "%WinDir%\Temp\ldr-snaps-excel-full.txt" "0xc0000135" excel-0135
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" call :r45sample "%WinDir%\Temp\ldr-snaps-excel-full.txt" "oartgrfserver" excel-oart
rem repair-75: XLLEX load lines from the Excel loader trace
rem (dialog persists through every staged copy; the trace
rem names the composed path + status).
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" call :r45sample "%WinDir%\Temp\ldr-snaps-excel-full.txt" "XLLEX" excel-xllex
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" find /I "XLLEX" "%WinDir%\Temp\ldr-snaps-excel-full.txt" >> "%SEGMENTS%" 2>&1
sc queryex EventLog >> "%SEGMENTS%" 2>&1
wevtutil qe System /c:2 /rd:true /f:text >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-excel.txt" find /I "LDRSNAPS-ELAPSED-MS" "%WinDir%\Temp\ldr-snaps-excel.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-excel.txt" find /I "LDRSNAPS-LAST-MODULES" "%WinDir%\Temp\ldr-snaps-excel.txt" >> "%SEGMENTS%" 2>&1
rem Repair-45 cap: counts to segments, FAULT to verdicts (see Word).
echo SEG20X-0135-COUNT: >> "%SEGMENTS%"
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" find /I /C "0xc0000135" "%WinDir%\Temp\ldr-snaps-excel-full.txt" >> "%SEGMENTS%" 2>&1
echo SEG20X-OART-COUNT: >> "%SEGMENTS%"
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" find /I /C "oartgrfserver" "%WinDir%\Temp\ldr-snaps-excel-full.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-excel.txt" find /I "LDRSNAPS-FAULT" "%WinDir%\Temp\ldr-snaps-excel.txt" >> "%VERDICTS%" 2>&1
set EFUL=0
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" for /f %%N in ('type "%WinDir%\Temp\ldr-snaps-excel-full.txt" ^| find /c /v ""') do set EFUL=%%N
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" echo --- ldr-snaps-excel-full TAIL (last 40 lines verbatim, of %EFUL%) --- >> "%LOG%"
set /a ESKIP=EFUL-40
if %EFUL% LEQ 40 if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" type "%WinDir%\Temp\ldr-snaps-excel-full.txt" >> "%LOG%" 2>&1
if %EFUL% GTR 40 if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" for /f "skip=%ESKIP% delims=" %%L in ('type "%WinDir%\Temp\ldr-snaps-excel-full.txt"') do echo(%%L >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" echo ldr-snaps-excel-full.txt: filtered回打 done -- match counts below (0xc0000135, then oartgrfserver) >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" find /I /C "0xc0000135" "%WinDir%\Temp\ldr-snaps-excel-full.txt" >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" find /I /C "oartgrfserver" "%WinDir%\Temp\ldr-snaps-excel-full.txt" >> "%LOG%" 2>&1
if not exist "%WinDir%\Temp\ldr-snaps-excel.txt" echo SEGMENT-20 ldr-snaps-excel.txt: MISSING >> "%SEGMENTS%"
if not exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" echo SEGMENT-20 ldr-snaps-excel-full.txt: MISSING >> "%SEGMENTS%"
if not exist "%WinDir%\Temp\ldr-snaps-excel-full.txt" echo ldr-snaps-excel-full.txt: MISSING -- Excel full loader trace not produced, filtered回打 skipped >> "%LOG%"
echo [END ldr-snaps-excel] >> "%LOG%"
echo --- 21 sndvol watch replay, first-10-seconds forensics (content-gates-repair-17 C) --- >> "%LOG%"
echo [BEGIN sndvol-watch] >> "%LOG%"
rem Repair-17 C: run 136 corrected the audio story -- the S18 native
rem AUD-CLIENT path is fully green (every step S_OK, AUDIODG-AFTER-START
rem present pid=1284), so AudioSrv DOES spawn audiodg on a real WASAPI
rem stream and "audiodg never spawns" is refuted; the remaining failure
rem is sndvol.exe itself, and no exit code was ever recorded for it
rem (cmd does not wait for a GUI program -- run 111 proved `sndvol and
rem call echo %errorlevel%` prints 0 while no window appears). This
rem section replays sndvol startup under a native watch:
rem sndvol-watch.exe launches SndVol.exe suspended, resumes it, and
rem polls its module list every 50ms (first-seen time per DLL) plus
rem lifetime and exit code, to %WinDir%\Temp\sndvol-watch.txt. The
rem exit code is the discriminator: 0xC0000135 = loader died on a
rem static import, 0xC0000142 = a static DLL's DllMain failed,
rem exit 0 in under a second with a full module list = sndvol quit
rem by its own logic, STILL-ALIVE at the 10s cap = sndvol runs and
rem the "exits at once" reading was a stage artifact. The module
rem list also shows how far startup got (MMDevAPI via COM, AudioSes,
rem SndVolSSO, WINMM delay-load). Offline import-table facts behind
rem the watch list (objdump -p, round-4 offline SndVol.exe): static
rem GDI32/USER32/COMCTL32/ole32/SHELL32/gdiplus/UxTheme/dwmapi/SHLWAPI/
rem IMM32/OLEAUT32/msvcrt + api-ms-win-core-* forwarders; delay
rem WINMM (PlaySoundW, waveOutGetNumDevs) + service-management
rem (OpenSCManagerW, OpenServiceW, StartServiceW) + mm-misc +
rem uxtheme-themes (repair-21 C delay-directory re-parse). All
rem named statics are staged in this image, so a
rem 0xC0000135 would point at a forwarder target, not a plain-missing
rem DLL -- the watch list proves which one never appeared.
rem Guards (same proven line shapes as S18/S19, no parenthesised
rem blocks: %errorlevel% inside a block expands at parse time, not
rem after the exe runs). If a sndvol is still listed, the replay is
rem SKIPPED -- a second launch next to a live instance would be
rem ambiguous. A STILL-ALIVE watched instance is TERMINATED by the
rem watch itself (unlike ctfmon, which the IME gate needs left
rem running): a leftover sndvol window would contaminate the
rem qemu_verify sndvol stage that runs after the probe. Exit code is
rem always 0 by design (a dead sndvol is data, not a probe failure);
rem the verdict is the SNDVOLWATCH lines. The exe is compiled in CI
rem (build.yml) and staged to System32 by Build-MICPE.ps1, which
rem throws if it is missing -- so ABSENT here means the image was
rem built without it, never a silent skip. Stdout is appended to the
rem log AND the file is typed back, so the lines survive even if the
rem file write itself fails. The replay costs at most 10s (the
rem watch's own cap) and only when no sndvol is already alive; a
rem live sndvol skips it in ~1s.
rem Repair-21 C: the watch now takes a pre-launch census before
rem it launches anything -- the mutex gate's preconditions
rem (OpenMutexW on the named singleton mutex Windows Volume
rem App Window, handle closed at once so the watch can never
rem keep the object alive into sndvol's own CreateMutexW, plus
rem the literal FindWindowW singleton check sndvol's WinMain
rem makes), the tray (Shell_TrayWnd present/visible +
rem TrayNotifyWnd children, foreground window class), DWM
rem composition, and the HKCU SndVol registry values (read
rem only) -- plus SNDVOLWATCH-FINAL-MODULES (last live module
rem list, ctfmon-watch shape) and SNDVOLWATCH-POLLS. Offline
rem basis (disassembly of the round-4 offline SndVol.exe,
rem IAT rebuilt by hand, 374 slots): bare launch parses to 0
rem (bit 2 clear), so the named mutex alone decides fresh
rem branch vs singleton-exit-0; tray/DWM/Shell_NotifyIconGetRect
rem all sit downstream of that gate. Repair-23 C: that reading
rem is DEAD -- run 144 read MUTEX-BEFORE ABSENT err=2 on both
rem firmwares and sndvol still exited 0 in 422ms with the audio
rem stack never touched, so the fresh branch itself bails
rem downstream of the mutex. The census grows this round past
rem the mutex (desktop-wide top-level window classes, shell
rem window, AudioSrv service state -- all read-only, all before
rem the launch); the Shell_TrayWnd ABSENT parenthetical in the
rem watch is corrected too (ABSENT never meant the bar is not
rem up: the bar stands visibly while FindWindowW returns NULL).
rem Delay imports, corrected
rem this round: WINMM (PlaySoundW, waveOutGetNumDevs),
rem api-ms-win-service-management-l1-1-0 (OpenSCManagerW,
rem OpenServiceW, StartServiceW) + l2-1-0
rem (ChangeServiceConfigW), api-ms-win-mm-misc-l1-1-0, and
rem ext-ms-win-uxtheme-themes-l1-1-0/-l1-1-1. No new binary,
rem no new probe section: the same sndvol-watch.exe run, the
rem same verdict file, typed back below.
set "SNDVOLWATCH=%WinDir%\Temp\sndvol-watch.txt"
tasklist | find /I "SndVol.exe" >nul && echo sndvol-watch: SKIPPED-ALREADY-ALIVE -- a sndvol is already listed, replay would be ambiguous >> "%LOG%"
tasklist | find /I "SndVol.exe" >nul || if exist "%WinDir%\System32\sndvol-watch.exe" "%WinDir%\System32\sndvol-watch.exe" >> "%LOG%" 2>&1
tasklist | find /I "SndVol.exe" >nul || if exist "%WinDir%\System32\sndvol-watch.exe" echo sndvol-watch.exe exit=%errorlevel% >> "%LOG%"
tasklist | find /I "SndVol.exe" >nul || if not exist "%WinDir%\System32\sndvol-watch.exe" echo sndvol-watch.exe: ABSENT -- native sndvol watch not in image, replay unavailable >> "%LOG%"
if exist "%SNDVOLWATCH%" type "%SNDVOLWATCH%" >> "%LOG%" 2>&1
if not exist "%SNDVOLWATCH%" echo sndvol-watch.txt: MISSING -- native sndvol watch produced no verdict file (expected when SKIPPED-ALREADY-ALIVE above) >> "%LOG%"
echo [END sndvol-watch] >> "%LOG%"
rem Repair-27: segment digest for S21 (same reason as S19 above).
echo === SEGMENT 21 DONE %TIME% === >> "%SEGMENTS%"
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-EXIT" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-MUTEX-" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-TRAY" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-DWM" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
rem Repair-45: DISCRIM three lines ride segments + verdicts (run 172:
rem the verifier typed the whole sndvol-watch.txt into one frame and
rem the DISCRIM header lines scrolled out of the viewport).
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-DISCRIM" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
rem repair-48: tray census lines ride the segments too (run 176:
rem taskbar visible yet Shell_TrayWnd ABSENT; the DESKTOP census +
rem TRAYPOINT point probe name the bar's real class/parentage).
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-TRAY" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-DESKTOP" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-SHELLWINDOW" "%SNDVOLWATCH%" >> "%SEGMENTS%" 2>&1
rem Verdicts quota: the three deciding DISCRIM lines only (the full
rem five ride segments above).
if exist "%SNDVOLWATCH%" find /I "DISCRIM MMDeviceEnumerator" "%SNDVOLWATCH%" >> "%VERDICTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "DISCRIM NotifyIconGetRect" "%SNDVOLWATCH%" >> "%VERDICTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "DISCRIM IsThemeActive" "%SNDVOLWATCH%" >> "%VERDICTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-EXIT" "%SNDVOLWATCH%" >> "%VERDICTS%" 2>&1
if not exist "%SNDVOLWATCH%" echo SNDVOLWATCH verdicts: MISSING >> "%VERDICTS%"
if not exist "%SNDVOLWATCH%" echo SEGMENT-21 sndvol-watch.txt: MISSING >> "%SEGMENTS%"
echo --- 22 loader-snaps sndvol capture, loader trace for the 281ms exit (content-gates-repair-20 C) --- >> "%LOG%"
echo [BEGIN ldr-snaps-sndvol] >> "%LOG%"
rem Repair-20 C: run 141 proved sndvol exits 0 in 281ms with a full
rem static module list and NEVER any of MMDevAPI / AudioSes /
rem SndVolSSO / WINMM / AudioEng / AVRT / propsys (section 21) --
rem it never touched the audio stack, so the question is what the
rem LOADER did in those 281ms and where it stopped. ldr-snaps.exe
rem is target-generic (usage: ldr-snaps.exe [--timeout ms]
rem [--kill-on-timeout] <target>): the same tool as section 20, no
rem code change, no new binary, no guessed sndvol flag -- bare
rem target, no arguments, exactly like the section 21 replay and
rem the plain qemu_verify sndvol stage. The IFEO GlobalFlag=2 for
rem SNDVOL.EXE is written offline by Edit-MICPEHives.ps1 (read back
rem by Build-MICPE.ps1, a build failure if it never landed) -- the
rem flag is what makes the loader emit its DbgPrint trace, and the
rem reg query below proves it landed at runtime: zero debug strings
rem with the flag present means delivery failed, zero with the flag
rem absent means the flag never landed -- the tool's own
rem LDRSNAPS-NOTE says which. Timeout 10s (not section 20's 30s:
rem sndvol dies in 281ms; the cap only binds a sndvol that stays
rem alive), --kill-on-timeout like section 20 (a live sndvol must
rem not survive into shell startup). Verdict file
rem %WinDir%\Temp\ldr-snaps-sndvol.txt (+ -full.txt, capped 10000
rem lines) is typed back here and OCRed by the verifier off its own
rem ldr-snaps-sndvol.png frame (audio_sndvol_ldrsnaps_*).
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\SNDVOL.EXE" /v GlobalFlag >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ldr-snaps.exe" "%WinDir%\System32\ldr-snaps.exe" --timeout 10000 --kill-on-timeout "%WinDir%\System32\SndVol.exe" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\ldr-snaps.exe" echo ldr-snaps.exe exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\ldr-snaps.exe" echo ldr-snaps.exe: ABSENT -- loader-snaps capture not in image, sndvol loader trace unproven >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-sndvol.txt" type "%WinDir%\Temp\ldr-snaps-sndvol.txt" >> "%LOG%" 2>&1
if not exist "%WinDir%\Temp\ldr-snaps-sndvol.txt" echo ldr-snaps-sndvol.txt: MISSING -- loader-snaps capture produced no verdict file >> "%LOG%"
rem Repair-23 C: run 144 proved this section RUNS (UEFI probe-page
rem PNGs: reg query GlobalFlag 0x2, TARGET sndvol, STATUS OK,
rem EXIT 0x00000000, DEBUGSTRINGS 3047, LOADED-COUNT 25) but the
rem verdict still read "missing" in summary.json -- the
rem verifier-stage frame (ldr-snaps-sndvol.png) is only captured
rem by the verifier's own sndvol stage, which never ran (hard cap
rem before sndvol -- repair-23 D's run-structure lane), and the
rem probe-pages OCR text dropped pages 120-122: the long wrapped
rem FAIL-LINEs push the PROBE-PAGE header off the top of the
rem console, so those frames carry no PROBE marker and
rem record_probe_page drops them (the one surviving S22 line in
rem the OCR text is garbled "[END 1ar-snaps-sndvol]"). The full
rem verdict file is still typed above; the digest below re-emits
rem its six key lines on one screen (short lines, no wrap) so
rem the verdict survives on a single surviving probe page and is
rem readable by eye. The verifier still reads only its own frame
rem (repair-13 D: probe-pages.txt is rejected for verdict
rem parsing); the digest serves the coordinator, not the gate.
echo --- ldr-snaps-sndvol digest (one-screen verdict; full file typed above) --- >> "%LOG%"
if exist "%WinDir%\Temp\ldr-snaps-sndvol.txt" findstr /I "LDRSNAPS-TARGET LDRSNAPS-STATUS LDRSNAPS-EXIT LDRSNAPS-DEBUGSTRINGS LDRSNAPS-LOADED-COUNT LDRSNAPS-GDIPLUS-LOADED" "%WinDir%\Temp\ldr-snaps-sndvol.txt" >> "%LOG%" 2>&1
if not exist "%WinDir%\Temp\ldr-snaps-sndvol.txt" echo ldr-snaps-sndvol.txt: MISSING -- digest skipped, no verdict file to re-emit >> "%LOG%"
echo [END ldr-snaps-sndvol] >> "%LOG%"
rem Repair-27: segment digest for S22 (same reason as S19 above).
rem find.exe only -- the S22 digest in the log above uses findstr,
rem which does not exist in this PE (run 105), so that digest never
rem runs; this one does.
echo === SEGMENT 22 DONE %TIME% === >> "%SEGMENTS%"
if exist "%WinDir%\Temp\ldr-snaps-sndvol.txt" find /I "LDRSNAPS-STATUS" "%WinDir%\Temp\ldr-snaps-sndvol.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-sndvol.txt" find /I "LDRSNAPS-EXIT" "%WinDir%\Temp\ldr-snaps-sndvol.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-sndvol.txt" find /I "LDRSNAPS-LOADED-COUNT" "%WinDir%\Temp\ldr-snaps-sndvol.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-sndvol.txt" find /I "LDRSNAPS-DEBUGSTRINGS" "%WinDir%\Temp\ldr-snaps-sndvol.txt" >> "%SEGMENTS%" 2>&1
if not exist "%WinDir%\Temp\ldr-snaps-sndvol.txt" echo SEGMENT-22 ldr-snaps-sndvol.txt: MISSING >> "%SEGMENTS%"
echo --- 23 Word blank-dialog census, top-level window identity (content-gates-repair-23 A) --- >> "%LOG%"
echo [BEGIN dlg-watch-word] >> "%LOG%"
rem Repair-23 A: run 144 changed Word's death shape again -- after
rem msvcp_win.dll landed, Word/Excel run 30s to STATUS TIMEOUT,
rem EXIT UNKNOWN, LOADED-COUNT 36/31, no FAIL-LINE, and while they
rem run a blank modal dialog sits centre-screen: white, no title,
rem no visible text, one button (office-settled.png keeps it,
rem office-closed.png proves Enter dismisses it, no Word window
rem ever appears). Nothing on the record says WHAT that dialog is
rem -- an Office dialog whose text failed to paint, a first-run /
rem activation dialog, a loader error dialog, or a dialog from some
rem other process entirely -- and neither OCR (no text to OCR) nor
rem the loader trace (a window is not a load) can answer it.
rem dlg-watch.exe is the instrument: EnumWindows +
rem GetWindowTextW + GetClassNameW + GetWindowThreadProcessId over
rem every top-level window, WINWORD.EXE-owned marks, children of
rem visible windows (button label, any static text -- a label that
rem EXISTS but does not paint is the rendering-failure signature),
rem and the focused control per word-owned window
rem (GetGUIThreadInfo), to %WinDir%\Temp\dlg-watch.txt.
rem Why this section launches Word itself: section 20's ldr-snaps
rem run uses --kill-on-timeout, so its Word is dead by the time
rem section 20 ends and cannot be censused; this section replays
rem the office gate's own launch instead and waits ~25s, the
rem office.png timing for the
rem dialog. Repair-42: the fixed wait is now a lifetime poll
rem (WORD-ALIVE-POLLS), followed after cleanup by a
rem document-launch control (WORD-DOC-*) and a bounded
rem post-exit state dump -- run 164's Word self-exits clean
rem with no window, so lifetime + document-vs-bare +
rem leftover state are the deciding evidence. Guards follow the S19/S21 line shapes (bare `if
rem exist`, no paren blocks: %errorlevel% in a block expands at
rem parse time). The census runs whenever dlg-watch.exe exists,
rem even if Word died before it -- its own DLGWATCH-WINWORD NONE
rem line is the record then. Cleanup is mandatory, not polite:
rem a Word left running here would cover the office stage's frames
rem with its dialog, so wmic terminate (the proven IME-watchdog /
rem charmap-close pattern; bare wmic never resolves in this PE)
rem plus a tasklist verify, up to two attempts -- a still-listed
rem Word after both is a loud CLEANUP-FAIL line, never a silent
rem leftover. The verdict file is typed back below (stdout is
rem appended to the log AND the file is typed back, so the lines
rem survive even if the file write itself fails); the verifier
rem stage types the same file back for its own dlg-watch.png
rem frame (office stage, sndvol-watch.png precedent). Exit code
rem of the tool is always 0 by design (a missing dialog is data);
rem the verdict is the DLGWATCH lines. Worst case ~40s.
rem Content-gates-repair-35: the launch is DETACHED (start ""),
rem never a plain direct invocation. Run 156 proved the plain
rem shape hangs the whole probe: the log stopped exactly at
rem [BEGIN dlg-watch-word] and nothing after it ever ran -- no
rem census, no wmic, no taskkill, no verdict. A batch script
rem that directly invokes a GUI program waits for it to exit;
rem Word sits on its error dialog and never exits, so the probe
rem waited forever (the old comment here claimed cmd does not
rem wait, citing sndvol -- sndvol exits by itself in ~0.4s, so
rem it never distinguished waiting from not waiting). start ""
rem returns at once; the ping below is the dialog wait, exactly
rem as before. This also unblocks the pager: the probe now
rem reaches [END input-probe], so input-probe-show.cmd pages
rem the full log instead of burning its whole 300s [END]-wait
rem cap on a hung probe and paging a partial log (run 156) --
rem that wait was eating the IME gate's budget.
set "DLGWATCH=%WinDir%\Temp\dlg-watch.txt"
if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" start "" "%ProgramFiles%\Office2016\Office16\WINWORD.EXE"
if not exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" echo WINWORD.EXE: ABSENT -- Office install missing, blank-dialog census skipped >> "%LOG%"
rem Repair-42: lifetime poll replaces the fixed 25s wait.
rem Run 164's Word self-exits clean with no window -- WHEN
rem it leaves is deciding evidence (instant death vs
rem seconds of init), and the fixed wait never recorded it.
rem Poll tasklist every ~1s (ping -n 2) up to 30 polls; a
rem disappearance only counts after the process was SEEN
rem alive (start "" returns before the process registers,
rem so poll 1 can miss a live Word). WORD-ALIVE-POLLS is
rem ~seconds alive; WORD-NEVER-SEEN means the process never
rem registered in 30 polls (instant death or launch failure
rem -- ldr-snaps ELAPSED-MS in S20 gives the precise
rem lifetime for the debugger launch). The census below
rem runs right after the poll either way, so a Word still
rem alive at 30 polls is censused at ~30s, close to the
rem old 25s office.png timing. errorlevel is captured into
rem WERR at once: SET resets ERRORLEVEL, so reading it
rem after the WSEEN set would lie.
set WPOLL=0
set WSEEN=0
set WGONE=0
if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" goto :word_poll
goto :word_poll_done
:word_poll
ping -n 2 127.0.0.1 >nul 2>&1
set /a WPOLL+=1
tasklist | find /I "WINWORD.EXE" >nul 2>&1
set WERR=%errorlevel%
if %WERR%==0 set WSEEN=1
if %WERR% NEQ 0 if %WSEEN%==1 set WGONE=1
if %WGONE%==1 goto :word_poll_done
if %WPOLL% LSS 30 goto :word_poll
:word_poll_done
if %WGONE%==1 echo WORD-ALIVE-POLLS %WPOLL% -- WINWORD.EXE seen alive, gone by poll %WPOLL% (~1s/poll) >> "%LOG%"
if %WSEEN%==1 if %WGONE%==0 echo WORD-ALIVE-POLLS %WPOLL%+ STILL-ALIVE -- WINWORD.EXE still listed after %WPOLL% polls >> "%LOG%"
if %WSEEN%==0 if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" echo WORD-NEVER-SEEN -- WINWORD.EXE never listed in %WPOLL% polls after detached launch >> "%LOG%"
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\dlg-watch.exe" echo dlg-watch.exe exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\dlg-watch.exe" echo dlg-watch.exe: ABSENT -- native blank-dialog census not in image, dialog identity unproven >> "%LOG%"
if exist "%DLGWATCH%" type "%DLGWATCH%" >> "%LOG%" 2>&1
if not exist "%DLGWATCH%" echo dlg-watch.txt: MISSING -- native blank-dialog census produced no verdict file >> "%LOG%"
rem Repair-25: run 146 froze the probe here -- the screen sat
rem identical for 8 minutes, desktop never appeared. wmic ...
rem call terminate is the only unbounded step in the whole
rem probe: WMI connect in this PE can hang indefinitely, and
rem a hung wmic blocked the synchronous `call input-probe.cmd`
rem in prep.cmd:183, so the shell never started and no gate
rem ran. The terminate now runs in its own minimized window:
rem the command is written to %WinDir%\Temp\wmic-term-word.cmd
rem and started with `start /min`; start returns at once, so
rem the probe never waits on WMI. The tasklist verify below
rem still bounds the outcome -- Word gone after two detached
rem attempts is WINWORD-GONE, still listed is a loud
rem CLEANUP-FAIL, never a silent leftover, never a hang.
set "WMICTERM=%WinDir%\Temp\wmic-term-word.cmd"
if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" echo "%WinDir%\System32\wbem\wmic.exe" process where name='WINWORD.EXE' call terminate ^>^> "%LOG%" 2^>^&1 > "%WMICTERM%"
if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" echo dlg-watch-word: WMIC-DETACHED -- first terminate started in its own window, probe does not wait on WMI connect >> "%LOG%"
if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" start "wmic-term-word" /min "%WMICTERM%"
if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" ping -n 6 127.0.0.1 >nul 2>&1
tasklist | find /I "WINWORD.EXE" >nul && echo dlg-watch-word: WINWORD-STILL-LISTED -- WINWORD.EXE listed after first wmic terminate, retrying >> "%LOG%"
tasklist | find /I "WINWORD.EXE" >nul && start "wmic-term-word" /min "%WMICTERM%"
tasklist | find /I "WINWORD.EXE" >nul && ping -n 6 127.0.0.1 >nul 2>&1
rem Content-gates-repair-33: wmic terminate alone does not kill Word
rem in this PE -- run 154 proved it: the "zh" dialog was still on
rem the desktop at 04:03 (desktop-clean.png) and still covering the
rem probe type-back (probe-tail-251), so the mso.dll ENTER/RETURN
rem lines (@00195234-00195421) stay hidden behind it. WMIC.exe is in
rem the image and asserted in Build-MICPE.ps1, so the binary is not
rem the problem; the WMI connect/terminate path itself does not
rem complete here. Fallback, only when Word is still listed after
rem both wmic attempts: taskkill /F /IM WINWORD.EXE, which calls
rem TerminateProcess directly (no WMI, no service). taskkill.exe is
rem staged from install.wim via config/tools-files.txt and asserted
rem in Build-MICPE.ps1; its 16 static imports are all present in
rem the image's System32 (verified offline against run 47 boot.wim).
rem Content-gates-repair-34: the fallback now runs in the FOREGROUND,
rem not detached. Repair-33's detached shape (`start /min` + a 2s
rem guess-wait) hid its own outcome: run 155 proved Word was still
rem alive at 05:31 with the dialog up, and nothing anywhere said
rem whether taskkill had run, what its exit code was, or why it
rem failed -- its output went to the log, which the covered pager
rem never showed. Foreground is safe here where it was not for
rem wmic: repair-25's "the probe never waits on a kill tool" is
rem about WMI connect, which can hang indefinitely in this PE;
rem taskkill /F is TerminateProcess straight through -- no WMI, no
rem service, no network -- just DLL loads, a process enumeration
rem and a handle kill, all bounded. So the probe waits for it and
rem records the exit code in the log: 0 = killed, 128 = no such
rem process (wmic already got it), anything else = taskkill itself
rem failed (a missing-DLL loader popup would then name the file --
rem evidence, not a disaster). The tasklist verify below still
rem decides WINWORD-GONE vs CLEANUP-FAIL; that verdict is
rem authoritative, the exit code is the diagnosis. If taskkill.exe
rem is absent the ABSENT line below says so -- never a silent
rem leftover.
if exist "%WinDir%\System32\taskkill.exe" taskkill /F /IM WINWORD.EXE >> "%LOG%" 2>&1
if exist "%WinDir%\System32\taskkill.exe" echo taskkill /F /IM WINWORD.EXE exit=%errorlevel% >> "%LOG%"
if not exist "%WinDir%\System32\taskkill.exe" echo taskkill.exe: ABSENT -- fallback kill unavailable, wmic attempts are the only cleanup >> "%LOG%"
tasklist | find /I "WINWORD.EXE" >nul && echo dlg-watch-word: CLEANUP-FAIL -- WINWORD.EXE still listed after second wmic terminate + taskkill fallback, leftover Word may cover office-stage frames >> "%LOG%"
tasklist | find /I "WINWORD.EXE" >nul || echo dlg-watch-word: WINWORD-GONE -- no WINWORD.EXE listed, office stage starts clean >> "%LOG%"
rem Repair-42 doc-control: run 164's bare Word self-exits
rem with no window. Two candidate families: (a) the Start
rem screen / first-run path (a bare launch shows Start; a
rem document launch skips it), (b) deep init failure (any
rem launch dies). Relaunch WITH a document and poll again:
rem stays alive -> Start/first-run path convicted; dies
rem the same way -> deep init. The document is a plain
rem .txt (Word opens it natively; no docx crafting
rem needed). Cleanup is taskkill-only (repair-33 proved
rem wmic does not kill Word here; taskkill is the
rem effective path and is bounded), with its own loud
rem verdict lines. The census runs again so a document
rem window (or its absence) is on record either way.
set "WORDDOC=%WinDir%\Temp\word-probe.txt"
echo MICPE Word document-launch control probe. > "%WORDDOC%"
echo If Word opened this file, the document path works. >> "%WORDDOC%"
if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" start "" "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" "%WORDDOC%"
set DPOLL=0
set DSEEN=0
set DGONE=0
if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" goto :word_doc_poll
goto :word_doc_poll_done
:word_doc_poll
ping -n 2 127.0.0.1 >nul 2>&1
set /a DPOLL+=1
tasklist | find /I "WINWORD.EXE" >nul 2>&1
set DERR=%errorlevel%
if %DERR%==0 set DSEEN=1
if %DERR% NEQ 0 if %DSEEN%==1 set DGONE=1
if %DGONE%==1 goto :word_doc_poll_done
if %DPOLL% LSS 30 goto :word_doc_poll
:word_doc_poll_done
if %DGONE%==1 echo WORD-DOC-ALIVE-POLLS %DPOLL% -- document-launch WINWORD.EXE seen alive, gone by poll %DPOLL% >> "%LOG%"
if %DSEEN%==1 if %DGONE%==0 echo WORD-DOC-ALIVE-POLLS %DPOLL%+ STILL-ALIVE -- document-launch WINWORD.EXE still listed after %DPOLL% polls >> "%LOG%"
if %DSEEN%==0 if exist "%ProgramFiles%\Office2016\Office16\WINWORD.EXE" echo WORD-DOC-NEVER-SEEN -- document-launch WINWORD.EXE never listed in %DPOLL% polls >> "%LOG%"
if exist "%WinDir%\System32\dlg-watch.exe" "%WinDir%\System32\dlg-watch.exe" >> "%LOG%" 2>&1
if exist "%DLGWATCH%" type "%DLGWATCH%" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\taskkill.exe" taskkill /F /IM WINWORD.EXE >> "%LOG%" 2>&1
if exist "%WinDir%\System32\taskkill.exe" echo word-doc taskkill /F /IM WINWORD.EXE exit=%errorlevel% >> "%LOG%"
tasklist | find /I "WINWORD.EXE" >nul && echo dlg-watch-word: WORD-DOC-CLEANUP-FAIL -- WINWORD.EXE still listed after doc-control taskkill >> "%LOG%"
tasklist | find /I "WINWORD.EXE" >nul || echo dlg-watch-word: WORD-DOC-GONE -- no WINWORD.EXE listed after doc-control cleanup >> "%LOG%"
rem Repair-42 post-exit state: what did the two launches
rem leave behind? First-run/licensing state lives in
rem HKCU\Software\Microsoft\Office and %APPDATA%; a
rem missing profile dir or an untouched FirstRun key
rem discriminates "exited before first-run" from
rem "first-run ran and decided to leave". Bounded lines
rem only (top-level key list, one subkey query, one dir
rem listing, two service finds) -- evidence, not a dump.
echo --- word post-exit state --- >> "%LOG%"
echo APPDATA=%APPDATA% >> "%LOG%"
if exist "%APPDATA%" echo APPDATA-DIR EXISTS >> "%LOG%"
if not exist "%APPDATA%" echo APPDATA-DIR MISSING >> "%LOG%"
if exist "%APPDATA%" dir /b "%APPDATA%" >> "%LOG%" 2>&1
reg query "HKCU\Software\Microsoft\Office" >> "%LOG%" 2>&1
reg query "HKCU\Software\Microsoft\Office\16.0\Common\FirstRun" >> "%LOG%" 2>&1
tasklist | find /I "OfficeClickToRun" >> "%LOG%" 2>&1
tasklist | find /I "OfficeClickToRun" >nul || echo OFFICECLICKTORUN ABSENT >> "%LOG%"
tasklist | find /I "osppsvc" >> "%LOG%" 2>&1
tasklist | find /I "osppsvc" >nul || echo OSPPSVC ABSENT >> "%LOG%"
echo --- end word post-exit state --- >> "%LOG%"
rem Repair-42: S23 verdicts into the segments digest
rem (paged FIRST), so the lifetime/doc-control evidence
rem survives pager truncation like the S20 lines do.
if exist "%LOG%" find /I "WORD-ALIVE" "%LOG%" >> "%SEGMENTS%" 2>&1
if exist "%LOG%" find /I "WORD-DOC" "%LOG%" >> "%SEGMENTS%" 2>&1
if exist "%LOG%" find /I "WINWORD-GONE" "%LOG%" >> "%SEGMENTS%" 2>&1
if exist "%LOG%" find /I "DLGWATCH-WINWORD" "%LOG%" >> "%SEGMENTS%" 2>&1
rem Repair-45: post-exit state rides segments + verdicts (run 172: it
rem sat past the pager truncation line; APPDATA-DIR/HKCU-Office/
rem OfficeClickToRun are the downstream-gate discriminators).
if exist "%LOG%" find /I "APPDATA-DIR" "%LOG%" >> "%SEGMENTS%" 2>&1
if exist "%LOG%" find /I "OFFICECLICKTORUN" "%LOG%" >> "%SEGMENTS%" 2>&1
reg query "HKCU\Software\Microsoft\Office" >nul 2>&1 && echo HKCU-OFFICE-KEY EXISTS >> "%SEGMENTS%" || echo HKCU-OFFICE-KEY ABSENT >> "%SEGMENTS%"
if exist "%LOG%" find /I "WORD-ALIVE" "%LOG%" >> "%VERDICTS%" 2>&1
if exist "%LOG%" find /I "APPDATA-DIR" "%LOG%" >> "%VERDICTS%" 2>&1
reg query "HKCU\Software\Microsoft\Office" >nul 2>&1 && echo HKCU-OFFICE-KEY EXISTS >> "%VERDICTS%" || echo HKCU-OFFICE-KEY ABSENT >> "%VERDICTS%"
echo === SEGMENT 23 DONE %TIME% === >> "%SEGMENTS%"
echo [END dlg-watch-word] >> "%LOG%"
rem --- 24 shell trace (content-gates-repair-46) ---
rem Run 173: the v0.5.0 shell core exited seconds after launch and
rem the attempt died with no shell evidence. The shell-launch
rem wrapper now holds the session; this section traces the shell
rem under ldr-snaps when it is NOT running (fault module/offset +
rem loaded modules name the death). When the shell IS running the
rem trace is skipped (a second instance takes the cabinet path,
rem not the desktop path, so its trace would mislead).
echo [BEGIN shell-trace] >> "%LOG%"
tasklist | find /I "MICPE-Shell.exe" >nul 2>&1
if %errorlevel%==0 echo SHELLTRACE skipped-alive >> "%LOG%"
if %errorlevel%==0 echo SHELLTRACE skipped-alive >> "%SEGMENTS%"
if %errorlevel%==0 echo SHELLTRACE skipped-alive >> "%VERDICTS%"
if %errorlevel%==0 goto :shell_trace_done
if not exist "%WinDir%\System32\ldr-snaps.exe" echo SHELLTRACE ldr-snaps.exe ABSENT >> "%LOG%"
if not exist "%WinDir%\System32\ldr-snaps.exe" goto :shell_trace_done
"%WinDir%\System32\ldr-snaps.exe" --timeout 20000 --kill-on-timeout "%WinDir%\System32\MICPE\MICPE-Shell\MICPE-Shell.exe" -winpe >> "%LOG%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" find /I "LDRSNAPS-FAULT" "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" find /I "LDRSNAPS-EXIT" "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" find /I "LDRSNAPS-ELAPSED-MS" "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" find /I "LDRSNAPS-LAST-MODULES" "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%SEGMENTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" find /I "LDRSNAPS-FAULT" "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%VERDICTS%" 2>&1
if exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" find /I "LDRSNAPS-EXIT" "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" >> "%VERDICTS%" 2>&1
if not exist "%WinDir%\Temp\ldr-snaps-micpe-shell.txt" echo SHELLTRACE verdict-file MISSING >> "%SEGMENTS%"
:shell_trace_done
echo [END shell-trace] >> "%LOG%"
echo === SEGMENT 24 DONE %TIME% === >> "%SEGMENTS%"
rem repair-51: the verdicts frame shows the BOTTOM of the file;
rem the live discriminators are re-emitted here so they land on
rem the visible screenful (runs 178/180 lost STATE/TRAYPOINT/
rem TAIL lines off the top).
echo --- repair-51 discriminators --- >> "%VERDICTS%"
find "STATE" "%WinDir%\Temp\svc-tim.txt" >> "%VERDICTS%" 2>&1
find "STATE" "%WinDir%\Temp\svc-spp.txt" >> "%VERDICTS%" 2>&1
rem repair-52: sppsvc was STOPPED at probe time (run 181) even
rem with Start=2 and PPL cleared; force a start and report the
rem result + exit code so the start-failure reason is data.
sc start sppsvc > "%WinDir%\Temp\svc-spp-start.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-spp-start.txt" >> "%VERDICTS%" 2>&1
sc queryex sppsvc > "%WinDir%\Temp\svc-spp2.txt" 2>&1
sc queryex osppsvc > "%WinDir%\Temp\svc-ospp.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-ospp.txt" >> "%VERDICTS%" 2>&1
wevtutil qe System /q:"*[System[(EventID=7000 or EventID=7024 or EventID=7031)]]" /c:5 /f:text > "%WinDir%\Temp\scm-events.txt" 2>&1
find /I "sppsvc" "%WinDir%\Temp\scm-events.txt" >> "%VERDICTS%" 2>&1
find /I "osppsvc" "%WinDir%\Temp\scm-events.txt" >> "%VERDICTS%" 2>&1
find "STATE" "%WinDir%\Temp\svc-spp2.txt" >> "%VERDICTS%" 2>&1
find "WIN32_EXIT_CODE" "%WinDir%\Temp\svc-spp2.txt" >> "%VERDICTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-SLC" "%MSOPROBE%" >> "%VERDICTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-UILANG" "%MSOPROBE%" >> "%VERDICTS%" 2>&1
if exist "%MSOPROBE%" find /I "MSOPROBE-LOCALEINIT" "%MSOPROBE%" >> "%VERDICTS%" 2>&1
tasklist | find /I "ctfmon" >> "%VERDICTS%" 2>&1
tasklist | find /I "ChsIME" >> "%VERDICTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-EXIT" "%CTFDBG%" >> "%VERDICTS%" 2>&1
if exist "%CTFDBG%" find /I "CTFDBG-FAILFAST" "%CTFDBG%" >> "%VERDICTS%" 2>&1
if not exist "%CTFDBG%" echo CTFDBG file: MISSING >> "%VERDICTS%"
reg query "HKCU\Control Panel\International" /v LocaleName >> "%VERDICTS%" 2>&1
if exist "%CTFDBG%" find /I "uiclient" "%CTFDBG%" >> "%VERDICTS%" 2>&1
if exist "%CTFDBG%" find /I "mtfclient" "%CTFDBG%" >> "%VERDICTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-TRAYPOINT" "%SNDVOLWATCH%" >> "%VERDICTS%" 2>&1
if exist "%SNDVOLWATCH%" find /I "SNDVOLWATCH-SHELLWINDOW" "%SNDVOLWATCH%" >> "%VERDICTS%" 2>&1
rem repair-55: Word startup-error (6) discriminators. The
rem ldr-snaps full debug-string capture (6302 lines) names
rem the failing subsystem; grep it for licensing/registration
rem lines. ospp.vbs /dstatus is the Office licensing truth.
if exist "%WinDir%\Temp\ldr-snaps-winword-full.txt" findstr /I /C:"licens" /C:"ospp" "%WinDir%\Temp\ldr-snaps-winword-full.txt" >> "%VERDICTS%" 2>&1
rem repair-56: osppsvc was STOPPED in run 185 -- start it
rem again right before the license install/status reads and
rem capture exit code + SCM events at the verdicts tail.
sc start osppsvc >> "%VERDICTS%" 2>&1
rem repair-58: run 187 osppsvc was START_PENDING at query
rem time. Wait, then capture PID/CHECKPOINT/WAIT_HINT and
rem the service's loaded modules (osppobjs plugin loaded?).
ping -n 21 127.0.0.1 >nul 2>&1
sc queryex osppsvc > "%WinDir%\Temp\svc-ospp-wait.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-ospp-wait.txt" >> "%VERDICTS%" 2>&1
find "PID" "%WinDir%\Temp\svc-ospp-wait.txt" >> "%VERDICTS%" 2>&1
find "CHECKPOINT" "%WinDir%\Temp\svc-ospp-wait.txt" >> "%VERDICTS%" 2>&1
find "WAIT_HINT" "%WinDir%\Temp\svc-ospp-wait.txt" >> "%VERDICTS%" 2>&1
tasklist /m /fi "imagename eq OSPPSVC.EXE" > "%WinDir%\Temp\osppsvc-mods.txt" 2>&1
find /I "osppobjs" "%WinDir%\Temp\osppsvc-mods.txt" >> "%VERDICTS%" 2>&1
find /I "OSPPC" "%WinDir%\Temp\osppsvc-mods.txt" >> "%VERDICTS%" 2>&1
sc queryex sppsvc > "%WinDir%\Temp\svc-spp-wait.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-spp-wait.txt" >> "%VERDICTS%" 2>&1
find "PID" "%WinDir%\Temp\svc-spp-wait.txt" >> "%VERDICTS%" 2>&1
for %%F in ("%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\Licenses\*.xrm-ms") do cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /inslic:"%%F" >> "%WinDir%\Temp\ospp-inslic.txt" 2>&1
find /I "successfully" "%WinDir%\Temp\ospp-inslic.txt" >> "%VERDICTS%" 2>&1
find /I "ERROR" "%WinDir%\Temp\ospp-inslic.txt" >> "%VERDICTS%" 2>&1
cscript //nologo "%ProgramFiles%\Office2016\Office16\OSPP.VBS" /dstatus > "%WinDir%\Temp\ospp-status.txt" 2>&1
find /I "LICENSE" "%WinDir%\Temp\ospp-status.txt" >> "%VERDICTS%" 2>&1
find /I "ERROR" "%WinDir%\Temp\ospp-status.txt" >> "%VERDICTS%" 2>&1
dir "%ProgramData%\Microsoft\OfficeSoftwareProtectionPlatform" >> "%VERDICTS%" 2>&1
sc queryex osppsvc > "%WinDir%\Temp\svc-ospp2.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-ospp2.txt" >> "%VERDICTS%" 2>&1
find "WIN32_EXIT_CODE" "%WinDir%\Temp\svc-ospp2.txt" >> "%VERDICTS%" 2>&1
wevtutil qe System /q:"*[System[(EventID=7000 or EventID=7011 or EventID=7024 or EventID=7031 or EventID=7036)]]" /c:10 /f:text > "%WinDir%\Temp\scm-events2.txt" 2>&1
find /I "7011" "%WinDir%\Temp\scm-events2.txt" >> "%VERDICTS%" 2>&1
find /I "osppsvc" "%WinDir%\Temp\scm-events2.txt" >> "%VERDICTS%" 2>&1
find /I "sppsvc" "%WinDir%\Temp\scm-events2.txt" >> "%VERDICTS%" 2>&1
rem repair-57: SCM events carry the display name, not the
rem service name; qc + registry readback name the start path.
find /I "Office Software Protection" "%WinDir%\Temp\scm-events2.txt" >> "%VERDICTS%" 2>&1
sc qc osppsvc > "%WinDir%\Temp\svc-ospp-qc.txt" 2>&1
find "BINARY_PATH_NAME" "%WinDir%\Temp\svc-ospp-qc.txt" >> "%VERDICTS%" 2>&1
find "START_TYPE" "%WinDir%\Temp\svc-ospp-qc.txt" >> "%VERDICTS%" 2>&1
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\OfficeSoftwareProtectionPlatform" /s > "%WinDir%\Temp\ospp-reg.txt" 2>&1
find /I "ManifestFile" "%WinDir%\Temp\ospp-reg.txt" >> "%VERDICTS%" 2>&1
find /I "ActivePlugins" "%WinDir%\Temp\ospp-reg.txt" >> "%VERDICTS%" 2>&1
find /I "InactivityShutdownDelay" "%WinDir%\Temp\ospp-reg.txt" >> "%VERDICTS%" 2>&1
dir "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPSVC.EXE" >> "%VERDICTS%" 2>&1
rem repair-59: SPP init dependencies (both SPP services hang
rem START_PENDING checkpoint 1, run 188).
sc queryex KeyIso > "%WinDir%\Temp\svc-keyiso.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-keyiso.txt" >> "%VERDICTS%" 2>&1
find "PID" "%WinDir%\Temp\svc-keyiso.txt" >> "%VERDICTS%" 2>&1
sc queryex CryptSvc > "%WinDir%\Temp\svc-crypt.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-crypt.txt" >> "%VERDICTS%" 2>&1
echo ALLUSERSPROFILE=%ALLUSERSPROFILE% >> "%VERDICTS%"
dir "%WinDir%\System32\spp\store\2.0" >> "%VERDICTS%" 2>&1
dir "%ProgramData%\Microsoft\Crypto\Keys" >> "%VERDICTS%" 2>&1
reg query "HKLM\SAM\SAM\Domains\Account" /v V > "%WinDir%\Temp\sam-v.txt" 2>&1
find "REG_BINARY" "%WinDir%\Temp\sam-v.txt" >> "%VERDICTS%" 2>&1
rem repair-56 IME: is MsCtfMonitor loaded into ctfmon?
tasklist /m /fi "imagename eq ctfmon.exe" > "%WinDir%\Temp\ctfmon-mods.txt" 2>&1
find /I "MsCtfMonitor" "%WinDir%\Temp\ctfmon-mods.txt" >> "%VERDICTS%" 2>&1
find /I "msctf" "%WinDir%\Temp\ctfmon-mods.txt" >> "%VERDICTS%" 2>&1
rem repair-56 volume: Shell_TrayWnd in the desktop census?
if exist "%SNDVOLWATCH%" find /I "Shell_TrayWnd" "%SNDVOLWATCH%" >> "%VERDICTS%" 2>&1
rem repair-60: SPP dependency block re-sent LAST (run 189:
rem KeyIso lines scrolled off the verdicts frame).
sc queryex KeyIso > "%WinDir%\Temp\svc-keyiso2.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-keyiso2.txt" >> "%VERDICTS%" 2>&1
find "PID" "%WinDir%\Temp\svc-keyiso2.txt" >> "%VERDICTS%" 2>&1
sc queryex Winmgmt > "%WinDir%\Temp\svc-winmgmt.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-winmgmt.txt" >> "%VERDICTS%" 2>&1
find "PID" "%WinDir%\Temp\svc-winmgmt.txt" >> "%VERDICTS%" 2>&1
dir /b "%WinDir%\System32\wbem\Repository" >> "%VERDICTS%" 2>&1
dir /b "%WinDir%\System32\Microsoft\Protect" >> "%VERDICTS%" 2>&1
dir /b "%WinDir%\System32\spp\store\2.0" >> "%VERDICTS%" 2>&1
rem repair-61: SPP Application-log events name init failures;
rem STATE lines re-sent truly last (dir listings scrolled
rem them off the run-190 verdicts frame).
wevtutil qe Application /q:"*[System[Provider[@Name='Security-SPP']]]" /c:5 /f:text > "%WinDir%\Temp\spp-events.txt" 2>&1
find /I "failed" "%WinDir%\Temp\spp-events.txt" >> "%VERDICTS%" 2>&1
find /I "error" "%WinDir%\Temp\spp-events.txt" >> "%VERDICTS%" 2>&1
find /I "token" "%WinDir%\Temp\spp-events.txt" >> "%VERDICTS%" 2>&1
rem repair-62: zh-CN event text -- English finds match
rem nothing. Event IDs + Chinese keywords instead.
find "事件 ID" "%WinDir%\Temp\spp-events.txt" >> "%VERDICTS%" 2>&1
find "失败" "%WinDir%\Temp\spp-events.txt" >> "%VERDICTS%" 2>&1
find "错误" "%WinDir%\Temp\spp-events.txt" >> "%VERDICTS%" 2>&1
find /I "Software Protection" "%WinDir%\Temp\scm-events2.txt" >> "%VERDICTS%" 2>&1
find "STATE" "%WinDir%\Temp\svc-keyiso2.txt" >> "%VERDICTS%" 2>&1
find "STATE" "%WinDir%\Temp\svc-winmgmt.txt" >> "%VERDICTS%" 2>&1
sc queryex sppsvc > "%WinDir%\Temp\svc-spp-last.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-spp-last.txt" >> "%VERDICTS%" 2>&1
find "CHECKPOINT" "%WinDir%\Temp\svc-spp-last.txt" >> "%VERDICTS%" 2>&1
find "WIN32_EXIT_CODE" "%WinDir%\Temp\svc-spp-last.txt" >> "%VERDICTS%" 2>&1
find "SERVICE_EXIT_CODE" "%WinDir%\Temp\svc-spp-last.txt" >> "%VERDICTS%" 2>&1
sc queryex osppsvc > "%WinDir%\Temp\svc-ospp-last.txt" 2>&1
find "STATE" "%WinDir%\Temp\svc-ospp-last.txt" >> "%VERDICTS%" 2>&1
find "CHECKPOINT" "%WinDir%\Temp\svc-ospp-last.txt" >> "%VERDICTS%" 2>&1
find "WIN32_EXIT_CODE" "%WinDir%\Temp\svc-ospp-last.txt" >> "%VERDICTS%" 2>&1
find "SERVICE_EXIT_CODE" "%WinDir%\Temp\svc-ospp-last.txt" >> "%VERDICTS%" 2>&1
dir /b "%ProgramFiles(x86)%\Common Files\Microsoft Shared\OfficeSoftwareProtectionPlatform" >> "%VERDICTS%" 2>&1
icacls "%WinDir%\System32\spp\store\2.0" >> "%VERDICTS%" 2>&1
dir /b "%ProgramData%\Microsoft\Crypto\RSA\MachineKeys" >> "%VERDICTS%" 2>&1
rem repair-67: desktop render discrimination (user real-PE:
rem wallpaper pure blue, icons oversized/scattered).
dir "%WinDir%\System32\MICPE\MICPE-Shell\wallpaper.jpg" >> "%VERDICTS%" 2>&1
findstr /I "wallpaper" "%WinDir%\System32\MICPE\MICPE-Shell\MICPEShellthemes.mic" >> "%VERDICTS%" 2>&1
reg query "HKCU\Control Panel\Desktop" /v Wallpaper >> "%VERDICTS%" 2>&1
reg query "HKCU\Control Panel\Desktop\WindowMetrics" >> "%VERDICTS%" 2>&1
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v IconSize >> "%VERDICTS%" 2>&1
rem repair-67: probe script self-check -- command errors in
rem the log are script defects, named here so CI catches
rem them without a user photo.
findstr /N /C:"not recognized" "%LOG%" >> "%VERDICTS%" 2>&1
findstr /N /C:"不是内部或外部命令" "%LOG%" > "%WinDir%\Temp\probe-defects.txt" 2>&1
findstr /N /C:"系统找不到指定的文件" "%LOG%" >> "%WinDir%\Temp\probe-defects.txt" 2>&1
findstr /N /C:"内存资源不足" "%LOG%" >> "%WinDir%\Temp\probe-defects.txt" 2>&1
for /f %%N in ('type "%WinDir%\Temp\probe-defects.txt" ^| find /c /v ""') do set DEFECTN=%%N
echo PROBE-DEFECT-COUNT %DEFECTN% >> "%VERDICTS%"
echo PROBE-DEFECT-COUNT %DEFECTN% >> "%SEGMENTS%"
type "%WinDir%\Temp\probe-defects.txt" >> "%VERDICTS%" 2>&1
echo PROBE-DEFECT-CHECK-DONE >> "%VERDICTS%"
echo === VERDICTS-END === >> "%VERDICTS%"
echo [END input-probe] %DATE% %TIME% >> "%LOG%"
rem Appendix: full Enum tree goes to the SERIAL channel only. It is written
rem to a SEPARATE file (input-probe-appendix.log), NOT appended to the main
rem log: the screen pager pages only input-probe.log, so it stops at
rem [END input-probe] instead of paging ~2000 appendix lines for ~40
rem minutes and covering every interaction screenshot (run 114). Both
rem files are typed to COM1 below.
set "APPENDIX=%WinDir%\Temp\input-probe-appendix.log"
echo --- Appendix full Enum tree (serial channel only) --- > "%APPENDIX%"
echo [BEGIN enum-full-tree] >> "%APPENDIX%"
reg query "%CS%\Enum" /s >> "%APPENDIX%" 2>&1
echo [END enum-full-tree] >> "%APPENDIX%"
type "%LOG%" > COM1
echo COM1 type errorlevel=%errorlevel% >> "%LOG%"
ping -n 11 127.0.0.1 >nul 2>&1
if exist "%APPENDIX%" type "%APPENDIX%" > COM1
ping -n 11 127.0.0.1 >nul 2>&1
endlocal
exit /b 0

rem content-gates-repair-45: capped sample dump. %1=file %2=pattern
rem (quoted, may contain spaces) %3=label. Writes one count line,
rem head5 (findstr /N numbering + ^[1-5]: -- findstr is in the image
rem since repair-44; if it ever goes missing the count line and the
rem tail still land), tail5 (skip= physical-line technique, same as
rem the TAIL blocks above). No delayed expansion; echo inside the
rem FOR body keeps 'and' safe.
:r45sample
set "R45TMP=%WinDir%\Temp\r45sample.txt"
set "R45NUM=%WinDir%\Temp\r45sample-num.txt"
find /I %2 %1 > "%R45TMP%" 2>nul
set R45C=0
for /f %%N in ('type "%R45TMP%" ^| find /c /v ""') do set R45C=%%N
echo R45-SAMPLE %3 count=%R45C% head5/tail5 >> "%LOG%"
if %R45C%==0 goto :eof
findstr /N /R "." "%R45TMP%" > "%R45NUM%" 2>nul
echo --- %3 head5 --- >> "%LOG%"
findstr /R "^[1-5]:" "%R45NUM%" >> "%LOG%" 2>nul
echo --- %3 tail5 --- >> "%LOG%"
set /a R45SKIP=R45C-5
if exist "%R45TMP%" if %R45C% LEQ 5 type "%R45TMP%" >> "%LOG%"
if exist "%R45TMP%" if %R45C% GTR 5 for /f "skip=%R45SKIP% delims=" %%L in ('type "%R45TMP%"') do echo(%%L >> "%LOG%"
goto :eof
