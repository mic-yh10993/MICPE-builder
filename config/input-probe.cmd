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
rem lines/page, 8s/page) and screenshotted + OCRed by qemu_verify.py.
rem Section 4 keeps STATE lines only (screen pages are 20 lines); section 8
rem is new (Serial runtime state + PNP0501, the COM1-vs-probe distinction).
rem bisect/input-control-probe adds section 0 (tool presence) and section 9
rem (HKLM\SYSTEM\Select + Services\ACPI / Services\pci Start + Enum
rem top-level list, no /s). Section 10 (content-gates-repair-2) adds audio
rem Render endpoints + SCM/svchost liveness + the prep startnet log. The
rem Enum /s appendix lives in a SEPARATE file (input-probe-appendix.log)
rem for the serial channel only, so the screen pager stops at [END
rem input-probe]. Existing sections 1-8 semantics unchanged.
rem content-gates-repair-3: section 5 no longer queries Enum subkeys for
rem Win32 services (they have none -- driver-only key); it uses
rem tasklist /svc service-to-process mapping instead.
rem Run 108 correction: section 0 first used `where`, but where.exe is
rem absent from this WinPE (all three calls printed "'where' 不是内部或外部
rem 命令"), so section 0 now uses `if exist` file checks instead; section 4
rem gains one UNFILTERED `sc query i8042prt` because the STATE/FAILED
rem filters came back blank in run 108 and the raw output is needed to tell
rem "sc.exe absent" from "SCM has no such service".
setlocal
set "LOG=%WinDir%\Temp\input-probe.log"
set "CS=HKLM\SYSTEM\CurrentControlSet"
set "DEVLOG=%WinDir%\INF\setupapi.dev.log"
echo PROBE-MARKER > COM1
mode COM1: BAUD=115200 PARITY=n DATA=8 STOP=1 >nul 2>&1
echo [BEGIN input-probe] %DATE% %TIME% > "%LOG%"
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
set /a SKIP=DEVCOUNT-40
if %SKIP% lss 0 set SKIP=0
if exist "%DEVLOG%" (
  echo setupapi.dev.log lines: %DEVCOUNT% >> "%LOG%"
  echo --- setupapi.dev.log filtered i8042 kbdclass mouclass hidusb hidclass PNP0303 PNP0F03 VID_0627 hdaudio wdmaudio wave AudioEndpoint --- >> "%LOG%"
  find /I "i8042" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "kbdclass" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "mouclass" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "hidusb" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "hidclass" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "PNP0303" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "PNP0F03" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "VID_0627" "%DEVLOG%" >> "%LOG%" 2>&1
  rem content-gates-repair-4 FIX-AUD-1: audio install lines were never
  rem filtered, so the tail-40 section only showed the NIC install.
  rem These four filters + the !!! error lines below are the evidence
  rem for whether the HDAudio functional driver actually started.
  find /I "hdaudio" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "wdmaudio" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "wave" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "AudioEndpoint" "%DEVLOG%" >> "%LOG%" 2>&1
  echo --- setupapi.dev.log error marker lines --- >> "%LOG%"
  find "!!!" "%DEVLOG%" >> "%LOG%" 2>&1
  echo --- setupapi.dev.log tail 40 lines --- >> "%LOG%"
  if %SKIP%==0 (type "%DEVLOG%" >> "%LOG%" 2>&1) else (more +%SKIP% "%DEVLOG%" >> "%LOG%" 2>&1)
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
rem Render endpoints (SOFTWARE hive) + SCM/svchost liveness + the prep log
rem that holds the ctfmon liveness check and the sc start audio lines.
rem content-gates-repair-3: whether those sc start lines actually took
rem effect is proven by the tasklist /svc mapping in section 5 above
rem (Audiosrv / AudioEndpointBuilder listed under a svchost PID = hosted
rem and running; absent = sc start silently failed). The raw sc output
rem is in the startnet log typed below -- read it together with section 5,
rem never alone: sc.exe prints nothing usable in this PE.
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render" /s >> "%LOG%" 2>&1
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
rem `tasklist /FI` prints "无法识别搜索/筛选器" on all four channels.
rem The ctfmon check below is now the FULL tasklist table (the table
rem itself is the visible evidence). The audiodg /FI line after it is
rem NOT touched here -- it belongs to the audio worker's anchor.
tasklist >> "%LOG%" 2>&1
rem content-gates-repair-7 W-7: FIX-IME-6C concluded (run 121 probe
rem p.48/68, eyeballed): lowercase /FI fails identically -- "无法识别搜索筛选器。" -- case is not the cause. /FI is unusable on all channels; full tables above/below are the evidence. The two /FI lines are deleted, not kept as an experiment.
rem content-gates-repair-6 FIX-AUD-6B: /FI is systemically unusable in
rem this PE (run 120: every /FI line printed "cannot recognize the
rem filter"), and find prints nothing when a process is dead -- so a
rem bare full-table dump is the only visible evidence of whether
rem audiodg (or anything else) is actually resident. Keep the find
rem lines: they are the cheap greps, this is the record. Cost: one
rem full table (~30-60 lines) in the log + screen pager.
tasklist >> "%LOG%" 2>&1
tasklist | find /I "ChsIME" >> "%LOG%" 2>&1
tasklist | find "services" >> "%LOG%" 2>&1
tasklist | find "svchost" >> "%LOG%" 2>&1
type "%WinDir%\Temp\MICPE-startnet.log" >> "%LOG%" 2>&1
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
tasklist >> "%LOG%" 2>&1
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
rem script text itself contains no cmd metacharacters: no & (no string
rem concatenation -- every datum is its own WriteLine), no < > | %,
rem no <> (comparisons are "= 0"), and the one counted loop is written
rem so no digit sits directly before a redirect. The braced CLSID
rem never goes through QMP typing (repair-8: QEMU rejects bare
rem brace_left / brace_right qcodes) -- it travels inside this file.
rem The run is guarded both ways: cscript absent = ABSENT line, no
rem error; a run that produces no verdict file = MISSING line, never
rem read as success. cscript's own exit code is logged on the line
rem right after the call.
set "VBS=%WinDir%\Temp\audio-com-enum.vbs"
set "ENUM=%WinDir%\Temp\audio-com-enum.txt"
echo On Error Resume Next > "%VBS%"
echo Dim fso, f >> "%VBS%"
echo Set fso = CreateObject("Scripting.FileSystemObject") >> "%VBS%"
echo Set f = fso.CreateTextFile(WScript.Arguments(0), True) >> "%VBS%"
echo f.WriteLine "[BEGIN audio-com-enum]" >> "%VBS%"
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
echo Err.Clear >> "%VBS%"
echo End If >> "%VBS%"
echo Next >> "%VBS%"
echo Else >> "%VBS%"
echo f.WriteLine "ENUM-ERR" >> "%VBS%"
echo f.WriteLine Err.Number >> "%VBS%"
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
echo f.WriteLine Err.Description >> "%VBS%"
echo Err.Clear >> "%VBS%"
echo End If >> "%VBS%"
echo Else >> "%VBS%"
echo f.WriteLine "CREATE-ENUM-ERR" >> "%VBS%"
echo f.WriteLine Err.Number >> "%VBS%"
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
type "%APPENDIX%" > COM1
ping -n 11 127.0.0.1 >nul 2>&1
endlocal
exit /b 0
