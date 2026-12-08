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
rem config/input-probe-show.cmd (started from prep.cmd, 75s delay, 12
rem lines/page, 25s/page) and screenshotted + OCRed by qemu_verify.py.
rem Section 4 keeps STATE lines only (screen pages are 12 lines); section 8
rem is new (Serial runtime state + PNP0501, the COM1-vs-probe distinction).
rem bisect/input-control-probe adds section 0 (tool presence) and section 9
rem (HKLM\SYSTEM\Select + Services\ACPI / Services\pci Start + Enum
rem top-level list, no /s), plus an Enum /s appendix after [END input-probe]
rem for the serial channel. Existing sections 1-8 semantics unchanged.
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
echo --- 4 input service states (STATE lines only; screen pages are 12 lines) --- >> "%LOG%"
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
echo --- 5 service Enum subkeys, Count is started instances --- >> "%LOG%"
echo [BEGIN service-enum-keys] >> "%LOG%"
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
  echo --- setupapi.dev.log filtered i8042 kbdclass mouclass hidusb hidclass PNP0303 PNP0F03 VID_0627 --- >> "%LOG%"
  find /I "i8042" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "kbdclass" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "mouclass" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "hidusb" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "hidclass" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "PNP0303" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "PNP0F03" "%DEVLOG%" >> "%LOG%" 2>&1
  find /I "VID_0627" "%DEVLOG%" >> "%LOG%" 2>&1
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
echo [END input-probe] %DATE% %TIME% >> "%LOG%"
rem Appendix: full Enum tree goes to the SERIAL channel only in spirit --
rem it is appended AFTER [END input-probe] so the screen pager shows the
rem 10 diagnostic sections first; the pager still pages the appendix, but
rem on a dead-Enum image it is only error lines, and on a live-Enum image
rem the key sections are already on screen before the appendix pages.
rem The whole file (sections + appendix) is typed to COM1 below.
echo --- Appendix full Enum tree (serial channel; screen pager tails it) --- >> "%LOG%"
echo [BEGIN enum-full-tree] >> "%LOG%"
reg query "%CS%\Enum" /s >> "%LOG%" 2>&1
echo [END enum-full-tree] >> "%LOG%"
type "%LOG%" > COM1
echo COM1 type errorlevel=%errorlevel% >> "%LOG%"
ping -n 11 127.0.0.1 >nul 2>&1
endlocal
exit /b 0
