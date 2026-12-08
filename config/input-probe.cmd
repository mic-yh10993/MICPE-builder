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
setlocal
set "LOG=%WinDir%\Temp\input-probe.log"
set "CS=HKLM\SYSTEM\CurrentControlSet"
set "DEVLOG=%WinDir%\INF\setupapi.dev.log"
echo PROBE-MARKER > COM1
mode COM1: BAUD=115200 PARITY=n DATA=8 STOP=1 >nul 2>&1
echo [BEGIN input-probe] %DATE% %TIME% > "%LOG%"
echo WinDir=%WinDir% >> "%LOG%"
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
reg query "%CS%\Enum\USB" /s 2>&1 | findstr /I "VID_0627" >> "%LOG%" 2>&1
echo [END hid-usb-enum] >> "%LOG%"
echo --- 4 input service states --- >> "%LOG%"
echo [BEGIN service-states] >> "%LOG%"
sc query i8042prt >> "%LOG%" 2>&1
sc query kbdclass >> "%LOG%" 2>&1
sc query mouclass >> "%LOG%" 2>&1
sc query HidUsb >> "%LOG%" 2>&1
sc query kbdhid >> "%LOG%" 2>&1
sc query mouhid >> "%LOG%" 2>&1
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
  findstr /I "i8042 kbdclass mouclass hidusb hidclass PNP0303 PNP0F03 VID_0627" "%DEVLOG%" >> "%LOG%" 2>&1
  echo --- setupapi.dev.log error marker lines --- >> "%LOG%"
  findstr /C:"!!!" "%DEVLOG%" >> "%LOG%" 2>&1
  echo --- setupapi.dev.log tail 40 lines --- >> "%LOG%"
  if %SKIP%==0 (type "%DEVLOG%" >> "%LOG%" 2>&1) else (more +%SKIP% "%DEVLOG%" >> "%LOG%" 2>&1)
)
echo [END setupapi-log] >> "%LOG%"
echo [END input-probe] %DATE% %TIME% >> "%LOG%"
type "%LOG%" > COM1
ping -n 11 127.0.0.1 >nul 2>&1
endlocal
exit /b 0
