@echo off
rem repair-209 batch5: ordered, bounded service/network start.
rem Launched by PECMD (EXEC, async) AFTER SHEL, so the shell
rem starts first and this script can never gate the desktop:
rem every service start is detached (start /b) and polled for
rem at most ~20s, then the script proceeds and records the
rem STATE line either way (EventLog 6-minute timeout lesson:
rem a service that cannot start must not eat a minute-level
rem timeout in front of the desktop). Registry was imported
rem at build time in CI (Edit-MICPEHives.ps1); nothing here
rem imports registry. Log: %WinDir%\Temp\batch5-net.log
rem (evtx-rescue copies it to MICPE-LOGS).
setlocal EnableDelayedExpansion
set "LOG=%WinDir%\Temp\batch5-net.log"
echo BATCH5NET-BEGIN %DATE% %TIME% > "%LOG%"
rem Runtime dirs + SID ACLs (build-time registry ACLs for the
rem NetworkList key land in CI; the networklist folder ACL
rem and the Installer dir are runtime because the overlay
rem copy does not preserve ACLs). SID form: localized account
rem names may not resolve on a zh-CN PE (repair-193 lesson).
rem S-1-5-80-3635958274-2059881490-2225992882-984577281-633327304
rem is the netprofm service SID (WB2 _networklist reference).
if not exist "%WinDir%\System32\networklist" mkdir "%WinDir%\System32\networklist" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\networklist" /grant "*S-1-5-80-3635958274-2059881490-2225992882-984577281-633327304:(OI)(CI)F" /T >> "%LOG%" 2>&1
echo BATCH5NET-ACL-NETWORKLIST-EXIT=%ERRORLEVEL% >> "%LOG%"
if not exist "%WinDir%\Installer" mkdir "%WinDir%\Installer" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\Installer" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" >> "%LOG%" 2>&1
echo BATCH5NET-ACL-INSTALLER-EXIT=%ERRORLEVEL% >> "%LOG%"
rem MSI COM self-registration (WB2 MSI component does the
rem same at startup; Classes whole-tree already carries the
rem registration, this is the belt-and-braces pair). Bounded
rem by regsvr32 itself; exit codes logged, never fatal.
if exist "%WinDir%\System32\regsvr32.exe" if exist "%WinDir%\System32\msi.dll" "%WinDir%\System32\regsvr32.exe" /S "%WinDir%\System32\msi.dll" >> "%LOG%" 2>&1
echo BATCH5NET-REGSVR32-MSI64-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\SysWOW64\regsvr32.exe" if exist "%WinDir%\SysWOW64\msi.dll" "%WinDir%\SysWOW64\regsvr32.exe" /S "%WinDir%\SysWOW64\msi.dll" >> "%LOG%" 2>&1
echo BATCH5NET-REGSVR32-MSI32-EXIT=%ERRORLEVEL% >> "%LOG%"
rem Ordered chain: Dhcp (address) -> netprofm (network list)
rem -> NlaSvc (location awareness, depends on netprofm) ->
rem WcmSvc -> Wlansvc (both need netprofm present) ->
rem ProfSvc -> Appinfo -> msiserver.
call :startsvc Dhcp
call :startsvc netprofm
call :startsvc NlaSvc
call :startsvc WcmSvc
call :startsvc Wlansvc
call :startsvc ProfSvc
call :startsvc Appinfo
call :startsvc msiserver
rem Address renewal after Dhcp is up: detached (ipconfig
rem /renew can wait on a dead adapter), then poll for an
rem IPv4 address for at most ~30s and record the outcome.
start /b ipconfig /renew >> "%LOG%" 2>&1
set WAITED=0
:ipwait
ipconfig | find "IPv4" >nul 2>&1
if not errorlevel 1 goto ipok
if !WAITED! GEQ 15 goto ipnone
ping -n 3 127.0.0.1 >nul
set /a WAITED+=1
goto ipwait
:ipok
echo BATCH5NET-IPV4=present waited=!WAITED! >> "%LOG%"
goto ipdone
:ipnone
echo BATCH5NET-IPV4=none waited=!WAITED! >> "%LOG%"
:ipdone
ipconfig /all >> "%LOG%" 2>&1
ping -n 1 -w 2000 10.0.2.2 | find "TTL=" >> "%LOG%" 2>&1
if errorlevel 1 (echo BATCH5NET-PING-GATEWAY=no-reply >> "%LOG%") else (echo BATCH5NET-PING-GATEWAY=reply >> "%LOG%")
echo BATCH5NET-DONE %TIME% >> "%LOG%"
endlocal
exit /b 0
:startsvc
rem %1 = service name. Detached start + bounded RUNNING poll
rem (~20s cap), STATE + exit evidence either way.
echo BATCH5NET-START %~1 %TIME% >> "%LOG%"
sc query %~1 >nul 2>&1
if errorlevel 1 (
  echo BATCH5NET-SVC %~1=not-found >> "%LOG%"
  goto :eof
)
start /b sc start %~1 >> "%LOG%" 2>&1
set SWAIT=0
:svcwait
sc query %~1 | find "RUNNING" >nul 2>&1
if not errorlevel 1 goto svcrun
if !SWAIT! GEQ 10 goto svctimeout
ping -n 3 127.0.0.1 >nul
set /a SWAIT+=1
goto svcwait
:svcrun
echo BATCH5NET-SVC %~1=RUNNING waited=!SWAIT! >> "%LOG%"
goto :eof
:svctimeout
echo BATCH5NET-SVC %~1=not-running waited=!SWAIT! >> "%LOG%"
sc queryex %~1 >> "%LOG%" 2>&1
goto :eof
