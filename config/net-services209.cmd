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
rem parallel/nic-driver: detached pnputil job re-enters
rem this script with arg pnpjob (see :pnpjobsub below);
rem dispatch before the BEGIN line truncates the log.
if "%~1"=="pnpjob" goto pnpjobsub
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
rem parallel/nic-driver: bind the Intel e1 NIC driver
rem BEFORE Dhcp. Run 450: service chain started but
rem ipconfig had no adapter at all -- the guessed
rem net1e64 INF/DriverStore names matched nothing in
rem install.wim, so no e1 package ever landed. The
rem whitelist now carries e1-family wildcards
rem (net1*/nete1* INF + DriverStore, e1*.sys); here
rem pnputil stages+installs whatever real INF landed
rem and rescans devices so PnP binds the e1000
rem (QEMU/VMware) before Dhcp asks for an address.
rem Bounded like everything else in this script: one
rem detached job, polled at most ~30s for its done
rem marker, every exit code into batch5-net.log; on
rem timeout the chain proceeds anyway (detached job
rem keeps running, desktop already up -- this script
rem is PECMD-launched after SHEL and never gates it).
rem /enum-devices /class Net at the end of the job is
rem the adapter-enumeration evidence either way.
if exist "%WinDir%\System32\pnputil.exe" goto pnpbind
echo BATCH5NET-PNPUTIL=absent >> "%LOG%"
goto pnpdone
:pnpbind
set "PNPDONE=%WinDir%\Temp\batch5-pnp-done.txt"
if exist "%PNPDONE%" del /q "%PNPDONE%" >nul 2>&1
echo BATCH5NET-PNPUTIL-BEGIN %TIME% >> "%LOG%"
dir /b "%WinDir%\INF\net1*.inf" "%WinDir%\INF\nete1*.inf" >> "%LOG%" 2>&1
start /b cmd /c "%~f0" pnpjob
set PWAIT=0
:pnpwait
if exist "%PNPDONE%" goto pnpok
if !PWAIT! GEQ 15 goto pnptimeout
ping -n 3 127.0.0.1 >nul
set /a PWAIT+=1
goto pnpwait
:pnpok
echo BATCH5NET-PNPUTIL=done waited=!PWAIT! >> "%LOG%"
goto pnpdone
:pnptimeout
echo BATCH5NET-PNPUTIL=timeout waited=!PWAIT! >> "%LOG%"
:pnpdone
rem parallel/nic-driver protocol census (run 458: e1000
rem bound+started, ipconfig no adapter, Dhcp exit 5,
rem netprofm exit 21). After pnputil, before Dhcp: query
rem every protocol driver Dhcp/netprofm depend on
rem (NSI/Afd/TcpIp) plus Tcpip6/NetBT/NDIS, dump the
rem Tcpip Parameters + Interfaces registry census and
rem the NDIS class key, and record Dhcp's service SID /
rem account / required privileges (exit-5 surface).
rem Then bounded-start the protocol drivers in dependency
rem order (NSI -> Tcpip -> Tcpip6 -> NetBT -> Afd) with
rem the same detached+poll discipline; a driver already
rem RUNNING (Start=1 at boot) polls out immediately.
echo BATCH5NET-PROTO-CENSUS-BEGIN %TIME% >> "%LOG%"
for %%S in (Tcpip Tcpip6 NetBT Afd NSI NDIS tcpipreg Dnscache iphlpsvc Dhcp) do (
  echo BATCH5NET-PROTO-Q %%S >> "%LOG%"
  sc query %%S >> "%LOG%" 2>&1
  echo BATCH5NET-PROTO-Q-EXIT %%S=!ERRORLEVEL! >> "%LOG%"
)
sc qc Dhcp >> "%LOG%" 2>&1
sc showsid Dhcp >> "%LOG%" 2>&1
echo BATCH5NET-DHCP-SHOWSID-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Dhcp" >> "%LOG%" 2>&1
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Dhcp\Parameters" /s >> "%LOG%" 2>&1
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" >> "%LOG%" 2>&1
echo BATCH5NET-INTERFACES-CENSUS >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces" /s >> "%LOG%" 2>&1
echo BATCH5NET-INTERFACES-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces" /s >> "%LOG%" 2>&1
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}" /s >> "%LOG%" 2>&1
echo BATCH5NET-NDISCLASS-EXIT=%ERRORLEVEL% >> "%LOG%"
netsh interface show interface >> "%LOG%" 2>&1
echo BATCH5NET-PROTO-CENSUS-END %TIME% >> "%LOG%"
rem parallel/nic-driver ACL batch (run 461 follow-up):
rem reconcile adapter NetCfgInstanceId values under the
rem NDIS class key against Tcpip/Tcpip6 Interfaces GUID
rem children, census route table + netsh interface
rem state, and dump the runtime DACL of the parameter
rem roots (build-time grant: Dhcp service SID +
rem LocalService FullControl inheritable; powershell is
rem absent in this PE, so WMI StdRegProv via cscript
rem VBScript, every failure marker logged, never fatal).
echo BATCH5NET-NETCFG-RECONCILE-BEGIN %TIME% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /v NetCfgInstanceId >> "%LOG%" 2>&1
echo BATCH5NET-NETCFG-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces" >> "%LOG%" 2>&1
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces" >> "%LOG%" 2>&1
netsh interface ipv4 show interfaces >> "%LOG%" 2>&1
echo BATCH5NET-NETSH-IPV4-EXIT=%ERRORLEVEL% >> "%LOG%"
netsh interface show interface >> "%LOG%" 2>&1
echo BATCH5NET-ROUTE-CENSUS-BEGIN >> "%LOG%"
route print >> "%LOG%" 2>&1
echo BATCH5NET-ROUTE-EXIT=%ERRORLEVEL% >> "%LOG%"
set "ACLVBS=%WinDir%\Temp\batch5-acl-census.vbs"
echo On Error Resume Next > "%ACLVBS%"
echo Const HKLM = ^&H80000002 >> "%ACLVBS%"
echo Set r = GetObject("winmgmts:\\.\root\default:StdRegProv") >> "%ACLVBS%"
echo paths = Array("SYSTEM\CurrentControlSet\Services\Tcpip\Parameters","SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces","SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces","SYSTEM\CurrentControlSet\Services\Dhcp\Parameters") >> "%ACLVBS%"
echo For Each p In paths >> "%ACLVBS%"
echo   rc = r.GetSecurityDescriptor(HKLM, p, desc) >> "%ACLVBS%"
echo   WScript.Echo "BATCH5NET-ACL " ^& p ^& " rc=" ^& rc >> "%ACLVBS%"
echo   If rc = 0 Then >> "%ACLVBS%"
echo     For Each ace In desc.DACL >> "%ACLVBS%"
echo       WScript.Echo "BATCH5NET-ACL-ACE " ^& ace.Trustee.SIDString ^& " mask=" ^& ace.AccessMask ^& " flags=" ^& ace.AceFlags ^& " type=" ^& ace.AceType >> "%ACLVBS%"
echo     Next >> "%ACLVBS%"
echo   End If >> "%ACLVBS%"
echo Next >> "%ACLVBS%"
if exist "%WinDir%\System32\cscript.exe" cscript //nologo "%ACLVBS%" >> "%LOG%" 2>&1
echo BATCH5NET-ACL-CENSUS-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-NETCFG-RECONCILE-END %TIME% >> "%LOG%"
call :startsvc NSI
call :startsvc Tcpip
call :startsvc Tcpip6
call :startsvc NetBT
call :startsvc Afd
echo BATCH5NET-INTERFACES-AFTER-PROTO >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces" /s >> "%LOG%" 2>&1
ipconfig /all >> "%LOG%" 2>&1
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
echo BATCH5NET-ROUTE-AFTER-DHCP >> "%LOG%"
route print >> "%LOG%" 2>&1
netsh interface ipv4 show config >> "%LOG%" 2>&1
echo BATCH5NET-NETSH-CONFIG-EXIT=%ERRORLEVEL% >> "%LOG%"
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
:pnpjobsub
rem Detached pnputil job (own cmd, inherited LOG). Each
rem step on its own line so %ERRORLEVEL% is that step's
rem exit; done marker last, parent polls it ~30s max.
pnputil /add-driver "%WinDir%\INF\net1*.inf" /install >> "%LOG%" 2>&1
echo BATCH5NET-PNPUTIL-ADD-NET1-EXIT=%ERRORLEVEL% >> "%LOG%"
pnputil /add-driver "%WinDir%\INF\nete1*.inf" /install >> "%LOG%" 2>&1
echo BATCH5NET-PNPUTIL-ADD-NETE1-EXIT=%ERRORLEVEL% >> "%LOG%"
pnputil /scan-devices >> "%LOG%" 2>&1
echo BATCH5NET-PNPUTIL-SCAN-EXIT=%ERRORLEVEL% >> "%LOG%"
pnputil /enum-devices /class Net >> "%LOG%" 2>&1
echo BATCH5NET-PNPUTIL-ENUM-EXIT=%ERRORLEVEL% >> "%LOG%"
echo done > "%WinDir%\Temp\batch5-pnp-done.txt"
exit /b 0
