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
if "%~1"=="netinitjob" goto netinitjobsub
if "%~1"=="netstartjob" goto netstartjobsub
if "%~1"=="renewjob" goto renewjobsub
if "%~1"=="ndisjob" goto ndisjobsub
if "%~1"=="nsijob" goto nsijobsub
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
rem parallel/nic-driver NetCfg batch (run 465: Dhcp healed
rem by ACL, NetCfgInstanceId 0 matches, adapter unbound,
rem ipv4=none). Census the adapter class instance keys
rem (Control\Class\{4d36e972...}\00xx) and the NetCfg
rem component surface, then bounded-run the WinPE network
rem initialization our chain never ran: wpeutil
rem InitializeNetwork (WB2 startup call), else netcfg
rem /v /winpe (installs TCP/IP+NetBIOS+MS Client for
rem WinPE, Microsoft netcfg doc). Detached + poll cap
rem ~90s, exits logged, desktop never gated (post-SHEL).
rem Before/after NetCfgInstanceId + Interfaces census
rem discriminates component-absent vs init-never-run.
echo BATCH5NET-NETCFG-CENSUS-BEGIN %TIME% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" /s >> "%LOG%" 2>&1
echo BATCH5NET-CLASS-EXIT=%ERRORLEVEL% >> "%LOG%"
pnputil /enum-devices /class Net /drivers >> "%LOG%" 2>&1
echo BATCH5NET-ENUMDRIVERS-EXIT=%ERRORLEVEL% >> "%LOG%"
for %%F in (netcfg.exe netcfgx.dll netshell.dll netman.dll ncobjapi.dll wpeutil.exe) do (
  if exist "%WinDir%\System32\%%F" (echo BATCH5NET-COMP %%F=present >> "%LOG%") else (echo BATCH5NET-COMP %%F=ABSENT >> "%LOG%")
)
reg query "HKLM\SOFTWARE\Classes\CLSID\{C9F6D5E1-2647-11D1-AA34-00805FC1270E}" /s >> "%LOG%" 2>&1
echo BATCH5NET-CNETCFG-CLSID-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-NETCFG-CENSUS-END %TIME% >> "%LOG%"
rem parallel/nic-driver binding census (run 468: registry
rem binding complete, Tcpip runtime enumerates no adapter
rem interface, netcfg slash form rejected). Before init:
rem Tcpip/Tcpip6 Linkage Bind/Export/Route full census,
rem adapter Linkage, Control\Network Connection subkeys,
rem NDIS adapter connection status full text.
echo BATCH5NET-LINKAGE-CENSUS-BEGIN %TIME% >> "%LOG%"
for %%K in (Tcpip Tcpip6 NetBT Dhcp) do (
  echo BATCH5NET-LINKAGE %%K >> "%LOG%"
  reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%K\Linkage" /s >> "%LOG%" 2>&1
  echo BATCH5NET-LINKAGE-EXIT %%K=!ERRORLEVEL! >> "%LOG%"
)
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /f Linkage >> "%LOG%" 2>&1
echo BATCH5NET-CLASS-LINKAGE-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}" /s >> "%LOG%" 2>&1
echo BATCH5NET-CONTROLNETWORK-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-NDIS-STATUS-BEGIN >> "%LOG%"
pnputil /enum-devices /class Net >> "%LOG%" 2>&1
echo BATCH5NET-ENUMNET-EXIT=%ERRORLEVEL% >> "%LOG%"
pnputil /enum-devices /class Net /connected >> "%LOG%" 2>&1
echo BATCH5NET-ENUMNET-CONNECTED-EXIT=%ERRORLEVEL% >> "%LOG%"
netsh interface show interface >> "%LOG%" 2>&1
echo BATCH5NET-NETSH-IFACE-EXIT=%ERRORLEVEL% >> "%LOG%"
netsh interface ipv4 show interfaces >> "%LOG%" 2>&1
netsh interface ipv6 show interfaces >> "%LOG%" 2>&1
echo BATCH5NET-LINKAGE-CENSUS-END %TIME% >> "%LOG%"
call :tcpipprobe PREINIT
set "NETINITDONE=%WinDir%\Temp\batch5-netinit-done.txt"
if exist "%NETINITDONE%" del /q "%NETINITDONE%" >nul 2>&1
echo BATCH5NET-NETINIT-BEGIN %TIME% >> "%LOG%"
start /b cmd /c "%~f0" netinitjob
set NWAIT=0
:netinitwait
if exist "%NETINITDONE%" goto netinitok
if !NWAIT! GEQ 45 goto netinittimeout
ping -n 3 127.0.0.1 >nul
set /a NWAIT+=1
goto netinitwait
:netinitok
echo BATCH5NET-NETINIT=done waited=!NWAIT! >> "%LOG%"
goto netinitdone
:netinittimeout
echo BATCH5NET-NETINIT=timeout waited=!NWAIT! >> "%LOG%"
:netinitdone
echo BATCH5NET-NETCFG-AFTER-BEGIN %TIME% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /v NetCfgInstanceId >> "%LOG%" 2>&1
echo BATCH5NET-NETCFG-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /v NetCfgInstanceId >> "%LOG%" 2>&1
echo BATCH5NET-CLASS-NETCFG-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces" >> "%LOG%" 2>&1
netsh interface ipv4 show interfaces >> "%LOG%" 2>&1
ipconfig /all >> "%LOG%" 2>&1
echo BATCH5NET-LINKAGE-AFTER-BEGIN >> "%LOG%"
for %%K in (Tcpip Tcpip6) do (
  reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%K\Linkage" /s >> "%LOG%" 2>&1
  echo BATCH5NET-LINKAGE-AFTER-EXIT %%K=!ERRORLEVEL! >> "%LOG%"
)
pnputil /enum-devices /class Net /connected >> "%LOG%" 2>&1
echo BATCH5NET-ENUMNET-CONNECTED-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
netsh interface show interface >> "%LOG%" 2>&1
echo BATCH5NET-LINKAGE-AFTER-END >> "%LOG%"
echo BATCH5NET-NETCFG-AFTER-END %TIME% >> "%LOG%"
call :tcpipprobe POSTINIT
call :netstartbounded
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
rem Runtime interface census (run 481: Parameters tree now
rem lands, ipv4 still none -- breakpoint past Parameters).
rem Before/after-renew census reconciles adapter
rem NetCfgInstanceId vs Tcpip Interfaces GUIDs vs netsh/
rem ipconfig runtime enumeration; renew itself is bounded
rem with its exit code captured (was detached, exit lost).
call :ifacecensus AFTER-DHCP
rem NDIS binding activation face (run 487: registry/binding/
rem Dhcp complete, Tcpip runtime enumerates no adapter).
rem BindPaths + miniport census, then bounded disable/enable
rem of the e1000 device to force miniport re-bind, then
rem census again; renew after, so a lease attempt follows
rem any activation. Detached job + ~60s poll, never fatal.
call :ndisactivate
rem Tcpip/NSI runtime face (run 511: exact-instance device
rem cycle proven real, Tcpip runtime still enumerates no
rem adapter; Tcpip+NSI RUNNING, wevtutil events 1722 RPC
rem unavailable). NSI/Tcpip runtime census + EventLog
rem state/retry for Tcpip events + netcfg uninstall/
rem reinstall ms_tcpip activation arm, census either side.
rem Detached job + ~120s poll, never fatal, post-SHEL.
call :nsirun
call :renewbounded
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
call :ifacecensus AFTER-RENEW
ipconfig /all >> "%LOG%" 2>&1
echo BATCH5NET-ROUTE-AFTER-DHCP >> "%LOG%"
route print >> "%LOG%" 2>&1
netsh interface ipv4 show config >> "%LOG%" 2>&1
echo BATCH5NET-NETSH-CONFIG-EXIT=%ERRORLEVEL% >> "%LOG%"
ping -n 1 -w 2000 10.0.2.2 | find "TTL=" >> "%LOG%" 2>&1
if errorlevel 1 (echo BATCH5NET-PING-GATEWAY=no-reply >> "%LOG%") else (echo BATCH5NET-PING-GATEWAY=reply >> "%LOG%")
echo BATCH5NET-NDIS-FINAL-BEGIN >> "%LOG%"
pnputil /enum-devices /class Net >> "%LOG%" 2>&1
pnputil /enum-devices /class Net /connected >> "%LOG%" 2>&1
netsh interface show interface >> "%LOG%" 2>&1
netsh interface ipv4 show interfaces >> "%LOG%" 2>&1
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Linkage" /s >> "%LOG%" 2>&1
echo BATCH5NET-NDIS-FINAL-END >> "%LOG%"
call :tcpipprobe FINAL
call :tcpipevents
echo BATCH5NET-DONE %TIME% >> "%LOG%"
endlocal
exit /b 0
:tcpipprobe
rem %1 = PREINIT/POSTINIT/FINAL. Tcpip driver load-timing
rem probe (run 471: registry/NetCfg/NDIS binding complete,
rem Tcpip runtime creates no adapter interface). State +
rem Start/ImagePath/Depend per protocol driver, driver
rem file census, full Tcpip/Tcpip6/Afd/NSI Parameters
rem export, winsock catalog summary. Read-only, bounded
rem by construction (queries only), never fatal.
echo BATCH5NET-TCPIPPROBE-%~1-BEGIN %TIME% >> "%LOG%"
for %%S in (Tcpip Tcpip6 NSI Afd NetBT Dhcp) do (
  echo BATCH5NET-TCPIPPROBE-%~1-Q %%S >> "%LOG%"
  sc query %%S >> "%LOG%" 2>&1
  echo BATCH5NET-TCPIPPROBE-%~1-Q-EXIT %%S=!ERRORLEVEL! >> "%LOG%"
  sc qc %%S >> "%LOG%" 2>&1
  echo BATCH5NET-TCPIPPROBE-%~1-QC-EXIT %%S=!ERRORLEVEL! >> "%LOG%"
)
for %%S in (Tcpip NSI Afd Dhcp) do (
  echo BATCH5NET-TCPIPPROBE-%~1-ENUMDEPEND %%S >> "%LOG%"
  sc enumdepend %%S >> "%LOG%" 2>&1
  echo BATCH5NET-TCPIPPROBE-%~1-ENUMDEPEND-EXIT %%S=!ERRORLEVEL! >> "%LOG%"
)
for %%F in (drivers\tcpip.sys drivers\tcpip6.sys drivers\afd.sys drivers\netbt.sys drivers\nsiproxy.sys drivers\ndis.sys drivers\kdnic.sys nsi.dll dhcpcore.dll tcpipcfg.dll) do (
  if exist "%WinDir%\System32\%%F" (for %%G in ("%WinDir%\System32\%%F") do echo BATCH5NET-TCPIPPROBE-%~1-FILE %%F=present size=%%~zG >> "%LOG%") else (echo BATCH5NET-TCPIPPROBE-%~1-FILE %%F=ABSENT >> "%LOG%")
)
echo BATCH5NET-TCPIPPROBE-%~1-PARAMS-TCPIP-BEGIN >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" /s >> "%LOG%" 2>&1
echo BATCH5NET-TCPIPPROBE-%~1-PARAMS-TCPIP-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-TCPIPPROBE-%~1-PARAMS-TCPIP6-BEGIN >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters" /s >> "%LOG%" 2>&1
echo BATCH5NET-TCPIPPROBE-%~1-PARAMS-TCPIP6-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-TCPIPPROBE-%~1-PARAMS-AFD-BEGIN >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Afd\Parameters" /s >> "%LOG%" 2>&1
echo BATCH5NET-TCPIPPROBE-%~1-PARAMS-AFD-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-TCPIPPROBE-%~1-PARAMS-NSI-BEGIN >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\NSI\Parameters" /s >> "%LOG%" 2>&1
echo BATCH5NET-TCPIPPROBE-%~1-PARAMS-NSI-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-TCPIPPROBE-%~1-WINSOCK-BEGIN >> "%LOG%"
netsh winsock show catalog | find /c /v "" >> "%LOG%" 2>&1
netsh winsock show catalog | findstr /i /c:"MSAFD" /c:"Tcpip" /c:"Afd" >> "%LOG%" 2>&1
echo BATCH5NET-TCPIPPROBE-%~1-WINSOCK-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-TCPIPPROBE-%~1-END %TIME% >> "%LOG%"
goto :eof
:netstartbounded
rem Bounded net start attempts (detached job + ~20s poll,
rem same discipline as pnp/netinit jobs): records the
rem exact net start error text/code per protocol driver
rem (already-running vs dependency vs load failure).
set "NSDONE=%WinDir%\Temp\batch5-netstart-done.txt"
if exist "%NSDONE%" del /q "%NSDONE%" >nul 2>&1
echo BATCH5NET-NETSTART-BEGIN %TIME% >> "%LOG%"
start /b cmd /c "%~f0" netstartjob
set NSWAIT=0
:netstartwait
if exist "%NSDONE%" goto netstartok
if !NSWAIT! GEQ 10 goto netstarttimeout
ping -n 3 127.0.0.1 >nul
set /a NSWAIT+=1
goto netstartwait
:netstartok
echo BATCH5NET-NETSTART=done waited=!NSWAIT! >> "%LOG%"
goto :eof
:netstarttimeout
echo BATCH5NET-NETSTART=timeout waited=!NSWAIT! >> "%LOG%"
goto :eof
:tcpipevents
rem System event log Tcpip/Dhcp/NSI errors, newest 20,
rem full text (bounded). Provider names cover kernel
rem Tcpip/Dhcp sources and the modern channel providers.
echo BATCH5NET-TCPIPEVENTS-BEGIN %TIME% >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" goto tcpipeventsrun
echo BATCH5NET-WEVTUTIL=absent >> "%LOG%"
goto :eof
:tcpipeventsrun
wevtutil qe System "/q:*[System[(Provider[@Name='Tcpip'] or Provider[@Name='Dhcp'] or Provider[@Name='NSI'] or Provider[@Name='Microsoft-Windows-Dhcp-Client'] or Provider[@Name='Microsoft-Windows-TCPIP'] or Provider[@Name='NetBT'] or Provider[@Name='Microsoft-Windows-DNS-Client'])]]" /f:text /c:20 /rd:true >> "%LOG%" 2>&1
echo BATCH5NET-TCPIPEVENTS-EXIT=%ERRORLEVEL% >> "%LOG%"
wevtutil qe System /f:text /c:5 /rd:true >> "%LOG%" 2>&1
echo BATCH5NET-TCPIPEVENTS-ANY-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-TCPIPEVENTS-END %TIME% >> "%LOG%"
goto :eof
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
:netinitjobsub
rem Detached WinPE network init job (own cmd, inherited
rem LOG). wpeutil InitializeNetwork first (WB2 form);
rem netcfg -v -winpe second either way so its verbose
rem binding output lands in the log as discrimination
rem evidence. Each exit logged; done marker last.
if exist "%WinDir%\System32\wpeutil.exe" goto netinitwpe
echo BATCH5NET-WPEUTIL=absent >> "%LOG%"
goto netinitcfg
:netinitwpe
"%WinDir%\System32\wpeutil.exe" InitializeNetwork >> "%LOG%" 2>&1
echo BATCH5NET-WPEUTIL-INIT-EXIT=%ERRORLEVEL% >> "%LOG%"
:netinitcfg
if exist "%WinDir%\System32\netcfg.exe" goto netinitrun
echo BATCH5NET-NETCFGEXE=absent >> "%LOG%"
goto netinitjobdone
:netinitrun
echo BATCH5NET-NETCFG-BIND-BEFORE-BEGIN >> "%LOG%"
"%WinDir%\System32\netcfg.exe" -s n >> "%LOG%" 2>&1
echo BATCH5NET-NETCFG-SN-BEFORE-EXIT=%ERRORLEVEL% >> "%LOG%"
"%WinDir%\System32\netcfg.exe" -b ms_tcpip >> "%LOG%" 2>&1
echo BATCH5NET-NETCFG-BTCPIP-BEFORE-EXIT=%ERRORLEVEL% >> "%LOG%"
"%WinDir%\System32\netcfg.exe" -s p >> "%LOG%" 2>&1
echo BATCH5NET-NETCFG-SP-BEFORE-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-NETCFG-BIND-BEFORE-END >> "%LOG%"
"%WinDir%\System32\netcfg.exe" -v -winpe >> "%LOG%" 2>&1
echo BATCH5NET-NETCFG-WINPE-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-NETCFG-BIND-AFTER-BEGIN >> "%LOG%"
"%WinDir%\System32\netcfg.exe" -s n >> "%LOG%" 2>&1
echo BATCH5NET-NETCFG-SN-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
"%WinDir%\System32\netcfg.exe" -b ms_tcpip >> "%LOG%" 2>&1
echo BATCH5NET-NETCFG-BTCPIP-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
"%WinDir%\System32\netcfg.exe" -s p >> "%LOG%" 2>&1
echo BATCH5NET-NETCFG-SP-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-NETCFG-BIND-AFTER-END >> "%LOG%"
:netinitjobdone
echo done > "%WinDir%\Temp\batch5-netinit-done.txt"
exit /b 0

:ifacecensus
rem %1 = AFTER-DHCP/AFTER-RENEW. Read-only runtime
rem interface census: netsh/ipconfig enumeration vs
rem registry GUID faces (adapter class NetCfgInstanceId,
rem Tcpip Interfaces/Adapters, Dhcp Parameters/Options),
rem route/arp, Dhcp service state, Dhcp-Client channel
rem events newest 20. Every exit logged, never fatal.
echo BATCH5NET-IFACE-%~1-BEGIN %TIME% >> "%LOG%"
ipconfig /all >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-IPCONFIG-EXIT=%ERRORLEVEL% >> "%LOG%"
netsh interface show interface >> "%LOG%" 2>&1
netsh interface ipv4 show interfaces >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-NETSH4IF-EXIT=%ERRORLEVEL% >> "%LOG%"
netsh interface ipv4 show addresses >> "%LOG%" 2>&1
netsh interface ipv4 show config >> "%LOG%" 2>&1
netsh interface ipv6 show interfaces >> "%LOG%" 2>&1
route print >> "%LOG%" 2>&1
arp -a >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-ARP-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\getmac.exe" "%WinDir%\System32\getmac.exe" /v >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-GETMAC-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-IFACE-%~1-CLASSNET-BEGIN >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /v NetCfgInstanceId >> "%LOG%" 2>&1
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /v DriverDesc >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-CLASSNET-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-IFACE-%~1-INTERFACES-BEGIN >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces" /s >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-INTERFACES-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Adapters" /s >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-ADAPTERS-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Linkage" /s >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-LINKAGE-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-IFACE-%~1-DHCPREG-BEGIN >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Dhcp\Parameters" /s >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-DHCPREG-EXIT=%ERRORLEVEL% >> "%LOG%"
sc queryex Dhcp >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-DHCPSVC-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil qe "Microsoft-Windows-Dhcp-Client/Operational" /f:text /c:20 /rd:true >> "%LOG%" 2>&1
echo BATCH5NET-IFACE-%~1-DHCPEVT-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-IFACE-%~1-END %TIME% >> "%LOG%"
goto :eof
:renewbounded
rem Bounded ipconfig /renew (detached job + ~40s poll):
rem lease attempt text + exit code into the log either way.
set "RNDONE=%WinDir%\Temp\batch5-renew-done.txt"
if exist "%RNDONE%" del /q "%RNDONE%" >nul 2>&1
echo BATCH5NET-RENEW-BEGIN %TIME% >> "%LOG%"
start /b cmd /c "%~f0" renewjob
set RNWAIT=0
:renewwait
if exist "%RNDONE%" goto renewok
if !RNWAIT! GEQ 20 goto renewtimeout
ping -n 3 127.0.0.1 >nul
set /a RNWAIT+=1
goto renewwait
:renewok
echo BATCH5NET-RENEW=done waited=!RNWAIT! >> "%LOG%"
goto :eof
:renewtimeout
echo BATCH5NET-RENEW=timeout waited=!RNWAIT! >> "%LOG%"
goto :eof
:ndisactivate
set "NDDONE=%WinDir%\Temp\batch5-ndis-done.txt"
if exist "%NDDONE%" del /q "%NDDONE%" >nul 2>&1
echo BATCH5NET-NDISACT-BEGIN %TIME% >> "%LOG%"
start /b cmd /c "%~f0" ndisjob
set NDWAIT=0
:ndiswait
if exist "%NDDONE%" goto ndisok
if !NDWAIT! GEQ 30 goto ndistimeout
ping -n 3 127.0.0.1 >nul
set /a NDWAIT+=1
goto ndiswait
:ndisok
echo BATCH5NET-NDISACT=done waited=!NDWAIT! >> "%LOG%"
goto :eof
:ndistimeout
echo BATCH5NET-NDISACT=timeout waited=!NDWAIT! >> "%LOG%"
goto :eof
:ndisjobsub
rem BindPaths reconciliation: protocol Linkage Bind/Export
rem vs adapter UpperBind vs Control\Network Connection names.
for %%K in (Tcpip Tcpip6 NetBT) do (
  echo BATCH5NET-NDISACT-LINKAGE %%K >> "%LOG%"
  reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%K\Linkage" /s >> "%LOG%" 2>&1
  echo BATCH5NET-NDISACT-LINKAGE-EXIT %%K=!ERRORLEVEL! >> "%LOG%"
)
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /v UpperBind >> "%LOG%" 2>&1
echo BATCH5NET-NDISACT-UPPERBIND-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /v Name >> "%LOG%" 2>&1
echo BATCH5NET-NDISACT-CONNNAME-EXIT=%ERRORLEVEL% >> "%LOG%"
rem Miniport driver service state (kdnic + Intel e1000 E1G60).
for %%S in (kdnic E1G60 NDIS) do (
  sc queryex %%S >> "%LOG%" 2>&1
  echo BATCH5NET-NDISACT-MINIPORT-EXIT %%S=!ERRORLEVEL! >> "%LOG%"
)
pnputil /enum-devices /class Net /connected >> "%LOG%" 2>&1
echo BATCH5NET-NDISACT-PNP-EXIT=%ERRORLEVEL% >> "%LOG%"
netsh interface show interface >> "%LOG%" 2>&1
netsh interface ipv4 show interfaces >> "%LOG%" 2>&1
rem Activation attempt, exact instance form (run 492
rem wildcard exited 0 with header only, acted-on unproven):
rem read e1000 PnPInstanceId from the Net class instances,
rem disable that exact ID, census device state in between
rem (must show disabled/not-started if the cycle is real),
rem then enable and census again. ID contains & so every
rem echo of it stays quoted.
set "E1000ID="
rem run 498/504: PnPInstanceId lives under Control\Network
rem \{guid}\Connection, not Class\000x (504 raw exit=1).
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /v PnPInstanceId >> "%LOG%" 2>&1
echo BATCH5NET-NDISACT-EXACTRAW-EXIT=!ERRORLEVEL! >> "%LOG%"
for /f "tokens=1,2*" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}" /s /v PnPInstanceId 2^>nul ^| findstr /i "PnPInstanceId"') do (
  echo "%%C" | findstr /i "VEN_8086" >nul && set "E1000ID=%%C"
)
echo "BATCH5NET-NDISACT-EXACTID=[!E1000ID!]" >> "%LOG%"
if not defined E1000ID echo BATCH5NET-NDISACT-EXACTID-MISSING >> "%LOG%"
if defined E1000ID (
  pnputil /enum-devices /instanceid "!E1000ID!" >> "%LOG%" 2>&1
  echo BATCH5NET-NDISACT-BEFORE-EXIT=!ERRORLEVEL! >> "%LOG%"
  pnputil /disable-device "!E1000ID!" >> "%LOG%" 2>&1
  echo BATCH5NET-NDISACT-DISABLE-EXIT=!ERRORLEVEL! >> "%LOG%"
  ping -n 4 127.0.0.1 >nul
  echo BATCH5NET-NDISACT-MIDSTATE-BEGIN >> "%LOG%"
  pnputil /enum-devices /instanceid "!E1000ID!" >> "%LOG%" 2>&1
  echo BATCH5NET-NDISACT-MIDSTATE-EXIT=!ERRORLEVEL! >> "%LOG%"
  pnputil /enum-devices /class Net /connected >> "%LOG%" 2>&1
  echo BATCH5NET-NDISACT-MIDCONNECTED-EXIT=!ERRORLEVEL! >> "%LOG%"
  netsh interface show interface >> "%LOG%" 2>&1
  pnputil /enable-device "!E1000ID!" >> "%LOG%" 2>&1
  echo BATCH5NET-NDISACT-ENABLE-EXIT=!ERRORLEVEL! >> "%LOG%"
  ping -n 6 127.0.0.1 >nul
  pnputil /enum-devices /instanceid "!E1000ID!" >> "%LOG%" 2>&1
  echo BATCH5NET-NDISACT-AFTER-EXIT=!ERRORLEVEL! >> "%LOG%"
)
pnputil /enum-devices /class Net /connected >> "%LOG%" 2>&1
netsh interface show interface >> "%LOG%" 2>&1
netsh interface ipv4 show interfaces >> "%LOG%" 2>&1
ipconfig /all >> "%LOG%" 2>&1
echo BATCH5NET-NDISACT-IPCONFIG-EXIT=%ERRORLEVEL% >> "%LOG%"
echo done > "%WinDir%\Temp\batch5-ndis-done.txt"
exit /b 0
:renewjobsub
ipconfig /renew >> "%LOG%" 2>&1
echo BATCH5NET-RENEW-EXIT=%ERRORLEVEL% >> "%LOG%"
ipconfig /all >> "%LOG%" 2>&1
echo done > "%WinDir%\Temp\batch5-renew-done.txt"
exit /b 0
:netstartjobsub
rem Detached net start job: sequential attempts, each
rem exit logged, done marker last (parent polls ~20s).
for %%S in (NSI Tcpip Tcpip6 NetBT Afd) do (
  echo BATCH5NET-NETSTART-TRY %%S %TIME% >> "%LOG%"
  net start %%S >> "%LOG%" 2>&1
  echo BATCH5NET-NETSTART-EXIT %%S=!ERRORLEVEL! >> "%LOG%"
)
echo done > "%WinDir%\Temp\batch5-netstart-done.txt"
exit /b 0
:nsirun
set "NSIDONE=%WinDir%\Temp\batch5-nsi-done.txt"
if exist "%NSIDONE%" del /q "%NSIDONE%" >nul 2>&1
echo BATCH5NET-NSIRUN-BEGIN %TIME% >> "%LOG%"
start /b cmd /c "%~f0" nsijob
set NSIWAIT=0
:nsiwait
if exist "%NSIDONE%" goto nsiok
if !NSIWAIT! GEQ 60 goto nsitimeout
ping -n 3 127.0.0.1 >nul
set /a NSIWAIT+=1
goto nsiwait
:nsiok
echo BATCH5NET-NSIRUN=done waited=!NSIWAIT! >> "%LOG%"
goto :eof
:nsitimeout
echo BATCH5NET-NSIRUN=timeout waited=!NSIWAIT! >> "%LOG%"
goto :eof
:nsijobsub
rem NSI/Tcpip runtime census BEFORE reinstall arm.
for %%S in (NSI Tcpip Afd NetBT Dhcp EventLog) do (
  sc queryex %%S >> "%LOG%" 2>&1
  echo BATCH5NET-NSIRUN-Q-EXIT %%S=!ERRORLEVEL! >> "%LOG%"
)
echo BATCH5NET-NSIRUN-BEFORE-BEGIN >> "%LOG%"
netsh interface show interface >> "%LOG%" 2>&1
netsh interface ipv4 show interfaces >> "%LOG%" 2>&1
netsh interface ipv4 show addresses >> "%LOG%" 2>&1
netsh interface ipv4 show subinterfaces >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-BEFORE-NETSH-EXIT=%ERRORLEVEL% >> "%LOG%"
ipconfig /all >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-BEFORE-END >> "%LOG%"
rem EventLog face: run 511 wevtutil qe System = 1722 RPC
rem unavailable. Census service + evtx files, bounded
rem start attempt, then retry Tcpip provider query so
rem driver-load errors (if any) land either way.
dir "%WinDir%\System32\winevt\Logs\System.evtx" >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-EVTX-EXIT=%ERRORLEVEL% >> "%LOG%"
dir "%WinDir%\System32\winevt\Logs" >> "%LOG%" 2>&1
rem evt-priv census: RequiredPrivileges face in the image
rem (208q append reverted at build time after run 518
rem 1297) + channel state either side of the start attempt.
reg query "HKLM\SYSTEM\CurrentControlSet\Services\EventLog" /v RequiredPrivileges >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-EVTPRIV-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil gli System >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-GLI-BEFORE-EXIT=%ERRORLEVEL% >> "%LOG%"
sc start EventLog >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-EVENTLOG-START-EXIT=%ERRORLEVEL% >> "%LOG%"
ping -n 6 127.0.0.1 >nul
sc queryex EventLog >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wevtutil.exe" wevtutil gli System >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-GLI-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil qe System "/q:*[System[(Provider[@Name='Tcpip'] or Provider[@Name='Dhcp'] or Provider[@Name='NSI'] or Provider[@Name='Microsoft-Windows-TCPIP'] or Provider[@Name='NetBT'] or Provider[@Name='NDIS'] or Provider[@Name='Microsoft-Windows-NDIS'])]]" /f:text /c:20 /rd:true >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-TCPIPEVENTS-EXIT=%ERRORLEVEL% >> "%LOG%"
rem Evtx write-face census + single arm (run 533 next step):
rem EventLog RUNNING, gli/qe exit=0, System records=0,
rem System.evtx 69632 harvest template unchanged, dummy SCM
rem write did not land, ChannelAccess SY write present.
rem Census FIRST (Logs dir + System.evtx file ACL/owner/
rem attrib, EventLog qc/qsidtype/registry, host PID), then
rem exactly ONE arm: file ACL lacks a write ACE for the
rem LocalService/write-restricted side -> fix ONLY the
rem System.evtx file ACL; ACL has no gap -> rename ONLY the
rem pre-created System.evtx template away and restart
rem EventLog so wevtsvc creates a fresh log itself. The
rem EVTWRITE dummy-service discrimination below then judges
rem whether writes land. Runtime probe only; the winning
rem arm gets baked at build time in a later batch.
echo BATCH5NET-EVTXCENSUS-BEGIN >> "%LOG%"
dir /q "%WinDir%\System32\winevt\Logs\System.evtx" >> "%LOG%" 2>&1
echo BATCH5NET-EVTXCENSUS-DIRQ-EXIT=!ERRORLEVEL! >> "%LOG%"
attrib "%WinDir%\System32\winevt\Logs" >> "%LOG%" 2>&1
attrib "%WinDir%\System32\winevt\Logs\System.evtx" >> "%LOG%" 2>&1
echo BATCH5NET-EVTXCENSUS-ATTRIB-EXIT=!ERRORLEVEL! >> "%LOG%"
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\winevt\Logs" >> "%LOG%" 2>&1
echo BATCH5NET-EVTXCENSUS-ICACLS-DIR-EXIT=!ERRORLEVEL! >> "%LOG%"
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\winevt\Logs\System.evtx" > "%WinDir%\Temp\evtx-file-acl.txt" 2>&1
echo BATCH5NET-EVTXCENSUS-ICACLS-FILE-EXIT=!ERRORLEVEL! >> "%LOG%"
type "%WinDir%\Temp\evtx-file-acl.txt" >> "%LOG%" 2>&1
sc qc EventLog >> "%LOG%" 2>&1
echo BATCH5NET-EVTXCENSUS-QC-EXIT=!ERRORLEVEL! >> "%LOG%"
sc qsidtype EventLog >> "%LOG%" 2>&1
echo BATCH5NET-EVTXCENSUS-QSIDTYPE-EXIT=!ERRORLEVEL! >> "%LOG%"
sc queryex EventLog >> "%LOG%" 2>&1
echo BATCH5NET-EVTXCENSUS-QUERYEX-EXIT=!ERRORLEVEL! >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\EventLog" >> "%LOG%" 2>&1
echo BATCH5NET-EVTXCENSUS-SVCKEY-EXIT=!ERRORLEVEL! >> "%LOG%"
echo BATCH5NET-EVTXCENSUS-END >> "%LOG%"
rem Decide the arm from the file DACL just captured. Write
rem ACE = (F)/(M)/(W) for Everyone, or SERVICE plus
rem LocalService / NT SERVICE\EventLog (write-restricted
rem token must pass on both SID sets). SID spellings cover
rem icacls name-resolution failure on a zh-CN PE.
set "EVTXW_EVERYONE=0"
set "EVTXW_SERVICE=0"
set "EVTXW_LOCALSVC=0"
findstr /I /C:"Everyone" /C:"S-1-1-0" "%WinDir%\Temp\evtx-file-acl.txt" | findstr /C:"(F)" /C:"(M)" /C:"(W)" >nul 2>&1
if !ERRORLEVEL! EQU 0 set "EVTXW_EVERYONE=1"
findstr /I /C:"AUTHORITY\SERVICE" /C:"S-1-5-6" /C:"S-1-5-33" "%WinDir%\Temp\evtx-file-acl.txt" | findstr /C:"(F)" /C:"(M)" /C:"(W)" >nul 2>&1
if !ERRORLEVEL! EQU 0 set "EVTXW_SERVICE=1"
findstr /I /C:"LOCAL SERVICE" /C:"NT SERVICE\EventLog" /C:"S-1-5-19" "%WinDir%\Temp\evtx-file-acl.txt" | findstr /C:"(F)" /C:"(M)" /C:"(W)" >nul 2>&1
if !ERRORLEVEL! EQU 0 set "EVTXW_LOCALSVC=1"
set "EVTXACL_OK=0"
if "!EVTXW_EVERYONE!"=="1" set "EVTXACL_OK=1"
if "!EVTXW_SERVICE!"=="1" if "!EVTXW_LOCALSVC!"=="1" set "EVTXACL_OK=1"
echo BATCH5NET-EVTXARM-DECIDE everyone=!EVTXW_EVERYONE! service=!EVTXW_SERVICE! localsvc=!EVTXW_LOCALSVC! acl_ok=!EVTXACL_OK! >> "%LOG%"
rem evt-file-acl batch: file ACL is now baked at BUILD time
rem (Build-MICPE.ps1), so wevtsvc opens System.evtx with
rem write access from boot. Both runtime arms below are
rem neutralized this round -- Arm A would re-grant what is
rem already baked, Arm B (template rename) would confound
rem attribution. Census + DECIDE above judge whether the
rem bake landed; EVTWRITE below judges whether writes land.
echo BATCH5NET-EVTXARM=none-baked-file-acl >> "%LOG%"
goto evtxarmdone
if "!EVTXACL_OK!"=="1" goto evtxarmtemplate
rem Arm A: file ACL gap. Fix ONLY System.evtx file ACL
rem (LocalService + SERVICE + Everyone write), no restart,
rem no template touch, then EVTWRITE below discriminates.
echo BATCH5NET-EVTXARM=acl-fix-file-only >> "%LOG%"
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\winevt\Logs\System.evtx" /grant "*S-1-5-19:F" /grant "*S-1-5-6:F" /grant "*S-1-1-0:F" >> "%LOG%" 2>&1
echo BATCH5NET-EVTXARM-ACLGRANT-EXIT=!ERRORLEVEL! >> "%LOG%"
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\winevt\Logs\System.evtx" >> "%LOG%" 2>&1
goto evtxarmdone
:evtxarmtemplate
rem Arm B: ACL has no gap. Rename ONLY the pre-created
rem System.evtx template away under a stopped EventLog,
rem restart bounded, let wevtsvc create a fresh log.
echo BATCH5NET-EVTXARM=template-rename-restart >> "%LOG%"
start /b sc stop EventLog >> "%LOG%" 2>&1
for /L %%i in (1,1,10) do ( sc query EventLog | find "STOPPED" >nul && goto evtxarmstopped & ping -n 2 127.0.0.1 >nul )
:evtxarmstopped
sc queryex EventLog >> "%LOG%" 2>&1
if exist "%WinDir%\System32\winevt\Logs\System.evtx.micpe-template" del /q "%WinDir%\System32\winevt\Logs\System.evtx.micpe-template" >> "%LOG%" 2>&1
ren "%WinDir%\System32\winevt\Logs\System.evtx" System.evtx.micpe-template >> "%LOG%" 2>&1
echo BATCH5NET-EVTXARM-REN-EXIT=!ERRORLEVEL! >> "%LOG%"
dir "%WinDir%\System32\winevt\Logs" >> "%LOG%" 2>&1
start /b sc start EventLog >> "%LOG%" 2>&1
for /L %%i in (1,1,10) do ( sc query EventLog | find "RUNNING" >nul && goto evtxarmrunning & ping -n 2 127.0.0.1 >nul )
:evtxarmrunning
ping -n 6 127.0.0.1 >nul
sc queryex EventLog >> "%LOG%" 2>&1
:evtxarmdone
dir "%WinDir%\System32\winevt\Logs\System.evtx" >> "%LOG%" 2>&1
echo BATCH5NET-EVTXARM-DIR-AFTER-EXIT=!ERRORLEVEL! >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil gli System >> "%LOG%" 2>&1
echo BATCH5NET-EVTXARM-GLI-AFTER-EXIT=!ERRORLEVEL! >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil qe System /f:text /c:20 /rd:true >> "%LOG%" 2>&1
echo BATCH5NET-EVTXARM-QE-AFTER-EXIT=!ERRORLEVEL! >> "%LOG%"
echo BATCH5NET-EVTXARM-END >> "%LOG%"
rem Event-write discrimination (run 528 next step): EventLog
rem RUNNING + gli/qe exit=0 but System records=0 and Tcpip
rem query empty. Test whether ANY write lands: eventcreate
rem if present, else SCM dummy-service start failure (SCM
rem logs 7000/7009 to System). gli delta + unfiltered qe
rem either side decide write face vs Tcpip silence.
echo BATCH5NET-EVTWRITE-BEGIN >> "%LOG%"
rem evt-file-acl census: file-body ACL/owner/attrib as baked
rem at build time (run 533 write face; dir ACL alone did not
rem land writes). icacls may be absent in PE -- record either way.
if exist "%WinDir%\System32\icacls.exe" (icacls "%WinDir%\System32\winevt\Logs\System.evtx" >> "%LOG%" 2>&1) else (echo BATCH5NET-EVTWRITE-ICACLS=absent >> "%LOG%")
echo BATCH5NET-EVTWRITE-ICACLS-FILE-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\icacls.exe" icacls "%WinDir%\System32\winevt\Logs" >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-ICACLS-DIR-EXIT=%ERRORLEVEL% >> "%LOG%"
attrib "%WinDir%\System32\winevt\Logs\System.evtx" >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-ATTRIB-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\eventcreate.exe" (echo BATCH5NET-EVTWRITE-EVENTCREATE=present >> "%LOG%") else (echo BATCH5NET-EVTWRITE-EVENTCREATE=absent >> "%LOG%")
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\System" >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-CHANNELREG-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil gl System >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-GL-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil gli System >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-GLI-BEFORE-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\eventcreate.exe" "%WinDir%\System32\eventcreate.exe" /L System /T INFORMATION /SO MICPE-NIC-PROBE /ID 528 /D "micpe nic event-write discrimination probe" >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-EVENTCREATE-EXIT=%ERRORLEVEL% >> "%LOG%"
sc create MicpeNicProbe binpath= "%WinDir%\System32\cmd.exe /c exit" start= demand >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-SCCREATE-EXIT=%ERRORLEVEL% >> "%LOG%"
sc start MicpeNicProbe >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-SCSTART-EXIT=%ERRORLEVEL% >> "%LOG%"
ping -n 8 127.0.0.1 >nul
sc delete MicpeNicProbe >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-SCDELETE-EXIT=%ERRORLEVEL% >> "%LOG%"
ping -n 4 127.0.0.1 >nul
dir "%WinDir%\System32\winevt\Logs\System.evtx" >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wevtutil.exe" wevtutil gli System >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-GLI-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil qe System /f:text /c:20 /rd:true >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-QE-UNFILTERED-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-EVTWRITE-END >> "%LOG%"
if exist "%WinDir%\System32\wevtutil.exe" wevtutil qe System "/q:*[System[(Provider[@Name='Tcpip'] or Provider[@Name='Dhcp'] or Provider[@Name='NSI'] or Provider[@Name='Microsoft-Windows-TCPIP'] or Provider[@Name='NetBT'] or Provider[@Name='NDIS'] or Provider[@Name='Microsoft-Windows-NDIS'])]]" /f:text /c:20 /rd:true >> "%LOG%" 2>&1
echo BATCH5NET-EVTWRITE-TCPIPEVENTS-EXIT=!ERRORLEVEL! >> "%LOG%"
rem Activation arm: netcfg uninstall + reinstall ms_tcpip
rem protocol component (binding install face), bounded by
rem parent poll. Census component list either side.
if exist "%WinDir%\System32\netcfg.exe" goto nsicfgrun
echo BATCH5NET-NSIRUN-NETCFG=absent >> "%LOG%"
goto nsijobdone
:nsicfgrun
"%WinDir%\System32\netcfg.exe" -s p >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-SP-BEFORE-EXIT=%ERRORLEVEL% >> "%LOG%"
"%WinDir%\System32\netcfg.exe" -u ms_tcpip >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-UNINSTALL-EXIT=%ERRORLEVEL% >> "%LOG%"
ping -n 6 127.0.0.1 >nul
"%WinDir%\System32\netcfg.exe" -c p -i ms_tcpip >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-INSTALL-EXIT=%ERRORLEVEL% >> "%LOG%"
ping -n 6 127.0.0.1 >nul
"%WinDir%\System32\netcfg.exe" -s p >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-SP-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
"%WinDir%\System32\netcfg.exe" -b ms_tcpip >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-BIND-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
echo BATCH5NET-NSIRUN-AFTER-BEGIN >> "%LOG%"
netsh interface show interface >> "%LOG%" 2>&1
netsh interface ipv4 show interfaces >> "%LOG%" 2>&1
netsh interface ipv4 show addresses >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-AFTER-NETSH-EXIT=%ERRORLEVEL% >> "%LOG%"
ipconfig /all >> "%LOG%" 2>&1
ping -n 2 -w 2000 10.0.2.2 >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-AFTER-PINGGW-EXIT=%ERRORLEVEL% >> "%LOG%"
sc queryex EventLog >> "%LOG%" 2>&1
if exist "%WinDir%\System32\wevtutil.exe" wevtutil qe System "/q:*[System[(Provider[@Name='Tcpip'] or Provider[@Name='Dhcp'] or Provider[@Name='NSI'] or Provider[@Name='Microsoft-Windows-TCPIP'] or Provider[@Name='NetBT'] or Provider[@Name='NDIS'] or Provider[@Name='Microsoft-Windows-NDIS'])]]" /f:text /c:20 /rd:true >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-TCPIPEVENTS-AFTER-EXIT=%ERRORLEVEL% >> "%LOG%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Linkage" /s >> "%LOG%" 2>&1
echo BATCH5NET-NSIRUN-AFTER-LINKAGE-EXIT=%ERRORLEVEL% >> "%LOG%"
for %%S in (NSI Tcpip Dhcp) do (
  sc queryex %%S >> "%LOG%" 2>&1
  echo BATCH5NET-NSIRUN-AFTER-Q-EXIT %%S=!ERRORLEVEL! >> "%LOG%"
)
echo BATCH5NET-NSIRUN-AFTER-END >> "%LOG%"
:nsijobdone
echo done > "%WinDir%\Temp\batch5-nsi-done.txt"
exit /b 0
