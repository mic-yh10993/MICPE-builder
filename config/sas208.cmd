@echo off
rem parallel/sas-fired: HOTK launches .exe/.cmd/.bat only
rem (PECMD HOTK reference); the old HOTK ...,CALL SAS208
rem never fired (runs 441/442/448/482: no SAS208-FIRED in
rem rescued pecmd208.log, taskmgr frame was a leftover).
rem Log first (cmd echo flushes on exit), then PECMD LOAD
rem the SAS menu config.
echo SAS208-FIRED src=%1 %DATE% %TIME%>>%WinDir%\Temp\sas-fired.log
echo PECMD208 SAS208-FIRED>>%WinDir%\Temp\pecmd208.log
%SystemRoot%\System32\PECMD.exe LOAD %SystemRoot%\System32\sas208-menu.ini
echo SAS208-MENU-RETURNED %ERRORLEVEL%>>%WinDir%\Temp\sas-fired.log
