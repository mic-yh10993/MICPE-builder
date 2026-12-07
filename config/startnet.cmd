@echo off
rem DIAGNOSTIC run 42 ONLY -- not the shipping startnet.cmd.
rem Run 41 exonerated ALL hive content (6 keys + all builder-27
rem additions skipped, identical BSOD 0xC000021A on BIOS). The remaining
rem suspects are the native start chain, shell v0.3.3, and the toolchain.
rem This round launches NOTHING but a cmd prompt: no ctfmon, no shell.
rem If the VM stays up at a cmd prompt (no BSOD), the killer is in the
rem startnet payload (ctfmon or the shell). If it still BSODs, the
rem payload is exonerated and the killer is at/below winlogon
rem (chain, kernel, image, toolchain). Revert after this round.
echo MICPE startnet DIAG-42: %DATE% %TIME% > "%WinDir%\Temp\MICPE-startnet.log"
echo MICPE startnet DIAG-42: cmd-only, no ctfmon, no shell >> "%WinDir%\Temp\MICPE-startnet.log"
cmd.exe
:EOF
