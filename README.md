# MICPE-builder

Builds the MICPE WinPE image: a Win11 23H2 base with the MICPE-Shell desktop shell, produced by GitHub Actions.

## What it builds

- `boot.wim` — WinPE boot image (index 1, bootable) with MICPE-Shell integrated, started by the native WinPE chain (`winpeshl.ini`: `wpeinit.exe` → `prep.cmd` → `MICPE-Shell.exe` as the last, foreground LaunchApps item, no PECMD).
- `MICPE.iso` — bootable ISO (legacy + UEFI El Torito, `-bootdata` layout as in WimBuilder2's `_MakeBootISO.bat`, which the ISO layout itself was referenced from).
- `SHA256SUMS.txt`, `build.log` — hashes and the full build log, including the exact MICPE-Shell release used.

## Inputs and sources

- **Base**: Win11 23H2 (22631.2428, zh-CN Professional) from `mic-yh10993/Win11-23H2-Image` release `win11-23h2-22631.2428-zh-cn-professional-20261204-r3`. CI downloads `boot.wim`, the `install.wim` split volumes (merged, SHA256 `3d0723a1…`) and the ISO split volumes (merged, SHA256 `47e736bd…`, used only for boot media files).
- **Shell**: MICPE-Shell from `mic-yh10993/MICPE-Shell`. CI resolves the **latest release** through the GitHub API, downloads `MICPE-Shell.zip`, verifies its SHA256, and records the tag and hash in `build.log` and the release notes. No shell version is pinned in this repository; a failed latest-release lookup fails the build instead of falling back to an old bundled build. Local builds may pass `-ShellTag <tag>` or `-ShellZipPath <file>`.
- **Tools** (all pinned, none vendored, none from WimBuilder2 — CI no longer downloads WimBuilder2 at all; it is only a code/file-list reference for the DWM/IME/audio component lists and byte patches): `wimlib-imagex` + `libwim-15.dll` from the official wimlib.net 1.14.5 zip (SHA256-pinned in CI); `oscdimg.exe` from a Windows ADK 10.1.26100.9457 Deployment Tools install in CI (never a copied exe); `7z` from the runner, falling back to the official 7-Zip 26.06 installer (SHA256-pinned). Startup uses the native WinPE chain instead of PECMD (see below).

## How the shell is integrated

- Since MICPE-Shell v0.5.0 (WinXShell/PExplorer core swap), the release is a core exe plus sibling component exes: `MICPE-Shell.exe`, `MICPE-TaskMgr.exe`, `MICPE-Settings.exe`, `MICPE-Panels.exe`, `MICPE-Archive.exe`, `MICPE-PhotoView.exe`, `WinXShell.jcfg` and `wallpaper.jpg` all go to `X:\Windows\System32\MICPE\MICPE-Shell\`. The core resolves components and its jcfg relative to its own directory, so they must stay together; the build fails if any is missing from the release zip.
- Native startup chain (no PECMD): `config/winpeshl.ini` `[LaunchApps]` runs `wpeinit.exe`, then `cmd /c prep.cmd`, then `MICPE-Shell.exe` itself as the last item, in the foreground — WinPE lifetime is tied to the shell (shell runs, session runs; shell exits, WinPE restarts, PECMD `SHEL` semantics). `config/prep.cmd` only starts `ctfmon.exe` (detached; it is a background service) and writes the log, then exits before the shell draws, so no console window covers the desktop; if `MICPE-Shell.exe` is missing it drops to a foreground interactive `cmd` instead and the session stays alive for diagnosis. Never launch the shell detached (`start "" ...`) from prep: a detached shell leaves nothing holding the session open and the guest resets as soon as prep ends (run 49). Known gaps vs PECMD, to be checked against QEMU screenshots: no boot LOGO splash (console shows briefly), no `LINK` shortcut generation (none needed — the shell release's `PECMD.ini` had no `LINK` lines and the shell draws its own desktop icons; Office `.lnk` files are baked in at build time).
- `explorer.exe` hard links point at `MICPE-Shell.exe` (the PExplorer core parses explorer-style command lines); the `taskmgr.exe` hard link points at `MICPE-TaskMgr.exe` (the v0.5.0 core does not dispatch on argv0 like the old single exe did).
- Writable shell locations are created in the image: `ProgramData\MICPE-Shell`, `System32\MICPE\MICPE-Shell\config`, `Windows\Temp\MICPE-Local` (also set as `LOCALAPPDATA` in the SYSTEM hive).
- Runtime files the shell may load are extracted from `install.wim` when missing from `boot.wim`: see `config/shell-deps.txt` (delay-loaded and dynamically loaded DLLs, icon resources, fonts) and `config/dwm-files.txt` (DWM component). Core shell startup needs only kernel32/user32/gdi32/advapi32; everything else degrades per the MICPE-Shell 说明文档.
- DWM is off in push CI builds (manual dispatch can enable it; local builds use `-DisableDwm` to turn it off): when enabled, DWM files are added, `OneCoreNoBootDWM=0`, the CoreMessagingRegistrar service and DWM registry key are copied from `install.wim`, the MPCManager security descriptor is written from the MICPE-owned data file `config/mpc-manager.reg` (220-byte Windows security descriptor, SHA256 `9723c8fe…`, reference source noted in the file header), and only then — the DWM-off bug where the descriptor was written anyway is fixed. The shell loads `dwmapi.dll` dynamically and falls back to self-rendered corners when `dwm.exe` is not running.
- Offline hive edits (`config/Edit-MICPEHives.ps1`, via `reg.exe load`): SYSTEM `LOCALAPPDATA` + CoreMessagingRegistrar allow-start, SOFTWARE DWM values + cursor suppression policy, DEFAULT DWM composition + wallpaper.

## Build

CI: run the **Build MICPE** workflow (push to `main` or manual dispatch). It publishes a `micpe-builder-<run>` release with `boot.wim`, `MICPE.iso`, `SHA256SUMS.txt` and `build.log` (assets over 2 GiB are split into `.001` volumes).

Local (Windows, elevated for `reg load`):

```powershell
.\Build-MICPE.ps1 -WimlibDir <wimlib-1.14.5-extracted> -OscdimgExe <oscdimg.exe> -BaseBootWim <boot.wim> -InstallWim <install.wim> -MediaDir <ISO media tree> [-ShellTag latest] [-DisableDwm]
```

## Verification

CI runs `wimlib verify`, asserts the required files exist inside `boot.wim` (shell exe/dll, `winpeshl.ini`, `prep.cmd`, comctl32, dwmapi, hives, explorer/taskmgr aliases, `dwm.exe` when DWM is enabled) and checks the ISO tree. CI then boots `MICPE.iso` in QEMU in a separate Linux job (`scripts/qemu_verify.py`, QMP screendump): it polls frames until a desktop candidate appears (bright desktop, or dark desktop with a lit taskbar band — see `desktop_candidate` in `scripts/qemu_verify.py` for the calibrated thresholds), sends Win to open Start and Win+E to open a file window, and uploads PNG screenshots plus QEMU/QMP logs as the `qemu-verify-<run>` artifact (key screenshots also ship in the release as `qemu-desktop.png`, `qemu-start.png`, `qemu-explorer.png`). The release is published only when the QEMU gate passes; static file assertions alone do not prove shell startup. Real-hardware retest is still needed for native-chain launch details, `X:\Windows\Temp\MICPE-startnet.log`, DWM fallback on real GPUs, ImDisk mounting and Ctrl+Alt+Del behaviour.

## Known gaps

- Shell startup in a real PE boot is verified only when the QEMU screenshot or a manual boot test shows the desktop/taskbar; static file assertions alone do not prove it.
- WiFi/Bluetooth/audio features depend on the corresponding PE drivers and services being present in the base image.
