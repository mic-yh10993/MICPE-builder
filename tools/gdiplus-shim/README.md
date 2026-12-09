# gdiplus.dll forwarder shim (repair-14 A, H1)

## What it is

Office 2016 (32-bit) dies at startup with `0xc0000135`: `oart.dll`
statically imports `gdiplus.dll` (173 functions, all by name), and
`EXCEL.EXE` delay-imports 14 more; `MSO.DLL` delay-imports 315. The
whole slim package imports 353 distinct `Gdip*` names, 0 by ordinal.
`SysWOW64\gdiplus.dll` is absent -- and banned (it pairs with
`SysWOW64\ntdll.dll` to bluescreen `0xC000021A`). The WinSxS copies
added by repair-13 E2 did not help: no Office manifest references
`Microsoft.Windows.GdiPlus`, so SxS never redirects the plain import
(run 134 falsified E2).

This shim is the H1 answer: a tiny 32-bit DLL named `gdiplus.dll`
placed in the Office application directory
(`Program Files\Office2016\Office16\`), where the loader's standard
search order looks first. It forwards all 630 named exports of the
real `GdiPlus.dll` to `gdiplus_sxs.dll` -- the real bytes, staged
beside it by `Build-MICPE.ps1` from the E2 WinSxS copy
(x86 1.1.22621.1778, SHA256 pinned in the build script).

## Why the app-directory shim can be hit despite KnownDLLs

`gdiplus.dll` IS a KnownDLL in the base PE `SYSTEM` hive (34 values,
`gdiplus -> gdiplus.dll`). KnownDLLs are section objects
(`\KnownDlls`, `\KnownDlls32`) that `smss` creates at boot by mapping
the files; the loader resolves a KnownDLL by opening the section, and
falls through to the standard search order when the open fails. The
file `SysWOW64\gdiplus.dll` is absent from the image, so `smss`
cannot have mapped `\KnownDlls32\gdiplus.dll` -- and the image itself
proves `smss` tolerates missing KnownDLL files: 7 of the 34 values
have no file in `SysWOW64` (`gdiplus.dll`, `comdlg32.dll`,
`psapi.dll`, `wldap32.dll`, `wow64cpu.dll`, `wowarmhw.dll`,
`xtajit.dll`) and 5 have none in `System32`, yet the image boots and
runs 32-bit processes. That is the offline evidence H1 rests on; it
is NOT a runtime observation (no Windows runs locally), so the QEMU
Word/Excel gate is the arbiter. Full evidence: `report-a-word-h1.md`
in `content-gates-repair-14/`.

## Files

| File | Role |
|---|---|
| `gdiplus-real-exports.txt` | Ground truth: the real `GdiPlus.dll` export table, `ordinal\tname`, 630 lines, ordinals 1..630. |
| `gen_forwards.py` | Regenerates `forwards.h` from the exports file. |
| `forwards.h` | Generated: 630 `#pragma comment(linker, "/export:Name=gdiplus_sxs.Name,@ordinal")` lines. |
| `shim.c` | Trivial `DllMain` (does nothing); it `#include`s `forwards.h` for the exports. |
| `gdiplus.dll` | Build output, compiled in CI (build.yml "Compile GDI+ shim", `vcvarsall.bat x86` + `cl /LD`); gitignored like `com-probe.exe`. |

## Notes

- The forwarders are `#pragma comment(linker, "/export:...")`
  lines, NOT a `.def` file: the first version declared them in
  `gdiplus.def` and MSVC link failed the build with 630x LNK2001
  (run 48311137417) -- the linker statically verifies `.def`
  forwarders against linkable symbols. The pragma form bypasses
  that verification and writes the raw forwarder strings.
- The forwarder target is `gdiplus_sxs.dll`, never `gdiplus.dll`:
  forwarding to the shim's own module name would resolve to the
  already-loaded shim itself.
- The real DLL has one extra export with no name (ordinal 631).
  Nothing in Office imports by ordinal, so it is not forwarded.
- The shim helps only processes whose application directory is
  `Office16` (Word/Excel/PowerPoint). It does not help `charmap`
  (whose app directory is `SysWOW64`); that is E3's direction,
  deliberately not done in this round (one variable).
- `SysWOW64\gdiplus.dll` / `SysWOW64\comdlg32.dll` stay banned;
  the build hard-fails if either lands in the final image.
