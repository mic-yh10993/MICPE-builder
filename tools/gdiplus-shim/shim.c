// gdiplus.dll forwarder shim (content-gates-repair-14 A, H1).
//
// This file intentionally contains no logic: every export is a linker
// forwarder declared in forwards.h, pointing at gdiplus_sxs.dll (the
// real GdiPlus.dll bytes staged beside this shim in the Office
// application directory). The DllMain below exists only so the DLL
// has a normal entry point; it does nothing, because the real DLL is
// pulled in lazily by the loader when the first forwarded export is
// bound, not by this code.
//
// WHY PRAGMAS, NOT A .DEF FILE: the first version declared the 630
// forwarders in gdiplus.def (`Name=gdiplus_sxs.Name @ordinal` under
// EXPORTS). MSVC link failed the build with 630x LNK2001 (run
// 48311137417) -- the linker statically verifies .def forwarders
// against linkable symbols in the local compilation scope. /export:
// switches via #pragma comment(linker, ...) bypass that verification
// and write the raw forwarder strings into the export table.
//
// Build (CI does this in build.yml "Compile GDI+ shim"; locally):
//   vcvarsall.bat x86 && cl.exe /nologo /O2 /W4 /LD shim.c
//     /link /OUT:gdiplus.dll /MACHINE:X86
// The shim MUST be 32-bit (Office 2016 slim is entirely PE32);
// Build-MICPE.ps1 refuses a shim whose COFF Machine is not 0x014c.
#include <windows.h>

#include "forwards.h"

BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID lpReserved) {
    (void)hInstance;
    (void)dwReason;
    (void)lpReserved;
    return TRUE;
}
