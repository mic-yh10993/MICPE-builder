// gdiplus.dll forwarder shim (content-gates-repair-14 A, H1).
//
// This file intentionally contains no logic: every export is a linker
// forwarder declared in gdiplus.def, pointing at gdiplus_sxs.dll (the
// real GdiPlus.dll bytes staged beside this shim in the Office
// application directory). The DllMain below exists only so the DLL
// has a normal entry point; it does nothing, because the real DLL is
// pulled in lazily by the loader when the first forwarded export is
// bound, not by this code.
//
// Build (CI does this in build.yml "Compile GDI+ shim"; locally):
//   vcvarsall.bat x86 && cl.exe /nologo /O2 /W4 /LD shim.c
//     /link /DEF:gdiplus.def /OUT:gdiplus.dll /MACHINE:X86
// The shim MUST be 32-bit (Office 2016 slim is entirely PE32);
// Build-MICPE.ps1 refuses a shim whose COFF Machine is not 0x014c.
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID lpReserved) {
    (void)hInstance;
    (void)dwReason;
    (void)lpReserved;
    return TRUE;
}
