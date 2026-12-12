// oartgrfserver.dll stub (content-gates-repair-43 B, A/B discrimination).
//
// Run 165 evidence: Word's last load attempt before its clean
// self-exit is OART.DLL (16.0.5449.1000) lazily loading
// oartgrfserver.dll, which does not exist anywhere in the slim
// Office package (search Office16;SYSTEM32, both 0xc0000034 ->
// 0xc0000135). Two candidates remain: (A) this missing DLL,
// (B) TSF/CTF session init failure. This stub is the A/B
// discriminator for A: stage it in Office16 (the loader's first
// search hit) and see whether Word survives. It is a diagnostic
// tool, NOT the formal fix -- if A is convicted, the real fix
// (real file or a deliberate permanent stub decision) replaces
// this in a later round.
//
// Export surface, from offline disassembly of OART.DLL (see
// content-gates-repair-43/oart-offline/REPORT.md): the lazy
// loader at 0x10005d28 resolves exactly TWO exports, both BY
// ORDINAL (GetProcAddress with immediate 1 and 2 at
// 0x10005d5f / 0x10005d68), never by name. Ordinal 1 is tail-
// called through the thunk at 0x10005d0c from OART init
// (0x10004e43) with no stack arguments and its return value
// ignored; ordinal 2 is called from OART shutdown (0x10070222),
// also no arguments, return ignored. OART tolerates the load
// failing (thunk fallback at 0x100283f0 is a plain ret 0, and
// the caller ignores the result), so this stub tests whether
// the load failure itself is fatal on the Word side. Caveat:
// the stub is a no-op success, so a still-failing Word only
// exonerates "load failure itself", not "missing side effects
// of the real ordinal 1".
//
// Both exports return 1: the call sites ignore eax, and 1 also
// satisfies a hypothetical BOOL-success reading. Each export
// and DllMain emit an OutputDebugStringA marker containing
// "OARTGRFSERVER-STUB" so ldr-snaps (DEBUG_ONLY_THIS_PROCESS)
// records in its debug strings / TAIL that the stub really
// loaded and which ordinal really ran.
//
// Build (CI does this in build.yml "Compile oartgrfserver-stub";
// locally):
//   vcvarsall.bat x86 && cl.exe /nologo /O2 /W4 /LD oartgrfserver.c
//     /link /OUT:oartgrfserver.dll /MACHINE:X86
// The stub MUST be 32-bit (Office 2016 slim is entirely PE32);
// Build-MICPE.ps1 refuses a stub whose COFF Machine is not 0x014c.
//
// Ordinals are pinned with /export pragmas (the same shape the
// gdiplus shim uses in forwards.h), not a .def file: OART
// resolves by ordinal only, so the export table must place
// OartGrfServerInit at 1 and OartGrfServerShutdown at 2.
// x86 __cdecl decorates the symbols to _OartGrfServerInit /
// _OartGrfServerShutdown, so each pragma maps the clean export
// name to the decorated internal name (=internal form); a bare
// /export:OartGrfServerInit,@1 fails LNK2001 (run 167), and
// __declspec(dllexport) would double-export the decorated name.
#include <windows.h>

#pragma comment(linker, "/export:OartGrfServerInit=_OartGrfServerInit,@1")
#pragma comment(linker, "/export:OartGrfServerShutdown=_OartGrfServerShutdown,@2")

int __cdecl OartGrfServerInit(void) {
    OutputDebugStringA("OARTGRFSERVER-STUB ordinal 1 (init) called");
    return 1;
}

int __cdecl OartGrfServerShutdown(void) {
    OutputDebugStringA("OARTGRFSERVER-STUB ordinal 2 (shutdown) called");
    return 1;
}

BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID lpReserved) {
    (void)hInstance;
    (void)lpReserved;
    if (dwReason == DLL_PROCESS_ATTACH) {
        OutputDebugStringA("OARTGRFSERVER-STUB loaded (repair-43 A/B)");
    }
    return TRUE;
}
