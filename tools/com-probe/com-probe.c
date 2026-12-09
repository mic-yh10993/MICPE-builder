/* com-probe.exe -- content-gates-repair-13 B: native COM activation probe.
 *
 * Why this exists (run 131, head fe4a7b0): the volume and IME gates fail
 * on the SAME code, 0x800A01AD, across mutually unrelated CLSIDs
 * (MMDeviceEnumerator + 4 CTF CLSIDs). The registry keys are all present
 * and MMDevAPI.dll loads (regsvr32 exit=0), so this is not a missing
 * registration or a missing DLL -- COM activation itself is broken at a
 * layer shared by all of them. But every probe so far went through a
 * script engine (VBScript / JScript / PowerShell), and the engines MASK
 * the real failure: VBScript reports a failed CreateObject as 429, and
 * JScript/PowerShell surface 0x800A01AD instead of the raw HRESULT.
 * This probe calls CoCreateInstance directly from native code and prints
 * the RAW HRESULT, so the next round can tell REGDB_E_CLASSNOTREG
 * (0x80040154, registration really missing) from ERROR_MOD_NOT_FOUND
 * (0x8007007E, server DLL unloadable) from RPC / server-exec failures
 * (0x800706BA / 0x80080005, activation infrastructure itself dead).
 *
 * CLSIDs probed (all hand-written GUID literals below; no SDK headers):
 *   - MMDeviceEnumerator {BCDE0395-E52F-467C-8E3D-C4579291692E}, in-proc
 *     (MMDevApi.dll). Repair-7 R-A4: registration copied from install.wim
 *     (InProcServer32, ThreadingModel Both).
 *   - MsCtfMonitor task handler {01575CFE-9A55-4003-A5E1-F38D1EBDCBE1},
 *     in-proc (MsCtfMonitor.dll). Repair-4 FIX-IME-1A.
 *   - ClassicLangBar {3318360C-1AFC-4D09-A86B-9F9CB6DCEB9C}, in-proc
 *     (msutb.dll). Repair-4 FIX-IME-1A.
 *   - Language bar {540D8A8B-1C3F-4E32-8132-530F6A502090}, in-proc
 *     (msutb.dll). Repair-4 FIX-IME-1A.
 *   - Pinyin TIP {81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}, LOCAL SERVER
 *     (ChsIME.exe). Repair-3: LocalServer32 only, NO InProcServer32.
 * The TIP is probed LAST on purpose: an out-of-proc activation can take
 * seconds (or hang on a broken server launch), and the four in-proc
 * results must already be printed before that.
 *
 * Build (CI, windows-latest runner with MSVC; see .github/workflows/
 * build.yml "Compile COM probe"): cl.exe /nologo /O2 /W4 /EHsc
 * com-probe.c -- ole32.lib comes from the #pragma below, no extra
 * link argument needed. No other headers, no mmdeviceapi.h, no TIP
 * headers: every CLSID/IID is a hand-written literal and only IUnknown
 * is requested, so there is no SDK dependency beyond windows.h.
 *
 * Run: no arguments. Prints one COM-PROBE line per CLSID to stdout AND
 * to %WinDir%\Temp\com-probe.txt (input-probe.cmd section 18 runs it
 * and types the file back into input-probe.log). Failure of an
 * activation is NORMAL OUTPUT, not a process failure: the exit code is
 * always 0, the verdict lives in the output lines.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <stdio.h>

#pragma comment(lib, "ole32.lib")

/* IUnknown IID, hand-written literal (so no uuid.lib is needed):
 * {00000000-0000-0000-C000-000000000046}. */
static const GUID kIID_IUnknown = {
    0x00000000, 0x0000, 0x0000,
    { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};

typedef struct {
    const char *tag;     /* stable token for grep/OCR, e.g. MMDeviceEnumerator */
    const char *label;   /* human name, same line for the screenshot reader */
    const char *server;  /* expected server, diagnostic hint only */
    GUID clsid;          /* hand-written literal */
    DWORD ctx;           /* CLSCTX_INPROC_SERVER or CLSCTX_LOCAL_SERVER */
} ProbeEntry;

static const ProbeEntry kEntries[] = {
    {
        "MMDeviceEnumerator", "MMDeviceEnumerator (audio)", "MMDevApi.dll",
        { 0xBCDE0395, 0xE52F, 0x467C,
          { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } },
        CLSCTX_INPROC_SERVER
    },
    {
        "MsCtfMonitor", "MsCtfMonitor task handler", "MsCtfMonitor.dll",
        { 0x01575CFE, 0x9A55, 0x4003,
          { 0xA5, 0xE1, 0xF3, 0x8D, 0x1E, 0xBD, 0xCB, 0xE1 } },
        CLSCTX_INPROC_SERVER
    },
    {
        "ClassicLangBar", "ClassicLangBar", "msutb.dll",
        { 0x3318360C, 0x1AFC, 0x4D09,
          { 0xA8, 0x6B, 0x9F, 0x9C, 0xB6, 0xDC, 0xEB, 0x9C } },
        CLSCTX_INPROC_SERVER
    },
    {
        "LanguageBar", "Language bar", "msutb.dll",
        { 0x540D8A8B, 0x1C3F, 0x4E32,
          { 0x81, 0x32, 0x53, 0x0F, 0x6A, 0x50, 0x20, 0x90 } },
        CLSCTX_INPROC_SERVER
    },
    {
        "TIP-ChsIME", "Pinyin TIP (CImeServerChs)", "ChsIME.exe",
        { 0x81D4E9C9, 0x1D3B, 0x41BC,
          { 0x9E, 0x6C, 0x4B, 0x40, 0xBF, 0x79, 0xE3, 0x5E } },
        CLSCTX_LOCAL_SERVER
    }
};

/* Short names for the HRESULTs this probe is built to distinguish.
 * Anything else prints as UNKNOWN -- the hex IS the verdict, the name
 * is only a reading aid for the screenshot. */
static const char *HrName(HRESULT hr)
{
    /* NOTE (repair-13 fixup, run 48296881484): the Win32 cases MUST NOT
     * be switch/case labels -- HRESULT_FROM_WIN32() expands to a
     * conditional expression, not an integer constant, so MSVC rejects
     * it as a case label (C2051 "case expression not constant").
     * Plain if/else keeps the exact same mapping. */
    if (hr == S_OK)                      return "S_OK";
    if (hr == S_FALSE)                   return "S_FALSE";
    if (hr == REGDB_E_CLASSNOTREG)       return "REGDB_E_CLASSNOTREG";
    if (hr == CLASS_E_NOAGGREGATION)     return "CLASS_E_NOAGGREGATION";
    if (hr == CLASS_E_CLASSNOTAVAILABLE) return "CLASS_E_CLASSNOTAVAILABLE";
    if (hr == E_NOINTERFACE)             return "E_NOINTERFACE";
    if (hr == E_POINTER)                 return "E_POINTER";
    if (hr == E_OUTOFMEMORY)             return "E_OUTOFMEMORY";
    if (hr == E_INVALIDARG)              return "E_INVALIDARG";
    if (hr == E_ACCESSDENIED)            return "E_ACCESSDENIED";
    if (hr == CO_E_NOTINITIALIZED)       return "CO_E_NOTINITIALIZED";
    if (hr == CO_E_SERVER_EXEC_FAILURE)  return "CO_E_SERVER_EXEC_FAILURE";
    if (hr == CO_E_CLASS_CREATE_FAILED)  return "CO_E_CLASS_CREATE_FAILED";
    if (hr == RPC_E_SERVERFAULT)         return "RPC_E_SERVERFAULT";
    if (hr == RPC_E_DISCONNECTED)        return "RPC_E_DISCONNECTED";
    if (hr == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND))
                                         return "ERROR_MOD_NOT_FOUND";
    if (hr == HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND))
                                         return "ERROR_PROC_NOT_FOUND";
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
                                         return "ERROR_FILE_NOT_FOUND";
    if (hr == HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE))
                                         return "RPC_S_SERVER_UNAVAILABLE";
    if (hr == HRESULT_FROM_WIN32(ERROR_BAD_EXE_FORMAT))
                                         return "ERROR_BAD_EXE_FORMAT";
    if (hr == HRESULT_FROM_WIN32(ERROR_DLL_INIT_FAILED))
                                         return "ERROR_DLL_INIT_FAILED";
    return "UNKNOWN";
}

/* One line per entry, identical on stdout and in the file:
 *   COM-PROBE <tag> <OK|ERR> hr=0x%08X (<decimal>) <name> [<label> via <server>] */
static void ReportLine(FILE *out, const ProbeEntry *e, HRESULT hr)
{
    fprintf(out, "COM-PROBE %s %s hr=0x%08X (%d) %s [%s via %s]\n",
            e->tag, SUCCEEDED(hr) ? "OK" : "ERR",
            (unsigned int)hr, (int)hr, HrName(hr), e->label, e->server);
}

int main(void)
{
    char winDir[MAX_PATH];
    char outPath[MAX_PATH];
    FILE *f = NULL;
    HRESULT hrInit;
    int ok = 0, err = 0;
    size_t i;

    /* Output file: %WinDir%\Temp\com-probe.txt. WinDir comes from the
     * system, not a hard-coded drive letter: in PE it is X:\Windows,
     * on a dev box it is C:\Windows. If even that fails, stdout alone
     * still carries the verdict (input-probe.cmd types stdout too). */
    if (GetWindowsDirectoryA(winDir, MAX_PATH) != 0) {
        snprintf(outPath, sizeof(outPath),
                 "%s\\Temp\\com-probe.txt", winDir);
        f = fopen(outPath, "w");
    }
    if (f == NULL) {
        printf("COM-PROBE-FILE-ERR cannot open %%WinDir%%\\Temp\\com-probe.txt -- stdout only\n");
    }

    printf("[BEGIN com-probe]\n");
    if (f != NULL) { fprintf(f, "[BEGIN com-probe]\n"); }

    /* STA matches the Apartment in-proc servers (ClassicLangBar /
     * Language bar) and the way ctfmon itself initializes COM. */
    hrInit = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    printf("COM-PROBE COINIT %s hr=0x%08X (%d) %s\n",
           SUCCEEDED(hrInit) ? "OK" : "ERR",
           (unsigned int)hrInit, (int)hrInit, HrName(hrInit));
    if (f != NULL) {
        fprintf(f, "COM-PROBE COINIT %s hr=0x%08X (%d) %s\n",
                SUCCEEDED(hrInit) ? "OK" : "ERR",
                (unsigned int)hrInit, (int)hrInit, HrName(hrInit));
    }

    if (SUCCEEDED(hrInit)) {
        for (i = 0; i < sizeof(kEntries) / sizeof(kEntries[0]); ++i) {
            const ProbeEntry *e = &kEntries[i];
            IUnknown *unk = NULL;
            HRESULT hr = CoCreateInstance(&e->clsid, NULL, e->ctx,
                                          &kIID_IUnknown, (void **)&unk);
            if (SUCCEEDED(hr)) {
                ++ok;
                if (unk != NULL) { unk->lpVtbl->Release(unk); }
            } else {
                ++err;
            }
            ReportLine(stdout, e, hr);
            if (f != NULL) { ReportLine(f, e, hr); }
        }
        CoUninitialize();
    } else {
        /* CoInitializeEx failed: no activation was even attempted.
         * Still a verdict line, not silence -- the harness must see
         * that the probe itself could not start. */
        printf("COM-PROBE-SUMMARY ok=0 err=0 total=5 skipped=5 (CoInitializeEx failed)\n");
        if (f != NULL) {
            fprintf(f, "COM-PROBE-SUMMARY ok=0 err=0 total=5 skipped=5 (CoInitializeEx failed)\n");
        }
    }

    if (SUCCEEDED(hrInit)) {
        printf("COM-PROBE-SUMMARY ok=%d err=%d total=5\n", ok, err);
        if (f != NULL) { fprintf(f, "COM-PROBE-SUMMARY ok=%d err=%d total=5\n", ok, err); }
    }

    printf("[END com-probe]\n");
    if (f != NULL) {
        fprintf(f, "[END com-probe]\n");
        fclose(f);
        printf("COM-PROBE-FILE %s\n", outPath);
    }
    fflush(stdout);

    /* Deliberate: activation failure is data, not a process failure.
     * The verdict lives in the COM-PROBE lines; the exit code is
     * always 0 so a failing CLSID can never abort the probe chain
     * (input-probe.cmd must keep running to the [END input-probe]). */
    return 0;
}
