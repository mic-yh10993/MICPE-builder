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
 * headers: every CLSID/IID is a hand-written literal; the probe
 * requests IUnknown (repair-13) and IDispatch (repair-14 B), so there
 * is no SDK dependency beyond windows.h.
 *
 * Repair-14 B (run 132): two extra arms, because run 132 proved the
 * script engines mask the failure BOTH ways (VBScript 429, JScript
 * 0x800A01AD) while the IUnknown arm below is S_OK for 4/5 CLSIDs.
 * (a) IDispatch arm: script engines do not ask for IUnknown, they ask
 * for IDispatch -- so every entry is activated a second time requesting
 * IID_IDispatch (COM-PROBE-IDISPATCH lines). IUnknown OK + IDispatch
 * E_NOINTERFACE proves the class simply has no automation interface
 * and no script host can ever drive it: the script failures are a host
 * limitation, not COM damage. (b) DWM arm: LanguageBar is the one
 * E_FAIL (0x80004005) while its twin ClassicLangBar -- same server
 * (msutb.dll), same ThreadingModel (Apartment), registration identical
 * except one MenuTextPUI value -- is S_OK. Offline elimination
 * (repair-14 B) found no registration difference, and msutb.dll's
 * delay-load set (dwmapi.dll, msctf.dll, winsta.dll) is present in the
 * stock base image, so the probe reports DwmIsCompositionEnabled at
 * probe time (COM-PROBE-DWM line): composition OFF + E_FAIL keeps the
 * "LanguageBar construction needs live DWM composition" hypothesis
 * alive; composition ON + E_FAIL kills it.
 *
 * Repair-17 C extends the DWM arm with the mechanism, not just the
 * correlation. Offline import-table check (2026-12-10, objdump -p on
 * the round-4 offline msutb.dll): msutb.dll delay-loads exactly ONE
 * dwmapi function, DwmEnableBlurBehindWindow, plus MSCTF.dll
 * (TF_CreateLangBarMgr et al) and WINSTA.dll. If the LanguageBar
 * class (the glass bar, CLSID {540D8A8B...}) calls that blur function
 * during construction and treats its failure as fatal, then
 * composition OFF is sufficient to explain E_FAIL while the
 * ClassicLangBar (no blur) stays S_OK. The probe now measures the
 * call directly: it creates one hidden top-level window and calls
 * DwmEnableBlurBehindWindow on it (COM-PROBE-DWM-BLUR line, raw
 * HRESULT -- DWM_E_COMPOSITIONDISABLED is 0x80263001 when composition
 * is the missing prerequisite), plus a Toolhelp census of dwm.exe
 * itself (COM-PROBE-DWM-PROCESS line: composition OFF because dwm.exe
 * is not even running is structural, composition OFF with dwm.exe
 * resident is a state). Blur S_OK + LanguageBar E_FAIL kills the
 * blur hypothesis; blur 0x80263001 + E_FAIL keeps it alive with a
 * mechanism. No window is ever shown (WS_POPUP, never shown).
 *
 * Repair-17 C correction to the repair-14 D reading (run 136, CI
 * 48423309987): the audio-client phase below is fully green in run
 * 136 -- every AUD-CLIENT step S_OK, AUDIODG-AFTER-START present
 * pid=1284, AUDIODG-AFTER-STOP still present pid=1284, twice over
 * (stdout + file type-back). "audiodg never spawns" is therefore
 * REFUTED for a real WASAPI client; the remaining audio failure is
 * sndvol.exe itself, which the new tools/sndvol-watch/sndvol-watch.c
 * (§20) instruments with lifetime + exit code + module first-seen.
 * This file's audio phase is unchanged by repair-17 C.
 *
 * Repair-43 C deepens the LanguageBar E_FAIL (run 165: TIP OK,
 * MsCtfMonitor/ClassicLangBar OK, LanguageBar E_FAIL via
 * msutb.dll; ctfmon dies ~5s later -- LanguageBar construction
 * is the nearest known failure point). CoCreateInstance alone
 * cannot say WHERE inside msutb the E_FAIL is born, so this
 * round splits the activation into its real steps, all in
 * this probe process (no product file touched):
 *   - COM-PROBE-REG lines: the LanguageBar and ClassicLangBar
 *     CLSID subtrees read back value by value (InProcServer32
 *     default + ThreadingModel + every other value, subkey
 *     list) -- a registration difference the offline check
 *     missed would show as a line diff between the twins.
 *   - COM-PROBE-MODS-BEFORE/AFTER lines: GetModuleHandleA
 *     census (msutb/msctf/dwmapi/winsta/MsCtfMonitor) around
 *     each twin's activation -- which delay-loads the
 *     construction actually pulled in before failing.
 *   - COM-PROBE-DIRECT lines: LoadLibraryA(msutb.dll) ->
 *     DllGetClassObject(CLSID, IID_IClassFactory) ->
 *     IClassFactory::CreateInstance(IUnknown), raw HRESULT
 *     per step for both twins. DllGetClassObject OK +
 *     CreateInstance E_FAIL convicts construction itself;
 *     DllGetClassObject E_FAIL moves the fault earlier.
 *   - COM-PROBE-TF-LANGBARMGR line: msctf.dll's
 *     TF_CreateLangBarMgr called directly (msutb delay-loads
 *     it; the LanguageBar construction reaches the langbar
 *     manager through msctf). Its HRESULT separates "msctf
 *     cannot create the manager" from "msutb fails around a
 *     working manager".
 * Evidence only -- no fix is guessed here; a missing/askew
 * registration would be fixed narrowly in the hive round
 * with a read-back assertion, not from this probe.
 *
 * Repair-44: offline report C convicted the E_FAIL mechanism
 * (msutb CreateInstance returns its preset E_FAIL when the
 * internal tipbar gate returns FALSE -- gate A: msctf's
 * CtfActivated event unset; gate B: no tipbar on the calling
 * thread yet, structural for a bare CoCreateInstance). The
 * COM-PROBE-TIPBAR lines (RunTipbarDiscrim, after the
 * DIRECT/TF-LANGBARMGR segment, same thread) separate the
 * two gates: TF_IsLanguageBarEnabled direct, the raw
 * CtfActivated event state, GetPopupTipbar with a probe
 * owner window, then a same-thread LanguageBar retry. See
 * the RunTipbarDiscrim comment for the reading matrix.
 *
 * Run: no arguments. Prints two lines per CLSID to stdout AND

 * Repair-14 D adds a second phase AFTER the five CLSID probes (but
 * BEFORE the out-of-proc TIP entry, so a TIP stall can never delay
 * it): the audio-client path. Run 132 proved the enumerator activates
 * (S_OK) while sndvol still exits at once, so the breakpoint moved
 * downstream of activation; run 136 then completed the phase's own
 * verdict -- every step S_OK and audiodg present after Start (see
 * the repair-17 C correction above), so this phase now stands as the
 * proof that the audio engine works and the breakpoint is sndvol's
 * own startup, not the engine. This phase walks
 * the real stream path natively -- CoCreateInstance MMDeviceEnumerator
 * (CLSCTX_ALL, IID_IMMDeviceEnumerator) -> GetDefaultAudioEndpoint
 * (eRender, eConsole) -> IMMDevice::Activate(IID_IAudioClient) ->
 * GetMixFormat -> IAudioClient::Initialize(SHARED, 200 ms, mix format)
 * -> Start -- reporting the RAW HRESULT of every step, plus a
 * Toolhelp census of audiodg.exe before the first call, after Start,
 * and after Stop. If Start returns S_OK and audiodg appears, the
 * whole chain works and "audiodg never spawns" was only "no client
 * ever opened a stream"; if a step fails, its HRESULT names the
 * downstream breakpoint (e.g. AUDCLNT_E_SERVICE_NOT_RUNNING means
 * AudioSrv is not actually serving, AUDCLNT_E_ENDPOINT_CREATE_FAILED
 * means the engine could not be created for this endpoint).
 * Call order and vtable layouts follow FreeRDP's win_wasapi_start
 * (CoCreateInstance -> GetDefaultAudioEndpoint -> Activate ->
 * GetMixFormat -> Initialize -> GetService -> Start) and the AutoIt
 * WASAPI tag lists, which state the IAudioClient vtable order as
 * Initialize, GetBufferSize, GetStreamLatency, GetCurrentPadding,
 * IsFormatSupported, GetMixFormat, GetDevicePeriod, Start, Stop,
 * Reset, SetEventHandle, GetService. The probe renders nothing and
 * writes no samples: Start on an initialized shared-mode stream
 * plays silence, which is enough to make AudioSrv spawn audiodg.
 * to %WinDir%\Temp\com-probe.txt (input-probe.cmd section 18 runs it
 * and types the file back into input-probe.log): one COM-PROBE line
 * (IUnknown arm) and one COM-PROBE-IDISPATCH line (IDispatch arm),
 * plus one COM-PROBE-DWM line before the loop. Failure of an
 * activation is NORMAL OUTPUT, not a process failure: the exit code is
 * always 0, the verdict lives in the output lines.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h> /* repair-208aj: _wcsicmp */
#include <wctype.h> /* repair-208aj: towlower */
#include <locale.h>
#include <evntrace.h> /* repair-208ay SPP231 ETW */
#include <evntcons.h>
#include <wintrust.h> /* repair-208am: UTF-8 %ls emit */

#pragma comment(lib, "ole32.lib")
/* Repair-145: VARIANT/BSTR helpers for the InstallLicense
 * ExecMethod path live in oleaut32. */
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib") /* repair-43 C: Reg* read-back */
#pragma comment(lib, "crypt32.lib") /* repair-89: DPAPI machine-scope probe */
#pragma comment(lib, "ncrypt.lib") /* repair-92: CNG machine-key probe */

/* IUnknown IID, hand-written literal (so no uuid.lib is needed):
 * {00000000-0000-0000-C000-000000000046}. */
static const GUID kIID_IUnknown = {
    0x00000000, 0x0000, 0x0000,
    { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};

/* IID_IDispatch, hand-written literal (repair-14 B: this is the
 * interface the script engines actually request, unlike the IUnknown
 * this probe asked for in repair-13):
 * {00020400-0000-0000-C000-000000000046}. */
static const GUID kIID_IDispatch = {
    0x00020400, 0x0000, 0x0000,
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
    if (hr == E_FAIL)                    return "E_FAIL";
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
    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND))
                                         return "ERROR_NOT_FOUND";
    if (hr == HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE))
                                         return "RPC_S_SERVER_UNAVAILABLE";
    if (hr == HRESULT_FROM_WIN32(ERROR_BAD_EXE_FORMAT))
                                         return "ERROR_BAD_EXE_FORMAT";
    if (hr == HRESULT_FROM_WIN32(ERROR_DLL_INIT_FAILED))
                                         return "ERROR_DLL_INIT_FAILED";
    if (hr == (HRESULT)0x80263001)       return "DWM_E_COMPOSITIONDISABLED";
    /* AUDCLNT_E_* (audioclient.h: MAKE_HRESULT(SEVERITY_ERROR,
     * FACILITY_AUDCLNT = 0x889, N), i.e. 0x88890000 | N). Each value
     * below was verified 2026-12-09 against one constant page of the
     * windows-sys 0.59.0 crate (generated from Microsoft's own
     * metadata; decimal i32 shown, converted to hex here):
     * NOT_INITIALIZED -2004287487 = 0x88890001,
     * ALREADY_INITIALIZED -2004287486 = 0x88890002,
     * WRONG_ENDPOINT_TYPE -2004287485 = 0x88890003,
     * DEVICE_INVALIDATED -2004287484 = 0x88890004 (also two
     * independent web sources), NOT_STOPPED -2004287483 = 0x88890005,
     * UNSUPPORTED_FORMAT -2004287480 = 0x88890008,
     * DEVICE_IN_USE -2004287478 = 0x8889000A,
     * ENDPOINT_CREATE_FAILED -2004287473 = 0x8889000F,
     * SERVICE_NOT_RUNNING -2004287472 = 0x88890010. */
    if (hr == (HRESULT)0x88890001)       return "AUDCLNT_E_NOT_INITIALIZED";
    if (hr == (HRESULT)0x88890002)       return "AUDCLNT_E_ALREADY_INITIALIZED";
    if (hr == (HRESULT)0x88890003)       return "AUDCLNT_E_WRONG_ENDPOINT_TYPE";
    if (hr == (HRESULT)0x88890004)       return "AUDCLNT_E_DEVICE_INVALIDATED";
    if (hr == (HRESULT)0x88890005)       return "AUDCLNT_E_NOT_STOPPED";
    if (hr == (HRESULT)0x88890008)       return "AUDCLNT_E_UNSUPPORTED_FORMAT";
    if (hr == (HRESULT)0x8889000A)       return "AUDCLNT_E_DEVICE_IN_USE";
    if (hr == (HRESULT)0x8889000F)       return "AUDCLNT_E_ENDPOINT_CREATE_FAILED";
    if (hr == (HRESULT)0x88890010)       return "AUDCLNT_E_SERVICE_NOT_RUNNING";
    return "UNKNOWN";
}

/* One line per entry, identical on stdout and in the file:
 *   <prefix> <tag> <OK|ERR> hr=0x%08X (<decimal>) <name> [<label> via <server>]
 * prefix is "COM-PROBE" for the IUnknown arm (repair-13) and
 * "COM-PROBE-IDISPATCH" for the IDispatch arm (repair-14 B). */
static void ReportLine(FILE *out, const char *prefix, const ProbeEntry *e, HRESULT hr)
{
    fprintf(out, "%s %s %s hr=0x%08X (%d) %s [%s via %s]\n",
            prefix, e->tag, SUCCEEDED(hr) ? "OK" : "ERR",
            (unsigned int)hr, (int)hr, HrName(hr), e->label, e->server);
}

/* ---- Repair-14 D: audio-client path (downstream of activation) ----
 * Hand-written GUIDs, vtables and WAVEFORMATEX -- same rule as the
 * CLSID table above: no mmdeviceapi.h / audioclient.h, so the probe
 * keeps building with only windows.h + objbase.h + tlhelp32.h.
 *
 * GUIDs (verified 2026-12-09, three shipped codebases agree --
 * FreeRDP win_wasapi.c + wf_wasapi.c, SDL's WASAPI backend, AutoIt
 * WASAPI tag lists; the enumerator IID ends in ...17E6, NOT ...BEB9):
 *   IID_IMMDeviceEnumerator {A95664D2-9614-4F35-A746-DE8DB63617E6}
 *   IID_IMMDevice           {D666063F-1587-4E43-81F1-B948E807363F}
 *   IID_IAudioClient        {1CB9AD4C-DBFA-4C32-B178-C2F568A703B2}
 * Vtable orders (AutoIt WASAPI tag lists state them in declaration
 * order; they match audioclient.h / mmdeviceapi.h):
 *   IMMDeviceEnumerator: EnumAudioEndpoints, GetDefaultAudioEndpoint,
 *     GetDevice, RegisterEndpointNotificationCallback,
 *     UnregisterEndpointNotificationCallback.
 *   IMMDevice: Activate, OpenPropertyStore, GetId, GetState.
 *   IAudioClient: Initialize, GetBufferSize, GetStreamLatency,
 *     GetCurrentPadding, IsFormatSupported, GetMixFormat,
 *     GetDevicePeriod, Start, Stop, Reset, SetEventHandle, GetService.
 * Only the methods the probe calls need to be exactly right, but the
 * full tables are declared so a wrong order cannot silently shift a
 * later slot. */
static const GUID kIID_IMMDeviceEnumerator = {
    0xA95664D2, 0x9614, 0x4F35,
    { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 }
};
static const GUID kIID_IMMDevice = {
    0xD666063F, 0x1587, 0x4E43,
    { 0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F }
};
static const GUID kIID_IAudioClient = {
    0x1CB9AD4C, 0xDBFA, 0x4C32,
    { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 }
};

/* WAVEFORMATEX, hand-written (mmsystem.h is not included):
 * wFormatTag, nChannels, nSamplesPerSec, nAvgBytesPerSec,
 * nBlockAlign, wBitsPerSample, cbSize. */
typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} ProbeWaveFormatEx;

typedef struct IMMDeviceEnumeratorVtbl IMMDeviceEnumeratorVtbl;
typedef struct IMMDeviceEnumerator {
    const IMMDeviceEnumeratorVtbl *lpVtbl;
} IMMDeviceEnumerator;
typedef struct IMMDeviceVtbl IMMDeviceVtbl;
typedef struct IMMDevice {
    const IMMDeviceVtbl *lpVtbl;
} IMMDevice;
typedef struct IAudioClientVtbl IAudioClientVtbl;
typedef struct IAudioClient {
    const IAudioClientVtbl *lpVtbl;
} IAudioClient;

struct IMMDeviceEnumeratorVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMMDeviceEnumerator *This, REFIID riid, void **ppvObject);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMMDeviceEnumerator *This);
    ULONG (STDMETHODCALLTYPE *Release)(IMMDeviceEnumerator *This);
    HRESULT (STDMETHODCALLTYPE *EnumAudioEndpoints)(IMMDeviceEnumerator *This, DWORD dataFlow, DWORD dwStateMask, void **ppDevices);
    HRESULT (STDMETHODCALLTYPE *GetDefaultAudioEndpoint)(IMMDeviceEnumerator *This, DWORD dataFlow, DWORD role, IMMDevice **ppEndpoint);
    HRESULT (STDMETHODCALLTYPE *GetDevice)(IMMDeviceEnumerator *This, LPCWSTR pwstrId, IMMDevice **ppDevice);
    HRESULT (STDMETHODCALLTYPE *RegisterEndpointNotificationCallback)(IMMDeviceEnumerator *This, void *pClient);
    HRESULT (STDMETHODCALLTYPE *UnregisterEndpointNotificationCallback)(IMMDeviceEnumerator *This, void *pClient);
};

struct IMMDeviceVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMMDevice *This, REFIID riid, void **ppvObject);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMMDevice *This);
    ULONG (STDMETHODCALLTYPE *Release)(IMMDevice *This);
    HRESULT (STDMETHODCALLTYPE *Activate)(IMMDevice *This, REFIID iid, DWORD dwClsCtx, void *pActivationParams, void **ppInterface);
    HRESULT (STDMETHODCALLTYPE *OpenPropertyStore)(IMMDevice *This, DWORD stgmAccess, void **ppProperties);
    HRESULT (STDMETHODCALLTYPE *GetId)(IMMDevice *This, LPWSTR *ppstrId);
    HRESULT (STDMETHODCALLTYPE *GetState)(IMMDevice *This, DWORD *pdwState);
};

struct IAudioClientVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAudioClient *This, REFIID riid, void **ppvObject);
    ULONG (STDMETHODCALLTYPE *AddRef)(IAudioClient *This);
    ULONG (STDMETHODCALLTYPE *Release)(IAudioClient *This);
    HRESULT (STDMETHODCALLTYPE *Initialize)(IAudioClient *This, DWORD ShareMode, DWORD StreamFlags, LONGLONG hnsBufferDuration, LONGLONG hnsPeriodicity, const ProbeWaveFormatEx *pFormat, const GUID *AudioSessionGuid);
    HRESULT (STDMETHODCALLTYPE *GetBufferSize)(IAudioClient *This, UINT32 *pNumBufferFrames);
    HRESULT (STDMETHODCALLTYPE *GetStreamLatency)(IAudioClient *This, LONGLONG *phnsLatency);
    HRESULT (STDMETHODCALLTYPE *GetCurrentPadding)(IAudioClient *This, UINT32 *pNumPaddingFrames);
    HRESULT (STDMETHODCALLTYPE *IsFormatSupported)(IAudioClient *This, DWORD ShareMode, const ProbeWaveFormatEx *pFormat, ProbeWaveFormatEx **ppClosestMatch);
    HRESULT (STDMETHODCALLTYPE *GetMixFormat)(IAudioClient *This, ProbeWaveFormatEx **ppDeviceFormat);
    HRESULT (STDMETHODCALLTYPE *GetDevicePeriod)(IAudioClient *This, LONGLONG *phnsDefaultDevicePeriod, LONGLONG *phnsMinimumDevicePeriod);
    HRESULT (STDMETHODCALLTYPE *Start)(IAudioClient *This);
    HRESULT (STDMETHODCALLTYPE *Stop)(IAudioClient *This);
    HRESULT (STDMETHODCALLTYPE *Reset)(IAudioClient *This);
    HRESULT (STDMETHODCALLTYPE *SetEventHandle)(IAudioClient *This, HANDLE eventHandle);
    HRESULT (STDMETHODCALLTYPE *GetService)(IAudioClient *This, REFIID riid, void **ppv);
};

/* Process census via a Toolhelp process snapshot. Returns 1 if a
 * process named exeName is resident (its PID in *pidOut when given),
 * 0 if not, -1 if the snapshot itself failed. Repair-14 D introduced
 * it as AudiodgPresent; repair-17 C generalized it so the DWM arm
 * can census dwm.exe with the same call. */
static int ProcessPresent(const char *exeName, DWORD *pidOut)
{
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    int found = 0;
    if (h == INVALID_HANDLE_VALUE) {
        return -1;
    }
    pe.dwSize = sizeof(pe);
    if (Process32First(h, &pe)) {
        do {
            if (lstrcmpiA(pe.szExeFile, exeName) == 0) {
                found = 1;
                if (pidOut != NULL) {
                    *pidOut = pe.th32ProcessID;
                }
                break;
            }
        } while (Process32Next(h, &pe));
    }
    CloseHandle(h);
    return found;
}

/* One audio-path line, identical on stdout and in the file:
 *   AUD-CLIENT <STEP> <OK|ERR> hr=0x%08X (<decimal>) <name> */
static void EmitAudio(FILE *f, const char *step, HRESULT hr)
{
    printf("AUD-CLIENT %s %s hr=0x%08X (%d) %s\n",
           step, SUCCEEDED(hr) ? "OK" : "ERR",
           (unsigned int)hr, (int)hr, HrName(hr));
    if (f != NULL) {
        fprintf(f, "AUD-CLIENT %s %s hr=0x%08X (%d) %s\n",
                step, SUCCEEDED(hr) ? "OK" : "ERR",
                (unsigned int)hr, (int)hr, HrName(hr));
    }
}

/* One audiodg census line, identical on stdout and in the file:
 *   AUDIODG-<WHEN> present pid=<pid> | absent | snapshot-failed */
static void EmitAudiodg(FILE *f, const char *when)
{
    DWORD pid = 0;
    int present = ProcessPresent("audiodg.exe", &pid);
    if (present > 0) {
        printf("AUDIODG-%s present pid=%lu\n", when, (unsigned long)pid);
        if (f != NULL) {
            fprintf(f, "AUDIODG-%s present pid=%lu\n", when, (unsigned long)pid);
        }
    } else if (present == 0) {
        printf("AUDIODG-%s absent\n", when);
        if (f != NULL) {
            fprintf(f, "AUDIODG-%s absent\n", when);
        }
    } else {
        printf("AUDIODG-%s snapshot-failed\n", when);
        if (f != NULL) {
            fprintf(f, "AUDIODG-%s snapshot-failed\n", when);
        }
    }
}

/* The audio-client path. Runs after the four in-proc CLSID probes and
 * before the TIP entry (main calls it there). Each step stops the
 * chain on failure -- the summary names the step it reached, so a
 * missing later line is never ambiguous with a skipped one. The
 * process exit code stays 0 throughout: a failed step is data.
 * No samples are ever written: Start on an initialized shared-mode
 * stream plays silence, which is all AudioSrv needs to spawn
 * audiodg. hnsBufferDuration 2000000 (200 ms) copies FreeRDP's
 * win_wasapi_start, a shipped caller of this exact sequence. */
static void RunAudioClientProbe(FILE *f)
{
    IMMDeviceEnumerator *enumerator = NULL;
    IMMDevice *device = NULL;
    IAudioClient *client = NULL;
    ProbeWaveFormatEx *mix = NULL;
    HRESULT hr;
    const char *reached = "NOT-STARTED";
    int audiodgAfterStart = -1;
    DWORD pidAfterStart = 0;

    printf("[BEGIN audio-client]\n");
    if (f != NULL) { fprintf(f, "[BEGIN audio-client]\n"); }

    /* Baseline: audiodg is demand-started, so absent here is normal
     * and is NOT read as a fault -- it only matters as the "before"
     * half of the after-Start comparison. */
    EmitAudiodg(f, "BEFORE");

    hr = CoCreateInstance(&kEntries[0].clsid, NULL, CLSCTX_ALL,
                          &kIID_IMMDeviceEnumerator, (void **)&enumerator);
    /* kEntries[0] is the MMDeviceEnumerator CLSID (same literal as
     * the COM-PROBE table above, not a second copy of the GUID). */
    EmitAudio(f, "ENUMERATOR", hr);
    if (FAILED(hr)) {
        reached = "ENUMERATOR";
        goto done;
    }

    /* eRender = 0, eConsole = 0. */
    hr = enumerator->lpVtbl->GetDefaultAudioEndpoint(enumerator, 0, 0, &device);
    EmitAudio(f, "DEFAULT-ENDPOINT", hr);
    if (FAILED(hr)) {
        reached = "DEFAULT-ENDPOINT";
        goto done;
    }

    hr = device->lpVtbl->Activate(device, &kIID_IAudioClient, CLSCTX_ALL,
                                  NULL, (void **)&client);
    EmitAudio(f, "ACTIVATE", hr);
    if (FAILED(hr)) {
        reached = "ACTIVATE";
        goto done;
    }

    hr = client->lpVtbl->GetMixFormat(client, &mix);
    EmitAudio(f, "MIX-FORMAT", hr);
    if (FAILED(hr)) {
        reached = "MIX-FORMAT";
        goto done;
    }
    printf("AUD-CLIENT MIX-FORMAT-DETAIL tag=0x%04X ch=%u rate=%lu Hz bits=%u\n",
           (unsigned int)mix->wFormatTag, (unsigned int)mix->nChannels,
           (unsigned long)mix->nSamplesPerSec,
           (unsigned int)mix->wBitsPerSample);
    if (f != NULL) {
        fprintf(f, "AUD-CLIENT MIX-FORMAT-DETAIL tag=0x%04X ch=%u rate=%lu Hz bits=%u\n",
                (unsigned int)mix->wFormatTag, (unsigned int)mix->nChannels,
                (unsigned long)mix->nSamplesPerSec,
                (unsigned int)mix->wBitsPerSample);
    }

    /* AUDCLNT_SHAREMODE_SHARED = 0, StreamFlags = 0, hnsPeriodicity
     * = 0 (shared mode ignores it), AudioSessionGuid = NULL. */
    hr = client->lpVtbl->Initialize(client, 0, 0, 2000000, 0, mix, NULL);
    EmitAudio(f, "INITIALIZE", hr);
    if (FAILED(hr)) {
        reached = "INITIALIZE";
        goto done;
    }

    hr = client->lpVtbl->Start(client);
    EmitAudio(f, "START", hr);
    if (FAILED(hr)) {
        reached = "START";
        goto done;
    }
    reached = "START";

    /* Give AudioSrv time to spawn audiodg, then census. Two seconds
     * is generous: on a healthy system the spawn is immediate. */
    Sleep(2000);
    audiodgAfterStart = ProcessPresent("audiodg.exe", &pidAfterStart);
    EmitAudiodg(f, "AFTER-START");

    hr = client->lpVtbl->Stop(client);
    EmitAudio(f, "STOP", hr);
    Sleep(500);
    EmitAudiodg(f, "AFTER-STOP");

done:
    if (mix != NULL) {
        CoTaskMemFree(mix);
    }
    if (client != NULL) {
        client->lpVtbl->Release(client);
    }
    if (device != NULL) {
        device->lpVtbl->Release(device);
    }
    if (enumerator != NULL) {
        enumerator->lpVtbl->Release(enumerator);
    }
    printf("AUD-CLIENT-SUMMARY reached=%s audiodg_after_start=%s\n",
           reached,
           audiodgAfterStart > 0 ? "present" :
           (audiodgAfterStart == 0 ? "absent" : "unknown"));
    if (f != NULL) {
        fprintf(f, "AUD-CLIENT-SUMMARY reached=%s audiodg_after_start=%s\n",
                reached,
                audiodgAfterStart > 0 ? "present" :
                (audiodgAfterStart == 0 ? "absent" : "unknown"));
    }
    printf("[END audio-client]\n");
    if (f != NULL) { fprintf(f, "[END audio-client]\n"); }
}

/* ---- Repair-17 C: DWM blur mechanism probe ----
 * DWM_BLURBEHIND, hand-written (dwmapi.h is NOT included -- the
 * include list stays windows.h + objbase.h + initguid.h +
 * tlhelp32.h + stdio.h, same rule as the audio GUIDs/vtables):
 * dwFlags, fEnable, hRgnBlur, fTransitionOnMaximized.
 * DWM_BB_ENABLE = 0x00000001. The window is a hidden top-level
 * WS_POPUP with no visible style: DwmEnableBlurBehindWindow requires
 * a top-level window, and nothing is ever shown. */
typedef struct {
    DWORD dwFlags;
    BOOL fEnable;
    HRGN hRgnBlur;
    BOOL fTransitionOnMaximized;
} ProbeBlurBehind;

static LRESULT CALLBACK BlurWndProc(HWND hwnd, UINT msg,
                                    WPARAM wp, LPARAM lp)
{
    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* One DWM-PROCESS line + one DWM-BLUR line, identical on stdout and
 * in the file. Called from the DWM arm in main() while dwmapi.dll
 * is still loaded (hDwm); a NULL hDwm means the caller already
 * reported the load failure and skips this. */
static void ReportDwmExtras(FILE *f, HMODULE hDwm)
{
    typedef HRESULT (WINAPI *PFN_DwmEnableBlurBehindWindow)(
        HWND hwnd, const ProbeBlurBehind *pBlurBehind);
    DWORD dwmPid = 0;
    int dwmPresent = ProcessPresent("dwm.exe", &dwmPid);
    PFN_DwmEnableBlurBehindWindow pfnBlur;
    WNDCLASSA wc;
    ATOM cls = 0;
    HWND hwnd = NULL;

    if (dwmPresent > 0) {
        printf("COM-PROBE-DWM-PROCESS present pid=%lu\n",
               (unsigned long)dwmPid);
        if (f != NULL) {
            fprintf(f, "COM-PROBE-DWM-PROCESS present pid=%lu\n",
                    (unsigned long)dwmPid);
        }
    } else if (dwmPresent == 0) {
        printf("COM-PROBE-DWM-PROCESS absent\n");
        if (f != NULL) {
            fprintf(f, "COM-PROBE-DWM-PROCESS absent\n");
        }
    } else {
        printf("COM-PROBE-DWM-PROCESS snapshot-failed\n");
        if (f != NULL) {
            fprintf(f, "COM-PROBE-DWM-PROCESS snapshot-failed\n");
        }
    }

    pfnBlur = (PFN_DwmEnableBlurBehindWindow)
        GetProcAddress(hDwm, "DwmEnableBlurBehindWindow");
    if (pfnBlur == NULL) {
        DWORD gle = GetLastError();
        printf("COM-PROBE-DWM-BLUR ERR proc-missing gle=0x%08X (%u)\n",
               (unsigned int)gle, (unsigned int)gle);
        if (f != NULL) {
            fprintf(f, "COM-PROBE-DWM-BLUR ERR proc-missing gle=0x%08X (%u)\n",
                    (unsigned int)gle, (unsigned int)gle);
        }
        return;
    }
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = BlurWndProc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "ComProbeBlur";
    cls = RegisterClassA(&wc);
    if (cls == 0) {
        DWORD gle = GetLastError();
        printf("COM-PROBE-DWM-BLUR ERR class-register gle=0x%08X (%u)\n",
               (unsigned int)gle, (unsigned int)gle);
        if (f != NULL) {
            fprintf(f, "COM-PROBE-DWM-BLUR ERR class-register gle=0x%08X (%u)\n",
                    (unsigned int)gle, (unsigned int)gle);
        }
        return;
    }
    hwnd = CreateWindowExA(0, "ComProbeBlur", "", WS_POPUP,
                           0, 0, 1, 1, NULL, NULL, NULL, NULL);
    if (hwnd == NULL) {
        DWORD gle = GetLastError();
        printf("COM-PROBE-DWM-BLUR ERR window-create gle=0x%08X (%u)\n",
               (unsigned int)gle, (unsigned int)gle);
        if (f != NULL) {
            fprintf(f, "COM-PROBE-DWM-BLUR ERR window-create gle=0x%08X (%u)\n",
                    (unsigned int)gle, (unsigned int)gle);
        }
        UnregisterClassA("ComProbeBlur", GetModuleHandleA(NULL));
        return;
    }
    {
        ProbeBlurBehind bb;
        HRESULT hrBlur;
        bb.dwFlags = 0x00000001; /* DWM_BB_ENABLE */
        bb.fEnable = TRUE;
        bb.hRgnBlur = NULL;
        bb.fTransitionOnMaximized = FALSE;
        hrBlur = pfnBlur(hwnd, &bb);
        printf("COM-PROBE-DWM-BLUR %s hr=0x%08X (%d) %s\n",
               SUCCEEDED(hrBlur) ? "OK" : "ERR",
               (unsigned int)hrBlur, (int)hrBlur, HrName(hrBlur));
        if (f != NULL) {
            fprintf(f, "COM-PROBE-DWM-BLUR %s hr=0x%08X (%d) %s\n",
                    SUCCEEDED(hrBlur) ? "OK" : "ERR",
                    (unsigned int)hrBlur, (int)hrBlur, HrName(hrBlur));
        }
    }
    DestroyWindow(hwnd);
    UnregisterClassA("ComProbeBlur", GetModuleHandleA(NULL));
}


/* ---- Repair-43 C: LanguageBar E_FAIL mechanism forensics ----
 * IID_IClassFactory {00000001-0000-0000-C000-000000000046},
 * hand-written like every other GUID in this file. The
 * IClassFactory type itself comes from the SDK (objbase.h
 * pulls unknwn.h); a hand-written struct redefinition here
 * failed CI with C2011 (run 166), so only the GUID is ours.
 * Only CreateInstance is called, via lpVtbl. */
static const GUID kIID_IClassFactory = {
    0x00000001, 0x0000, 0x0000,
    { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};

/* One forensic line, identical on stdout and in the file. */
static void EmitLang(FILE *f, const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        /* Repair-208am: run 399 -- a %ls argument holding
         * Chinese text made vsnprintf fail outright in the
         * C locale, so the whole line vanished (WMP220
         * dialog TOP/CHILD). main() now sets the UTF-8
         * locale; if a conversion still fails, emit the
         * format string itself so the evidence line's
         * existence and shape survive. */
        snprintf(buf, sizeof(buf),
                 "COM-PROBE-EMITFAIL fmt=%.200s", fmt);
    }
    printf("%s\n", buf);
    fflush(stdout);
    if (f != NULL) {
        fprintf(f, "%s\n", buf);
        /* Repair-74: flush per line -- run 208's com-probe.txt
         * lost the whole TF/TIPBAR/DEFVIEW tail, consistent
         * with a crash discarding the stdio buffer. */
        fflush(f);
    }
}

/* Repair-208am: wide -> UTF-8 for the convicted title/
 * text lines, independent of the CRT locale. Rotating
 * static buffers so one EmitLang call can convert several
 * arguments. WideCharToMultiByte is kernel32 (already
 * linked); CP_UTF8=65001. */
static const char *Utf8W(const wchar_t *w)
{
    static char bufs[4][768];
    static int slot = 0;
    char *dst;
    int n;
    if (w == NULL) return "";
    dst = bufs[slot];
    slot = (slot + 1) & 3;
    n = WideCharToMultiByte(65001, 0, w, -1, dst,
                            (int)sizeof(bufs[0]), NULL, NULL);
    if (n <= 0) {
        /* Truncation fallback: convert a bounded prefix. */
        wchar_t tmp[160];
        lstrcpynW(tmp, w, 160);
        n = WideCharToMultiByte(65001, 0, tmp, -1, dst,
                                (int)sizeof(bufs[0]), NULL, NULL);
        if (n <= 0) dst[0] = 0;
    }
    return dst;
}

/* CLSID subtree read-back: subkey names + every value of the
 * CLSID key and of InProcServer32. String values print
 * verbatim (truncated); non-string values print type+size.
 * A missing key is a line, never silence. */
static void ReportClsidReg(FILE *f, const char *tag, const char *clsidText)
{
    char keyPath[160];
    HKEY hClsid = NULL;
    LONG rc;
    DWORD idx = 0;
    snprintf(keyPath, sizeof(keyPath), "CLSID\\%s", clsidText);
    rc = RegOpenKeyExA(HKEY_CLASSES_ROOT, keyPath, 0, KEY_READ, &hClsid);
    if (rc != ERROR_SUCCESS) {
        EmitLang(f, "COM-PROBE-REG %s CLSID-KEY MISSING rc=%ld", tag, (long)rc);
        return;
    }
    for (idx = 0; idx < 16; idx++) {
        char subName[128];
        DWORD subLen = sizeof(subName);
        rc = RegEnumKeyExA(hClsid, idx, subName, &subLen,
                           NULL, NULL, NULL, NULL);
        if (rc != ERROR_SUCCESS) {
            break;
        }
        EmitLang(f, "COM-PROBE-REG %s SUBKEY %s", tag, subName);
    }
    {
        const char *subs[2];
        int si = 0;
        subs[0] = "";
        subs[1] = "InProcServer32";
        for (si = 0; si < 2; si++) {
            HKEY hSub = NULL;
            const char *subLabel = subs[si][0] == '\0' ? "(CLSID)" : subs[si];
            if (subs[si][0] == '\0') {
                hSub = hClsid;
            } else {
                rc = RegOpenKeyExA(hClsid, subs[si], 0, KEY_READ, &hSub);
                if (rc != ERROR_SUCCESS) {
                    EmitLang(f, "COM-PROBE-REG %s %s MISSING rc=%ld",
                             tag, subLabel, (long)rc);
                    continue;
                }
            }
            for (idx = 0; idx < 16; idx++) {
                char valName[128];
                DWORD valLen = sizeof(valName);
                DWORD valType = 0;
                BYTE valData[256];
                DWORD valSize = sizeof(valData);
                rc = RegEnumValueA(hSub, idx, valName, &valLen,
                                   NULL, &valType, valData, &valSize);
                if (rc != ERROR_SUCCESS) {
                    break;
                }
                if (valType == REG_SZ || valType == REG_EXPAND_SZ) {
                    valData[valSize < sizeof(valData) ? valSize
                                                      : sizeof(valData) - 1] = '\0';
                    EmitLang(f, "COM-PROBE-REG %s %s %s=%s",
                             tag, subLabel,
                             valName[0] == '\0' ? "(Default)" : valName,
                             (const char *)valData);
                } else {
                    EmitLang(f, "COM-PROBE-REG %s %s %s type=%lu size=%lu",
                             tag, subLabel,
                             valName[0] == '\0' ? "(Default)" : valName,
                             (unsigned long)valType,
                             (unsigned long)valSize);
                }
            }
            if (subs[si][0] != '\0') {
                RegCloseKey(hSub);
            }
        }
    }
    RegCloseKey(hClsid);
}

/* Module census in THIS process: which of the CTF delay-load
 * set is resident at this instant. */
static void ReportMods(FILE *f, const char *when, const char *tag)
{
    EmitLang(f, "COM-PROBE-MODS-%s %s msutb=%d msctf=%d dwmapi=%d winsta=%d MsCtfMonitor=%d",
             when, tag,
             GetModuleHandleA("msutb.dll") != NULL ? 1 : 0,
             GetModuleHandleA("msctf.dll") != NULL ? 1 : 0,
             GetModuleHandleA("dwmapi.dll") != NULL ? 1 : 0,
             GetModuleHandleA("winsta.dll") != NULL ? 1 : 0,
             GetModuleHandleA("MsCtfMonitor.dll") != NULL ? 1 : 0);
}

/* Direct activation split: LoadLibrary -> DllGetClassObject
 * -> CreateInstance, raw HRESULT per step. The DLL is freed
 * only after both twins are done by the caller keeping the
 * handle; here each call loads (refcounted) and frees. */
static void ReportDirect(FILE *f, const ProbeEntry *e)
{
    typedef HRESULT (WINAPI *PFN_DllGetClassObject)(REFCLSID rclsid,
                                                    REFIID riid,
                                                    LPVOID *ppv);
    HMODULE hMsutb = LoadLibraryA("msutb.dll");
    PFN_DllGetClassObject pfn = NULL;
    IClassFactory *factory = NULL;
    IUnknown *unk = NULL;
    HRESULT hrLoad = S_OK;
    HRESULT hrGet = E_FAIL;
    HRESULT hrCreate = E_FAIL;
    if (hMsutb == NULL) {
        hrLoad = HRESULT_FROM_WIN32(GetLastError());
        EmitLang(f, "COM-PROBE-DIRECT %s load ERR hr=0x%08X %s",
                 e->tag, (unsigned int)hrLoad, HrName(hrLoad));
        return;
    }
    pfn = (PFN_DllGetClassObject)GetProcAddress(hMsutb,
                                                "DllGetClassObject");
    if (pfn == NULL) {
        hrGet = HRESULT_FROM_WIN32(GetLastError());
        EmitLang(f, "COM-PROBE-DIRECT %s load OK getclass ERR hr=0x%08X %s (proc missing)",
                 e->tag, (unsigned int)hrGet, HrName(hrGet));
        FreeLibrary(hMsutb);
        return;
    }
    hrGet = pfn(&e->clsid, &kIID_IClassFactory, (void **)&factory);
    if (SUCCEEDED(hrGet) && factory != NULL) {
        hrCreate = factory->lpVtbl->CreateInstance(
            factory, NULL, &kIID_IUnknown, (void **)&unk);
        if (unk != NULL) {
            unk->lpVtbl->Release(unk);
        }
        factory->lpVtbl->Release(factory);
        EmitLang(f, "COM-PROBE-DIRECT %s load OK getclass OK hr=0x%08X create %s hr=0x%08X %s",
                 e->tag, (unsigned int)hrGet,
                 SUCCEEDED(hrCreate) ? "OK" : "ERR",
                 (unsigned int)hrCreate, HrName(hrCreate));
    } else {
        EmitLang(f, "COM-PROBE-DIRECT %s load OK getclass ERR hr=0x%08X %s",
                 e->tag, (unsigned int)hrGet, HrName(hrGet));
    }
    FreeLibrary(hMsutb);
}

/* msctf's TF_CreateLangBarMgr, called directly: the manager
 * the LanguageBar construction reaches through msctf. */
static void ReportTfLangBarMgr(FILE *f)
{
    typedef HRESULT (WINAPI *PFN_TF_CreateLangBarMgr)(void **ppMgr);
    HMODULE hMsctf = LoadLibraryA("msctf.dll");
    PFN_TF_CreateLangBarMgr pfn = NULL;
    void *mgr = NULL;
    HRESULT hr;
    if (hMsctf == NULL) {
        hr = HRESULT_FROM_WIN32(GetLastError());
        EmitLang(f, "COM-PROBE-TF-LANGBARMGR ERR msctf-load hr=0x%08X %s",
                 (unsigned int)hr, HrName(hr));
        return;
    }
    pfn = (PFN_TF_CreateLangBarMgr)GetProcAddress(
        hMsctf, "TF_CreateLangBarMgr");
    if (pfn == NULL) {
        hr = HRESULT_FROM_WIN32(GetLastError());
        EmitLang(f, "COM-PROBE-TF-LANGBARMGR ERR proc-missing hr=0x%08X %s",
                 (unsigned int)hr, HrName(hr));
        FreeLibrary(hMsctf);
        return;
    }
    hr = pfn(&mgr);
    EmitLang(f, "COM-PROBE-TF-LANGBARMGR %s hr=0x%08X %s mgr=%s",
             SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
             HrName(hr), mgr != NULL ? "nonnull" : "null");
    if (mgr != NULL) {
        ((IUnknown *)mgr)->lpVtbl->Release((IUnknown *)mgr);
    }
    FreeLibrary(hMsctf);
}

/* ---- Repair-72: TSF thread-manager / profile discriminator ----
 * Run 206: ctfmon stays alive (no failfast since run 183) yet
 * notepad still commits Latin only -- the failure moved from
 * "ctfmon dies" to "the zh-CN TIP profile never activates on
 * the app thread". This runs the activation sequence a real
 * app performs, on this STA thread, and reports each step:
 *   TF_CreateThreadMgr -> ITfThreadMgr::Activate (vtable
 *   slot 3) -> CreateDocumentMgr (slot 5);
 *   ITfInputProcessorProfiles (CLSID_TF_InputProcessorProfiles
 *   {33C53A50-F456-4884-B049-85FD643ECFED}, IID
 *   {1F02C6D5-7842-4585-AE53-97DFFB80A1D8}) GetActiveProfile
 *   (slot 11) for GUID_CAT_TIP_KEYBOARD
 *   {34745C63-B2F0-4784-8B67-5E12C8701A31} langid 0x0804, then
 *   ActivateProfile (slot 10) for the ChsIME TIP CLSID
 *   {81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E} (the CLSID the
 *   builder seeds; Edit-MICPEHives.ps1 repair-3).
 * A profile whose clsid is not the TIP, or ActivateProfile
 * failing, convicts the profile-activation layer; all-OK
 * here with notepad still Latin convicts the ctfmon server
 * side (profile active but no candidate UI served). */
static void ReportTfThreadMgr(FILE *f)
{
    static const GUID kClsidProfiles =
        {0x33C53A50, 0xF456, 0x4884, {0xB0, 0x49, 0x85, 0xFD, 0x64, 0x3E, 0xCF, 0xED}};
    static const GUID kIidProfiles =
        {0x1F02C6D5, 0x7842, 0x4585, {0xAE, 0x53, 0x97, 0xDF, 0xFB, 0x80, 0xA1, 0xD8}};
    static const GUID kCatTipKeyboard =
        {0x34745C63, 0xB2F0, 0x4784, {0x8B, 0x67, 0x5E, 0x12, 0xC8, 0x70, 0x1A, 0x31}};
    static const GUID kClsidChsTip =
        {0x81D4E9C9, 0x1D3B, 0x41BC, {0x9E, 0x6C, 0x4B, 0x40, 0xBF, 0x79, 0xE3, 0x5E}};
    typedef HRESULT (WINAPI *PFN_TF_CreateThreadMgr)(void **ppMgr);
    typedef HRESULT (WINAPI *PFN_TmActivate)(void *self, DWORD *ptid);
    typedef HRESULT (WINAPI *PFN_TmCreateDocMgr)(void *self, void **ppDocMgr);
    typedef HRESULT (WINAPI *PFN_GetActiveProfile)(void *self,
        const GUID *catid, WORD langid, void *pProfile);
    typedef HRESULT (WINAPI *PFN_ActivateProfile)(void *self,
        const GUID *catid, WORD langid, const GUID *clsid,
        const GUID *guidProfile, DWORD flags);
    HMODULE hMsctf = LoadLibraryA("msctf.dll");
    PFN_TF_CreateThreadMgr pfn = NULL;
    void *tm = NULL;
    void *docMgr = NULL;
    void *profiles = NULL;
    DWORD clientId = 0;
    HRESULT hr;
    /* TF_LANGUAGEPROFILE: CLSID clsid; LANGID langid; GUID
     * catid; BOOL fActive; GUID guidProfile (56 bytes). */
    unsigned char profile[64];
    if (hMsctf == NULL) {
        hr = HRESULT_FROM_WIN32(GetLastError());
        EmitLang(f, "COM-PROBE-TF-THREADMGR ERR msctf-load hr=0x%08X %s",
                 (unsigned int)hr, HrName(hr));
        return;
    }
    pfn = (PFN_TF_CreateThreadMgr)GetProcAddress(
        hMsctf, "TF_CreateThreadMgr");
    if (pfn == NULL) {
        hr = HRESULT_FROM_WIN32(GetLastError());
        EmitLang(f, "COM-PROBE-TF-THREADMGR ERR proc-missing hr=0x%08X %s",
                 (unsigned int)hr, HrName(hr));
        FreeLibrary(hMsctf);
        return;
    }
    hr = pfn(&tm);
    EmitLang(f, "COM-PROBE-TF-THREADMGR %s hr=0x%08X %s mgr=%s",
             SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
             HrName(hr), tm != NULL ? "nonnull" : "null");
    /* Repair-122: marshaling registration readback. Run 256
     * showed every cross-process QI on the ChsIME TIP object
     * failing E_NOINTERFACE; report whether the TF interface
     * ProxyStubClsid32 registrations exist in this image. */
    {
        static const wchar_t *kIfaceKeys122[2] = {
            L"Interface\\{FEE47777-163C-4769-996A-6E9C50AD8F54}\\ProxyStubClsid32",
            L"Interface\\{AA80E801-2021-11D2-93E0-0060B067B86E}\\ProxyStubClsid32"};
        int ii;
        for (ii = 0; ii < 2; ii++) {
            HKEY hk = NULL;
            LONG rc = RegOpenKeyExW(HKEY_CLASSES_ROOT, kIfaceKeys122[ii],
                                    0, KEY_READ, &hk);
            EmitLang(f, "COM-PROBE-TF-IFACEREG idx=%d %s rc=%ld",
                     ii, rc == ERROR_SUCCESS ? "PRESENT" : "ABSENT", rc);
            if (hk != NULL) RegCloseKey(hk);
        }
        /* Repair-123: the proxy/stub DLL itself. Run 257 had
         * the registrations (Interface tree copied) but every
         * cross-process QI still failed: msctfp.dll was never
         * in the image. Report its loadability directly. */
        {
            HMODULE hp = LoadLibraryW(L"msctfp.dll");
            EmitLang(f, "COM-PROBE-TF-MSCTFP %s gle=%lu",
                     hp != NULL ? "LOADED" : "MISSING",
                     hp != NULL ? 0UL : (unsigned long)GetLastError());
            if (hp != NULL) FreeLibrary(hp);
        }
        /* Repair-126: the ChsIME DS engine DLLs carry the
         * TIP implementation ChsIME.exe hosts. If they fail
         * to load (profapi/msvcp110_win/winhttp chain), the
         * factory vends a bare IUnknown and every TIP QI
         * returns E_NOINTERFACE (run 260). */
        {
            static const WCHAR *kDs126[3] = {
                L"X:\\Windows\\System32\\InputMethod\\CHS\\ChsPinyinDS.dll",
                L"X:\\Windows\\System32\\InputMethod\\CHS\\ChsProxyDS.dll",
                L"X:\\Windows\\System32\\InputMethod\\CHS\\ServiceDS.dll"};
            int di;
            for (di = 0; di < 3; di++) {
                HMODULE hd = LoadLibraryW(kDs126[di]);
                EmitLang(f, "COM-PROBE-TF-CHSDS idx=%d %s gle=%lu",
                         di, hd != NULL ? "LOADED" : "MISSING",
                         hd != NULL ? 0UL : (unsigned long)GetLastError());
                if (hd != NULL) FreeLibrary(hd);
            }
        }
    }
    if (tm != NULL) {
        void **vtbl = *(void ***)tm;
        hr = ((PFN_TmActivate)vtbl[3])(tm, &clientId);
        EmitLang(f, "COM-PROBE-TF-ACTIVATE %s hr=0x%08X %s clientId=%lu",
                 SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                 HrName(hr), (unsigned long)clientId);
        hr = ((PFN_TmCreateDocMgr)vtbl[5])(tm, &docMgr);
        EmitLang(f, "COM-PROBE-TF-DOCMGR %s hr=0x%08X %s docmgr=%s",
                 SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                 HrName(hr), docMgr != NULL ? "nonnull" : "null");
        /* Repair-117: run 251 ActivateProfile E_FAIL in every
         * flag variant while DEFAULTPROFILE resolves the
         * ChsTip profile. A real app activates a profile on a
         * focused document context; this probe never built
         * one. Build the focus chain now (CreateContext ->
         * Push -> SetFocus) and keep docMgr alive through the
         * profile calls below. ITfDocumentMgr slots:
         * CreateContext 3, Push 4. ITfThreadMgr SetFocus 8. */
        if (docMgr != NULL) {
            typedef HRESULT (WINAPI *PFN_CreateContext117)(void *self,
                DWORD tid, DWORD dwFlags, void *punk, void **ppic, DWORD *pec);
            typedef HRESULT (WINAPI *PFN_Push117)(void *self, void *pic);
            typedef HRESULT (WINAPI *PFN_SetFocus117)(void *self, void *pdimFocus);
            void **dvtbl = *(void ***)docMgr;
            void *ctx = NULL;
            DWORD cookie = 0;
            hr = ((PFN_CreateContext117)dvtbl[3])(docMgr, clientId, 0, NULL, &ctx, &cookie);
            EmitLang(f, "COM-PROBE-TF-CREATECTX %s hr=0x%08X %s ctx=%s",
                     SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                     HrName(hr), ctx != NULL ? "nonnull" : "null");
            if (ctx != NULL) {
                hr = ((PFN_Push117)dvtbl[4])(docMgr, ctx);
                EmitLang(f, "COM-PROBE-TF-PUSHCTX %s hr=0x%08X %s",
                         SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                         HrName(hr));
                ((IUnknown *)ctx)->lpVtbl->Release((IUnknown *)ctx);
            }
            hr = ((PFN_SetFocus117)vtbl[8])(tm, docMgr);
            EmitLang(f, "COM-PROBE-TF-SETFOCUS %s hr=0x%08X %s",
                     SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                     HrName(hr));
        }
    }
    /* Repair-73: run 207 CoCreateInstance(CLSID_TF_
     * InputProcessorProfiles) returned E_NOINTERFACE -- the
     * profiles object is created through msctf's
     * TF_CreateInputProcessorProfiles export, not COM
     * activation. Use the export (same shape as
     * TF_CreateThreadMgr above). */
    {
        typedef HRESULT (WINAPI *PFN_TF_CreateProfiles)(void **ppProfiles);
        PFN_TF_CreateProfiles pfnProfiles =
            (PFN_TF_CreateProfiles)GetProcAddress(
                hMsctf, "TF_CreateInputProcessorProfiles");
        if (pfnProfiles == NULL) {
            hr = HRESULT_FROM_WIN32(GetLastError());
            EmitLang(f, "COM-PROBE-TF-PROFILES ERR proc-missing hr=0x%08X %s",
                     (unsigned int)hr, HrName(hr));
        } else {
            hr = pfnProfiles(&profiles);
            EmitLang(f, "COM-PROBE-TF-PROFILES %s hr=0x%08X %s obj=%s",
                     SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                     HrName(hr), profiles != NULL ? "nonnull" : "null");
        }
    }
    /* Repair-86: session discriminator -- MsCtfMonitor
     * delay-loads WINSTA/WTSAPI32; if the PE console-session
     * query disagrees with our session id the monitor may
     * skip TIP activation for the session. */
    {
        DWORD sid = 0xFFFFFFFF;
        DWORD consoleSid = 0xFFFFFFFF;
        typedef DWORD (WINAPI *PFN_WTSGetActiveConsoleSessionId)(void);
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        PFN_WTSGetActiveConsoleSessionId pWts = k32 != NULL
            ? (PFN_WTSGetActiveConsoleSessionId)(void *)GetProcAddress(k32, "WTSGetActiveConsoleSessionId")
            : NULL;
        ProcessIdToSessionId(GetCurrentProcessId(), &sid);
        if (pWts != NULL) consoleSid = pWts();
        EmitLang(f, "COM-PROBE-TF-SESSION sid=%lu console=%lu wts=%s",
                 (unsigned long)sid, (unsigned long)consoleSid,
                 pWts != NULL ? "ok" : "missing");
    }
    /* Repair-79: HKCU Assemblies visibility in this process
     * context (SYSTEM session HKCU = .DEFAULT hive) -- the
     * enum reads these keys; read them back directly. */
    {
        HKEY hk = NULL;
        char defBuf[80];
        DWORD defLen = sizeof(defBuf);
        LONG rc = RegOpenKeyExA(HKEY_CURRENT_USER,
            "Software\\Microsoft\\CTF\\Assemblies\\0x00000804\\{34745C63-B2F0-4784-8B67-5E12C8701A31}",
            0, KEY_READ, &hk);
        if (rc == ERROR_SUCCESS) {
            defBuf[0] = '\0';
            rc = RegQueryValueExA(hk, "Default", NULL, NULL,
                                  (LPBYTE)defBuf, &defLen);
            EmitLang(f, "COM-PROBE-TF-ASMREG OK rc=%ld default=%s",
                     (long)rc, defBuf);
            RegCloseKey(hk);
        } else {
            EmitLang(f, "COM-PROBE-TF-ASMREG ERR rc=%ld", (long)rc);
        }
    }
    if (profiles != NULL) {
        /* Repair-79: QI for the documented interface before
         * calling through the vtable (run 213: slot 3
         * returned S_OK with a null enum -- the raw object
         * may not be ITfInputProcessorProfiles). */
        void *qiProfiles = NULL;
        HRESULT hrQi = ((IUnknown *)profiles)->lpVtbl->QueryInterface(
            (IUnknown *)profiles, &kIidProfiles, &qiProfiles);
        EmitLang(f, "COM-PROBE-TF-QI %s hr=0x%08X %s obj=%s",
                 SUCCEEDED(hrQi) ? "OK" : "ERR", (unsigned int)hrQi,
                 HrName(hrQi), qiProfiles != NULL ? "nonnull" : "null");
        if (qiProfiles != NULL) {
            ((IUnknown *)profiles)->lpVtbl->Release((IUnknown *)profiles);
            profiles = qiProfiles;
        }
        void **pvtbl = *(void ***)profiles;
        /* Repair-76: run 210's SEH guard caught 0xC0000005 at
         * the slot-11 call -- slot 11 of
         * ITfInputProcessorProfiles is not GetActiveProfile
         * with that signature (GetActiveProfile belongs to
         * ITfInputProcessorProfileMgr). Use the two certain
         * early slots instead: slot 3 EnumInputProcessorInfo
         * (first method) and slot 4 GetDefaultLanguageProfile
         * (second method), both SEH-guarded. The enum's Next
         * is slot 3 of IEnumTfInputProcessorProfiles.
         * TF_INPUTPROCESSORPROFILE: DWORD dwProfileType @0,
         * LANGID langid @4, CLSID clsid @8 (x64 layout). */
        typedef HRESULT (WINAPI *PFN_EnumProfiles)(void *self, void **ppEnum);
        typedef HRESULT (WINAPI *PFN_EnumNext)(void *self, ULONG celt,
            unsigned char *rgelt, ULONG *pceltFetched);
        typedef HRESULT (WINAPI *PFN_GetDefaultProfile)(void *self,
            WORD langid, const GUID *catid, GUID *pclsid, GUID *pguidProfile);
        {
            void *en = NULL;
            DWORD sehCode = 0;
            __try {
                hr = ((PFN_EnumProfiles)pvtbl[3])(profiles, &en);
            } __except (sehCode = GetExceptionCode(),
                        EXCEPTION_EXECUTE_HANDLER) {
                hr = (HRESULT)sehCode;
            }
            if (sehCode != 0) {
                EmitLang(f, "COM-PROBE-TF-ENUM EXCEPTION code=0x%08X",
                         (unsigned int)sehCode);
            } else {
                EmitLang(f, "COM-PROBE-TF-ENUM %s hr=0x%08X %s enum=%s",
                         SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                         HrName(hr), en != NULL ? "nonnull" : "null");
            }
            if (en != NULL) {
                void **evtbl = *(void ***)en;
                int i;
                for (i = 0; i < 4; i++) {
                    unsigned char entry[128];
                    ULONG fetched = 0;
                    sehCode = 0;
                    memset(entry, 0, sizeof(entry));
                    __try {
                        hr = ((PFN_EnumNext)evtbl[3])(en, 1, entry, &fetched);
                    } __except (sehCode = GetExceptionCode(),
                                EXCEPTION_EXECUTE_HANDLER) {
                        hr = (HRESULT)sehCode;
                    }
                    if (sehCode != 0) {
                        EmitLang(f, "COM-PROBE-TF-ENUMNEXT EXCEPTION code=0x%08X",
                                 (unsigned int)sehCode);
                        break;
                    }
                    if (FAILED(hr) || fetched == 0) {
                        EmitLang(f, "COM-PROBE-TF-ENUMNEXT %s hr=0x%08X %s fetched=%lu",
                                 SUCCEEDED(hr) ? "OK" : "ERR",
                                 (unsigned int)hr, HrName(hr),
                                 (unsigned long)fetched);
                        break;
                    }
                    EmitLang(f, "COM-PROBE-TF-PROFILE idx=%d type=%lu langid=0x%04X clsidIsChsTip=%d",
                             i, (unsigned long)*(DWORD *)(entry + 0),
                             (unsigned int)*(WORD *)(entry + 4),
                             memcmp(entry + 8, &kClsidChsTip, sizeof(GUID)) == 0);
                }
                ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
            }
        }
        /* Repair-112: ActivateProfile (slot 10) for the ChsIME
         * TIP, FORPROCESS|FORSESSION. Run 247 proved the ChsIME
         * server process runs (pid/ppid census) while notepad
         * still commits Latin -- split "profile never activated"
         * from "activated but server does not serve". SEH-guarded
         * like the enum calls above (slot 11 AV'd in run 210). */
        {
            /* Repair-114: run 248 E_FAIL -- the guidProfile
             * argument was the TIP CLSID; the seeded profile
             * GUID is {FA550B04-5AD7-411F-A5AC-CA038EC515D7}
             * (Edit-MICPEHives $pinyinProfile). Pass it, then
             * read the active profile back (slot 11,
             * TF_LANGUAGEPROFILE: CLSID @0, LANGID @16,
             * catid @20, fActive @36 on x64). */
            static const GUID kGuidChsProfile =
                {0xFA550B04, 0x5AD7, 0x411F, {0xA5, 0xAC, 0xCA, 0x03, 0x8E, 0xC5, 0x15, 0xD7}};
            DWORD sehCode = 0;
            __try {
                hr = ((PFN_ActivateProfile)pvtbl[10])(profiles,
                    &kCatTipKeyboard, 0x0804, &kClsidChsTip,
                    &kGuidChsProfile, 0x10000000 | 0x20000000);
            } __except (sehCode = GetExceptionCode(),
                        EXCEPTION_EXECUTE_HANDLER) {
                hr = (HRESULT)sehCode;
            }
            if (sehCode != 0) {
                EmitLang(f, "COM-PROBE-TF-ACTIVATEPROFILE EXCEPTION code=0x%08X",
                         (unsigned int)sehCode);
            } else {
                EmitLang(f, "COM-PROBE-TF-ACTIVATEPROFILE %s hr=0x%08X %s",
                         SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                         HrName(hr));
            }
            {
                /* Repair-115: run 249 ActivateProfile still
                 * E_FAIL with the right profile GUID and slot 11
                 * AV'd. Read TF's own view instead: slot 8
                 * GetDefaultLanguageProfile, slot 13
                 * EnumLanguageProfiles (list what TF thinks is
                 * registered for 0x0804), slot 14
                 * EnableLanguageProfile, then ActivateProfile
                 * again. All SEH-guarded. */
                typedef HRESULT (WINAPI *PFN_GetDefaultProfile115)(void *self,
                    WORD langid, const GUID *catid, GUID *pclsid, GUID *pguidProfile);
                typedef HRESULT (WINAPI *PFN_EnumLangProfiles115)(void *self,
                    WORD langid, void **ppEnum);
                typedef HRESULT (WINAPI *PFN_EnumLangNext115)(void *self, ULONG celt,
                    unsigned char *rgelt, ULONG *pceltFetched);
                typedef HRESULT (WINAPI *PFN_EnableProfile115)(void *self,
                    const GUID *clsid, WORD langid, const GUID *guidProfile, BOOL fEnable);
                GUID defClsid, defProfile;
                sehCode = 0;
                memset(&defClsid, 0, sizeof(defClsid));
                memset(&defProfile, 0, sizeof(defProfile));
                __try {
                    hr = ((PFN_GetDefaultProfile115)pvtbl[8])(profiles,
                        0x0804, &kCatTipKeyboard, &defClsid, &defProfile);
                } __except (sehCode = GetExceptionCode(),
                            EXCEPTION_EXECUTE_HANDLER) {
                    hr = (HRESULT)sehCode;
                }
                if (sehCode != 0) {
                    EmitLang(f, "COM-PROBE-TF-DEFAULTPROFILE EXCEPTION code=0x%08X",
                             (unsigned int)sehCode);
                } else {
                    EmitLang(f, "COM-PROBE-TF-DEFAULTPROFILE %s hr=0x%08X %s clsidIsChsTip=%d profileIsChs=%d",
                             SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                             HrName(hr),
                             memcmp(&defClsid, &kClsidChsTip, sizeof(GUID)) == 0,
                             memcmp(&defProfile, &kGuidChsProfile, sizeof(GUID)) == 0);
                }
                {
                    void *en = NULL;
                    sehCode = 0;
                    __try {
                        hr = ((PFN_EnumLangProfiles115)pvtbl[13])(profiles, 0x0804, &en);
                    } __except (sehCode = GetExceptionCode(),
                                EXCEPTION_EXECUTE_HANDLER) {
                        hr = (HRESULT)sehCode;
                    }
                    if (sehCode != 0) {
                        EmitLang(f, "COM-PROBE-TF-ENUMLANG EXCEPTION code=0x%08X",
                                 (unsigned int)sehCode);
                    } else {
                        EmitLang(f, "COM-PROBE-TF-ENUMLANG %s hr=0x%08X %s enum=%s",
                                 SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                                 HrName(hr), en != NULL ? "nonnull" : "null");
                    }
                    if (en != NULL) {
                        void **evtbl = *(void ***)en;
                        int i;
                        for (i = 0; i < 4; i++) {
                            unsigned char entry[64];
                            ULONG fetched = 0;
                            sehCode = 0;
                            memset(entry, 0, sizeof(entry));
                            __try {
                                hr = ((PFN_EnumLangNext115)evtbl[3])(en, 1, entry, &fetched);
                            } __except (sehCode = GetExceptionCode(),
                                        EXCEPTION_EXECUTE_HANDLER) {
                                hr = (HRESULT)sehCode;
                            }
                            if (sehCode != 0) {
                                EmitLang(f, "COM-PROBE-TF-ENUMLANGNEXT EXCEPTION code=0x%08X",
                                         (unsigned int)sehCode);
                                break;
                            }
                            if (FAILED(hr) || fetched == 0) {
                                EmitLang(f, "COM-PROBE-TF-ENUMLANGNEXT %s hr=0x%08X %s fetched=%lu",
                                         SUCCEEDED(hr) ? "OK" : "ERR",
                                         (unsigned int)hr, HrName(hr),
                                         (unsigned long)fetched);
                                break;
                            }
                            EmitLang(f, "COM-PROBE-TF-LANGPROFILE idx=%d clsidIsChsTip=%d langid=0x%04X fActive=%d",
                                     i,
                                     memcmp(entry, &kClsidChsTip, sizeof(GUID)) == 0,
                                     (unsigned int)*(WORD *)(entry + 16),
                                     *(int *)(entry + 36) != 0);
                        }
                        ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
                    }
                }
                sehCode = 0;
                __try {
                    hr = ((PFN_EnableProfile115)pvtbl[14])(profiles,
                        &kClsidChsTip, 0x0804, &kGuidChsProfile, TRUE);
                } __except (sehCode = GetExceptionCode(),
                            EXCEPTION_EXECUTE_HANDLER) {
                    hr = (HRESULT)sehCode;
                }
                if (sehCode != 0) {
                    EmitLang(f, "COM-PROBE-TF-ENABLEPROFILE EXCEPTION code=0x%08X",
                             (unsigned int)sehCode);
                } else {
                    EmitLang(f, "COM-PROBE-TF-ENABLEPROFILE %s hr=0x%08X %s",
                             SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                             HrName(hr));
                }
                sehCode = 0;
                __try {
                    hr = ((PFN_ActivateProfile)pvtbl[10])(profiles,
                        &kCatTipKeyboard, 0x0804, &kClsidChsTip,
                        &kGuidChsProfile, 0x10000000 | 0x20000000);
                } __except (sehCode = GetExceptionCode(),
                            EXCEPTION_EXECUTE_HANDLER) {
                    hr = (HRESULT)sehCode;
                }
                if (sehCode != 0) {
                    EmitLang(f, "COM-PROBE-TF-ACTIVATEPROFILE2 EXCEPTION code=0x%08X",
                             (unsigned int)sehCode);
                } else {
                    EmitLang(f, "COM-PROBE-TF-ACTIVATEPROFILE2 %s hr=0x%08X %s",
                             SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                             HrName(hr));
                }
                /* Repair-116: run 250 DEFAULTPROFILE resolved
                 * the ChsTip profile correctly, yet Enable and
                 * ActivateProfile E_FAIL. Test the TIP object
                 * creation directly (CoCreateInstance of the
                 * ChsIME CLSID asking for
                 * ITfTextInputProcessor,
                 * {AA80E7F7-2021-11D2-93E0-0060B067B86E}; run 254
                 * used AA80E801 = ITfThreadMgr, hence the
                 * E_NOINTERFACE) and
                 * ActivateProfile flag variants (0, and
                 * FORPROCESS only) to separate COM activation
                 * failure from flag rejection. */
                {
                    static const GUID kIidTip116 = {
                        0xAA80E7F7, 0x2021, 0x11D2,
                        {0x93, 0xE0, 0x00, 0x60, 0xB0, 0x67, 0xB8, 0x6E}};
                    void *tip = NULL;
                    DWORD flagVariants[2];
                    int vi;
                    hr = CoCreateInstance(&kClsidChsTip, NULL,
                        CLSCTX_LOCAL_SERVER, &kIidTip116, &tip);
                    EmitLang(f, "COM-PROBE-TF-TIPCREATE %s hr=0x%08X %s tip=%s",
                             SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                             HrName(hr), tip != NULL ? "nonnull" : "null");
                    if (tip != NULL) {
                        ((IUnknown *)tip)->lpVtbl->Release((IUnknown *)tip);
                    }
                    /* Repair-117: separate object creation from
                     * the interface QI (run 251 TIPCREATE
                     * E_NOINTERFACE). Create via IID_IUnknown,
                     * then QI ITfTextInputProcessor. */
                    {
                        static const GUID kIidUnknown117 = {
                            0x00000000, 0x0000, 0x0000,
                            {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
                        void *unk = NULL;
                        void *tip2 = NULL;
                        hr = CoCreateInstance(&kClsidChsTip, NULL,
                            CLSCTX_LOCAL_SERVER, &kIidUnknown117, &unk);
                        EmitLang(f, "COM-PROBE-TF-TIPCREATEUNK %s hr=0x%08X %s unk=%s",
                                 SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                                 HrName(hr), unk != NULL ? "nonnull" : "null");
                        if (unk != NULL) {
                            hr = ((IUnknown *)unk)->lpVtbl->QueryInterface(
                                (IUnknown *)unk, &kIidTip116, &tip2);
                            EmitLang(f, "COM-PROBE-TF-TIPQI %s hr=0x%08X %s tip=%s",
                                     SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                                     HrName(hr), tip2 != NULL ? "nonnull" : "null");
                            if (tip2 != NULL) {
                                /* Repair-120: drive the TIP
                                 * directly (ITfTextInputProcessor
                                 * slot 3 Activate(ptim, tid)) to
                                 * separate TIP-body failure from
                                 * the msctf profile layer. */
                                typedef HRESULT (WINAPI *PFN_TipActivate120)(void *self,
                                    void *ptim, DWORD tid);
                                void **tvtbl = *(void ***)tip2;
                                hr = ((PFN_TipActivate120)tvtbl[3])(tip2, tm, clientId);
                                EmitLang(f, "COM-PROBE-TF-TIPACTIVATE %s hr=0x%08X %s",
                                         SUCCEEDED(hr) ? "OK" : "ERR",
                                         (unsigned int)hr, HrName(hr));
                                ((IUnknown *)tip2)->lpVtbl->Release((IUnknown *)tip2);
                            }
                            /* Repair-121: run 255 QI for
                             * ITfTextInputProcessor still returned
                             * E_NOINTERFACE with the correct IID.
                             * Sweep the IIDs msctf.dll itself
                             * references around its TIP activation
                             * code (FEE47777 display-attribute
                             * provider, 101D6610 function provider,
                             * plus 91B84726/8613E14C/F25E9F57/
                             * A3BC2035 from the same GUID cluster)
                             * to learn which interface the ChsIME
                             * object actually exposes. */
                            {
                                static const GUID kSweep121[6] = {
                                    {0x91B84726, 0xE24F, 0x4DB5,
                                     {0x9A, 0x66, 0x13, 0xEB, 0x7B, 0xCA, 0x91, 0x1C}},
                                    {0x8613E14C, 0xD0C0, 0x4161,
                                     {0xAC, 0x0F, 0x1D, 0xD2, 0x56, 0x32, 0x86, 0xBC}},
                                    {0xF25E9F57, 0x2FC8, 0x4EB3,
                                     {0xA4, 0x1A, 0xCC, 0xE5, 0xF0, 0x85, 0x41, 0xE6}},
                                    {0xA3BC2035, 0x0539, 0x0F84,
                                     {0x35, 0x18, 0xBC, 0xA3, 0x39, 0x05, 0x84, 0x0F}},
                                    {0xFEE47777, 0x163C, 0x4769,
                                     {0x99, 0x6A, 0x6E, 0x9C, 0x50, 0xAD, 0x8F, 0x54}},
                                    {0x101D6610, 0x0990, 0x11D3,
                                     {0x8D, 0xF0, 0x00, 0x10, 0x5A, 0x27, 0x99, 0xB5}}};
                                int si;
                                for (si = 0; si < 6; si++) {
                                    void *sobj = NULL;
                                    hr = ((IUnknown *)unk)->lpVtbl->QueryInterface(
                                        (IUnknown *)unk, &kSweep121[si], &sobj);
                                    EmitLang(f, "COM-PROBE-TF-TIPQI2 idx=%d %s hr=0x%08X %s obj=%s",
                                             si, SUCCEEDED(hr) ? "OK" : "ERR",
                                             (unsigned int)hr, HrName(hr),
                                             sobj != NULL ? "nonnull" : "null");
                                    if (sobj != NULL) {
                                        if (si == 0) {
                                            /* Candidate Ex interface:
                                             * slot 3 is Activate in
                                             * both TIP interfaces. */
                                            typedef HRESULT (WINAPI *PFN_TipActivate121)(void *self,
                                                void *ptim, DWORD tid);
                                            void **svtbl = *(void ***)sobj;
                                            hr = ((PFN_TipActivate121)svtbl[3])(sobj, tm, clientId);
                                            EmitLang(f, "COM-PROBE-TF-TIPACTIVATE2 %s hr=0x%08X %s",
                                                     SUCCEEDED(hr) ? "OK" : "ERR",
                                                     (unsigned int)hr, HrName(hr));
                                        }
                                        ((IUnknown *)sobj)->lpVtbl->Release((IUnknown *)sobj);
                                    }
                                }
                            }
                            /* Repair-124: marshaling layer
                             * discrimination. Run 258 still
                             * returned E_NOINTERFACE for every
                             * QI with msctfp.dll shipped and the
                             * Interface tree copied. Separate
                             * custom marshaling (IMarshal), the
                             * proxy class itself, and the class
                             * factory path. */
                            {
                                static const GUID kIidMarshal124 = {
                                    0x00000003, 0x0000, 0x0000,
                                    {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
                                static const GUID kClsidProxy124 = {
                                    0xB5F8FB3B, 0x393F, 0x4F7C,
                                    {0x84, 0xCB, 0x50, 0x49, 0x24, 0xC2, 0x70, 0x5A}};
                                static const GUID kIidFactory124 = {
                                    0x00000001, 0x0000, 0x0000,
                                    {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
                                void *mobj = NULL;
                                void *pobj = NULL;
                                void *fact = NULL;
                                hr = ((IUnknown *)unk)->lpVtbl->QueryInterface(
                                    (IUnknown *)unk, &kIidMarshal124, &mobj);
                                EmitLang(f, "COM-PROBE-TF-TIPMARSHAL %s hr=0x%08X %s obj=%s",
                                         SUCCEEDED(hr) ? "OK" : "ERR",
                                         (unsigned int)hr, HrName(hr),
                                         mobj != NULL ? "nonnull" : "null");
                                if (mobj != NULL) {
                                    /* Repair-125: name the custom
                                     * proxy class the object asks
                                     * for. IMarshal vtbl: QI/AddRef/
                                     * Release/GetUnmarshalClass(3)/
                                     * GetMarshalSizeMax(4)/MarshalInterface(5)... */
                                    typedef HRESULT (WINAPI *PFN_GetUnmarshalClass125)(void *self,
                                        const GUID *riid, void *pv, unsigned long dwDestContext,
                                        void *pvDestContext, unsigned long mshlflags, GUID *pCid);
                                    void **mvtbl = *(void ***)mobj;
                                    GUID proxyCid;
                                    memset(&proxyCid, 0, sizeof(proxyCid));
                                    hr = ((PFN_GetUnmarshalClass125)mvtbl[3])(mobj,
                                        &kIidTip116, NULL, 0 /*MSHCTX_LOCAL*/, NULL, 0, &proxyCid);
                                    EmitLang(f, "COM-PROBE-TF-TIPUNMARSHAL %s hr=0x%08X %s clsid={%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                                             SUCCEEDED(hr) ? "OK" : "ERR",
                                             (unsigned int)hr, HrName(hr),
                                             (unsigned long)proxyCid.Data1, proxyCid.Data2, proxyCid.Data3,
                                             proxyCid.Data4[0], proxyCid.Data4[1], proxyCid.Data4[2], proxyCid.Data4[3],
                                             proxyCid.Data4[4], proxyCid.Data4[5], proxyCid.Data4[6], proxyCid.Data4[7]);
                                    ((IUnknown *)mobj)->lpVtbl->Release((IUnknown *)mobj);
                                }
                                hr = CoCreateInstance(&kClsidProxy124, NULL,
                                    CLSCTX_INPROC_SERVER, &kIidUnknown117, &pobj);
                                EmitLang(f, "COM-PROBE-TF-TIPPROXY %s hr=0x%08X %s obj=%s",
                                         SUCCEEDED(hr) ? "OK" : "ERR",
                                         (unsigned int)hr, HrName(hr),
                                         pobj != NULL ? "nonnull" : "null");
                                if (pobj != NULL)
                                    ((IUnknown *)pobj)->lpVtbl->Release((IUnknown *)pobj);
                                hr = CoGetClassObject(&kClsidChsTip,
                                    CLSCTX_LOCAL_SERVER, NULL, &kIidFactory124, &fact);
                                EmitLang(f, "COM-PROBE-TF-TIPFACTORY %s hr=0x%08X %s fact=%s",
                                         SUCCEEDED(hr) ? "OK" : "ERR",
                                         (unsigned int)hr, HrName(hr),
                                         fact != NULL ? "nonnull" : "null");
                                if (fact != NULL) {
                                    typedef HRESULT (WINAPI *PFN_CreateInst124)(void *self,
                                        void *pUnkOuter, const GUID *riid, void **ppv);
                                    void **fvtbl = *(void ***)fact;
                                    void *fobj = NULL;
                                    hr = ((PFN_CreateInst124)fvtbl[3])(fact, NULL,
                                        &kIidTip116, &fobj);
                                    EmitLang(f, "COM-PROBE-TF-TIPFACTORYCREATE %s hr=0x%08X %s obj=%s",
                                             SUCCEEDED(hr) ? "OK" : "ERR",
                                             (unsigned int)hr, HrName(hr),
                                             fobj != NULL ? "nonnull" : "null");
                                    if (fobj != NULL)
                                        ((IUnknown *)fobj)->lpVtbl->Release((IUnknown *)fobj);
                                    ((IUnknown *)fact)->lpVtbl->Release((IUnknown *)fact);
                                }
                                /* Repair-127: activation-shape
                                 * variants. Run 261 still refused
                                 * every TIP QI with the DS engine
                                 * dependencies shipped. Try
                                 * CLSCTX_ALL creation, the Ex IID,
                                 * and an IClassFactory QI on the
                                 * object to map what it exposes. */
                                {
                                    static const GUID kIidTipEx127 = {
                                        0xAA80E7F8, 0x2021, 0x11D2,
                                        {0x93, 0xE0, 0x00, 0x60, 0xB0, 0x67, 0xB8, 0x6E}};
                                    void *aobj = NULL;
                                    void *eobj = NULL;
                                    void *cobj = NULL;
                                    hr = CoCreateInstance(&kClsidChsTip, NULL,
                                        CLSCTX_ALL, &kIidTip116, &aobj);
                                    EmitLang(f, "COM-PROBE-TF-TIPCREATEALL %s hr=0x%08X %s obj=%s",
                                             SUCCEEDED(hr) ? "OK" : "ERR",
                                             (unsigned int)hr, HrName(hr),
                                             aobj != NULL ? "nonnull" : "null");
                                    if (aobj != NULL)
                                        ((IUnknown *)aobj)->lpVtbl->Release((IUnknown *)aobj);
                                    hr = ((IUnknown *)unk)->lpVtbl->QueryInterface(
                                        (IUnknown *)unk, &kIidTipEx127, &eobj);
                                    EmitLang(f, "COM-PROBE-TF-TIPQIEX %s hr=0x%08X %s obj=%s",
                                             SUCCEEDED(hr) ? "OK" : "ERR",
                                             (unsigned int)hr, HrName(hr),
                                             eobj != NULL ? "nonnull" : "null");
                                    if (eobj != NULL)
                                        ((IUnknown *)eobj)->lpVtbl->Release((IUnknown *)eobj);
                                    hr = ((IUnknown *)unk)->lpVtbl->QueryInterface(
                                        (IUnknown *)unk, &kIidFactory124, &cobj);
                                    EmitLang(f, "COM-PROBE-TF-TIPQIFACT %s hr=0x%08X %s obj=%s",
                                             SUCCEEDED(hr) ? "OK" : "ERR",
                                             (unsigned int)hr, HrName(hr),
                                             cobj != NULL ? "nonnull" : "null");
                                    if (cobj != NULL)
                                        ((IUnknown *)cobj)->lpVtbl->Release((IUnknown *)cobj);
                                }
                                /* Repair-154: run 290 offline --
                                 * ITfTextInputProcessor{,Ex} have
                                 * no Interface proxy/stub
                                 * registration even in install
                                 * Windows (only 11 TF interfaces
                                 * registered, PS msctfp), so the
                                 * cross-process QI E_NOINTERFACE
                                 * above is expected and is not
                                 * the fault. Real activation
                                 * loads InputService.dll in-proc
                                 * (ChxProcessor), which talks
                                 * ALPC (Input\*.AlpcPort\Server)
                                 * to TextInputManagementService.
                                 * Test InputService's own class
                                 * factory for the Chs TIP CLSID
                                 * plus MTFServer transport
                                 * creation. */
                                {
                                    static const GUID kIidFactory154 = {
                                        0x00000001, 0x0000, 0x0000,
                                        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
                                    typedef HRESULT (WINAPI *PFN_DllGetClassObject154)(
                                        const GUID *, const GUID *, void **);
                                    typedef HRESULT (WINAPI *PFN_CreateInst154)(void *self,
                                        void *pUnkOuter, const GUID *riid, void **ppv);
                                    HMODULE hIs = LoadLibraryW(L"InputService.dll");
                                    EmitLang(f, "COM-PROBE-TF-TIPINPROC154 load %s gle=%lu",
                                             hIs != NULL ? "OK" : "ERR", GetLastError());
                                    if (hIs != NULL) {
                                        PFN_DllGetClassObject154 pGco =
                                            (PFN_DllGetClassObject154)GetProcAddress(hIs, "DllGetClassObject");
                                        EmitLang(f, "COM-PROBE-TF-TIPINPROC154 gco %s",
                                                 pGco != NULL ? "OK" : "ERR");
                                        if (pGco != NULL) {
                                            void *fact154 = NULL;
                                            HRESULT hr154 = pGco(&kClsidChsTip, &kIidFactory154, &fact154);
                                            EmitLang(f, "COM-PROBE-TF-TIPINPROC154 factory %s hr=0x%08X %s fact=%s",
                                                     SUCCEEDED(hr154) ? "OK" : "ERR",
                                                     (unsigned int)hr154, HrName(hr154),
                                                     fact154 != NULL ? "nonnull" : "null");
                                            if (fact154 != NULL) {
                                                void **fvtbl154 = *(void ***)fact154;
                                                void *tobj154 = NULL;
                                                hr154 = ((PFN_CreateInst154)fvtbl154[3])(fact154, NULL, &kIidTip116, &tobj154);
                                                EmitLang(f, "COM-PROBE-TF-TIPINPROC154 create %s hr=0x%08X %s obj=%s",
                                                         SUCCEEDED(hr154) ? "OK" : "ERR",
                                                         (unsigned int)hr154, HrName(hr154),
                                                         tobj154 != NULL ? "nonnull" : "null");
                                                if (tobj154 != NULL) {
                                                    typedef HRESULT (WINAPI *PFN_TipActivate154)(void *, void *, DWORD);
                                                    void **tvtbl154 = *(void ***)tobj154;
                                                    hr154 = ((PFN_TipActivate154)tvtbl154[3])(tobj154, tm, clientId);
                                                    EmitLang(f, "COM-PROBE-TF-TIPINPROC154 activate %s hr=0x%08X %s",
                                                             SUCCEEDED(hr154) ? "OK" : "ERR",
                                                             (unsigned int)hr154, HrName(hr154));
                                                    ((IUnknown *)tobj154)->lpVtbl->Release((IUnknown *)tobj154);
                                                }
                                                ((IUnknown *)fact154)->lpVtbl->Release((IUnknown *)fact154);
                                            }
                                        }
                                        FreeLibrary(hIs);
                                    }
                                    {
                                        static const GUID kClsidMtf154 = {
                                            0xA508E5FE, 0x7D8F, 0x4006,
                                            {0xAE, 0x92, 0xA4, 0x4E, 0x69, 0xF8, 0x7D, 0xA3}};
                                        void *mobj154 = NULL;
                                        HRESULT hr154 = CoCreateInstance(&kClsidMtf154, NULL,
                                            CLSCTX_INPROC_SERVER, &kIidUnknown117, &mobj154);
                                        EmitLang(f, "COM-PROBE-TF-MTF154 create %s hr=0x%08X %s obj=%s",
                                                 SUCCEEDED(hr154) ? "OK" : "ERR",
                                                 (unsigned int)hr154, HrName(hr154),
                                                 mobj154 != NULL ? "nonnull" : "null");
                                        if (mobj154 != NULL)
                                            ((IUnknown *)mobj154)->lpVtbl->Release((IUnknown *)mobj154);
                                    }
                                    /* Repair-167: ALPC server presence.
                                     * Run 295 (QEMU) late frame: CtfActivated
                                     * ABSENT even late, while the same image
                                     * composes Chinese in VMware. InputService
                                     * (in ctfmon via MsCtfMonitor) talks ALPC
                                     * to TextInputManagementService (TabSvc).
                                     * Connect to the Public/Service ALPC
                                     * ports: status 0 = server listening;
                                     * failure separates TabSvc-not-serving
                                     * from client-side activation failure. */
                                    {
                                        typedef LONG (WINAPI *PFN_NtAlpcConnectPort167)(
                                            HANDLE *, void *, void *, void *,
                                            ULONG, void *, void *, void *,
                                            void *, void *, void *);
                                        typedef void (WINAPI *PFN_RtlInitUnicodeString167)(
                                            void *, const WCHAR *);
                                        HMODULE hNt167 = GetModuleHandleW(L"ntdll.dll");
                                        PFN_NtAlpcConnectPort167 pConn167 = hNt167 != NULL
                                            ? (PFN_NtAlpcConnectPort167)GetProcAddress(hNt167, "NtAlpcConnectPort") : NULL;
                                        PFN_RtlInitUnicodeString167 pInit167 = hNt167 != NULL
                                            ? (PFN_RtlInitUnicodeString167)GetProcAddress(hNt167, "RtlInitUnicodeString") : NULL;
                                        static const WCHAR *kPorts167[2] = {
                                            L"\\RPC Control\\Input\\Public.AlpcPort\\Server",
                                            L"\\RPC Control\\Input\\Service.AlpcPort\\Server"
                                        };
                                        int pi167;
                                        for (pi167 = 0; pi167 < 2; pi167++) {
                                            HANDLE hPort167 = NULL;
                                            LONG st167 = 0x7FFFFFFFL;
                                            if (pConn167 != NULL && pInit167 != NULL) {
                                                struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } us167;
                                                LARGE_INTEGER to167;
                                                to167.QuadPart = -50000000LL; /* 5s */
                                                pInit167(&us167, kPorts167[pi167]);
                                                st167 = pConn167(&hPort167, &us167, NULL, NULL,
                                                    0, NULL, NULL, NULL, NULL, NULL, &to167);
                                            }
                                            EmitLang(f, "COM-PROBE-TF-ALPC167 idx=%d status=0x%08X handle=%s",
                                                     pi167, (unsigned int)st167,
                                                     hPort167 != NULL ? "nonnull" : "null");
                                            if (hPort167 != NULL) CloseHandle(hPort167);
                                        }
                                        /* Repair-172: is the \RPC Control\Input
                                         * object directory present at all?
                                         * STATUS_OBJECT_PATH_NOT_FOUND on
                                         * connect can mean the intermediate
                                         * directory was never created. */
                                        {
                                            typedef LONG (WINAPI *PFN_NtOpenDirectoryObject172)(
                                                HANDLE *, ULONG, void *);
                                            PFN_NtOpenDirectoryObject172 pOpen172 = hNt167 != NULL
                                                ? (PFN_NtOpenDirectoryObject172)GetProcAddress(hNt167, "NtOpenDirectoryObject") : NULL;
                                            if (pOpen172 != NULL && pInit167 != NULL) {
                                                struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } us172;
                                                struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } oa172;
                                                HANDLE hDir172 = NULL;
                                                LONG st172;
                                                pInit167(&us172, L"\\RPC Control\\Input");
                                                oa172.Length = sizeof(oa172);
                                                oa172.RootDirectory = NULL;
                                                oa172.ObjectName = &us172;
                                                oa172.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
                                                oa172.SecurityDescriptor = NULL;
                                                oa172.SecurityQualityOfService = NULL;
                                                st172 = pOpen172(&hDir172, 0x0001 /*DIRECTORY_QUERY*/, &oa172);
                                                EmitLang(f, "COM-PROBE-TF-ALPC172 inputdir status=0x%08X handle=%s",
                                                         (unsigned int)st172,
                                                         hDir172 != NULL ? "nonnull" : "null");
                                                if (hDir172 != NULL) CloseHandle(hDir172);
                                            }
                                        }
                                        /* Repair-174: count HID keyboard-class
                                         * devices (TabSvc port creation is
                                         * HID-arrival gated). */
                                        {
                                            typedef void *(WINAPI *PFN_SetupDiGetClassDevs174)(
                                                const GUID *, const WCHAR *, HWND, DWORD);
                                            typedef BOOL (WINAPI *PFN_SetupDiEnumDeviceInfo174)(
                                                void *, DWORD, void *);
                                            typedef BOOL (WINAPI *PFN_SetupDiDestroy174)(void *);
                                            static const GUID kGuidKeyboard174 = {
                                                0x884B96C3, 0x56EF, 0x11D1,
                                                {0xBC, 0x8C, 0x00, 0xA0, 0xC9, 0x14, 0x05, 0xDD}};
                                            HMODULE hSetup174 = LoadLibraryW(L"setupapi.dll");
                                            PFN_SetupDiGetClassDevs174 pGet174 = hSetup174 != NULL
                                                ? (PFN_SetupDiGetClassDevs174)GetProcAddress(hSetup174, "SetupDiGetClassDevsW") : NULL;
                                            PFN_SetupDiEnumDeviceInfo174 pEnum174 = hSetup174 != NULL
                                                ? (PFN_SetupDiEnumDeviceInfo174)GetProcAddress(hSetup174, "SetupDiEnumDeviceInfo") : NULL;
                                            PFN_SetupDiDestroy174 pDest174 = hSetup174 != NULL
                                                ? (PFN_SetupDiDestroy174)GetProcAddress(hSetup174, "SetupDiDestroyDeviceInfoList") : NULL;
                                            int kbdCount174 = -1;
                                            if (pGet174 != NULL && pEnum174 != NULL) {
                                                void *devs174 = pGet174(&kGuidKeyboard174, NULL, NULL, 0x02 /*DIGCF_PRESENT*/);
                                                if (devs174 != NULL && devs174 != (void *)-1) {
                                                    struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } di174;
                                                    DWORD idx174 = 0;
                                                    kbdCount174 = 0;
                                                    di174.cbSize = sizeof(di174);
                                                    while (pEnum174(devs174, idx174, &di174)) {
                                                        kbdCount174++;
                                                        idx174++;
                                                    }
                                                    if (pDest174 != NULL) pDest174(devs174);
                                                }
                                            }
                                            EmitLang(f, "COM-PROBE-TF-HID174 kbdclass=%d", kbdCount174);
                                            {
                                                static const GUID kGuidHid174 = {
                                                    0x745A17A0, 0x74D3, 0x11D0,
                                                    {0xB6, 0xFE, 0x00, 0xA0, 0xC9, 0x0F, 0x57, 0xDA}};
                                                int hidCount174 = -1;
                                                if (pGet174 != NULL && pEnum174 != NULL) {
                                                    void *devs174b = pGet174(&kGuidHid174, NULL, NULL, 0x02);
                                                    if (devs174b != NULL && devs174b != (void *)-1) {
                                                        struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } di174b;
                                                        DWORD idx174b = 0;
                                                        hidCount174 = 0;
                                                        di174b.cbSize = sizeof(di174b);
                                                        while (pEnum174(devs174b, idx174b, &di174b)) {
                                                            hidCount174++;
                                                            idx174b++;
                                                        }
                                                        if (pDest174 != NULL) pDest174(devs174b);
                                                    }
                                                }
                                                EmitLang(f, "COM-PROBE-TF-HID174 hidclass=%d", hidCount174);
                                            }
                                            /* Repair-178: per-device instance id +
                                             * problem code for Keyboard/HID classes
                                             * (run 321: kbdclass=0 hidclass=2 --
                                             * which devices exist and why the
                                             * keyboard stack does not start). */
                                            {
                                                typedef BOOL (WINAPI *PFN_GetInstId178)(void *, void *, WCHAR *, DWORD, DWORD *);
                                                typedef DWORD (WINAPI *PFN_CmStatus178)(ULONG *, ULONG *, DWORD, ULONG);
                                                PFN_GetInstId178 pInst178 = hSetup174 != NULL
                                                    ? (PFN_GetInstId178)GetProcAddress(hSetup174, "SetupDiGetDeviceInstanceIdW") : NULL;
                                                HMODULE hCfg178 = LoadLibraryW(L"cfgmgr32.dll");
                                                PFN_CmStatus178 pCm178 = hCfg178 != NULL
                                                    ? (PFN_CmStatus178)GetProcAddress(hCfg178, "CM_Get_DevNode_Status") : NULL;
                                                const GUID *cls178[2];
                                                const char *tag178[2];
                                                int ci178;
                                                static const GUID kGuidHid178 = {
                                                    0x745A17A0, 0x74D3, 0x11D0,
                                                    {0xB6, 0xFE, 0x00, 0xA0, 0xC9, 0x0F, 0x57, 0xDA}};
                                                cls178[0] = &kGuidKeyboard174; tag178[0] = "kbd";
                                                cls178[1] = &kGuidHid178; tag178[1] = "hid";
                                                for (ci178 = 0; ci178 < 2; ci178++) {
                                                    void *devs178;
                                                    DWORD idx178 = 0;
                                                    if (pGet174 == NULL || pEnum174 == NULL) break;
                                                    devs178 = pGet174(cls178[ci178], NULL, NULL, 0x02);
                                                    if (devs178 == NULL || devs178 == (void *)-1) continue;
                                                    for (;;) {
                                                        struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } di178;
                                                        WCHAR inst178[160];
                                                        ULONG st178 = 0, prob178 = 0;
                                                        DWORD cr178 = 0xFFFFFFFF;
                                                        di178.cbSize = sizeof(di178);
                                                        if (!pEnum174(devs178, idx178, &di178)) break;
                                                        inst178[0] = 0;
                                                        if (pInst178 != NULL)
                                                            pInst178(devs178, &di178, inst178, 160, NULL);
                                                        if (pCm178 != NULL)
                                                            cr178 = pCm178(&st178, &prob178, di178.DevInst, 0);
                                                        EmitLang(f, "COM-PROBE-TF-HID178 %s idx=%lu inst=%ls status=0x%lX problem=%lu cr=%lu",
                                                                 tag178[ci178], (unsigned long)idx178, inst178,
                                                                 (unsigned long)st178, (unsigned long)prob178,
                                                                 (unsigned long)cr178);
                                                        idx178++;
                                                        if (idx178 >= 6) break;
                                                    }
                                                    if (pDest174 != NULL) pDest174(devs178);
                                                }
                                                if (hCfg178 != NULL) FreeLibrary(hCfg178);
                                            }
                                            if (hSetup174 != NULL) FreeLibrary(hSetup174);
                                            /* Repair-186: wevtutil /q: XPath
                                             * queries fail file-not-found
                                             * while unfiltered qe works
                                             * (run 332 SPP185-NAMEQ/NUMQ).
                                             * Query via wevtapi EvtQuery
                                             * directly: separates CLI
                                             * parsing from the query
                                             * engine, and renders the
                                             * newest SPP event if any. */
                                            {
                                                typedef void *(WINAPI *PFN_EvtQuery186)(void *, const WCHAR *, const WCHAR *, DWORD);
                                                typedef BOOL (WINAPI *PFN_EvtNext186)(void *, DWORD, void **, DWORD, DWORD, DWORD *);
                                                typedef BOOL (WINAPI *PFN_EvtRender186)(void *, void *, DWORD, DWORD, void *, DWORD *, DWORD *);
                                                typedef BOOL (WINAPI *PFN_EvtClose186)(void *);
                                                HMODULE hWevt186 = LoadLibraryW(L"wevtapi.dll");
                                                PFN_EvtQuery186 pQ186 = hWevt186 != NULL ? (PFN_EvtQuery186)GetProcAddress(hWevt186, "EvtQuery") : NULL;
                                                PFN_EvtNext186 pN186 = hWevt186 != NULL ? (PFN_EvtNext186)GetProcAddress(hWevt186, "EvtNext") : NULL;
                                                PFN_EvtRender186 pR186 = hWevt186 != NULL ? (PFN_EvtRender186)GetProcAddress(hWevt186, "EvtRender") : NULL;
                                                PFN_EvtClose186 pC186 = hWevt186 != NULL ? (PFN_EvtClose186)GetProcAddress(hWevt186, "EvtClose") : NULL;
                                                const WCHAR *queries186[3];
                                                const char *tags186[3];
                                                int qi186;
                                                queries186[0] = L"*[System[Provider[@Name='Microsoft-Windows-Security-SPP']]]";
                                                tags186[0] = "sppname";
                                                queries186[1] = L"*[System[EventID=1000]]";
                                                tags186[1] = "num1000";
                                                queries186[2] = NULL;
                                                tags186[2] = "nullq";
                                                for (qi186 = 0; qi186 < 3; qi186++) {
                                                    void *hq186 = NULL;
                                                    void *hev186 = NULL;
                                                    DWORD ret186 = 0;
                                                    DWORD gle186 = 0;
                                                    if (pQ186 != NULL) {
                                                        hq186 = pQ186(NULL, L"Application", queries186[qi186], 0x201 /*EvtQueryChannelPath(1)|EvtQueryReverseDirection(0x200); repair-187: 0x3 was ChannelPath|FilePath -> ERROR_INVALID_PARAMETER(87) on all three queries (run 333)*/);
                                                        gle186 = GetLastError();
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-SPP186 %s query=%s gle=%lu",
                                                             tags186[qi186], hq186 != NULL ? "ok" : "null",
                                                             (unsigned long)gle186);
                                                    if (hq186 != NULL && pN186 != NULL) {
                                                        if (pN186(hq186, 1, &hev186, 3000, 0, &ret186) && ret186 == 1 && hev186 != NULL) {
                                                            WCHAR buf186[512];
                                                            DWORD used186 = 0, props186 = 0;
                                                            buf186[0] = 0;
                                                            if (pR186 != NULL)
                                                                pR186(NULL, hev186, 1 /*EvtRenderEventXml*/, sizeof(buf186), buf186, &used186, &props186);
                                                            buf186[511] = 0;
                                                            EmitLang(f, "COM-PROBE-TF-SPP186 %s event xml=%.200ls",
                                                                     tags186[qi186], buf186);
                                                            if (pC186 != NULL) pC186(hev186);
                                                        } else {
                                                            EmitLang(f, "COM-PROBE-TF-SPP186 %s noevent gle=%lu ret=%lu",
                                                                     tags186[qi186], (unsigned long)GetLastError(),
                                                                     (unsigned long)ret186);
                                                        }
                                                        if (pC186 != NULL) pC186(hq186);
                                                    }
                                                }
                                                if (hWevt186 != NULL) FreeLibrary(hWevt186);
                                            }
                                            /* Repair-191: run 336 SPP186 all
                                             * three EvtQuery null gle=2
                                             * (FILE_NOT_FOUND) incl. NULL
                                             * query, while unfiltered
                                             * wevtutil qe worked (run 332).
                                             * Separate ReverseDirection
                                             * (0x200) from ChannelPath:
                                             * forward queries + channel
                                             * enum + System channel. */
                                            {
                                                typedef void *(WINAPI *PFN_EvtQuery191)(void *, const WCHAR *, const WCHAR *, DWORD);
                                                typedef void *(WINAPI *PFN_EvtEnum191)(void *, DWORD);
                                                typedef BOOL (WINAPI *PFN_EvtNextChan191)(void *, DWORD, WCHAR *, DWORD *);
                                                typedef BOOL (WINAPI *PFN_EvtClose191)(void *);
                                                HMODULE hWevt191 = LoadLibraryW(L"wevtapi.dll");
                                                PFN_EvtQuery191 pQ191 = hWevt191 != NULL ? (PFN_EvtQuery191)GetProcAddress(hWevt191, "EvtQuery") : NULL;
                                                PFN_EvtEnum191 pE191 = hWevt191 != NULL ? (PFN_EvtEnum191)GetProcAddress(hWevt191, "EvtOpenChannelEnum") : NULL;
                                                PFN_EvtNextChan191 pNC191 = hWevt191 != NULL ? (PFN_EvtNextChan191)GetProcAddress(hWevt191, "EvtNextChannelPath") : NULL;
                                                PFN_EvtClose191 pC191 = hWevt191 != NULL ? (PFN_EvtClose191)GetProcAddress(hWevt191, "EvtClose") : NULL;
                                                struct { const WCHAR *chan; const WCHAR *q; DWORD flags; const char *tag; } cases191[4];
                                                int ci191;
                                                cases191[0].chan = L"Application"; cases191[0].q = NULL; cases191[0].flags = 0x1; cases191[0].tag = "app-fwd-null";
                                                cases191[1].chan = L"Application"; cases191[1].q = L"*[System[Provider[@Name='Microsoft-Windows-Security-SPP']]]"; cases191[1].flags = 0x1; cases191[1].tag = "app-fwd-spp";
                                                cases191[2].chan = L"System"; cases191[2].q = NULL; cases191[2].flags = 0x201; cases191[2].tag = "sys-rev-null";
                                                cases191[3].chan = L"System"; cases191[3].q = NULL; cases191[3].flags = 0x1; cases191[3].tag = "sys-fwd-null";
                                                for (ci191 = 0; ci191 < 4; ci191++) {
                                                    void *hq191 = NULL;
                                                    DWORD gle191 = 0;
                                                    if (pQ191 != NULL) {
                                                        hq191 = pQ191(NULL, cases191[ci191].chan, cases191[ci191].q, cases191[ci191].flags);
                                                        gle191 = GetLastError();
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-SPP191 %s query=%s gle=%lu",
                                                             cases191[ci191].tag, hq191 != NULL ? "ok" : "null",
                                                             (unsigned long)gle191);
                                                    if (hq191 != NULL && pC191 != NULL) pC191(hq191);
                                                }
                                                if (pE191 != NULL) {
                                                    void *he191 = pE191(NULL, 0);
                                                    DWORD gle191 = GetLastError();
                                                    EmitLang(f, "COM-PROBE-TF-SPP191 chanenum=%s gle=%lu",
                                                             he191 != NULL ? "ok" : "null", (unsigned long)gle191);
                                                    if (he191 != NULL && pNC191 != NULL) {
                                                        WCHAR ch191[128];
                                                        DWORD used191 = 0;
                                                        int n191 = 0;
                                                        while (n191 < 6 && pNC191(he191, 128, ch191, &used191)) {
                                                            EmitLang(f, "COM-PROBE-TF-SPP191 chan %ls", ch191);
                                                            n191++;
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-SPP191 chanenum-count=%d gle=%lu", n191, (unsigned long)GetLastError());
                                                    }
                                                    if (he191 != NULL && pC191 != NULL) pC191(he191);
                                                }
                                                /* Repair-208z (SPP213): EVT
                                                 * works now (run 386) but
                                                 * SLOpen still returns
                                                 * 0xC0020036 and Word exits
                                                 * (6). Start sppsvc, let it
                                                 * initialize the token
                                                 * store, then count SPP
                                                 * provider events, check
                                                 * tokens.dat, and retry
                                                 * SLOpen. */
                                                {
                                                    SC_HANDLE scm213 = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
                                                    SC_HANDLE svc213 = scm213 ? OpenServiceW(scm213, L"sppsvc", SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
                                                    BOOL st213 = svc213 ? StartServiceW(svc213, 0, NULL) : FALSE;
                                                    DWORD gleSt213 = GetLastError();
                                                    Sleep(8000);
                                                    unsigned char ss213[256]; DWORD need213 = 0; DWORD state213 = 0;
                                                    if (svc213 != NULL && QueryServiceStatusEx(svc213, SC_STATUS_PROCESS_INFO, ss213, sizeof(ss213), &need213)) state213 = *(DWORD *)ss213;
                                                    EmitLang(f, "COM-PROBE-TF-SPP213 SPP213-SVC start=%d gle=%lu state=%lu", (int)st213, (unsigned long)gleSt213, (unsigned long)state213);
                                                    WIN32_FILE_ATTRIBUTE_DATA fd213;
                                                    BOOL f213 = GetFileAttributesExW(L"X:\\Windows\\System32\\spp\\store\\2.0\\tokens.dat", GetFileExInfoStandard, &fd213);
                                                    EmitLang(f, "COM-PROBE-TF-SPP213 SPP213-TOKENS ok=%d size=%lu gle=%lu", (int)f213, f213 ? (unsigned long)fd213.nFileSizeLow : 0UL, (unsigned long)GetLastError());
                                                    typedef void *(WINAPI *PFN_EvtQuery213)(void *, const WCHAR *, const WCHAR *, DWORD);
                                                    typedef BOOL (WINAPI *PFN_EvtNext213)(void *, DWORD, void **, DWORD, DWORD, DWORD *);
                                                    PFN_EvtQuery213 pQ213 = hWevt191 ? (PFN_EvtQuery213)GetProcAddress(hWevt191, "EvtQuery") : NULL;
                                                    PFN_EvtNext213 pN213 = hWevt191 ? (PFN_EvtNext213)GetProcAddress(hWevt191, "EvtNext") : NULL;
                                                    int cnt213 = 0;
                                                    if (pQ213 && pN213) {
                                                        void *q213 = pQ213(NULL, L"Application", L"*[System[Provider[@Name='Microsoft-Windows-Security-SPP']]]", 0x1 | 0x200);
                                                        if (q213 != NULL) {
                                                            for (;;) {
                                                                void *ev213[4]; DWORD ret213 = 0;
                                                                if (!pN213(q213, 4, ev213, 0, 0, &ret213) || ret213 == 0) break;
                                                                cnt213 += (int)ret213;
                                                                for (DWORD i213 = 0; i213 < ret213; i213++) if (pC191) pC191(ev213[i213]);
                                                                if (cnt213 > 200) break;
                                                            }
                                                            if (pC191) pC191(q213);
                                                        }
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-SPP213 SPP213-EVENTS n=%d gle=%lu", cnt213, (unsigned long)GetLastError());
                                                    typedef long (WINAPI *PFN_SLOpen213)(void **);
                                                    typedef long (WINAPI *PFN_SLClose213)(void *);
                                                    HMODULE hSlc213 = LoadLibraryW(L"slc.dll");
                                                    PFN_SLOpen213 pOpen213 = hSlc213 ? (PFN_SLOpen213)GetProcAddress(hSlc213, "SLOpen") : NULL;
                                                    void *hSL213 = NULL;
                                                    long hr213 = pOpen213 ? pOpen213(&hSL213) : -1;
                                                    EmitLang(f, "COM-PROBE-TF-SPP213 SPP213-SLOPEN hr=0x%08lX h=%s", (unsigned long)hr213, hSL213 != NULL ? "ok" : "null");
                                                    if (hSL213 != NULL && hSlc213 != NULL) {
                                                        PFN_SLClose213 pClose213 = (PFN_SLClose213)GetProcAddress(hSlc213, "SLClose");
                                                        if (pClose213) pClose213(hSL213);
                                                    }
                                                    if (hSlc213) FreeLibrary(hSlc213);
                                                    if (svc213 != NULL) CloseHandle(svc213);
                                                    if (scm213 != NULL) CloseHandle(scm213);
                                                }
                                                /* Repair-208af (SPP214):
                                                 * plugin-layer discrimination
                                                 * after the six plugin files
                                                 * landed (sppobjs/sppwinob +
                                                 * Clipc/cryptbase/dsrole/
                                                 * netapi32). LoadLibrary each
                                                 * plugin, count store files,
                                                 * wait longer for store init,
                                                 * retry SLOpen. */
                                                {
                                                    const WCHAR *plug214[6] = { L"sppobjs.dll", L"sppwinob.dll", L"Clipc.dll", L"cryptbase.dll", L"dsrole.dll", L"netapi32.dll" };
                                                    for (int pi214 = 0; pi214 < 6; pi214++) {
                                                        HMODULE h214 = LoadLibraryW(plug214[pi214]);
                                                        DWORD gle214 = GetLastError();
                                                        char nm214[64]; WideCharToMultiByte(CP_UTF8, 0, plug214[pi214], -1, nm214, 64, NULL, NULL);
                                                        EmitLang(f, "COM-PROBE-TF-SPP214 SPP214-PLUGIN %s h=%s gle=%lu", nm214, h214 != NULL ? "ok" : "null", (unsigned long)gle214);
                                                        if (h214 != NULL) FreeLibrary(h214);
                                                    }
                                                    WIN32_FIND_DATAW fd214; int nStore214 = 0;
                                                    HANDLE hf214 = FindFirstFileW(L"X:\\Windows\\System32\\spp\\store\\2.0\\*", &fd214);
                                                    if (hf214 != INVALID_HANDLE_VALUE) {
                                                        do { if (fd214.cFileName[0] != L'.') nStore214++; } while (FindNextFileW(hf214, &fd214));
                                                        FindClose(hf214);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-SPP214 SPP214-STOREFILES n=%d gle=%lu", nStore214, (unsigned long)GetLastError());
                                                    Sleep(15000);
                                                    WIN32_FILE_ATTRIBUTE_DATA fda214;
                                                    BOOL ft214 = GetFileAttributesExW(L"X:\\Windows\\System32\\spp\\store\\2.0\\tokens.dat", GetFileExInfoStandard, &fda214);
                                                    EmitLang(f, "COM-PROBE-TF-SPP214 SPP214-TOKENS2 ok=%d size=%lu gle=%lu", (int)ft214, ft214 ? (unsigned long)fda214.nFileSizeLow : 0UL, (unsigned long)GetLastError());
                                                    typedef long (WINAPI *PFN_SLOpen214)(void **);
                                                    typedef long (WINAPI *PFN_SLClose214)(void *);
                                                    HMODULE hSlc214 = LoadLibraryW(L"slc.dll");
                                                    PFN_SLOpen214 pOpen214 = hSlc214 ? (PFN_SLOpen214)GetProcAddress(hSlc214, "SLOpen") : NULL;
                                                    void *hSL214 = NULL;
                                                    long hr214 = pOpen214 ? pOpen214(&hSL214) : -1;
                                                    EmitLang(f, "COM-PROBE-TF-SPP214 SPP214-SLOPEN2 hr=0x%08lX h=%s", (unsigned long)hr214, hSL214 != NULL ? "ok" : "null");
                                                    if (hSL214 != NULL && hSlc214 != NULL) {
                                                        PFN_SLClose214 pClose214 = (PFN_SLClose214)GetProcAddress(hSlc214, "SLClose");
                                                        if (pClose214) pClose214(hSL214);
                                                    }
                                                    if (hSlc214) FreeLibrary(hSlc214);
                                                }
                                                /* Repair-208ag (SPP215): run 393 -- the six
                                                 * plugin files landed, tokens.dat now
                                                 * generates (size=16452), yet SLOpen still
                                                 * returns 0xC0020036 and no SPP events fire.
                                                 * Discriminate the remaining layers in one
                                                 * pass: restart sppsvc in-probe (stale
                                                 * pre-store state?), retry SLOpen, ask
                                                 * SLGetLicensingStatusInformation, census
                                                 * ClipSVC/LicenseManager, list the store
                                                 * directory, and count SPP provider events
                                                 * in the System channel (SPP213 counted
                                                 * Application). Every wait is bounded. */
                                                {
                                                    SC_HANDLE scm215 = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
                                                    SC_HANDLE svc215 = scm215 ? OpenServiceW(scm215, L"sppsvc", SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
                                                    DWORD gleOpen215 = GetLastError();
                                                    EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-SVCOPEN ok=%d gle=%lu", svc215 != NULL, (unsigned long)gleOpen215);
                                                    SERVICE_STATUS ctl215;
                                                    memset(&ctl215, 0, sizeof(ctl215));
                                                    BOOL stop215 = svc215 ? ControlService(svc215, SERVICE_CONTROL_STOP, &ctl215) : FALSE;
                                                    DWORD gleStop215 = GetLastError();
                                                    DWORD state215 = 0;
                                                    int wait215 = 0;
                                                    for (wait215 = 0; wait215 < 40 && svc215 != NULL; wait215++) {
                                                        unsigned char ss215[256]; DWORD need215 = 0;
                                                        if (QueryServiceStatusEx(svc215, SC_STATUS_PROCESS_INFO, ss215, sizeof(ss215), &need215)) state215 = ((DWORD *)ss215)[1];
                                                        if (state215 == SERVICE_STOPPED) break;
                                                        Sleep(500);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-STOP ok=%d gle=%lu state=%lu waits=%d", (int)stop215, (unsigned long)gleStop215, (unsigned long)state215, wait215);
                                                    BOOL start215 = svc215 ? StartServiceW(svc215, 0, NULL) : FALSE;
                                                    DWORD gleStart215 = GetLastError();
                                                    state215 = 0;
                                                    for (wait215 = 0; wait215 < 60 && svc215 != NULL; wait215++) {
                                                        unsigned char ss215[256]; DWORD need215 = 0;
                                                        if (QueryServiceStatusEx(svc215, SC_STATUS_PROCESS_INFO, ss215, sizeof(ss215), &need215)) state215 = ((DWORD *)ss215)[1];
                                                        if (state215 == SERVICE_RUNNING) break;
                                                        Sleep(500);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-START ok=%d gle=%lu state=%lu waits=%d", (int)start215, (unsigned long)gleStart215, (unsigned long)state215, wait215);
                                                    Sleep(5000);
                                                    typedef long (WINAPI *PFN_SLOpen215)(void **);
                                                    typedef long (WINAPI *PFN_SLClose215)(void *);
                                                    typedef long (WINAPI *PFN_SLGetLic215)(void *, const void *, const void *, const WCHAR *, unsigned int *, void **);
                                                    HMODULE hSlc215 = LoadLibraryW(L"slc.dll");
                                                    PFN_SLOpen215 pOpen215 = hSlc215 ? (PFN_SLOpen215)GetProcAddress(hSlc215, "SLOpen") : NULL;
                                                    void *hSL215 = NULL;
                                                    long hr215 = -1;
                                                    int try215;
                                                    for (try215 = 1; try215 <= 2; try215++) {
                                                        hr215 = pOpen215 ? pOpen215(&hSL215) : -1;
                                                        EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-SLOPEN try=%d hr=0x%08lX h=%s", try215, (unsigned long)hr215, hSL215 != NULL ? "ok" : "null");
                                                        if (hr215 == 0 && hSL215 != NULL) break;
                                                        if (try215 < 2) Sleep(3000);
                                                    }
                                                    PFN_SLGetLic215 pLic215 = hSlc215 ? (PFN_SLGetLic215)GetProcAddress(hSlc215, "SLGetLicensingStatusInformation") : NULL;
                                                    if (hSL215 != NULL && pLic215 != NULL) {
                                                        unsigned int nLic215 = 0;
                                                        void *pStatus215 = NULL;
                                                        long hrLic215 = pLic215(hSL215, NULL, NULL, NULL, &nLic215, &pStatus215);
                                                        /* SL_LICENSING_STATUS: SkuId GUID (16),
                                                         * eStatus DWORD @16, dwGraceTime @20,
                                                         * dwTotalGraceDays @24, hrReason @28.
                                                         * Byte offsets avoid an SDK struct. */
                                                        DWORD eStatus215 = (hrLic215 == 0 && nLic215 > 0 && pStatus215 != NULL) ? ((DWORD *)pStatus215)[4] : 0;
                                                        long hrReason215 = (hrLic215 == 0 && nLic215 > 0 && pStatus215 != NULL) ? ((long *)pStatus215)[7] : 0;
                                                        EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-LICSTATUS hr=0x%08lX n=%u estatus=%lu hrreason=0x%08lX", (unsigned long)hrLic215, nLic215, (unsigned long)eStatus215, (unsigned long)hrReason215);
                                                        if (pStatus215 != NULL) LocalFree(pStatus215);
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-LICSTATUS skipped proc=%s h=%s", pLic215 != NULL ? "ok" : "null", hSL215 != NULL ? "ok" : "null");
                                                    }
                                                    if (hSL215 != NULL && hSlc215 != NULL) {
                                                        PFN_SLClose215 pClose215 = (PFN_SLClose215)GetProcAddress(hSlc215, "SLClose");
                                                        if (pClose215) pClose215(hSL215);
                                                    }
                                                    if (hSlc215) FreeLibrary(hSlc215);
                                                    {
                                                        const WCHAR *svcNames215[2] = { L"ClipSVC", L"LicenseManager" };
                                                        int si215;
                                                        for (si215 = 0; si215 < 2; si215++) {
                                                            SC_HANDLE s215 = scm215 ? OpenServiceW(scm215, svcNames215[si215], SERVICE_QUERY_STATUS) : NULL;
                                                            DWORD gle215 = GetLastError();
                                                            DWORD st215 = 0;
                                                            if (s215 != NULL) {
                                                                unsigned char ss215[256]; DWORD need215 = 0;
                                                                if (QueryServiceStatusEx(s215, SC_STATUS_PROCESS_INFO, ss215, sizeof(ss215), &need215)) st215 = ((DWORD *)ss215)[1];
                                                            }
                                                            EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-SVC %ls ok=%d state=%lu gle=%lu", svcNames215[si215], s215 != NULL, (unsigned long)st215, (unsigned long)gle215);
                                                            if (s215 != NULL) CloseServiceHandle(s215);
                                                        }
                                                    }
                                                    {
                                                        WIN32_FIND_DATAW fd215;
                                                        int nStore215 = 0;
                                                        HANDLE hf215 = FindFirstFileW(L"X:\\Windows\\System32\\spp\\store\\2.0\\*", &fd215);
                                                        DWORD gle215 = GetLastError();
                                                        if (hf215 != INVALID_HANDLE_VALUE) {
                                                            do {
                                                                if (fd215.cFileName[0] != L'.') {
                                                                    nStore215++;
                                                                    if (nStore215 <= 24) EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-STOREFILE %ls size=%lu hi=%lu", fd215.cFileName, (unsigned long)fd215.nFileSizeLow, (unsigned long)fd215.nFileSizeHigh);
                                                                }
                                                            } while (FindNextFileW(hf215, &fd215));
                                                            FindClose(hf215);
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-STOREFILES n=%d gle=%lu", nStore215, (unsigned long)gle215);
                                                    }
                                                    {
                                                        typedef void *(WINAPI *PFN_EvtQuery215)(void *, const WCHAR *, const WCHAR *, DWORD);
                                                        typedef BOOL (WINAPI *PFN_EvtNext215)(void *, DWORD, void **, DWORD, DWORD, DWORD *);
                                                        PFN_EvtQuery215 pQ215 = hWevt191 ? (PFN_EvtQuery215)GetProcAddress(hWevt191, "EvtQuery") : NULL;
                                                        PFN_EvtNext215 pN215 = hWevt191 ? (PFN_EvtNext215)GetProcAddress(hWevt191, "EvtNext") : NULL;
                                                        int cnt215 = 0;
                                                        DWORD gleQ215 = 0;
                                                        if (pQ215 && pN215) {
                                                            void *q215 = pQ215(NULL, L"System", L"*[System[Provider[@Name='Microsoft-Windows-Security-SPP']]]", 0x1 | 0x200);
                                                            gleQ215 = GetLastError();
                                                            if (q215 != NULL) {
                                                                for (;;) {
                                                                    void *ev215[4]; DWORD ret215 = 0;
                                                                    if (!pN215(q215, 4, ev215, 0, 0, &ret215) || ret215 == 0) break;
                                                                    cnt215 += (int)ret215;
                                                                    for (DWORD i215 = 0; i215 < ret215; i215++) if (pC191) pC191(ev215[i215]);
                                                                    if (cnt215 > 200) break;
                                                                }
                                                                if (pC191) pC191(q215);
                                                            }
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-SPP215 SPP215-SYSEVENTS n=%d qgle=%lu", cnt215, (unsigned long)gleQ215);
                                                    }
                                                    if (svc215 != NULL) CloseServiceHandle(svc215);
                                                    if (scm215 != NULL) CloseServiceHandle(scm215);
                                                }
                                                /* Repair-208ah (SPP216): run 394 --
                                                 * sppsvc restart (SPP215) left
                                                 * SLOpen at 0xC0020036 with
                                                 * ClipSVC/LicenseManager STOPPED
                                                 * and tokens.dat ballooned to
                                                 * 2,768,912 B (.bak 16,452 B).
                                                 * prep-bg now starts ClipSVC +
                                                 * LicenseManager before its
                                                 * sppsvc restart. Census all
                                                 * three services, retry SLOpen,
                                                 * re-check store file sizes
                                                 * (balloon discrimination), and
                                                 * ask SLGetLicensingStatus-
                                                 * Information when SLOpen opens.
                                                 * Observe only here: starting
                                                 * services is prep's job, so a
                                                 * STOPPED line convicts prep. */
                                                {
                                                    SC_HANDLE scm216 = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
                                                    const WCHAR *svcNames216[3] = { L"sppsvc", L"ClipSVC", L"LicenseManager" };
                                                    int si216;
                                                    for (si216 = 0; si216 < 3; si216++) {
                                                        SC_HANDLE s216 = scm216 ? OpenServiceW(scm216, svcNames216[si216], SERVICE_QUERY_STATUS) : NULL;
                                                        DWORD gle216 = GetLastError();
                                                        DWORD st216 = 0;
                                                        if (s216 != NULL) {
                                                            unsigned char ss216[256]; DWORD need216 = 0;
                                                            if (QueryServiceStatusEx(s216, SC_STATUS_PROCESS_INFO, ss216, sizeof(ss216), &need216)) st216 = ((DWORD *)ss216)[1];
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-SPP216 SPP216-SVC %ls ok=%d state=%lu gle=%lu", svcNames216[si216], s216 != NULL, (unsigned long)st216, (unsigned long)gle216);
                                                        if (s216 != NULL) CloseServiceHandle(s216);
                                                    }
                                                    if (scm216 != NULL) CloseServiceHandle(scm216);
                                                    typedef long (WINAPI *PFN_SLOpen216)(void **);
                                                    typedef long (WINAPI *PFN_SLClose216)(void *);
                                                    typedef long (WINAPI *PFN_SLGetLic216)(void *, const void *, const void *, const WCHAR *, unsigned int *, void **);
                                                    HMODULE hSlc216 = LoadLibraryW(L"slc.dll");
                                                    PFN_SLOpen216 pOpen216 = hSlc216 ? (PFN_SLOpen216)GetProcAddress(hSlc216, "SLOpen") : NULL;
                                                    void *hSL216 = NULL;
                                                    long hr216 = -1;
                                                    int try216;
                                                    for (try216 = 1; try216 <= 2; try216++) {
                                                        hr216 = pOpen216 ? pOpen216(&hSL216) : -1;
                                                        EmitLang(f, "COM-PROBE-TF-SPP216 SPP216-SLOPEN try=%d hr=0x%08lX h=%s", try216, (unsigned long)hr216, hSL216 != NULL ? "ok" : "null");
                                                        if (hr216 == 0 && hSL216 != NULL) break;
                                                        if (try216 < 2) Sleep(3000);
                                                    }
                                                    {
                                                        const WCHAR *store216[4] = { L"tokens.dat", L"tokens.dat.bak", L"data.dat", L"cache" };
                                                        int fi216;
                                                        for (fi216 = 0; fi216 < 4; fi216++) {
                                                            WCHAR path216[MAX_PATH];
                                                            WIN32_FILE_ATTRIBUTE_DATA fda216;
                                                            BOOL ok216;
                                                            wsprintfW(path216, L"X:\\Windows\\System32\\spp\\store\\2.0\\%ls", store216[fi216]);
                                                            ok216 = GetFileAttributesExW(path216, GetFileExInfoStandard, &fda216);
                                                            EmitLang(f, "COM-PROBE-TF-SPP216 SPP216-STOREFILE %ls ok=%d size=%lu hi=%lu gle=%lu", store216[fi216], (int)ok216, ok216 ? (unsigned long)fda216.nFileSizeLow : 0UL, ok216 ? (unsigned long)fda216.nFileSizeHigh : 0UL, (unsigned long)GetLastError());
                                                        }
                                                    }
                                                    PFN_SLGetLic216 pLic216 = hSlc216 ? (PFN_SLGetLic216)GetProcAddress(hSlc216, "SLGetLicensingStatusInformation") : NULL;
                                                    if (hSL216 != NULL && pLic216 != NULL) {
                                                        unsigned int nLic216 = 0;
                                                        void *pStatus216 = NULL;
                                                        long hrLic216 = pLic216(hSL216, NULL, NULL, NULL, &nLic216, &pStatus216);
                                                        DWORD eStatus216 = (hrLic216 == 0 && nLic216 > 0 && pStatus216 != NULL) ? ((DWORD *)pStatus216)[4] : 0;
                                                        long hrReason216 = (hrLic216 == 0 && nLic216 > 0 && pStatus216 != NULL) ? ((long *)pStatus216)[7] : 0;
                                                        EmitLang(f, "COM-PROBE-TF-SPP216 SPP216-LICSTATUS hr=0x%08lX n=%u estatus=%lu hrreason=0x%08lX", (unsigned long)hrLic216, nLic216, (unsigned long)eStatus216, (unsigned long)hrReason216);
                                                        if (pStatus216 != NULL) LocalFree(pStatus216);
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-SPP216 SPP216-LICSTATUS skipped proc=%s h=%s", pLic216 != NULL ? "ok" : "null", hSL216 != NULL ? "ok" : "null");
                                                    }
                                                    if (hSL216 != NULL && hSlc216 != NULL) {
                                                        PFN_SLClose216 pClose216 = (PFN_SLClose216)GetProcAddress(hSlc216, "SLClose");
                                                        if (pClose216) pClose216(hSL216);
                                                    }
                                                    if (hSlc216) FreeLibrary(hSlc216);
                                                }
                                                /* Repair-208ai (SPP217):
                                                 * run 395 prep log
                                                 * CORRECTS the brief:
                                                 * ClipSVC reached
                                                 * RUNNING in prep
                                                 * (PID present) and was
                                                 * STOPPED only by probe
                                                 * time -- started then
                                                 * exited/idle-stopped,
                                                 * not a start failure.
                                                 * LicenseManager stayed
                                                 * RUNNING, SLOpen still
                                                 * 0xC0020036, tokens.dat
                                                 * 16,452 B. Discriminate
                                                 * the next layer:
                                                 * (1) census with pid /
                                                 * win32+service exit
                                                 * codes; (2) sppsvc
                                                 * process image;
                                                 * (3) store dir +
                                                 * tokens.dat owner/DACL
                                                 * dump; (4) read-only
                                                 * SLGetWindowsInforma-
                                                 * tionDWORD policy
                                                 * reads (hr pattern vs
                                                 * SLOpen's 0xC0020036);
                                                 * (5) restart ClipSVC/
                                                 * LicenseManager HERE
                                                 * and SLOpen immediately
                                                 * while they are
                                                 * RUNNING -- if SLOpen
                                                 * still refuses, the
                                                 * "ClipSVC not running"
                                                 * hypothesis is falsified
                                                 * in the same sample.
                                                 * No files added on
                                                 * speculation. */
                                                {
                                                    SC_HANDLE scm217 = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
                                                    const WCHAR *svc217[3] = { L"sppsvc", L"ClipSVC", L"LicenseManager" };
                                                    SC_HANDLE h217[3] = { NULL, NULL, NULL };
                                                    DWORD state217[3] = { 0, 0, 0 };
                                                    DWORD pid217[3] = { 0, 0, 0 };
                                                    int si217;
                                                    for (si217 = 0; si217 < 3; si217++) {
                                                        DWORD gle217, win32exit217 = 0, svcexit217 = 0, chk217 = 0;
                                                        h217[si217] = scm217 ? OpenServiceW(scm217, svc217[si217], SERVICE_QUERY_STATUS | SERVICE_START) : NULL;
                                                        gle217 = GetLastError();
                                                        if (h217[si217] != NULL) {
                                                            unsigned char ss217[256]; DWORD need217 = 0;
                                                            if (QueryServiceStatusEx(h217[si217], SC_STATUS_PROCESS_INFO, ss217, sizeof(ss217), &need217)) {
                                                                DWORD *dw217 = (DWORD *)ss217;
                                                                state217[si217] = dw217[1];
                                                                win32exit217 = dw217[3];
                                                                svcexit217 = dw217[4];
                                                                chk217 = dw217[5];
                                                                pid217[si217] = dw217[7];
                                                            }
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-SVC %ls ok=%d state=%lu pid=%lu win32exit=%lu svcexit=%lu checkpoint=%lu gle=%lu",
                                                                 svc217[si217], h217[si217] != NULL,
                                                                 (unsigned long)state217[si217],
                                                                 (unsigned long)pid217[si217],
                                                                 (unsigned long)win32exit217,
                                                                 (unsigned long)svcexit217,
                                                                 (unsigned long)chk217,
                                                                 (unsigned long)gle217);
                                                    }
                                                    /* sppsvc process existence + image */
                                                    {
                                                        typedef BOOL (WINAPI *PFN_QF217)(HANDLE, DWORD, LPWSTR, DWORD *);
                                                        HMODULE hK217 = LoadLibraryW(L"kernel32.dll");
                                                        PFN_QF217 pQf217 = hK217 ? (PFN_QF217)GetProcAddress(hK217, "QueryFullProcessImageNameW") : NULL;
                                                        HANDLE hp217 = pid217[0] ? OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pid217[0]) : NULL;
                                                        WCHAR img217[MAX_PATH];
                                                        DWORD imgLen217 = MAX_PATH;
                                                        BOOL imgOk217 = FALSE;
                                                        img217[0] = 0;
                                                        if (hp217 != NULL && pQf217 != NULL) imgOk217 = pQf217(hp217, 0, img217, &imgLen217);
                                                        EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-SPPSVC-PROC pid=%lu open=%d gle=%lu image-ok=%d image=%ls",
                                                                 (unsigned long)pid217[0], hp217 != NULL,
                                                                 (unsigned long)GetLastError(),
                                                                 (int)imgOk217, img217);
                                                        if (hp217 != NULL) CloseHandle(hp217);
                                                        if (hK217) FreeLibrary(hK217);
                                                    }
                                                    /* store dir + tokens.dat owner/DACL */
                                                    {
                                                        typedef DWORD (WINAPI *PFN_GNSI217)(LPCWSTR, int, DWORD, void **, void **, void **, void **, void **);
                                                        typedef BOOL (WINAPI *PFN_CSID217)(void *, LPWSTR *);
                                                        HMODULE hAdv217 = LoadLibraryW(L"advapi32.dll");
                                                        PFN_GNSI217 pGnsi217 = hAdv217 ? (PFN_GNSI217)GetProcAddress(hAdv217, "GetNamedSecurityInfoW") : NULL;
                                                        PFN_CSID217 pCsid217 = hAdv217 ? (PFN_CSID217)GetProcAddress(hAdv217, "ConvertSidToStringSidW") : NULL;
                                                        const WCHAR *acl217[2] = {
                                                            L"X:\\Windows\\System32\\spp\\store\\2.0",
                                                            L"X:\\Windows\\System32\\spp\\store\\2.0\\tokens.dat" };
                                                        const char *aclTag217[2] = { "store-dir", "tokens.dat" };
                                                        int ai217;
                                                        for (ai217 = 0; ai217 < 2; ai217++) {
                                                            void *owner217 = NULL, *dacl217 = NULL, *sd217 = NULL;
                                                            DWORD rc217 = pGnsi217 ? pGnsi217(acl217[ai217], 1 /* SE_FILE_OBJECT */,
                                                                0x1 /* OWNER_SECURITY_INFORMATION */ | 0x4 /* DACL_SECURITY_INFORMATION */,
                                                                &owner217, NULL, &dacl217, NULL, &sd217) : 0xFFFFFFFFUL;
                                                            LPWSTR ownerStr217 = NULL;
                                                            if (rc217 == 0 && owner217 != NULL && pCsid217 != NULL) pCsid217(owner217, &ownerStr217);
                                                            EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-ACL %s rc=%lu owner=%ls dacl=%s",
                                                                     aclTag217[ai217], (unsigned long)rc217,
                                                                     ownerStr217 ? ownerStr217 : L"(null)",
                                                                     dacl217 != NULL ? "present" : "null");
                                                            if (ownerStr217 != NULL) LocalFree(ownerStr217);
                                                            if (rc217 == 0 && dacl217 != NULL && pCsid217 != NULL) {
                                                                unsigned char *aclBytes217 = (unsigned char *)dacl217;
                                                                WORD aceCount217 = *(WORD *)(aclBytes217 + 4);
                                                                unsigned int off217 = 8;
                                                                WORD aceIdx217;
                                                                for (aceIdx217 = 0; aceIdx217 < aceCount217 && aceIdx217 < 12; aceIdx217++) {
                                                                    unsigned char *ace217 = aclBytes217 + off217;
                                                                    WORD aceSize217 = *(WORD *)(ace217 + 2);
                                                                    LPWSTR aceSid217 = NULL;
                                                                    if (aceSize217 < 8) break;
                                                                    pCsid217(ace217 + 8, &aceSid217);
                                                                    EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-ACE %s idx=%u type=%u flags=0x%02X mask=0x%08lX sid=%ls",
                                                                             aclTag217[ai217], (unsigned)aceIdx217,
                                                                             (unsigned)ace217[0], (unsigned)ace217[1],
                                                                             (unsigned long)*(DWORD *)(ace217 + 4),
                                                                             aceSid217 ? aceSid217 : L"(null)");
                                                                    if (aceSid217 != NULL) LocalFree(aceSid217);
                                                                    off217 += aceSize217;
                                                                }
                                                                EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-ACL %s acecount=%u", aclTag217[ai217], (unsigned)aceCount217);
                                                            }
                                                            if (sd217 != NULL) LocalFree(sd217);
                                                        }
                                                        if (hAdv217) FreeLibrary(hAdv217);
                                                    }
                                                    /* read-only policy reads + restart-then-SLOpen */
                                                    {
                                                        typedef long (WINAPI *PFN_SLWin217)(const WCHAR *, DWORD *);
                                                        typedef long (WINAPI *PFN_SLOpen217)(void **);
                                                        typedef long (WINAPI *PFN_SLClose217)(void *);
                                                        typedef long (WINAPI *PFN_SLGetLic217)(void *, const void *, const void *, const WCHAR *, unsigned int *, void **);
                                                        HMODULE hSlc217 = LoadLibraryW(L"slc.dll");
                                                        PFN_SLWin217 pWin217 = hSlc217 ? (PFN_SLWin217)GetProcAddress(hSlc217, "SLGetWindowsInformationDWORD") : NULL;
                                                        const WCHAR *pol217[3] = { L"Kernel-ProductInfo", L"Kernel-BrandingInfo", L"Security-SPP-GenuineLocalStatus" };
                                                        int pi217;
                                                        for (pi217 = 0; pi217 < 3; pi217++) {
                                                            DWORD val217 = 0;
                                                            long hrPol217 = pWin217 ? pWin217(pol217[pi217], &val217) : -1;
                                                            EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-POLICY %ls proc=%s hr=0x%08lX val=%lu",
                                                                     pol217[pi217], pWin217 ? "ok" : "null",
                                                                     (unsigned long)hrPol217, (unsigned long)val217);
                                                        }
                                                        for (si217 = 1; si217 < 3; si217++) {
                                                            if (h217[si217] != NULL && state217[si217] != 4 /* SERVICE_RUNNING */) {
                                                                BOOL started217 = StartServiceW(h217[si217], 0, NULL);
                                                                DWORD startGle217 = GetLastError();
                                                                int wait217;
                                                                for (wait217 = 0; wait217 < 15; wait217++) {
                                                                    unsigned char ss217b[256]; DWORD need217b = 0;
                                                                    if (QueryServiceStatusEx(h217[si217], SC_STATUS_PROCESS_INFO, ss217b, sizeof(ss217b), &need217b)) {
                                                                        DWORD *dw217b = (DWORD *)ss217b;
                                                                        state217[si217] = dw217b[1];
                                                                        pid217[si217] = dw217b[7];
                                                                        if (state217[si217] == 4) break;
                                                                    }
                                                                    Sleep(1000);
                                                                }
                                                                EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-RESTART %ls started=%d gle=%lu state=%lu pid=%lu",
                                                                         svc217[si217], (int)started217,
                                                                         (unsigned long)startGle217,
                                                                         (unsigned long)state217[si217],
                                                                         (unsigned long)pid217[si217]);
                                                            } else {
                                                                EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-RESTART %ls skipped state=%lu",
                                                                         svc217[si217], (unsigned long)state217[si217]);
                                                            }
                                                        }
                                                        {
                                                            PFN_SLOpen217 pOpen217 = hSlc217 ? (PFN_SLOpen217)GetProcAddress(hSlc217, "SLOpen") : NULL;
                                                            void *hSL217 = NULL;
                                                            long hr217 = pOpen217 ? pOpen217(&hSL217) : -1;
                                                            EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-SLOPEN hr=0x%08lX h=%s clipstate=%lu licstate=%lu",
                                                                     (unsigned long)hr217, hSL217 != NULL ? "ok" : "null",
                                                                     (unsigned long)state217[1],
                                                                     (unsigned long)state217[2]);
                                                            if (hSL217 != NULL) {
                                                                PFN_SLGetLic217 pLic217 = (PFN_SLGetLic217)GetProcAddress(hSlc217, "SLGetLicensingStatusInformation");
                                                                if (pLic217 != NULL) {
                                                                    unsigned int nLic217 = 0;
                                                                    void *pStatus217 = NULL;
                                                                    long hrLic217 = pLic217(hSL217, NULL, NULL, NULL, &nLic217, &pStatus217);
                                                                    EmitLang(f, "COM-PROBE-TF-SPP217 SPP217-LICSTATUS hr=0x%08lX n=%u",
                                                                             (unsigned long)hrLic217, nLic217);
                                                                    if (pStatus217 != NULL) LocalFree(pStatus217);
                                                                }
                                                                {
                                                                    PFN_SLClose217 pClose217 = (PFN_SLClose217)GetProcAddress(hSlc217, "SLClose");
                                                                    if (pClose217) pClose217(hSL217);
                                                                }
                                                            }
                                                        }
                                                        if (hSlc217) FreeLibrary(hSlc217);
                                                    }
                                                    for (si217 = 0; si217 < 3; si217++) {
                                                        if (h217[si217] != NULL) CloseServiceHandle(h217[si217]);
                                                    }
                                                    if (scm217 != NULL) CloseServiceHandle(scm217);
                                                }
                                                /* Repair-197: channel-config
                                                 * probe. gle=2 on every query
                                                 * + Logs empty after service
                                                 * restart and restricted-SID
                                                 * grants (run 344). Read the
                                                 * System channel config the
                                                 * service sees (Enabled /
                                                 * LogFilePath / MaxSize) and
                                                 * test raw file creation in
                                                 * Logs as SYSTEM. */
                                                {
                                                    typedef void *(WINAPI *PFN_EvtOpenCfg197)(void *, const WCHAR *, DWORD);
                                                    typedef BOOL (WINAPI *PFN_EvtGetCfg197)(void *, DWORD, DWORD, void *, DWORD *);
                                                    PFN_EvtOpenCfg197 pCfg197 = hWevt191 != NULL ? (PFN_EvtOpenCfg197)GetProcAddress(hWevt191, "EvtOpenChannelConfig") : NULL;
                                                    PFN_EvtGetCfg197 pGet197 = hWevt191 != NULL ? (PFN_EvtGetCfg197)GetProcAddress(hWevt191, "EvtGetChannelConfigProperty") : NULL;
                                                    void *hc197 = NULL;
                                                    DWORD gle197 = 0;
                                                    if (pCfg197 != NULL) {
                                                        hc197 = pCfg197(NULL, L"System", 0);
                                                        gle197 = GetLastError();
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-EVT197 EVT197-CFGOPEN h=%s gle=%lu", hc197 != NULL ? "ok" : "null", (unsigned long)gle197);
                                                    if (hc197 != NULL && pGet197 != NULL) {
                                                        DWORD buf197[256];
                                                        DWORD used197 = 0;
                                                        BOOL ok197;
                                                        ok197 = pGet197(hc197, 0, sizeof(buf197), buf197, &used197);
                                                        EmitLang(f, "COM-PROBE-TF-EVT197 EVT197-ENABLED ok=%d val=%lu type=%lu gle=%lu", ok197, (unsigned long)buf197[0], (unsigned long)buf197[3], (unsigned long)GetLastError());
                                                        used197 = 0;
                                                        ok197 = pGet197(hc197, 9, sizeof(buf197), buf197, &used197);
                                                        EmitLang(f, "COM-PROBE-TF-EVT197 EVT197-FILEPATH ok=%d gle=%lu path=%ls", ok197, (unsigned long)GetLastError(), ok197 ? *(WCHAR **)buf197 : L"");
                                                        used197 = 0;
                                                        ok197 = pGet197(hc197, 8, sizeof(buf197), buf197, &used197);
                                                        EmitLang(f, "COM-PROBE-TF-EVT197 EVT197-MAXSIZE ok=%d lo=%lu gle=%lu", ok197, (unsigned long)buf197[0], (unsigned long)GetLastError());
                                                    }
                                                    if (hc197 != NULL && pC191 != NULL) pC191(hc197);
                                                }
                                                {
                                                    WCHAR p197[MAX_PATH];
                                                    HANDLE hf197;
                                                    GetSystemDirectoryW(p197, MAX_PATH);
                                                    lstrcatW(p197, L"\\winevt\\Logs\\probe197.tmp");
                                                    SetLastError(0);
                                                    hf197 = CreateFileW(p197, 0x40000000, 0, NULL, 2, 0x80, NULL);
                                                    EmitLang(f, "COM-PROBE-TF-EVT197 EVT197-CREATEFILE ok=%d gle=%lu", hf197 != INVALID_HANDLE_VALUE, (unsigned long)GetLastError());
                                                    if (hf197 != INVALID_HANDLE_VALUE) {
                                                        CloseHandle(hf197);
                                                        DeleteFileW(p197);
                                                    }
                                                }
                                                /* Repair-199: same create
                                                 * as LocalService (the
                                                 * EventLog service token,
                                                 * write-restricted). SYSTEM
                                                 * create ok (run 346) but
                                                 * channel open gle=2. */
                                                {
                                                    typedef BOOL (WINAPI *PFN_Logon199)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, DWORD, HANDLE *);
                                                    typedef BOOL (WINAPI *PFN_Imp199)(HANDLE);
                                                    typedef BOOL (WINAPI *PFN_Rev199)(void);
                                                    HMODULE hAdv199 = LoadLibraryW(L"advapi32.dll");
                                                    PFN_Logon199 pLogon199 = hAdv199 != NULL ? (PFN_Logon199)GetProcAddress(hAdv199, "LogonUserW") : NULL;
                                                    PFN_Imp199 pImp199 = hAdv199 != NULL ? (PFN_Imp199)GetProcAddress(hAdv199, "ImpersonateLoggedOnUser") : NULL;
                                                    PFN_Rev199 pRev199 = hAdv199 != NULL ? (PFN_Rev199)GetProcAddress(hAdv199, "RevertToSelf") : NULL;
                                                    HANDLE tok199 = NULL;
                                                    BOOL ok199 = FALSE;
                                                    DWORD gle199 = 0;
                                                    if (pLogon199 != NULL) {
                                                        ok199 = pLogon199(L"LOCAL SERVICE", L"NT AUTHORITY", NULL, 5, 0, &tok199);
                                                        gle199 = GetLastError();
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-EVT199 EVT199-LOGON ok=%d gle=%lu", ok199, (unsigned long)gle199);
                                                    if (ok199 && pImp199 != NULL && pImp199(tok199)) {
                                                        WCHAR p199[MAX_PATH];
                                                        HANDLE hf199;
                                                        GetSystemDirectoryW(p199, MAX_PATH);
                                                        lstrcatW(p199, L"\\winevt\\Logs\\probe199.tmp");
                                                        SetLastError(0);
                                                        hf199 = CreateFileW(p199, 0x40000000, 0, NULL, 2, 0x80, NULL);
                                                        EmitLang(f, "COM-PROBE-TF-EVT199 EVT199-CREATE-AS-LS ok=%d gle=%lu", hf199 != INVALID_HANDLE_VALUE, (unsigned long)GetLastError());
                                                        if (hf199 != INVALID_HANDLE_VALUE) {
                                                            CloseHandle(hf199);
                                                            DeleteFileW(p199);
                                                        }
                                                        if (pRev199 != NULL) pRev199();
                                                    }
                                                    if (tok199 != NULL) CloseHandle(tok199);
                                                    if (hAdv199 != NULL) FreeLibrary(hAdv199);
                                                }
                                                /* Repair-200: pre-create
                                                 * empty .evtx files, restart
                                                 * EventLog, re-query. Splits
                                                 * service create-path failure
                                                 * from open-path failure
                                                 * (EVT199: LocalService file
                                                 * creation works). */
                                                {
                                                    WCHAR p200[MAX_PATH];
                                                    HANDLE hf200;
                                                    typedef void *(WINAPI *PFN_OpenSCM200)(const WCHAR *, const WCHAR *, DWORD);
                                                    typedef void *(WINAPI *PFN_OpenSvc200)(void *, const WCHAR *, DWORD);
                                                    typedef BOOL (WINAPI *PFN_CtrlSvc200)(void *, DWORD, void *);
                                                    typedef BOOL (WINAPI *PFN_StartSvc200)(void *, DWORD, const WCHAR **);
                                                    typedef BOOL (WINAPI *PFN_CloseSvc200)(void *);
                                                    HMODULE hAdv200 = LoadLibraryW(L"advapi32.dll");
                                                    PFN_OpenSCM200 pScm200 = hAdv200 != NULL ? (PFN_OpenSCM200)GetProcAddress(hAdv200, "OpenSCManagerW") : NULL;
                                                    PFN_OpenSvc200 pOpen200 = hAdv200 != NULL ? (PFN_OpenSvc200)GetProcAddress(hAdv200, "OpenServiceW") : NULL;
                                                    PFN_CtrlSvc200 pCtrl200 = hAdv200 != NULL ? (PFN_CtrlSvc200)GetProcAddress(hAdv200, "ControlService") : NULL;
                                                    PFN_StartSvc200 pStart200 = hAdv200 != NULL ? (PFN_StartSvc200)GetProcAddress(hAdv200, "StartServiceW") : NULL;
                                                    PFN_CloseSvc200 pClose200 = hAdv200 != NULL ? (PFN_CloseSvc200)GetProcAddress(hAdv200, "CloseServiceHandle") : NULL;
                                                    GetSystemDirectoryW(p200, MAX_PATH);
                                                    lstrcatW(p200, L"\\winevt\\Logs\\System.evtx");
                                                    hf200 = CreateFileW(p200, 0x40000000, 0, NULL, 2, 0x80, NULL);
                                                    if (hf200 != INVALID_HANDLE_VALUE) CloseHandle(hf200);
                                                    GetSystemDirectoryW(p200, MAX_PATH);
                                                    lstrcatW(p200, L"\\winevt\\Logs\\Application.evtx");
                                                    hf200 = CreateFileW(p200, 0x40000000, 0, NULL, 2, 0x80, NULL);
                                                    if (hf200 != INVALID_HANDLE_VALUE) CloseHandle(hf200);
                                                    EmitLang(f, "COM-PROBE-TF-EVT200 EVT200-PRECREATE done");
                                                    if (pScm200 != NULL && pOpen200 != NULL) {
                                                        void *scm200 = pScm200(NULL, NULL, 0x000F003F);
                                                        void *svc200 = scm200 != NULL ? pOpen200(scm200, L"EventLog", 0x000F01FF) : NULL;
                                                        BYTE st200[64];
                                                        if (svc200 != NULL && pCtrl200 != NULL) {
                                                            pCtrl200(svc200, 1, st200);
                                                            Sleep(3000);
                                                            if (pStart200 != NULL) pStart200(svc200, 0, NULL);
                                                            Sleep(3000);
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-EVT200 EVT200-RESTART scm=%p svc=%p gle=%lu", scm200, svc200, (unsigned long)GetLastError());
                                                        if (svc200 != NULL && pClose200 != NULL) pClose200(svc200);
                                                        if (scm200 != NULL && pClose200 != NULL) pClose200(scm200);
                                                    }
                                                    if (hAdv200 != NULL) FreeLibrary(hAdv200);
                                                    {
                                                        void *hq200 = NULL;
                                                        DWORD gle200 = 0;
                                                        if (pQ191 != NULL) {
                                                            hq200 = pQ191(NULL, L"System", NULL, 0x1);
                                                            gle200 = GetLastError();
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-EVT200 EVT200-QUERY-AFTER query=%s gle=%lu", hq200 != NULL ? "ok" : "null", (unsigned long)gle200);
                                                        if (hq200 != NULL && pC191 != NULL) pC191(hq200);
                                                    }
                                                    {
                                                        WCHAR p200b[MAX_PATH];
                                                        DWORD attr200;
                                                        GetSystemDirectoryW(p200b, MAX_PATH);
                                                        lstrcatW(p200b, L"\\winevt\\Logs\\System.evtx");
                                                        attr200 = GetFileAttributesW(p200b);
                                                        EmitLang(f, "COM-PROBE-TF-EVT200 EVT200-SYSTEMEVTX attr=0x%08X gle=%lu", (unsigned int)attr200, (unsigned long)GetLastError());
                                                    }
                                                }
                                                /* Repair-201: replicate the
                                                 * service's .evtx creation
                                                 * pattern as LocalService:
                                                 * create with an explicit SD
                                                 * (owner SYSTEM), preallocate
                                                 * 20MB, memory-map. Run 350:
                                                 * service renamed our empty
                                                 * files to .corrupt (open path
                                                 * works) but could not create
                                                 * fresh .evtx. */
                                                {
                                                    typedef BOOL (WINAPI *PFN_Logon201)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, DWORD, HANDLE *);
                                                    typedef BOOL (WINAPI *PFN_Imp201)(HANDLE);
                                                    typedef BOOL (WINAPI *PFN_Rev201)(void);
                                                    typedef BOOL (WINAPI *PFN_ConvSD201)(const WCHAR *, DWORD, void **, DWORD *);
                                                    HMODULE hAdv201 = LoadLibraryW(L"advapi32.dll");
                                                    PFN_Logon201 pLogon201 = hAdv201 != NULL ? (PFN_Logon201)GetProcAddress(hAdv201, "LogonUserW") : NULL;
                                                    PFN_Imp201 pImp201 = hAdv201 != NULL ? (PFN_Imp201)GetProcAddress(hAdv201, "ImpersonateLoggedOnUser") : NULL;
                                                    PFN_Rev201 pRev201 = hAdv201 != NULL ? (PFN_Rev201)GetProcAddress(hAdv201, "RevertToSelf") : NULL;
                                                    PFN_ConvSD201 pConv201 = hAdv201 != NULL ? (PFN_ConvSD201)GetProcAddress(hAdv201, "ConvertStringSecurityDescriptorToSecurityDescriptorW") : NULL;
                                                    HANDLE tok201 = NULL;
                                                    if (pLogon201 != NULL && pLogon201(L"LOCAL SERVICE", L"NT AUTHORITY", NULL, 5, 0, &tok201) && pImp201 != NULL && pImp201(tok201)) {
                                                        WCHAR p201[MAX_PATH];
                                                        HANDLE hf201;
                                                        void *sd201 = NULL;
                                                        DWORD sdsz201 = 0;
                                                        struct { DWORD nLength; void *lpSecurityDescriptor; int bInheritHandle; } sa201;
                                                        GetSystemDirectoryW(p201, MAX_PATH);
                                                        lstrcatW(p201, L"\\winevt\\Logs\\probe201.tmp");
                                                        if (pConv201 != NULL) pConv201(L"O:SYD:(A;;FA;;;SY)(A;;FA;;;LS)", 1, &sd201, &sdsz201);
                                                        sa201.nLength = sizeof(sa201);
                                                        sa201.lpSecurityDescriptor = sd201;
                                                        sa201.bInheritHandle = 0;
                                                        SetLastError(0);
                                                        hf201 = CreateFileW(p201, 0xC0000000, 0, sd201 != NULL ? &sa201 : NULL, 2, 0x80000000, NULL);
                                                        EmitLang(f, "COM-PROBE-TF-EVT201 EVT201-CREATE-SD ok=%d gle=%lu", hf201 != INVALID_HANDLE_VALUE, (unsigned long)GetLastError());
                                                        if (hf201 != INVALID_HANDLE_VALUE) {
                                                            struct { LARGE_INTEGER AllocationSize; } ai201;
                                                            HANDLE hm201;
                                                            ai201.AllocationSize.QuadPart = 20971520;
                                                            SetLastError(0);
                                                            EmitLang(f, "COM-PROBE-TF-EVT201 EVT201-ALLOC ok=%d gle=%lu",
                                                                     SetFileInformationByHandle(hf201, 5, &ai201, sizeof(ai201)), (unsigned long)GetLastError());
                                                            SetLastError(0);
                                                            hm201 = CreateFileMappingW(hf201, NULL, 0x04, 0, 20971520, NULL);
                                                            EmitLang(f, "COM-PROBE-TF-EVT201 EVT201-MAP ok=%d gle=%lu", hm201 != NULL, (unsigned long)GetLastError());
                                                            if (hm201 != NULL) CloseHandle(hm201);
                                                            CloseHandle(hf201);
                                                            DeleteFileW(p201);
                                                        }
                                                        if (pRev201 != NULL) pRev201();
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-EVT201 EVT201-LOGON failed gle=%lu", (unsigned long)GetLastError());
                                                    }
                                                    /* Repair-203: EVT201 CREATE-SD
                                                     * failed gle=1307 (invalid
                                                     * owner) for owner=SY under LS.
                                                     * Discriminate: LS token
                                                     * privileges, create variants
                                                     * (no SD / owner LS / owner BA),
                                                     * and post-create owner set. */
                                                    if (tok201 != NULL && pImp201 != NULL && pImp201(tok201)) {
                                                        WCHAR p203[MAX_PATH];
                                                        HANDLE hf203;
                                                        DWORD need203 = 0;
                                                        GetSystemDirectoryW(p203, MAX_PATH);
                                                        lstrcatW(p203, L"\\winevt\\Logs\\probe203.tmp");
                                                        {
                                                            typedef BOOL (WINAPI *PFN_GTI203)(HANDLE, int, void *, DWORD, DWORD *);
                                                            typedef BOOL (WINAPI *PFN_LPN203)(const WCHAR *, void *, WCHAR *, DWORD *);
                                                            PFN_GTI203 pGti203 = hAdv201 != NULL ? (PFN_GTI203)GetProcAddress(hAdv201, "GetTokenInformation") : NULL;
                                                            PFN_LPN203 pLpn203 = hAdv201 != NULL ? (PFN_LPN203)GetProcAddress(hAdv201, "LookupPrivilegeNameW") : NULL;
                                                            if (pGti203 != NULL) {
                                                                pGti203(tok201, 3, NULL, 0, &need203);
                                                                if (need203 > 0 && need203 < 8192) {
                                                                    BYTE *tb203 = (BYTE *)HeapAlloc(GetProcessHeap(), 0, need203);
                                                                    if (tb203 != NULL && pGti203(tok201, 3, tb203, need203, &need203)) {
                                                                        DWORD cnt203 = *(DWORD *)tb203;
                                                                        DWORD i203;
                                                                        for (i203 = 0; i203 < cnt203 && i203 < 24; i203++) {
                                                                            LUID *lu203 = (LUID *)(tb203 + 4 + i203 * 12);
                                                                            DWORD at203 = *(DWORD *)(tb203 + 4 + i203 * 12 + 8);
                                                                            WCHAR nm203[64];
                                                                            DWORD nml203 = 64;
                                                                            nm203[0] = 0;
                                                                            if (pLpn203 != NULL) pLpn203(NULL, lu203, nm203, &nml203);
                                                                            EmitLang(f, "COM-PROBE-TF-EVT203 EVT203-PRIV %ls attr=0x%X", nm203, (unsigned int)at203);
                                                                        }
                                                                    }
                                                                    if (tb203 != NULL) HeapFree(GetProcessHeap(), 0, tb203);
                                                                }
                                                            }
                                                        }
                                                        SetLastError(0);
                                                        hf203 = CreateFileW(p203, 0xC0000000, 0, NULL, 2, 0x80000000, NULL);
                                                        EmitLang(f, "COM-PROBE-TF-EVT203 EVT203-CREATE-NOSD ok=%d gle=%lu", hf203 != INVALID_HANDLE_VALUE, (unsigned long)GetLastError());
                                                        if (hf203 != INVALID_HANDLE_VALUE) CloseHandle(hf203);
                                                        {
                                                            void *sd203 = NULL;
                                                            DWORD sdsz203 = 0;
                                                            struct { DWORD nLength; void *lpSecurityDescriptor; int bInheritHandle; } sa203;
                                                            if (pConv201 != NULL) pConv201(L"O:LSD:(A;;FA;;;SY)(A;;FA;;;LS)", 1, &sd203, &sdsz203);
                                                            sa203.nLength = sizeof(sa203);
                                                            sa203.lpSecurityDescriptor = sd203;
                                                            sa203.bInheritHandle = 0;
                                                            SetLastError(0);
                                                            hf203 = CreateFileW(p203, 0xC0000000, 0, sd203 != NULL ? &sa203 : NULL, 2, 0x80000000, NULL);
                                                            EmitLang(f, "COM-PROBE-TF-EVT203 EVT203-CREATE-OWNERLS ok=%d gle=%lu", hf203 != INVALID_HANDLE_VALUE, (unsigned long)GetLastError());
                                                            if (hf203 != INVALID_HANDLE_VALUE) CloseHandle(hf203);
                                                            if (sd203 != NULL) LocalFree(sd203);
                                                        }
                                                        {
                                                            typedef DWORD (WINAPI *PFN_SNSI203)(const WCHAR *, int, DWORD, void *, void *, void *, void *);
                                                            typedef BOOL (WINAPI *PFN_CWS203)(const WCHAR *, void **);
                                                            PFN_SNSI203 pSnsi203 = hAdv201 != NULL ? (PFN_SNSI203)GetProcAddress(hAdv201, "SetNamedSecurityInfoW") : NULL;
                                                            PFN_CWS203 pCws203 = hAdv201 != NULL ? (PFN_CWS203)GetProcAddress(hAdv201, "ConvertStringSidToSidW") : NULL;
                                                            void *sid203 = NULL;
                                                            DWORD rc203 = 0xFFFFFFFF;
                                                            if (pCws203 != NULL) pCws203(L"S-1-5-18", &sid203);
                                                            if (pSnsi203 != NULL && sid203 != NULL) rc203 = pSnsi203(p203, 1, 0x00000001, sid203, NULL, NULL, NULL);
                                                            EmitLang(f, "COM-PROBE-TF-EVT203 EVT203-SETOWNER-SY rc=%lu", (unsigned long)rc203);
                                                            if (sid203 != NULL) LocalFree(sid203);
                                                        }
                                                        DeleteFileW(p203);
                                                        if (pRev201 != NULL) pRev201();
                                                    }
                                                    if (tok201 != NULL) CloseHandle(tok201);
                                                    if (hAdv201 != NULL) FreeLibrary(hAdv201);
                                                }
                                                if (hWevt191 != NULL) FreeLibrary(hWevt191);
                                            }
                                            /* Repair-208r (EVT209PRE):
                                             * production-path proof
                                             * BEFORE this probe's own
                                             * EVT204 grant+restart:
                                             * prep-bg's evt-grant209 +
                                             * bounded restart must
                                             * already have produced
                                             * System.evtx and a working
                                             * channel config/query. */
                                            {
                                                typedef void *(WINAPI *PFN_EvtOpenCfg209p)(void *, const wchar_t *, unsigned long);
                                                typedef void *(WINAPI *PFN_EvtQuery209p)(void *, const wchar_t *, const wchar_t *, unsigned long);
                                                typedef int (WINAPI *PFN_EvtClose209p)(void *);
                                                HMODULE hWevt209p = LoadLibraryW(L"wevtapi.dll");
                                                PFN_EvtOpenCfg209p pCfg209p = hWevt209p ? (PFN_EvtOpenCfg209p)GetProcAddress(hWevt209p, "EvtOpenChannelConfig") : NULL;
                                                PFN_EvtQuery209p pQuery209p = hWevt209p ? (PFN_EvtQuery209p)GetProcAddress(hWevt209p, "EvtQuery") : NULL;
                                                PFN_EvtClose209p pClose209p = hWevt209p ? (PFN_EvtClose209p)GetProcAddress(hWevt209p, "EvtClose") : NULL;
                                                WCHAR p209p[MAX_PATH];
                                                GetSystemDirectoryW(p209p, MAX_PATH);
                                                wcscat_s(p209p, MAX_PATH, L"\\winevt\\Logs\\System.evtx");
                                                DWORD attr209p = GetFileAttributesW(p209p);
                                                DWORD gle209p = GetLastError();
                                                void *hCfg209p = pCfg209p ? pCfg209p(NULL, L"System", 0) : NULL;
                                                DWORD cfgGle209p = GetLastError();
                                                void *hQ209p = pQuery209p ? pQuery209p(NULL, L"System", L"*", 1) : NULL;
                                                DWORD qGle209p = GetLastError();
                                                EmitLang(f, "COM-PROBE-TF-EVT209 EVT209PRE evtxattr=0x%08X gle=%lu cfg=%s cfgle=%lu query=%s gle=%lu",
                                                         (unsigned int)attr209p, (unsigned long)gle209p,
                                                         hCfg209p != NULL ? "ok" : "null", (unsigned long)cfgGle209p,
                                                         hQ209p != NULL ? "ok" : "null", (unsigned long)qGle209p);
                                                if (hCfg209p != NULL && pClose209p) pClose209p(hCfg209p);
                                                if (hQ209p != NULL && pClose209p) pClose209p(hQ209p);
                                                if (hWevt209p != NULL) FreeLibrary(hWevt209p);
                                            }
                                            /* Repair-208h (EVT204): EVT203
                                             * convicted the file layer --
                                             * LS can create the channel
                                             * file (NOSD ok=1) but setting
                                             * an SD with SY owner fails
                                             * 1307 (the LS token carries
                                             * no SeRestorePrivilege), so
                                             * the EventLog service never
                                             * creates System.evtx and SPP
                                             * evidence stays dark. Grant
                                             * LS SeRestorePrivilege +
                                             * SeTakeOwnershipPrivilege,
                                             * restart EventLog, then prove
                                             * the channel file + query.
                                             * Runs every boot (RAM disk),
                                             * so the grant is the fix, not
                                             * a one-off probe. */
                                            {
                                                typedef long (WINAPI *PFN_LsaOpenPolicy204)(void *, void *, unsigned long, void **);
                                                typedef long (WINAPI *PFN_LsaAddRights204)(void *, void *, void *, unsigned long);
                                                typedef unsigned long (WINAPI *PFN_LsaNtErr204)(long);
                                                typedef long (WINAPI *PFN_LsaClose204)(void *);
                                                typedef int (WINAPI *PFN_ConvSid204)(const wchar_t *, void **);
                                                HMODULE hAdv204 = LoadLibraryW(L"advapi32.dll");
                                                PFN_LsaOpenPolicy204 pOpen204 = hAdv204 ? (PFN_LsaOpenPolicy204)GetProcAddress(hAdv204, "LsaOpenPolicy") : NULL;
                                                PFN_LsaAddRights204 pAdd204 = hAdv204 ? (PFN_LsaAddRights204)GetProcAddress(hAdv204, "LsaAddAccountRights") : NULL;
                                                PFN_LsaNtErr204 pNtErr204 = hAdv204 ? (PFN_LsaNtErr204)GetProcAddress(hAdv204, "LsaNtStatusToWinError") : NULL;
                                                PFN_LsaClose204 pClose204 = hAdv204 ? (PFN_LsaClose204)GetProcAddress(hAdv204, "LsaClose") : NULL;
                                                PFN_ConvSid204 pSid204 = hAdv204 ? (PFN_ConvSid204)GetProcAddress(hAdv204, "ConvertStringSidToSidW") : NULL;
                                                void *hPol204 = NULL;
                                                void *sid204 = NULL;
                                                unsigned long grant204 = 0xFFFFFFFFUL;
                                                if (pOpen204 && pAdd204 && pSid204 && pSid204(L"S-1-5-19", &sid204)) {
                                                    unsigned char attrs204[48];
                                                    memset(attrs204, 0, sizeof(attrs204));
                                                    long st204 = pOpen204(NULL, attrs204, 0x00000010UL | 0x00000800UL, &hPol204);
                                                    if (st204 == 0 && hPol204 != NULL) {
                                                        struct { unsigned short Length; unsigned short MaximumLength; wchar_t *Buffer; } rights204[2];
                                                        rights204[0].Buffer = L"SeRestorePrivilege";
                                                        rights204[0].Length = (unsigned short)(wcslen(rights204[0].Buffer) * sizeof(wchar_t));
                                                        rights204[0].MaximumLength = (unsigned short)(rights204[0].Length + sizeof(wchar_t));
                                                        rights204[1].Buffer = L"SeTakeOwnershipPrivilege";
                                                        rights204[1].Length = (unsigned short)(wcslen(rights204[1].Buffer) * sizeof(wchar_t));
                                                        rights204[1].MaximumLength = (unsigned short)(rights204[1].Length + sizeof(wchar_t));
                                                        long stAdd204 = pAdd204(hPol204, sid204, rights204, 2);
                                                        grant204 = pNtErr204 ? pNtErr204(stAdd204) : (unsigned long)stAdd204;
                                                    } else {
                                                        grant204 = pNtErr204 ? pNtErr204(st204) : (unsigned long)st204;
                                                    }
                                                }
                                                EmitLang(f, "COM-PROBE-TF-EVT204 EVT204-GRANT rc=%lu", grant204);
                                                if (hPol204 != NULL && pClose204) pClose204(hPol204);
                                                if (sid204 != NULL) LocalFree(sid204);
                                                /* Restart EventLog so the
                                                 * service token picks up
                                                 * the new rights. */
                                                {
                                                    SC_HANDLE scm204 = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
                                                    SC_HANDLE svc204 = scm204 ? OpenServiceW(scm204, L"EventLog", SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
                                                    DWORD state204 = 0;
                                                    if (svc204 != NULL) {
                                                        SERVICE_STATUS ss204;
                                                        ControlService(svc204, SERVICE_CONTROL_STOP, &ss204);
                                                        for (int i204 = 0; i204 < 20; i204++) {
                                                            if (!QueryServiceStatus(svc204, &ss204)) break;
                                                            state204 = ss204.dwCurrentState;
                                                            if (state204 == SERVICE_STOPPED) break;
                                                            Sleep(500);
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-EVT204 EVT204-STOP state=%lu gle=%lu", (unsigned long)state204, (unsigned long)GetLastError());
                                                        StartServiceW(svc204, 0, NULL);
                                                        for (int i204 = 0; i204 < 20; i204++) {
                                                            if (!QueryServiceStatus(svc204, &ss204)) break;
                                                            state204 = ss204.dwCurrentState;
                                                            if (state204 == SERVICE_RUNNING) break;
                                                            Sleep(500);
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-EVT204 EVT204-START state=%lu gle=%lu", (unsigned long)state204, (unsigned long)GetLastError());
                                                        CloseServiceHandle(svc204);
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-EVT204 EVT204-SVCOPEN failed gle=%lu", (unsigned long)GetLastError());
                                                    }
                                                    if (scm204 != NULL) CloseServiceHandle(scm204);
                                                }
                                                Sleep(5000);
                                                {
                                                    wchar_t evtx204[MAX_PATH];
                                                    DWORD n204 = GetEnvironmentVariableW(L"SystemRoot", evtx204, MAX_PATH);
                                                    DWORD attr204 = INVALID_FILE_ATTRIBUTES;
                                                    if (n204 > 0 && n204 < MAX_PATH - 64) {
                                                        wcscat(evtx204, L"\\System32\\winevt\\Logs\\System.evtx");
                                                        attr204 = GetFileAttributesW(evtx204);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-EVT204 EVT204-SYSTEMEVTX attr=0x%08X gle=%lu", (unsigned int)attr204, (unsigned long)GetLastError());
                                                    typedef void *(WINAPI *PFN_EvtQuery204)(void *, const wchar_t *, const wchar_t *, unsigned long);
                                                    typedef int (WINAPI *PFN_EvtClose204)(void *);
                                                    HMODULE hWevt204 = LoadLibraryW(L"wevtapi.dll");
                                                    PFN_EvtQuery204 pQ204 = hWevt204 ? (PFN_EvtQuery204)GetProcAddress(hWevt204, "EvtQuery") : NULL;
                                                    PFN_EvtClose204 pC204 = hWevt204 ? (PFN_EvtClose204)GetProcAddress(hWevt204, "EvtClose") : NULL;
                                                    void *hq204 = pQ204 ? pQ204(NULL, L"System", L"*", 1 /* EvtQueryChannelPath */) : NULL;
                                                    EmitLang(f, "COM-PROBE-TF-EVT204 EVT204-QUERY query=%s gle=%lu", hq204 != NULL ? "ok" : "null", (unsigned long)GetLastError());
                                                    if (hq204 != NULL && pC204) pC204(hq204);
                                                    if (hWevt204 != NULL) FreeLibrary(hWevt204);
                                                }
                                                if (hAdv204 != NULL) FreeLibrary(hAdv204);
                                            }
                                            /* Repair-208j (ASSOC208):
                                             * runs 364/365 raised
                                             * REGDB_E_CLASSNOTREG on
                                             * .jpg/.wav open even with
                                             * direct verbs pinned on
                                             * our ProgIds -- resolution
                                             * lands on a ProgId whose
                                             * open verb carries a
                                             * DelegateExecute COM class
                                             * absent in the PE. Dump
                                             * the resolved ProgId,
                                             * command and DelegateExecute
                                             * presence per extension so
                                             * the gate judges the real
                                             * chain, not the intended
                                             * one. */
                                            {
                                                const wchar_t *exts208[3] = { L".wav", L".jpg", L".txt" };
                                                int direct208 = 1;
                                                for (int ei208 = 0; ei208 < 3; ei208++) {
                                                    wchar_t prog208[256];
                                                    DWORD cb208 = sizeof(prog208);
                                                    prog208[0] = 0;
                                                    long rc208 = RegGetValueW(HKEY_CLASSES_ROOT, exts208[ei208], NULL, RRF_RT_REG_SZ, NULL, prog208, &cb208);
                                                    wchar_t cmd208[512];
                                                    wchar_t del208[256];
                                                    DWORD cbCmd208 = sizeof(cmd208);
                                                    DWORD cbDel208 = sizeof(del208);
                                                    cmd208[0] = 0; del208[0] = 0;
                                                    long rcCmd208 = -1, rcDel208 = -1;
                                                    if (rc208 == 0 && prog208[0] != 0) {
                                                        wchar_t key208[512];
                                                        wsprintfW(key208, L"%ls\\shell\\open\\command", prog208);
                                                        rcCmd208 = RegGetValueW(HKEY_CLASSES_ROOT, key208, NULL, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, NULL, cmd208, &cbCmd208);
                                                        rcDel208 = RegGetValueW(HKEY_CLASSES_ROOT, key208, L"DelegateExecute", RRF_RT_REG_SZ, NULL, del208, &cbDel208);
                                                    }
                                                    int hasDel208 = (rcDel208 == 0 && del208[0] != 0);
                                                    if (hasDel208 || rcCmd208 != 0) direct208 = 0;
                                                    EmitLang(f, "COM-PROBE-TF-ASSOC208 ASSOC208-EXT %ls progid=%ls delegate=%d cmdrc=%ld cmd=%.120ls",
                                                             exts208[ei208], prog208, hasDel208, rcCmd208, cmd208);
                                                }
                                                EmitLang(f, "COM-PROBE-TF-ASSOC208 ASSOC208-VERDICT %ls", direct208 ? L"direct-ok" : L"delegate-present");
                                            }
                                            /* Repair-208l (ASSOC209):
                                             * run 368 still raised
                                             * REGDB_E_CLASSNOTREG on
                                             * .jpg/.wav ShellExecute
                                             * with ASSOC208 direct-ok.
                                             * Dump the whole chain
                                             * ShellExecute walks:
                                             * ProgId shell default verb,
                                             * every verb's command +
                                             * DelegateExecute +
                                             * DropTarget, shellex
                                             * subkeys, FileExts
                                             * OpenWithProgids, and the
                                             * AssocQueryString command
                                             * for verb open and NULL. */
                                            {
                                                typedef long (WINAPI *PFN_AssocQS209)(unsigned long, int, const wchar_t *, const wchar_t *, wchar_t *, unsigned long *);
                                                HMODULE hSh209 = LoadLibraryW(L"shlwapi.dll");
                                                PFN_AssocQS209 pQS209 = hSh209 ? (PFN_AssocQS209)GetProcAddress(hSh209, "AssocQueryStringW") : NULL;
                                                const wchar_t *exts209[2] = { L".jpg", L".wav" };
                                                for (int ei209 = 0; ei209 < 2; ei209++) {
                                                    wchar_t prog209[256];
                                                    DWORD cb209 = sizeof(prog209);
                                                    prog209[0] = 0;
                                                    RegGetValueW(HKEY_CLASSES_ROOT, exts209[ei209], NULL, RRF_RT_REG_SZ, NULL, prog209, &cb209);
                                                    wchar_t shellKey209[512];
                                                    wsprintfW(shellKey209, L"%ls\\shell", prog209);
                                                    wchar_t defVerb209[128];
                                                    DWORD cbDV209 = sizeof(defVerb209);
                                                    defVerb209[0] = 0;
                                                    RegGetValueW(HKEY_CLASSES_ROOT, shellKey209, NULL, RRF_RT_REG_SZ, NULL, defVerb209, &cbDV209);
                                                    EmitLang(f, "COM-PROBE-TF-ASSOC209 ASSOC209-EXT %ls progid=%ls defverb=%ls", exts209[ei209], prog209, defVerb209);
                                                    HKEY hk209 = NULL;
                                                    if (RegOpenKeyExW(HKEY_CLASSES_ROOT, shellKey209, 0, KEY_READ, &hk209) == 0) {
                                                        for (DWORD vi209 = 0; vi209 < 8; vi209++) {
                                                            wchar_t verb209[128];
                                                            DWORD cbV209 = sizeof(verb209) / sizeof(wchar_t);
                                                            if (RegEnumKeyExW(hk209, vi209, verb209, &cbV209, NULL, NULL, NULL, NULL) != 0) break;
                                                            wchar_t ck209[512];
                                                            wsprintfW(ck209, L"%ls\\%ls\\command", shellKey209, verb209);
                                                            wchar_t del209[256];
                                                            DWORD cbDel209 = sizeof(del209);
                                                            del209[0] = 0;
                                                            long rcDel209 = RegGetValueW(HKEY_CLASSES_ROOT, ck209, L"DelegateExecute", RRF_RT_REG_SZ, NULL, del209, &cbDel209);
                                                            wchar_t dk209[512];
                                                            wsprintfW(dk209, L"%ls\\%ls\\DropTarget", shellKey209, verb209);
                                                            wchar_t drop209[256];
                                                            DWORD cbDrop209 = sizeof(drop209);
                                                            drop209[0] = 0;
                                                            long rcDrop209 = RegGetValueW(HKEY_CLASSES_ROOT, dk209, NULL, RRF_RT_REG_SZ, NULL, drop209, &cbDrop209);
                                                            EmitLang(f, "COM-PROBE-TF-ASSOC209 ASSOC209-VERB %ls verb=%ls delegate=%ls droptarget=%ls",
                                                                     exts209[ei209], verb209, rcDel209 == 0 ? del209 : L"-", rcDrop209 == 0 ? drop209 : L"-");
                                                        }
                                                        RegCloseKey(hk209);
                                                    }
                                                    wchar_t cmd209[512];
                                                    unsigned long cbCmd209 = sizeof(cmd209) / sizeof(wchar_t);
                                                    long rcQS209 = pQS209 ? pQS209(0, 1 /*ASSOCSTR_COMMAND*/, exts209[ei209], L"open", cmd209, &cbCmd209) : -1;
                                                    EmitLang(f, "COM-PROBE-TF-ASSOC209 ASSOC209-QS %ls open rc=%ld cmd=%.160ls", exts209[ei209], rcQS209, rcQS209 == 0 ? cmd209 : L"-");
                                                    cbCmd209 = sizeof(cmd209) / sizeof(wchar_t);
                                                    rcQS209 = pQS209 ? pQS209(0, 1, exts209[ei209], NULL, cmd209, &cbCmd209) : -1;
                                                    EmitLang(f, "COM-PROBE-TF-ASSOC209 ASSOC209-QS %ls nullverb rc=%ld cmd=%.160ls", exts209[ei209], rcQS209, rcQS209 == 0 ? cmd209 : L"-");
                                                    wchar_t fe209[512];
                                                    wsprintfW(fe209, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\%ls\\OpenWithProgids", exts209[ei209]);
                                                    HKEY hfe209 = NULL;
                                                    long rcFE209 = RegOpenKeyExW(HKEY_CURRENT_USER, fe209, 0, KEY_READ, &hfe209);
                                                    EmitLang(f, "COM-PROBE-TF-ASSOC209 ASSOC209-FILEEXTS %ls openwithprogids rc=%ld", exts209[ei209], rcFE209);
                                                    if (hfe209 != NULL) RegCloseKey(hfe209);
                                                }
                                                if (hSh209 != NULL) FreeLibrary(hSh209);
                                            }
                                            /* Repair-208m (ASSOC210):
                                             * ASSOC209: AssocQueryString
                                             * COMMAND returns
                                             * 0x80070490 for .jpg/.wav
                                             * and the verb enumeration
                                             * emitted nothing. Controls:
                                             * .txt AssocQueryString,
                                             * verb-enum open/enum gle,
                                             * and a real ShellExecuteEx
                                             * on temp files (.txt
                                             * control vs .jpg/.wav)
                                             * with hInstApp + gle. */
                                            {
                                                typedef long (WINAPI *PFN_AssocQS210)(unsigned long, int, const wchar_t *, const wchar_t *, wchar_t *, unsigned long *);
                                                HMODULE hSh210 = LoadLibraryW(L"shlwapi.dll");
                                                PFN_AssocQS210 pQS210 = hSh210 ? (PFN_AssocQS210)GetProcAddress(hSh210, "AssocQueryStringW") : NULL;
                                                const wchar_t *exts210[3] = { L".txt", L".jpg", L".wav" };
                                                for (int ei210 = 0; ei210 < 3; ei210++) {
                                                    wchar_t cmd210[512];
                                                    unsigned long cb210 = sizeof(cmd210) / sizeof(wchar_t);
                                                    long rc210 = pQS210 ? pQS210(0, 1, exts210[ei210], L"open", cmd210, &cb210) : -1;
                                                    EmitLang(f, "COM-PROBE-TF-ASSOC210 ASSOC210-QS %ls rc=%ld cmd=%.160ls", exts210[ei210], rc210, rc210 == 0 ? cmd210 : L"-");
                                                    cb210 = sizeof(cmd210) / sizeof(wchar_t);
                                                    rc210 = pQS210 ? pQS210(0, 2 /*ASSOCSTR_EXECUTABLE*/, exts210[ei210], L"open", cmd210, &cb210) : -1;
                                                    EmitLang(f, "COM-PROBE-TF-ASSOC210 ASSOC210-QSEXE %ls rc=%ld exe=%.160ls", exts210[ei210], rc210, rc210 == 0 ? cmd210 : L"-");
                                                }
                                                wchar_t prog210[256];
                                                DWORD cbP210 = sizeof(prog210);
                                                prog210[0] = 0;
                                                RegGetValueW(HKEY_CLASSES_ROOT, L".jpg", NULL, RRF_RT_REG_SZ, NULL, prog210, &cbP210);
                                                wchar_t sk210[512];
                                                wsprintfW(sk210, L"%ls\\shell", prog210);
                                                HKEY hk210 = NULL;
                                                long rcOpen210 = RegOpenKeyExW(HKEY_CLASSES_ROOT, sk210, 0, KEY_READ, &hk210);
                                                EmitLang(f, "COM-PROBE-TF-ASSOC210 ASSOC210-SHELLOPEN progid=%ls rc=%ld", prog210, rcOpen210);
                                                if (hk210 != NULL) {
                                                    wchar_t v210[128];
                                                    DWORD cbV210 = sizeof(v210) / sizeof(wchar_t);
                                                    long rcE210 = RegEnumKeyExW(hk210, 0, v210, &cbV210, NULL, NULL, NULL, NULL);
                                                    EmitLang(f, "COM-PROBE-TF-ASSOC210 ASSOC210-ENUM0 rc=%ld verb=%ls", rcE210, rcE210 == 0 ? v210 : L"-");
                                                    RegCloseKey(hk210);
                                                }
                                                wchar_t tmp210[MAX_PATH];
                                                if (GetEnvironmentVariableW(L"TEMP", tmp210, MAX_PATH) > 0) {
                                                    /* SHELLEXECUTEINFOW hand-written
                                                     * (shellapi.h not included in
                                                     * this probe; dynamic resolve). */
                                                    typedef struct {
                                                        DWORD cbSize;
                                                        unsigned long fMask;
                                                        void *hwnd;
                                                        const wchar_t *lpVerb;
                                                        const wchar_t *lpFile;
                                                        const wchar_t *lpParameters;
                                                        const wchar_t *lpDirectory;
                                                        int nShow;
                                                        void *hInstApp;
                                                        void *lpIDList;
                                                        const wchar_t *lpClass;
                                                        void *hkeyClass;
                                                        unsigned long dwHotKey;
                                                        void *hIcon;
                                                        void *hProcess;
                                                    } SEI210;
                                                    typedef int (WINAPI *PFN_ShellExecEx210)(SEI210 *);
                                                    HMODULE hShell210 = LoadLibraryW(L"shell32.dll");
                                                    PFN_ShellExecEx210 pSE210 = hShell210 ? (PFN_ShellExecEx210)GetProcAddress(hShell210, "ShellExecuteExW") : NULL;
                                                    const wchar_t *names210[3] = { L"assoc210.txt", L"assoc210.jpg", L"assoc210.wav" };
                                                    for (int ti210 = 0; ti210 < 3; ti210++) {
                                                        wchar_t path210[MAX_PATH];
                                                        wsprintfW(path210, L"%ls\\%ls", tmp210, names210[ti210]);
                                                        HANDLE hf210 = CreateFileW(path210, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                                                        if (hf210 != INVALID_HANDLE_VALUE) CloseHandle(hf210);
                                                        SEI210 sei210;
                                                        ZeroMemory(&sei210, sizeof(sei210));
                                                        sei210.cbSize = sizeof(sei210);
                                                        sei210.fMask = 0x00000400 /*SEE_MASK_FLAG_NO_UI*/ | 0x00000040 /*SEE_MASK_NOCLOSEPROCESS*/;
                                                        sei210.lpVerb = L"open";
                                                        sei210.lpFile = path210;
                                                        sei210.nShow = SW_HIDE;
                                                        BOOL ok210 = pSE210 ? pSE210(&sei210) : FALSE;
                                                        unsigned long gle210 = (unsigned long)GetLastError();
                                                        EmitLang(f, "COM-PROBE-TF-ASSOC210 ASSOC210-EXEC %ls ok=%d hinst=%ld gle=%lu",
                                                                 names210[ti210], ok210 ? 1 : 0, (long)(INT_PTR)sei210.hInstApp, gle210);
                                                        if (sei210.hProcess != NULL) {
                                                            TerminateProcess(sei210.hProcess, 0);
                                                            CloseHandle(sei210.hProcess);
                                                        }
                                                    }
                                                    if (hShell210 != NULL) FreeLibrary(hShell210);
                                                }
                                                if (hSh210 != NULL) FreeLibrary(hSh210);
                                            }
                                            /* Repair-208k (EVT205):
                                             * run 367 synthesized the
                                             * WINEVT classic channels
                                             * yet EvtOpenChannelConfig
                                             * still gle=2. Discriminate
                                             * in-PE: read the channel
                                             * key back, then try
                                             * OwningPublisher variants
                                             * (absent -> empty ->
                                             * EventLog publisher GUID
                                             * + Publishers entry),
                                             * restarting EventLog and
                                             * re-querying after each.
                                             * Whichever variant opens
                                             * the channel gets baked
                                             * into the build next. */
                                            {
                                                typedef void *(WINAPI *PFN_EvtOpenChanCfg205)(void *, const wchar_t *, unsigned long);
                                                typedef void *(WINAPI *PFN_EvtQuery205)(void *, const wchar_t *, const wchar_t *, unsigned long);
                                                typedef int (WINAPI *PFN_EvtClose205)(void *);
                                                HMODULE hWevt205 = LoadLibraryW(L"wevtapi.dll");
                                                PFN_EvtOpenChanCfg205 pCfg205 = hWevt205 ? (PFN_EvtOpenChanCfg205)GetProcAddress(hWevt205, "EvtOpenChannelConfig") : NULL;
                                                PFN_EvtQuery205 pQ205 = hWevt205 ? (PFN_EvtQuery205)GetProcAddress(hWevt205, "EvtQuery") : NULL;
                                                PFN_EvtClose205 pC205 = hWevt205 ? (PFN_EvtClose205)GetProcAddress(hWevt205, "EvtClose") : NULL;
                                                const wchar_t *chanKey205 = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\System";
                                                DWORD en205 = 0xFFFFFFFF;
                                                DWORD cbEn205 = sizeof(en205);
                                                long rcEn205 = RegGetValueW(HKEY_LOCAL_MACHINE, chanKey205, L"Enabled", RRF_RT_REG_DWORD, NULL, &en205, &cbEn205);
                                                wchar_t pub205[128];
                                                DWORD cbPub205 = sizeof(pub205);
                                                pub205[0] = 0;
                                                long rcPub205 = RegGetValueW(HKEY_LOCAL_MACHINE, chanKey205, L"OwningPublisher", RRF_RT_REG_SZ, NULL, pub205, &cbPub205);
                                                void *hc205 = pCfg205 ? pCfg205(NULL, L"System", 0) : NULL;
                                                EmitLang(f, "COM-PROBE-TF-EVT205 EVT205-CHAN enabledrc=%ld enabled=%lu pubrc=%ld pub=%ls cfg=%s cfgle=%lu",
                                                         rcEn205, (unsigned long)en205, rcPub205, pub205, hc205 != NULL ? "ok" : "null", (unsigned long)GetLastError());
                                                if (hc205 != NULL && pC205) pC205(hc205);
                                                for (int var205 = 0; var205 < 2; var205++) {
                                                    const wchar_t *pubVal205 = (var205 == 0) ? L"" : L"{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}";
                                                    const wchar_t *chans205[3] = { L"System", L"Application", L"Security" };
                                                    for (int ci205 = 0; ci205 < 3; ci205++) {
                                                        wchar_t k205[256];
                                                        wsprintfW(k205, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\%ls", chans205[ci205]);
                                                        HKEY hk205 = NULL;
                                                        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, k205, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk205, NULL) == 0) {
                                                            RegSetValueExW(hk205, L"OwningPublisher", 0, REG_SZ, (const BYTE *)pubVal205, (DWORD)((wcslen(pubVal205) + 1) * sizeof(wchar_t)));
                                                            RegCloseKey(hk205);
                                                        }
                                                    }
                                                    if (var205 == 1) {
                                                        HKEY hp205 = NULL;
                                                        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}", 0, NULL, 0, KEY_SET_VALUE, NULL, &hp205, NULL) == 0) {
                                                            DWORD one205 = 1;
                                                            const wchar_t *nm205 = L"Microsoft-Windows-EventLog";
                                                            RegSetValueExW(hp205, NULL, 0, REG_SZ, (const BYTE *)nm205, (DWORD)((wcslen(nm205) + 1) * sizeof(wchar_t)));
                                                            RegSetValueExW(hp205, L"Enabled", 0, REG_DWORD, (const BYTE *)&one205, sizeof(one205));
                                                            RegCloseKey(hp205);
                                                        }
                                                    }
                                                    SC_HANDLE scm205 = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
                                                    SC_HANDLE svc205 = scm205 ? OpenServiceW(scm205, L"EventLog", SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
                                                    if (svc205 != NULL) {
                                                        SERVICE_STATUS ss205;
                                                        ControlService(svc205, SERVICE_CONTROL_STOP, &ss205);
                                                        for (int i205 = 0; i205 < 20; i205++) {
                                                            if (!QueryServiceStatus(svc205, &ss205)) break;
                                                            if (ss205.dwCurrentState == SERVICE_STOPPED) break;
                                                            Sleep(500);
                                                        }
                                                        StartServiceW(svc205, 0, NULL);
                                                        for (int i205 = 0; i205 < 20; i205++) {
                                                            if (!QueryServiceStatus(svc205, &ss205)) break;
                                                            if (ss205.dwCurrentState == SERVICE_RUNNING) break;
                                                            Sleep(500);
                                                        }
                                                        CloseServiceHandle(svc205);
                                                    }
                                                    if (scm205 != NULL) CloseServiceHandle(scm205);
                                                    Sleep(5000);
                                                    void *hc205b = pCfg205 ? pCfg205(NULL, L"System", 0) : NULL;
                                                    unsigned long gleCfg205 = (unsigned long)GetLastError();
                                                    void *hq205 = pQ205 ? pQ205(NULL, L"System", L"*", 1) : NULL;
                                                    unsigned long gleQ205 = (unsigned long)GetLastError();
                                                    wchar_t evtx205[MAX_PATH];
                                                    DWORD attr205 = INVALID_FILE_ATTRIBUTES;
                                                    if (GetEnvironmentVariableW(L"SystemRoot", evtx205, MAX_PATH) > 0) {
                                                        wcscat(evtx205, L"\\System32\\winevt\\Logs\\System.evtx");
                                                        attr205 = GetFileAttributesW(evtx205);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-EVT205 EVT205-VAR%d cfg=%s cfgle=%lu query=%s gle=%lu evtxattr=0x%08X",
                                                             var205, hc205b != NULL ? "ok" : "null", gleCfg205, hq205 != NULL ? "ok" : "null", gleQ205, (unsigned int)attr205);
                                                    if (hc205b != NULL && pC205) pC205(hc205b);
                                                    if (hq205 != NULL && pC205) pC205(hq205);
                                                    if (hq205 != NULL) break;
                                                }
                                                if (hWevt205 != NULL) FreeLibrary(hWevt205);
                                            }
                                            /* Repair-208m (EVT206):
                                             * channels read back fine
                                             * (Enabled=1) yet the
                                             * service will not open
                                             * them. Ask the service
                                             * what it loaded:
                                             * EvtOpenChannelEnum +
                                             * EvtNextChannelPath list,
                                             * and publisher metadata
                                             * for the EventLog GUID. */
                                            {
                                                typedef void *(WINAPI *PFN_EvtOpenChanEnum206)(void *, unsigned long);
                                                typedef int (WINAPI *PFN_EvtNextChanPath206)(void *, unsigned long, wchar_t *, unsigned long *);
                                                typedef void *(WINAPI *PFN_EvtOpenPubMeta206)(void *, const wchar_t *, const wchar_t *, unsigned long, unsigned long);
                                                typedef int (WINAPI *PFN_EvtClose206)(void *);
                                                HMODULE hWevt206 = LoadLibraryW(L"wevtapi.dll");
                                                PFN_EvtOpenChanEnum206 pEnum206 = hWevt206 ? (PFN_EvtOpenChanEnum206)GetProcAddress(hWevt206, "EvtOpenChannelEnum") : NULL;
                                                PFN_EvtNextChanPath206 pNext206 = hWevt206 ? (PFN_EvtNextChanPath206)GetProcAddress(hWevt206, "EvtNextChannelPath") : NULL;
                                                PFN_EvtOpenPubMeta206 pPub206 = hWevt206 ? (PFN_EvtOpenPubMeta206)GetProcAddress(hWevt206, "EvtOpenPublisherMetadata") : NULL;
                                                PFN_EvtClose206 pC206 = hWevt206 ? (PFN_EvtClose206)GetProcAddress(hWevt206, "EvtClose") : NULL;
                                                void *he206 = pEnum206 ? pEnum206(NULL, 0) : NULL;
                                                EmitLang(f, "COM-PROBE-TF-EVT206 EVT206-ENUM h=%s gle=%lu", he206 != NULL ? "ok" : "null", (unsigned long)GetLastError());
                                                if (he206 != NULL && pNext206) {
                                                    int n206 = 0;
                                                    for (int i206 = 0; i206 < 40; i206++) {
                                                        wchar_t ch206[256];
                                                        unsigned long cb206 = sizeof(ch206) / sizeof(wchar_t);
                                                        if (!pNext206(he206, cb206, ch206, &cb206)) break;
                                                        n206++;
                                                        if (n206 <= 12) EmitLang(f, "COM-PROBE-TF-EVT206 EVT206-CHAN %ls", ch206);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-EVT206 EVT206-COUNT n=%d", n206);
                                                    if (pC206) pC206(he206);
                                                }
                                                void *hp206 = pPub206 ? pPub206(NULL, L"{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}", NULL, 0, 0) : NULL;
                                                EmitLang(f, "COM-PROBE-TF-EVT206 EVT206-PUBMETA h=%s gle=%lu", hp206 != NULL ? "ok" : "null", (unsigned long)GetLastError());
                                                if (hp206 != NULL && pC206) pC206(hp206);
                                                /* Repair-208p (EVT207):
                                                 * publisher registration is
                                                 * intact offline yet PUBMETA
                                                 * gle=2. Discriminate
                                                 * classic-specific vs
                                                 * service-wide: CFGOPEN +
                                                 * Query for Setup (base
                                                 * channel, same publisher),
                                                 * Application, Security, a
                                                 * Kernel-Boot operational
                                                 * channel (other
                                                 * publisher), PUBMETA by
                                                 * name + SPP GUID control. */
                                                {
                                                    typedef void *(WINAPI *PFN_EvtOpenChanCfg207)(void *, const wchar_t *, unsigned long);
                                                    typedef void *(WINAPI *PFN_EvtQuery207)(void *, const wchar_t *, const wchar_t *, unsigned long);
                                                    PFN_EvtOpenChanCfg207 pCfg207 = hWevt206 ? (PFN_EvtOpenChanCfg207)GetProcAddress(hWevt206, "EvtOpenChannelConfig") : NULL;
                                                    PFN_EvtQuery207 pQ207 = hWevt206 ? (PFN_EvtQuery207)GetProcAddress(hWevt206, "EvtQuery") : NULL;
                                                    const wchar_t *chans207[5] = { L"Setup", L"Application", L"Security", L"Microsoft-Windows-Kernel-Boot/Operational", L"System" };
                                                    for (int ci207 = 0; ci207 < 5; ci207++) {
                                                        void *hc207 = pCfg207 ? pCfg207(NULL, chans207[ci207], 0) : NULL;
                                                        unsigned long gleC207 = (unsigned long)GetLastError();
                                                        void *hq207 = pQ207 ? pQ207(NULL, chans207[ci207], L"*", 1) : NULL;
                                                        unsigned long gleQ207 = (unsigned long)GetLastError();
                                                        EmitLang(f, "COM-PROBE-TF-EVT207 EVT207-CHAN %ls cfg=%s cfgle=%lu query=%s gle=%lu",
                                                                 chans207[ci207], hc207 != NULL ? "ok" : "null", gleC207, hq207 != NULL ? "ok" : "null", gleQ207);
                                                        if (hc207 != NULL && pC206) pC206(hc207);
                                                        if (hq207 != NULL && pC206) pC206(hq207);
                                                    }
                                                    void *hn207 = pPub206 ? pPub206(NULL, L"Microsoft-Windows-Eventlog", NULL, 0, 0) : NULL;
                                                    EmitLang(f, "COM-PROBE-TF-EVT207 EVT207-PUBNAME h=%s gle=%lu", hn207 != NULL ? "ok" : "null", (unsigned long)GetLastError());
                                                    if (hn207 != NULL && pC206) pC206(hn207);
                                                    void *hs207 = pPub206 ? pPub206(NULL, L"{e23b33b0-c8c9-472c-a5f9-f2bdfea0f156}", NULL, 0, 0) : NULL;
                                                    EmitLang(f, "COM-PROBE-TF-EVT207 EVT207-PUBSPP h=%s gle=%lu", hs207 != NULL ? "ok" : "null", (unsigned long)GetLastError());
                                                    if (hs207 != NULL && pC206) pC206(hs207);
                                                }
                                                /* Repair-208p (EVT208):
                                                 * every channel config
                                                 * fails gle=2 service-wide
                                                 * (EVT207) while publisher
                                                 * metadata loads by name.
                                                 * Dump the EventLog
                                                 * service config, the
                                                 * Logs directory security,
                                                 * and try EvtOpenLog. */
                                                {
                                                    const wchar_t *svcVals208[4] = { L"ImagePath", L"ObjectName", L"DependOnService", L"DisplayName" };
                                                    for (int vi208 = 0; vi208 < 4; vi208++) {
                                                        wchar_t v208[512];
                                                        DWORD cb208 = sizeof(v208);
                                                        v208[0] = 0;
                                                        long rc208 = RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EventLog", svcVals208[vi208], RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_MULTI_SZ, NULL, v208, &cb208);
                                                        EmitLang(f, "COM-PROBE-TF-EVT208 EVT208-SVC %ls rc=%ld val=%.120ls", svcVals208[vi208], rc208, rc208 == 0 ? v208 : L"-");
                                                    }
                                                    DWORD start208 = 0xFFFFFFFF;
                                                    DWORD cbS208 = sizeof(start208);
                                                    RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EventLog", L"Start", RRF_RT_REG_DWORD, NULL, &start208, &cbS208);
                                                    EmitLang(f, "COM-PROBE-TF-EVT208 EVT208-SVC Start=%lu", (unsigned long)start208);
                                                    wchar_t logs208[MAX_PATH];
                                                    if (GetEnvironmentVariableW(L"SystemRoot", logs208, MAX_PATH) > 0) {
                                                        wcscat(logs208, L"\\System32\\winevt\\Logs");
                                                        DWORD attr208 = GetFileAttributesW(logs208);
                                                        EmitLang(f, "COM-PROBE-TF-EVT208 EVT208-LOGSDIR attr=0x%08X gle=%lu", (unsigned int)attr208, (unsigned long)GetLastError());
                                                        BYTE sd208[1024];
                                                        DWORD cbSD208 = sizeof(sd208);
                                                        if (GetFileSecurityW(logs208, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sd208, cbSD208, &cbSD208)) {
                                                            typedef int (WINAPI *PFN_ConvSD208)(void *, unsigned long, unsigned long, wchar_t **, unsigned long *);
                                                            HMODULE hAdv208 = LoadLibraryW(L"advapi32.dll");
                                                            PFN_ConvSD208 pConv208 = hAdv208 ? (PFN_ConvSD208)GetProcAddress(hAdv208, "ConvertSecurityDescriptorToStringSecurityDescriptorW") : NULL;
                                                            wchar_t *sddl208 = NULL;
                                                            if (pConv208 && pConv208(sd208, 1, 7, &sddl208, NULL)) {
                                                                EmitLang(f, "COM-PROBE-TF-EVT208 EVT208-LOGSSD %.200ls", sddl208);
                                                            }
                                                            if (hAdv208 != NULL) FreeLibrary(hAdv208);
                                                        } else {
                                                            EmitLang(f, "COM-PROBE-TF-EVT208 EVT208-LOGSSD fail gle=%lu", (unsigned long)GetLastError());
                                                        }
                                                    }
                                                    typedef void *(WINAPI *PFN_EvtOpenLog208)(void *, const wchar_t *, unsigned long);
                                                    PFN_EvtOpenLog208 pOL208 = hWevt206 ? (PFN_EvtOpenLog208)GetProcAddress(hWevt206, "EvtOpenLog") : NULL;
                                                    void *hl208 = pOL208 ? pOL208(NULL, L"System", 1 /*EvtOpenChannelPath*/) : NULL;
                                                    EmitLang(f, "COM-PROBE-TF-EVT208 EVT208-OPENLOG h=%s gle=%lu", hl208 != NULL ? "ok" : "null", (unsigned long)GetLastError());
                                                    if (hl208 != NULL && pC206) pC206(hl208);
                                                }
                                                /* Repair-208q (EVT209):
                                                 * channel config opens
                                                 * fail gle=2 service-wide
                                                 * (EVT207) and the enum
                                                 * lists System/Application
                                                 * twice (EVT206). Dump the
                                                 * in-guest WINEVT registry
                                                 * (Channels\System +
                                                 * Eventlog publisher +
                                                 * ChannelReferences),
                                                 * count duplicate enum
                                                 * entries, read publisher
                                                 * metadata properties, and
                                                 * stat the service files. */
                                                {
                                                    DWORD en209 = 0xFFFFFFFF; DWORD cb209 = sizeof(en209);
                                                    long rc209 = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\System", L"Enabled", RRF_RT_REG_DWORD, NULL, &en209, &cb209);
                                                    EmitLang(f, "COM-PROBE-TF-EVT209 EVT209-CHAN Enabled rc=%ld val=%lu", rc209, (unsigned long)en209);
                                                    wchar_t pub209[256]; DWORD cbp209 = sizeof(pub209); pub209[0] = 0;
                                                    rc209 = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\System", L"OwningPublisher", RRF_RT_REG_SZ, NULL, pub209, &cbp209);
                                                    EmitLang(f, "COM-PROBE-TF-EVT209 EVT209-CHAN OwningPublisher rc=%ld val=%.120ls", rc209, rc209 == 0 ? pub209 : L"-");
                                                    const wchar_t *pf209[3] = { L"ResourceFileName", L"MessageFileName", L"ParameterFileName" };
                                                    for (int pi209 = 0; pi209 < 3; pi209++) {
                                                        wchar_t v209[512]; DWORD cbv209 = sizeof(v209); v209[0] = 0;
                                                        rc209 = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}", pf209[pi209], RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, NULL, v209, &cbv209);
                                                        EmitLang(f, "COM-PROBE-TF-EVT209 EVT209-PUB %ls rc=%ld val=%.160ls", pf209[pi209], rc209, rc209 == 0 ? v209 : L"-");
                                                    }
                                                    HKEY hk209 = NULL;
                                                    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}\\ChannelReferences", 0, KEY_READ, &hk209) == 0) {
                                                        for (int vi209 = 0; vi209 < 8; vi209++) {
                                                            wchar_t vn209[128]; DWORD cbn209 = 128; DWORD ty209 = 0; BYTE vd209[256]; DWORD cbvd209 = sizeof(vd209);
                                                            long erc209 = RegEnumValueW(hk209, (DWORD)vi209, vn209, &cbn209, NULL, &ty209, vd209, &cbvd209);
                                                            if (erc209 != 0) break;
                                                            EmitLang(f, "COM-PROBE-TF-EVT209 EVT209-CHREF %ls type=%lu len=%lu", vn209, (unsigned long)ty209, (unsigned long)cbvd209);
                                                        }
                                                        RegCloseKey(hk209);
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-EVT209 EVT209-CHREF openfail gle=%lu", (unsigned long)GetLastError());
                                                    }
                                                    if (pEnum206 && pNext206) {
                                                        void *he209 = pEnum206(NULL, 0);
                                                        int sys209 = 0, app209 = 0, tot209 = 0;
                                                        if (he209 != NULL) {
                                                            for (int i209 = 0; i209 < 80; i209++) {
                                                                wchar_t ch209[256]; unsigned long cbc209 = 256;
                                                                if (!pNext206(he209, cbc209, ch209, &cbc209)) break;
                                                                tot209++;
                                                                if (_wcsicmp(ch209, L"System") == 0) sys209++;
                                                                if (_wcsicmp(ch209, L"Application") == 0) app209++;
                                                            }
                                                            if (pC206) pC206(he209);
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-EVT209 EVT209-DUP total=%d system=%d application=%d", tot209, sys209, app209);
                                                    }
                                                    typedef int (WINAPI *PFN_EvtGetPubProp209)(void *, unsigned long, unsigned long, unsigned long, void *, unsigned long *);
                                                    PFN_EvtGetPubProp209 pGP209 = hWevt206 ? (PFN_EvtGetPubProp209)GetProcAddress(hWevt206, "EvtGetPublisherMetadataProperty") : NULL;
                                                    void *hm209 = pPub206 ? pPub206(NULL, L"Microsoft-Windows-Eventlog", NULL, 0, 0) : NULL;
                                                    if (hm209 != NULL && pGP209) {
                                                        BYTE var209[1024]; unsigned long used209 = 0;
                                                        memset(var209, 0, sizeof(var209));
                                                        int ok209 = pGP209(hm209, 1 /*ResourceFileName*/, 0, sizeof(var209), var209, &used209);
                                                        /* EVT_VARIANT x64: union(8) + Count(4) + Type(4) */
                                                        DWORD vt209 = *(DWORD *)(var209 + 12);
                                                        const wchar_t *vs209 = (vt209 == 1) ? *(const wchar_t **)var209 : L"-";
                                                        EmitLang(f, "COM-PROBE-TF-EVT209 EVT209-METARES ok=%d gle=%lu type=%lu val=%.160ls", ok209, (unsigned long)GetLastError(), (unsigned long)vt209, vs209);
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-EVT209 EVT209-METARES h=%s gle=%lu", hm209 != NULL ? "ok" : "null", (unsigned long)GetLastError());
                                                    }
                                                    if (hm209 != NULL && pC206) pC206(hm209);
                                                    wchar_t sr209[MAX_PATH];
                                                    if (GetEnvironmentVariableW(L"SystemRoot", sr209, MAX_PATH) > 0) {
                                                        const wchar_t *sf209[3] = { L"\\System32\\wevtsvc.dll", L"\\System32\\zh-CN\\wevtsvc.dll.mui", L"\\System32\\wevtapi.dll" };
                                                        for (int fi209 = 0; fi209 < 3; fi209++) {
                                                            wchar_t fp209[MAX_PATH];
                                                            wcscpy(fp209, sr209); wcscat(fp209, sf209[fi209]);
                                                            DWORD at209 = GetFileAttributesW(fp209);
                                                            EmitLang(f, "COM-PROBE-TF-EVT209 EVT209-FILE %ls attr=0x%08X gle=%lu", sf209[fi209], (unsigned int)at209, (unsigned long)GetLastError());
                                                        }
                                                    }
                                                }
                                                /* Repair-208q (MEDIA209):
                                                 * PhotoViewer launch is
                                                 * silent (no window, no
                                                 * error) and WMP shows an
                                                 * XML parse error (run
                                                 * 377). Discriminate:
                                                 * MSXML/WIC COM activation,
                                                 * PhotoViewer.dll load +
                                                 * entry point, and real
                                                 * process lifetime/exit
                                                 * codes for both apps. */
                                                {
                                                    typedef long (WINAPI *PFN_CoCreate209)(const void *, void *, unsigned long, const void *, void **);
                                                    typedef long (WINAPI *PFN_IIDFromStr209)(const wchar_t *, void *);
                                                    typedef unsigned long (WINAPI *PFN_Rel209)(void *);
                                                    HMODULE hOle209 = LoadLibraryW(L"ole32.dll");
                                                    PFN_CoCreate209 pCC209 = hOle209 ? (PFN_CoCreate209)GetProcAddress(hOle209, "CoCreateInstance") : NULL;
                                                    PFN_IIDFromStr209 pIID209 = hOle209 ? (PFN_IIDFromStr209)GetProcAddress(hOle209, "IIDFromString") : NULL;
                                                    const wchar_t *cls209[3] = { L"{F5078F32-C551-11D3-89B9-0000F81FE221}", L"{F6D90F11-9C73-11D3-B32E-00C04F990BB4}", L"{CACAF262-9370-4615-A13B-9F5539DA4C0A}" };
                                                    const char *cln209[3] = { "MSXML6", "MSXML3", "WIC" };
                                                    BYTE iidU209[16]; BYTE clsB209[16];
                                                    int iidOk209 = (pIID209 && pIID209(L"{00000000-0000-0000-C000-000000000046}", iidU209) == 0);
                                                    for (int ci209 = 0; ci209 < 3; ci209++) {
                                                        long hr209 = -1; void *obj209 = NULL;
                                                        if (pCC209 && iidOk209 && pIID209(cls209[ci209], clsB209) == 0) {
                                                            hr209 = pCC209(clsB209, NULL, 1 /*CLSCTX_INPROC_SERVER*/, iidU209, &obj209);
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-MEDIA209 MEDIA209-COM %s hr=0x%08lX obj=%s", cln209[ci209], (unsigned long)hr209, obj209 != NULL ? "nonnull" : "null");
                                                        if (obj209 != NULL) {
                                                            PFN_Rel209 rel209 = *(PFN_Rel209 *)((*(void ***)obj209) + 2);
                                                            rel209(obj209);
                                                        }
                                                    }
                                                    wchar_t pf209[MAX_PATH];
                                                    if (GetEnvironmentVariableW(L"ProgramFiles", pf209, MAX_PATH) > 0) {
                                                        wchar_t pv209[MAX_PATH];
                                                        wcscpy(pv209, pf209); wcscat(pv209, L"\\Windows Photo Viewer\\PhotoViewer.dll");
                                                        HMODULE hPv209 = LoadLibraryW(pv209);
                                                        void *ep209 = hPv209 ? (void *)GetProcAddress(hPv209, "ImageView_FullscreenW") : NULL;
                                                        EmitLang(f, "COM-PROBE-TF-MEDIA209 MEDIA209-PVDLL h=%s gle=%lu entry=%s", hPv209 != NULL ? "ok" : "null", (unsigned long)GetLastError(), ep209 != NULL ? "ok" : "null");
                                                        if (hPv209 != NULL) FreeLibrary(hPv209);
                                                    }
                                                    wchar_t up209[MAX_PATH];
                                                    if (GetEnvironmentVariableW(L"USERPROFILE", up209, MAX_PATH) > 0) {
                                                        wchar_t cmd209[1024];
                                                        STARTUPINFOW si209; PROCESS_INFORMATION pi209;
                                                        wcscpy(cmd209, L"rundll32.exe \"");
                                                        wcscat(cmd209, pf209); wcscat(cmd209, L"\\Windows Photo Viewer\\PhotoViewer.dll\", ImageView_FullscreenW ");
                                                        wcscat(cmd209, up209); wcscat(cmd209, L"\\Desktop\\test208.jpg");
                                                        memset(&si209, 0, sizeof(si209)); si209.cb = sizeof(si209);
                                                        memset(&pi209, 0, sizeof(pi209));
                                                        if (CreateProcessW(NULL, cmd209, NULL, NULL, FALSE, 0, NULL, NULL, &si209, &pi209)) {
                                                            DWORD w209 = WaitForSingleObject(pi209.hProcess, 6000);
                                                            DWORD ec209 = 0xFFFFFFFF;
                                                            if (w209 == 0) GetExitCodeProcess(pi209.hProcess, &ec209);
                                                            EmitLang(f, "COM-PROBE-TF-MEDIA209 MEDIA209-PVPROC wait=%lu exit=0x%08lX", (unsigned long)w209, (unsigned long)ec209);
                                                            if (w209 != 0) TerminateProcess(pi209.hProcess, 0);
                                                            CloseHandle(pi209.hProcess); CloseHandle(pi209.hThread);
                                                        } else {
                                                            EmitLang(f, "COM-PROBE-TF-MEDIA209 MEDIA209-PVPROC createfail gle=%lu", (unsigned long)GetLastError());
                                                        }
                                                        wcscpy(cmd209, L"\"");
                                                        wcscat(cmd209, pf209); wcscat(cmd209, L"\\Windows Media Player\\wmplayer.exe\" /prefetch:1 /Open \"");
                                                        wcscat(cmd209, up209); wcscat(cmd209, L"\\Desktop\\test208.wav\"");
                                                        memset(&si209, 0, sizeof(si209)); si209.cb = sizeof(si209);
                                                        memset(&pi209, 0, sizeof(pi209));
                                                        if (CreateProcessW(NULL, cmd209, NULL, NULL, FALSE, 0, NULL, NULL, &si209, &pi209)) {
                                                            DWORD w209 = WaitForSingleObject(pi209.hProcess, 6000);
                                                            DWORD ec209 = 0xFFFFFFFF;
                                                            if (w209 == 0) GetExitCodeProcess(pi209.hProcess, &ec209);
                                                            EmitLang(f, "COM-PROBE-TF-MEDIA209 MEDIA209-WMPROC wait=%lu exit=0x%08lX", (unsigned long)w209, (unsigned long)ec209);
                                                            if (w209 != 0) TerminateProcess(pi209.hProcess, 0);
                                                            CloseHandle(pi209.hProcess); CloseHandle(pi209.hThread);
                                                        } else {
                                                            EmitLang(f, "COM-PROBE-TF-MEDIA209 MEDIA209-WMPROC createfail gle=%lu", (unsigned long)GetLastError());
                                                        }
                                                    }
                                                    if (hOle209 != NULL) FreeLibrary(hOle209);
                                                }
                                                if (hWevt206 != NULL) FreeLibrary(hWevt206);
                                            }
                                            /* Repair-208s (MEDIA210):
                                             * PhotoViewer exits silently
                                             * and WMP reports an XML
                                             * parse error although plain
                                             * CoCreateInstance succeeds.
                                             * Discriminate the next
                                             * layer: WIC JPEG decoder
                                             * creation on the real test
                                             * file, and MSXML6
                                             * IXMLDOMDocument2/3 QI (a
                                             * CLSID mapped to msxml3.dll
                                             * would fail Document3). */
                                            {
                                                typedef long (WINAPI *PFN_Cci210)(const void *, void *, unsigned long, const void *, void **);
                                                typedef long (WINAPI *PFN_Iid210)(const wchar_t *, void *);
                                                typedef long (WINAPI *PFN_Qi210)(void *, const void *, void **);
                                                typedef unsigned long (WINAPI *PFN_Rel210)(void *);
                                                typedef long (WINAPI *PFN_CreateDec210)(void *, const wchar_t *, const void *, unsigned long, unsigned long, void **);
                                                HMODULE hOle210 = LoadLibraryW(L"ole32.dll");
                                                PFN_Cci210 pCci210 = hOle210 ? (PFN_Cci210)GetProcAddress(hOle210, "CoCreateInstance") : NULL;
                                                PFN_Iid210 pIid210 = hOle210 ? (PFN_Iid210)GetProcAddress(hOle210, "IIDFromString") : NULL;
                                                if (pCci210 && pIid210) {
                                                    unsigned char clsid210[16], iid210[16];
                                                    void *fac210 = NULL;
                                                    pIid210(L"{CACAF262-9370-4615-A13B-9F5539DA4C0A}", clsid210);
                                                    pIid210(L"{EC5EC8A9-C395-4314-9C77-54D7A935FF70}", iid210);
                                                    long hrFac210 = pCci210(clsid210, NULL, 0x1, iid210, &fac210);
                                                    long hrDec210 = -1;
                                                    if (hrFac210 == 0 && fac210 != NULL) {
                                                        wchar_t up210[MAX_PATH];
                                                        if (GetEnvironmentVariableW(L"USERPROFILE", up210, MAX_PATH) > 0) {
                                                            wcscat(up210, L"\\Desktop\\test208.jpg");
                                                            PFN_CreateDec210 pDec210 = *(PFN_CreateDec210 *)((*(void ***)fac210) + 3);
                                                            void *dec210 = NULL;
                                                            hrDec210 = pDec210(fac210, up210, NULL, 0x80000000UL, 0, &dec210);
                                                            if (dec210 != NULL) { PFN_Rel210 rel210 = *(PFN_Rel210 *)((*(void ***)dec210) + 2); rel210(dec210); }
                                                        }
                                                        PFN_Rel210 relF210 = *(PFN_Rel210 *)((*(void ***)fac210) + 2); relF210(fac210);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-MEDIA210 MEDIA210-WICDEC fac=0x%08lX dec=0x%08lX", (unsigned long)hrFac210, (unsigned long)hrDec210);
                                                    void *dom210 = NULL;
                                                    /* Repair-208y: DOMDocument60
                                                     * CLSID is {88d96a05...}
                                                     * ({F5078F32} is 3.0). */
                                                    pIid210(L"{88d96a05-f192-11d4-a65f-0040963251e5}", clsid210);
                                                    pIid210(L"{2933BF81-7B36-11D2-B20E-00C04F983E60}", iid210);
                                                    long hrDom210 = pCci210(clsid210, NULL, 0x1, iid210, &dom210);
                                                    long hrD2 = -1, hrD3 = -1;
                                                    if (hrDom210 == 0 && dom210 != NULL) {
                                                        PFN_Qi210 pQi210 = *(PFN_Qi210 *)((*(void ***)dom210) + 0);
                                                        void *d210 = NULL;
                                                        pIid210(L"{2933BF95-7B36-11D2-B20E-00C04F983E60}", iid210);
                                                        hrD2 = pQi210(dom210, iid210, &d210);
                                                        if (d210 != NULL) { PFN_Rel210 r210 = *(PFN_Rel210 *)((*(void ***)d210) + 2); r210(d210); d210 = NULL; }
                                                        pIid210(L"{2933BF96-7B36-11D2-B20E-00C04F983E60}", iid210);
                                                        hrD3 = pQi210(dom210, iid210, &d210);
                                                        if (d210 != NULL) { PFN_Rel210 r210 = *(PFN_Rel210 *)((*(void ***)d210) + 2); r210(d210); }
                                                        PFN_Rel210 relD210 = *(PFN_Rel210 *)((*(void ***)dom210) + 2); relD210(dom210);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-MEDIA210 MEDIA210-MSXML dom=0x%08lX doc2=0x%08lX doc3=0x%08lX", (unsigned long)hrDom210, (unsigned long)hrD2, (unsigned long)hrD3);
                                                    /* loadXML on a trivial
                                                     * document: WMP's skin
                                                     * parse rides this call. */
                                                    if (hrDom210 == 0 && dom210 != NULL) {
                                                        typedef long (WINAPI *PFN_LoadXml210)(void *, const wchar_t *, short *);
                                                        typedef wchar_t *(WINAPI *PFN_SysAlloc210)(const wchar_t *);
                                                        typedef void (WINAPI *PFN_SysFree210)(wchar_t *);
                                                        HMODULE hOa210 = LoadLibraryW(L"oleaut32.dll");
                                                        PFN_SysAlloc210 pAlloc210 = hOa210 ? (PFN_SysAlloc210)GetProcAddress(hOa210, "SysAllocString") : NULL;
                                                        PFN_SysFree210 pFree210 = hOa210 ? (PFN_SysFree210)GetProcAddress(hOa210, "SysFreeString") : NULL;
                                                        void *dom210b = NULL;
                                                        /* Repair-208t: iid210
                                                         * still held the
                                                         * doc3 IID from the
                                                         * QI above, so this
                                                         * create failed and
                                                         * hr stayed -1 (run
                                                         * 380). Reset to
                                                         * IID_IUnknown and
                                                         * call loadXML at
                                                         * vtbl 55 (48 is
                                                         * load()). */
                                                        pIid210(L"{2933BF81-7B36-11D2-B20E-00C04F983E60}", iid210); /* 208ak IID_IXMLDOMDocument */
                                                        long hrDom210b = pCci210(clsid210, NULL, 0x1, iid210, &dom210b);
                                                        long hrXml210 = -1; short okXml210 = 0;
                                                        if (hrDom210b == 0 && dom210b != NULL && pAlloc210) {
                                                            /* Repair-208y: loadXML is
                                                             * vtbl 65 (55 is
                                                             * getElementsByTagName;
                                                             * run 385 probe died
                                                             * there). */
                                                            PFN_LoadXml210 pLoad210 = *(PFN_LoadXml210 *)((*(void ***)dom210b) + 65);
                                                            wchar_t *xml210 = pAlloc210(L"<a/>");
                                                            hrXml210 = pLoad210(dom210b, xml210, &okXml210);
                                                            if (pFree210) pFree210(xml210);
                                                            PFN_Rel210 relB210 = *(PFN_Rel210 *)((*(void ***)dom210b) + 2); relB210(dom210b);
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-MEDIA210 MEDIA210-LOADXML hr=0x%08lX ok=%d", (unsigned long)hrXml210, (int)okXml210);
                                                        if (hOa210 != NULL) FreeLibrary(hOa210);
                                                    }
                                                }
                                                /* D3D9 device creation:
                                                 * PhotoViewer's
                                                 * presentation layer. */
                                                {
                                                    typedef void *(WINAPI *PFN_D3DCreate210)(unsigned int);
                                                    typedef long (WINAPI *PFN_D3DCreateDev210)(void *, unsigned int, unsigned int, void *, unsigned long, void *, void **);
                                                    HMODULE hD3d210 = LoadLibraryW(L"d3d9.dll");
                                                    PFN_D3DCreate210 pCreate210 = hD3d210 ? (PFN_D3DCreate210)GetProcAddress(hD3d210, "Direct3DCreate9") : NULL;
                                                    void *d3d210 = pCreate210 ? pCreate210(32) : NULL;
                                                    long hrDev210 = -1;
                                                    if (d3d210 != NULL) {
                                                        unsigned char pp210[64];
                                                        memset(pp210, 0, sizeof(pp210));
                                                        *(unsigned int *)(pp210 + 32) = 1; /* Windowed */
                                                        *(unsigned int *)(pp210 + 36) = 1; /* SwapEffect discard */
                                                        PFN_D3DCreateDev210 pDev210 = *(PFN_D3DCreateDev210 *)((*(void ***)d3d210) + 16);
                                                        void *dev210 = NULL;
                                                        hrDev210 = pDev210(d3d210, 0, 1, GetDesktopWindow(), 0x20, pp210, &dev210);
                                                        if (dev210 != NULL) { PFN_Rel210 r210 = *(PFN_Rel210 *)((*(void ***)dev210) + 2); r210(dev210); }
                                                        PFN_Rel210 rD210 = *(PFN_Rel210 *)((*(void ***)d3d210) + 2); rD210(d3d210);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-MEDIA210 MEDIA210-D3D9 create=%s dev=0x%08lX gle=%lu", d3d210 != NULL ? "ok" : "null", (unsigned long)hrDev210, (unsigned long)GetLastError());
                                                    if (hD3d210 != NULL) FreeLibrary(hD3d210);
                                                }
                                                /* Repair-208t (MEDIA211):
                                                 * call ImageView_FullscreenW
                                                 * in-process on a thread
                                                 * (rundll32 exit=0 hid
                                                 * whether a window ever
                                                 * appeared) and enumerate
                                                 * top-level windows. */
                                                {
                                                    HMODULE hPv211 = LoadLibraryW(L"X:\\Program Files\\Windows Photo Viewer\\PhotoViewer.dll");
                                                    typedef void (WINAPI *PFN_PvEntry211)(HWND, HINSTANCE, LPWSTR, int);
                                                    PFN_PvEntry211 pPv211 = hPv211 ? (PFN_PvEntry211)GetProcAddress(hPv211, "ImageView_FullscreenW") : NULL;
                                                    EmitLang(f, "COM-PROBE-TF-MEDIA211 MEDIA211-PVENTRY h=%s entry=%s gle=%lu", hPv211 != NULL ? "ok" : "null", pPv211 != NULL ? "ok" : "null", (unsigned long)GetLastError());
                                                    if (pPv211 != NULL) {
                                                        static wchar_t pvArg211[512];
                                                        wsprintfW(pvArg211, L"\"%%USERPROFILE%%\\Desktop\\test208.jpg\"");
                                                        /* Expand manually: the
                                                         * entry takes a plain
                                                         * path argument. */
                                                        ExpandEnvironmentStringsW(L"\"%USERPROFILE%\\Desktop\\test208.jpg\"", pvArg211, 512);
                                                        typedef struct { PFN_PvEntry211 fn; LPWSTR arg; } PvCtx211;
                                                        static PvCtx211 ctx211;
                                                        ctx211.fn = pPv211; ctx211.arg = pvArg211;
                                                        /* Thread proc via a
                                                         * small static trampoline
                                                         * is unavailable in C
                                                         * without a file-scope
                                                         * function; use a direct
                                                         * call guarded by a
                                                         * window-watch: call the
                                                         * entry on this thread
                                                         * would block, so spawn
                                                         * through CreateThread
                                                         * with the entry cast --
                                                         * the entry ignores its
                                                         * first two args in the
                                                         * fullscreen path and
                                                         * reads the command line
                                                         * from the third, which
                                                         * CreateThread cannot
                                                         * supply. Instead use
                                                         * rundll32 with a window
                                                         * enumeration after 6 s
                                                         * and keep the process
                                                         * alive for the count. */
                                                        STARTUPINFOW si211; PROCESS_INFORMATION pi211;
                                                        memset(&si211, 0, sizeof(si211)); si211.cb = sizeof(si211);
                                                        memset(&pi211, 0, sizeof(pi211));
                                                        wchar_t cmd211[640];
                                                        wsprintfW(cmd211, L"rundll32.exe PhotoViewer.dll,ImageView_FullscreenW %s", pvArg211);
                                                        BOOL cr211 = CreateProcessW(NULL, cmd211, NULL, NULL, FALSE, 0, NULL, NULL, &si211, &pi211);
                                                        EmitLang(f, "COM-PROBE-TF-MEDIA211 MEDIA211-PVSPAWN create=%d gle=%lu", (int)cr211, (unsigned long)GetLastError());
                                                        if (cr211) {
                                                            Sleep(6000);
                                                            DWORD w211 = WaitForSingleObject(pi211.hProcess, 0);
                                                            DWORD ec211 = 0; GetExitCodeProcess(pi211.hProcess, &ec211);
                                                            int pvWin211 = 0;
                                                            HWND hw211 = GetTopWindow(NULL);
                                                            while (hw211 != NULL) {
                                                                wchar_t cls211[128]; wchar_t tit211[256];
                                                                cls211[0] = 0; tit211[0] = 0;
                                                                GetClassNameW(hw211, cls211, 128);
                                                                GetWindowTextW(hw211, tit211, 256);
                                                                if (IsWindowVisible(hw211) && (wcsstr(tit211, L"test208") != NULL || wcsstr(cls211, L"Photo") != NULL)) pvWin211++;
                                                                hw211 = GetWindow(hw211, GW_HWNDNEXT);
                                                            }
                                                            EmitLang(f, "COM-PROBE-TF-MEDIA211 MEDIA211-PVWIN wait=%lu exit=0x%08lX pvwin=%d", (unsigned long)w211, (unsigned long)ec211, pvWin211);
                                                            if (w211 == WAIT_TIMEOUT) TerminateProcess(pi211.hProcess, 0);
                                                            CloseHandle(pi211.hProcess); CloseHandle(pi211.hThread);
                                                        }
                                                    }
                                                    if (hPv211 != NULL) FreeLibrary(hPv211);
                                                }
                                                /* Repair-208af (MEDIA214):
                                                 * PhotoViewer presentation
                                                 * discrimination. Run 387:
                                                 * entry ok, rundll32 alive
                                                 * 4 s, pvwin=0; D3D9 HAL
                                                 * CreateDevice returned
                                                 * D3DERR_NOTAVAILABLE on
                                                 * QEMU stdvga. Try REF and
                                                 * NULLREF D3D9 devices,
                                                 * check WARP presence, and
                                                 * watch 15 s for any new
                                                 * visible top-level window
                                                 * (not just Photo/test208
                                                 * titles) after spawn. */
                                                {
                                                    HMODULE hD3d214 = LoadLibraryW(L"d3d9.dll");
                                                    typedef void *(WINAPI *PFN_D3DCreate214)(unsigned int);
                                                    typedef long (WINAPI *PFN_D3DCreateDev214)(void *, unsigned int, unsigned int, HWND, unsigned long, void *, void **);
                                                    typedef unsigned long (WINAPI *PFN_Rel214)(void *);
                                                    long hrRef214 = -1, hrNull214 = -1;
                                                    if (hD3d214 != NULL) {
                                                        PFN_D3DCreate214 pCreate214 = (PFN_D3DCreate214)GetProcAddress(hD3d214, "Direct3DCreate9");
                                                        void *d3d214 = pCreate214 ? pCreate214(32) : NULL;
                                                        if (d3d214 != NULL) {
                                                            unsigned char pp214[64]; memset(pp214, 0, sizeof(pp214));
                                                            *(unsigned int *)(pp214 + 32) = 1;
                                                            *(unsigned int *)(pp214 + 36) = 1;
                                                            PFN_D3DCreateDev214 pDev214 = *(PFN_D3DCreateDev214 *)((*(void ***)d3d214) + 16);
                                                            void *dev214 = NULL;
                                                            hrRef214 = pDev214(d3d214, 0, 2, GetDesktopWindow(), 0x20, pp214, &dev214);
                                                            if (dev214 != NULL) { PFN_Rel214 r214 = *(PFN_Rel214 *)((*(void ***)dev214) + 2); r214(dev214); dev214 = NULL; }
                                                            hrNull214 = pDev214(d3d214, 0, 4, GetDesktopWindow(), 0x20, pp214, &dev214);
                                                            if (dev214 != NULL) { PFN_Rel214 r214 = *(PFN_Rel214 *)((*(void ***)dev214) + 2); r214(dev214); }
                                                            PFN_Rel214 rD214 = *(PFN_Rel214 *)((*(void ***)d3d214) + 2); rD214(d3d214);
                                                        }
                                                    }
                                                    HMODULE hWarp214 = LoadLibraryW(L"d3d10warp.dll");
                                                    DWORD gleWarp214 = GetLastError();
                                                    EmitLang(f, "COM-PROBE-TF-MEDIA214 MEDIA214-D3D9 ref=0x%08lX nullref=0x%08lX warp=%s gle=%lu", (unsigned long)hrRef214, (unsigned long)hrNull214, hWarp214 != NULL ? "ok" : "null", (unsigned long)gleWarp214);
                                                    if (hWarp214 != NULL) FreeLibrary(hWarp214);
                                                    if (hD3d214 != NULL) FreeLibrary(hD3d214);
                                                    int baseWin214 = 0;
                                                    HWND hw214 = GetTopWindow(NULL);
                                                    while (hw214 != NULL) { if (IsWindowVisible(hw214)) baseWin214++; hw214 = GetWindow(hw214, GW_HWNDNEXT); }
                                                    wchar_t arg214[512];
                                                    ExpandEnvironmentStringsW(L"\"%USERPROFILE%\\Desktop\\test208.jpg\"", arg214, 512);
                                                    wchar_t cmd214[640];
                                                    wsprintfW(cmd214, L"rundll32.exe PhotoViewer.dll,ImageView_FullscreenW %s", arg214);
                                                    STARTUPINFOW si214; PROCESS_INFORMATION pi214;
                                                    memset(&si214, 0, sizeof(si214)); si214.cb = sizeof(si214);
                                                    memset(&pi214, 0, sizeof(pi214));
                                                    BOOL cr214 = CreateProcessW(NULL, cmd214, NULL, NULL, FALSE, 0, NULL, NULL, &si214, &pi214);
                                                    int seenWin214 = 0; DWORD w214 = 0; DWORD ec214 = 0;
                                                    if (cr214) {
                                                        for (int tick214 = 0; tick214 < 15; tick214++) {
                                                            Sleep(1000);
                                                            int now214 = 0; hw214 = GetTopWindow(NULL);
                                                            while (hw214 != NULL) {
                                                                if (IsWindowVisible(hw214)) {
                                                                    now214++;
                                                                    wchar_t tit214[256]; tit214[0] = 0;
                                                                    GetWindowTextW(hw214, tit214, 256);
                                                                    if (wcsstr(tit214, L"test208") != NULL) seenWin214 = 1;
                                                                }
                                                                hw214 = GetWindow(hw214, GW_HWNDNEXT);
                                                            }
                                                            if (now214 > baseWin214) seenWin214 = 1;
                                                            w214 = WaitForSingleObject(pi214.hProcess, 0);
                                                            if (w214 != WAIT_TIMEOUT) break;
                                                        }
                                                        GetExitCodeProcess(pi214.hProcess, &ec214);
                                                        if (w214 == WAIT_TIMEOUT) TerminateProcess(pi214.hProcess, 0);
                                                        CloseHandle(pi214.hProcess); CloseHandle(pi214.hThread);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-MEDIA214 MEDIA214-PVWATCH create=%d gle=%lu basewin=%d seenwin=%d wait=%lu exit=0x%08lX", (int)cr214, (unsigned long)GetLastError(), baseWin214, seenWin214, (unsigned long)w214, (unsigned long)ec214);
                                                }
                                                /* Repair-208t (EVT211):
                                                 * read the wevtsvc process
                                                 * token privileges (the
                                                 * owner-BA theory says
                                                 * SeRestore is present
                                                 * but never enabled by
                                                 * the service). */
                                                {
                                                    SC_HANDLE scm211 = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
                                                    SC_HANDLE svc211 = scm211 ? OpenServiceW(scm211, L"EventLog", SERVICE_QUERY_STATUS) : NULL;
                                                    unsigned char st211[256]; DWORD need211 = 0;
                                                    DWORD pid211 = 0;
                                                    if (svc211 != NULL && QueryServiceStatusEx(svc211, SC_STATUS_PROCESS_INFO, st211, sizeof(st211), &need211)) {
                                                        pid211 = *(DWORD *)(st211 + 24); /* dwProcessId after 6 DWORDs */
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-EVT211 EVT211-SVCPID pid=%lu gle=%lu", (unsigned long)pid211, (unsigned long)GetLastError());
                                                    if (pid211 != 0) {
                                                        HANDLE hp211 = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid211);
                                                        HANDLE ht211 = NULL;
                                                        if (hp211 != NULL && OpenProcessToken(hp211, TOKEN_QUERY, &ht211)) {
                                                            unsigned char tp211[4096]; DWORD tlen211 = 0;
                                                            if (GetTokenInformation(ht211, TokenPrivileges, tp211, sizeof(tp211), &tlen211)) {
                                                                DWORD cnt211 = *(DWORD *)tp211;
                                                                for (DWORD pi211i = 0; pi211i < cnt211 && pi211i < 40; pi211i++) {
                                                                    unsigned char *ent211 = tp211 + 4 + pi211i * 12;
                                                                    LUID lu211; memcpy(&lu211, ent211, 8);
                                                                    DWORD at211 = *(DWORD *)(ent211 + 8);
                                                                    wchar_t nm211[128]; DWORD nlen211 = 128;
                                                                    if (LookupPrivilegeNameW(NULL, &lu211, nm211, &nlen211)) {
                                                                        char nmA211[128]; WideCharToMultiByte(CP_UTF8, 0, nm211, -1, nmA211, 128, NULL, NULL);
                                                                        EmitLang(f, "COM-PROBE-TF-EVT211 EVT211-SVCTOK %s attr=0x%lX", nmA211, (unsigned long)at211);
                                                                    }
                                                                }
                                                            }
                                                            CloseHandle(ht211);
                                                        } else {
                                                            EmitLang(f, "COM-PROBE-TF-EVT211 EVT211-SVCTOK openfail gle=%lu", (unsigned long)GetLastError());
                                                        }
                                                        if (hp211 != NULL) CloseHandle(hp211);
                                                    }
                                                    if (svc211 != NULL) CloseHandle(svc211);
                                                    if (scm211 != NULL) CloseHandle(scm211);
                                                }
                                                /* Repair-208y (MEDIA212):
                                                 * WOW6432 MSXML registration
                                                 * readback (32-bit WMP
                                                 * activation view).
                                                 * Repair-208ah: read the real
                                                 * 32-bit COM location,
                                                 * Classes\WOW6432Node\CLSID --
                                                 * 208y read (and the hive
                                                 * mirror wrote)
                                                 * WOW6432Node\Classes\CLSID,
                                                 * which 32-bit COM never
                                                 * consults (offline hive
                                                 * check, install vs base). */
                                                {
                                                    HKEY hk212 = NULL;
                                                    LONG rc212 = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\WOW6432Node\\CLSID\\{88d96a05-f192-11d4-a65f-0040963251e5}\\InprocServer32", 0, KEY_READ, &hk212);
                                                    wchar_t srv212[256]; DWORD len212 = sizeof(srv212); DWORD typ212 = 0;
                                                    LONG rcv212 = hk212 ? RegQueryValueExW(hk212, NULL, NULL, &typ212, (LPBYTE)srv212, &len212) : -1;
                                                    char srvA212[256] = "";
                                                    if (rcv212 == 0) WideCharToMultiByte(CP_UTF8, 0, srv212, -1, srvA212, 256, NULL, NULL);
                                                    EmitLang(f, "COM-PROBE-TF-MEDIA212 MEDIA212-WOWMSXML60 open=%ld val=%ld srv=%s", (long)rc212, (long)rcv212, srvA212);
                                                    if (hk212) RegCloseKey(hk212);
                                                }
                                                /* Repair-208z (MEDIA213):
                                                 * 32-bit view activations
                                                 * (only the x86 probe build
                                                 * can create inproc 32-bit
                                                 * servers): DOMDocument60
                                                 * create + loadXML, and
                                                 * WMPlayer.OCX create --
                                                 * WMP's own activation
                                                 * surface. */
                                                {
#ifdef _M_IX86
                                                    typedef long (WINAPI *PFN_Cci213)(const void *, void *, unsigned long, const void *, void **);
                                                    typedef long (WINAPI *PFN_Iid213)(const wchar_t *, void *);
                                                    HMODULE hOle213 = LoadLibraryW(L"ole32.dll");
                                                    PFN_Cci213 pCci213 = hOle213 ? (PFN_Cci213)GetProcAddress(hOle213, "CoCreateInstance") : NULL;
                                                    PFN_Iid213 pIid213 = hOle213 ? (PFN_Iid213)GetProcAddress(hOle213, "IIDFromString") : NULL;
                                                    if (pCci213 && pIid213) {
                                                        unsigned char clsid213[16], iid213[16];
                                                        pIid213(L"{2933BF81-7B36-11D2-B20E-00C04F983E60}", iid213); /* 208ak */
                                                        pIid213(L"{88d96a05-f192-11d4-a65f-0040963251e5}", clsid213);
                                                        void *dom213 = NULL;
                                                        long hrDom213 = pCci213(clsid213, NULL, 0x1, iid213, &dom213);
                                                        long hrXml213 = -1; short ok213 = 0;
                                                        if (hrDom213 == 0 && dom213 != NULL) {
                                                            typedef long (WINAPI *PFN_LoadXml213)(void *, const wchar_t *, short *);
                                                            typedef wchar_t *(WINAPI *PFN_SysAlloc213)(const wchar_t *);
                                                            HMODULE hOa213 = LoadLibraryW(L"oleaut32.dll");
                                                            PFN_SysAlloc213 pAlloc213 = hOa213 ? (PFN_SysAlloc213)GetProcAddress(hOa213, "SysAllocString") : NULL;
                                                            if (pAlloc213) {
                                                                PFN_LoadXml213 pLoad213 = *(PFN_LoadXml213 *)((*(void ***)dom213) + 65);
                                                                wchar_t *xml213 = pAlloc213(L"<a/>");
                                                                hrXml213 = pLoad213(dom213, xml213, &ok213);
                                                            }
                                                            if (hOa213) FreeLibrary(hOa213);
                                                            PFN_Rel210 rel213 = *(PFN_Rel210 *)((*(void ***)dom213) + 2); rel213(dom213);
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-MEDIA213 MEDIA213-X86MSXML60 dom=0x%08lX loadxml=0x%08lX ok=%d", (unsigned long)hrDom213, (unsigned long)hrXml213, (int)ok213);
                                                        pIid213(L"{00000000-0000-0000-C000-000000000046}", iid213);
                                                        pIid213(L"{6BF52A52-394A-11D3-B153-00C04F79FAA6}", clsid213);
                                                        void *wmp213 = NULL;
                                                        long hrWmp213 = pCci213(clsid213, NULL, 0x1, iid213, &wmp213);
                                                        EmitLang(f, "COM-PROBE-TF-MEDIA213 MEDIA213-X86WMPOCX hr=0x%08lX obj=%s", (unsigned long)hrWmp213, wmp213 != NULL ? "nonnull" : "null");
                                                        if (wmp213 != NULL) { PFN_Rel210 rel213 = *(PFN_Rel210 *)((*(void ***)wmp213) + 2); rel213(wmp213); }
                                                    }
                                                    if (hOle213) FreeLibrary(hOle213);
#else
                                                    EmitLang(f, "COM-PROBE-TF-MEDIA213 MEDIA213-X86SKIP arch=x64");
#endif
                                                }
                                                /* Repair-208y (EVT212):
                                                 * service exit code, channel
                                                 * enum names, and an
                                                 * impersonated (wevtsvc
                                                 * token) evtx creation test
                                                 * -- separates "service
                                                 * cannot create" from
                                                 * "service table empty". */
                                                {
                                                    SC_HANDLE scm212 = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
                                                    SC_HANDLE svc212 = scm212 ? OpenServiceW(scm212, L"EventLog", SERVICE_QUERY_STATUS) : NULL;
                                                    unsigned char st212[256]; DWORD need212 = 0; DWORD pid212 = 0; DWORD exit212 = 0;
                                                    if (svc212 != NULL && QueryServiceStatusEx(svc212, SC_STATUS_PROCESS_INFO, st212, sizeof(st212), &need212)) {
                                                        exit212 = *(DWORD *)(st212 + 16);
                                                        pid212 = *(DWORD *)(st212 + 24);
                                                    }
                                                    EmitLang(f, "COM-PROBE-TF-EVT212 EVT212-SVC pid=%lu exit=%lu", (unsigned long)pid212, (unsigned long)exit212);
                                                    typedef void *(WINAPI *PFN_EvtEnum212)(void *, unsigned long);
                                                    typedef int (WINAPI *PFN_EvtNext212)(void *, unsigned long, wchar_t *, unsigned long, unsigned long *, unsigned long *);
                                                    HMODULE hWevt212 = LoadLibraryW(L"wevtapi.dll");
                                                    PFN_EvtEnum212 pEnum212 = hWevt212 ? (PFN_EvtEnum212)GetProcAddress(hWevt212, "EvtOpenChannelEnum") : NULL;
                                                    PFN_EvtNext212 pNext212 = hWevt212 ? (PFN_EvtNext212)GetProcAddress(hWevt212, "EvtNextChannelPath") : NULL;
                                                    if (pEnum212 && pNext212) {
                                                        void *en212 = pEnum212(NULL, 0);
                                                        int cnt212 = 0;
                                                        if (en212 != NULL) {
                                                            for (;;) {
                                                                wchar_t nm212[256]; unsigned long used212 = 0, needn212 = 0;
                                                                int ok212 = pNext212(en212, 256, nm212, 0, &used212, &needn212);
                                                                if (!ok212) break;
                                                                if (cnt212 < 45) {
                                                                    char nmA212[256]; WideCharToMultiByte(CP_UTF8, 0, nm212, -1, nmA212, 256, NULL, NULL);
                                                                    EmitLang(f, "COM-PROBE-TF-EVT212 EVT212-CHAN %s", nmA212);
                                                                }
                                                                cnt212++;
                                                                if (cnt212 > 600) break;
                                                            }
                                                        }
                                                        EmitLang(f, "COM-PROBE-TF-EVT212 EVT212-CHANCOUNT n=%d gle=%lu", cnt212, (unsigned long)GetLastError());
                                                    }
                                                    if (pid212 != 0) {
                                                        HANDLE hp212 = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid212);
                                                        HANDLE ht212 = NULL, dup212 = NULL;
                                                        if (hp212 != NULL && OpenProcessToken(hp212, TOKEN_DUPLICATE | TOKEN_QUERY, &ht212) && DuplicateTokenEx(ht212, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &dup212)) {
                                                            if (ImpersonateLoggedOnUser(dup212)) {
                                                                HANDLE hf212 = CreateFileW(L"X:\\Windows\\System32\\winevt\\Logs\\probe212.evtx", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                                                                DWORD gle212 = GetLastError();
                                                                EmitLang(f, "COM-PROBE-TF-EVT212 EVT212-LSCREATE h=%s gle=%lu", hf212 != INVALID_HANDLE_VALUE ? "ok" : "null", (unsigned long)gle212);
                                                                if (hf212 != INVALID_HANDLE_VALUE) { CloseHandle(hf212); DeleteFileW(L"X:\\Windows\\System32\\winevt\\Logs\\probe212.evtx"); }
                                                                RevertToSelf();
                                                            } else {
                                                                EmitLang(f, "COM-PROBE-TF-EVT212 EVT212-LSCREATE impersonatefail gle=%lu", (unsigned long)GetLastError());
                                                            }
                                                        } else {
                                                            EmitLang(f, "COM-PROBE-TF-EVT212 EVT212-LSCREATE tokenfail gle=%lu", (unsigned long)GetLastError());
                                                        }
                                                        if (dup212) CloseHandle(dup212);
                                                        if (ht212) CloseHandle(ht212);
                                                        if (hp212) CloseHandle(hp212);
                                                    }
                                                    if (hWevt212) FreeLibrary(hWevt212);
                                                    if (svc212 != NULL) CloseHandle(svc212);
                                                    if (scm212 != NULL) CloseHandle(scm212);
                                                }
                                                if (hOle210 != NULL) FreeLibrary(hOle210);
                                            }
                                            /* Repair-190 (DWM round): composition
                                             * state straight from dwmapi.
                                             * DWM190-COMP=1 is the Start-tier
                                             * success criterion; gle separates
                                             * "dwmapi present, DWM not running"
                                             * from a missing-module failure. */
                                            {
                                                typedef long (WINAPI *PFN_DwmIsComp190)(int *);
                                                typedef long (WINAPI *PFN_DwmColor190)(DWORD *, int *);
                                                HMODULE hDwm190 = LoadLibraryW(L"dwmapi.dll");
                                                PFN_DwmIsComp190 pComp190 = hDwm190 != NULL ? (PFN_DwmIsComp190)GetProcAddress(hDwm190, "DwmIsCompositionEnabled") : NULL;
                                                PFN_DwmColor190 pColor190 = hDwm190 != NULL ? (PFN_DwmColor190)GetProcAddress(hDwm190, "DwmGetColorizationColor") : NULL;
                                                int comp190 = -1;
                                                long hr190 = pComp190 != NULL ? pComp190(&comp190) : -1;
                                                DWORD color190 = 0;
                                                int opaque190 = -1;
                                                long hrC190 = pColor190 != NULL ? pColor190(&color190, &opaque190) : -1;
                                                EmitLang(f, "COM-PROBE-TF-DWM190 DWM190-COMP=%d hr=0x%08X color=0x%08X opaque=%d hrcolor=0x%08X gle=%lu",
                                                         comp190, (unsigned int)hr190,
                                                         (unsigned int)color190, opaque190,
                                                         (unsigned int)hrC190,
                                                         (unsigned long)GetLastError());
                                                if (hDwm190 != NULL) FreeLibrary(hDwm190);
                                            }
                                            /* Repair-190 dynamic closure: dwm.exe
                                             * loaded-module list (ProcMon is not
                                             * in the PE; module presence proves
                                             * dwrite/windowscodecs/uxtheme/WARP
                                             * actually loaded, and a dwm exit +
                                             * Application 1000 fault module
                                             * names the missing piece). */
                                            {
                                                typedef BOOL (WINAPI *PFN_EnumMods190)(HANDLE, HMODULE *, DWORD, DWORD *, DWORD);
                                                typedef DWORD (WINAPI *PFN_ModName190)(HANDLE, HMODULE, WCHAR *, DWORD);
                                                HMODULE hPsapi190 = LoadLibraryW(L"psapi.dll");
                                                PFN_EnumMods190 pEnum190 = hPsapi190 != NULL ? (PFN_EnumMods190)GetProcAddress(hPsapi190, "EnumProcessModulesEx") : NULL;
                                                PFN_ModName190 pName190 = hPsapi190 != NULL ? (PFN_ModName190)GetProcAddress(hPsapi190, "GetModuleBaseNameW") : NULL;
                                                DWORD dwmPid190 = 0;
                                                ProcessPresent("dwm.exe", &dwmPid190);
                                                EmitLang(f, "COM-PROBE-TF-DWM190 DWM190-PID=%lu", (unsigned long)dwmPid190);
                                                if (dwmPid190 != 0 && pEnum190 != NULL && pName190 != NULL) {
                                                    HANDLE hp190 = OpenProcess(0x0410 /*QUERY_INFORMATION|VM_READ*/, FALSE, dwmPid190);
                                                    if (hp190 != NULL) {
                                                        HMODULE mods190[256];
                                                        DWORD need190 = 0;
                                                        if (pEnum190(hp190, mods190, sizeof(mods190), &need190, 3 /*LIST_MODULES_ALL*/)) {
                                                            DWORD n190 = need190 / sizeof(HMODULE);
                                                            DWORD i190;
                                                            if (n190 > 256) n190 = 256;
                                                            for (i190 = 0; i190 < n190; i190++) {
                                                                WCHAR nm190[128];
                                                                nm190[0] = 0;
                                                                pName190(hp190, mods190[i190], nm190, 128);
                                                                EmitLang(f, "COM-PROBE-TF-DWM190 DWM190-MOD %ls", nm190);
                                                            }
                                                        } else {
                                                            EmitLang(f, "COM-PROBE-TF-DWM190 DWM190-MOD enum-failed gle=%lu", (unsigned long)GetLastError());
                                                        }
                                                        CloseHandle(hp190);
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-DWM190 DWM190-MOD open-failed gle=%lu", (unsigned long)GetLastError());
                                                    }
                                                }
                                                if (hPsapi190 != NULL) FreeLibrary(hPsapi190);
                                            }
                                            /* Repair-196: dwminit load/init
                                             * discriminator. Runs 337-343:
                                             * System32\dwminit.dll present
                                             * -> winlogon session-init
                                             * failure; absent -> boots.
                                             * LoadLibrary the probe copy
                                             * (System32\MICPE\dwminit-probe
                                             * .dll) here: gle separates
                                             * missing-dependency (126) from
                                             * DllMain failure (1114) from
                                             * clean load (init export path
                                             * is then the failure). Also
                                             * load each closure DLL and
                                             * CreateProcess dwm.exe for its
                                             * exit code. */
                                            {
                                                static const WCHAR *dlls196[] = {
                                                    L"C:\\Windows\\System32\\MICPE\\dwminit-probe.dll",
                                                    L"dwmcore.dll", L"dcomp.dll",
                                                    L"uDWM.dll", L"dwmghost.dll",
                                                    L"themeservice.dll", L"themeui.dll",
                                                    L"dwmscene.dll", L"dwmredir.dll"
                                                };
                                                DWORD i196;
                                                WCHAR sys196[MAX_PATH];
                                                GetSystemDirectoryW(sys196, MAX_PATH);
                                                for (i196 = 0; i196 < 9; i196++) {
                                                    WCHAR path196[MAX_PATH];
                                                    HMODULE h196;
                                                    if (i196 == 0) {
                                                        wsprintfW(path196, L"%s\\MICPE\\dwminit-probe.dll", sys196);
                                                    } else {
                                                        wsprintfW(path196, L"%s\\%s", sys196, dlls196[i196]);
                                                    }
                                                    SetLastError(0);
                                                    h196 = LoadLibraryW(path196);
                                                    EmitLang(f, "COM-PROBE-TF-DWM196 DWM196-LOAD %ls ok=%d gle=%lu",
                                                             dlls196[i196], h196 != NULL ? 1 : 0,
                                                             (unsigned long)GetLastError());
                                                    if (h196 != NULL) FreeLibrary(h196);
                                                }
                                                {
                                                    WCHAR exe196[MAX_PATH];
                                                    STARTUPINFOW si196;
                                                    PROCESS_INFORMATION pi196;
                                                    DWORD wait196, exit196 = 0;
                                                    wsprintfW(exe196, L"%s\\dwm.exe", sys196);
                                                    ZeroMemory(&si196, sizeof(si196));
                                                    si196.cb = sizeof(si196);
                                                    ZeroMemory(&pi196, sizeof(pi196));
                                                    SetLastError(0);
                                                    if (CreateProcessW(exe196, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si196, &pi196)) {
                                                        wait196 = WaitForSingleObject(pi196.hProcess, 8000);
                                                        if (wait196 == WAIT_OBJECT_0) {
                                                            GetExitCodeProcess(pi196.hProcess, &exit196);
                                                            EmitLang(f, "COM-PROBE-TF-DWM196 DWM196-DWMEXE exited=1 exit=0x%08X", (unsigned int)exit196);
                                                        } else {
                                                            EmitLang(f, "COM-PROBE-TF-DWM196 DWM196-DWMEXE exited=0 still-running");
                                                            TerminateProcess(pi196.hProcess, 0);
                                                        }
                                                        CloseHandle(pi196.hProcess);
                                                        CloseHandle(pi196.hThread);
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-DWM196 DWM196-DWMEXE create-failed gle=%lu", (unsigned long)GetLastError());
                                                    }
                                                }
                                            }
                                            /* Repair-197: DwmpNotifyUserLogon
                                             * prerequisite probes. DWM196:
                                             * dwminit loads clean, dwm.exe
                                             * manual start exits 0x80070005.
                                             * winlogon's failure is inside
                                             * DwmpNotifyUserLogon (account /
                                             * session-object / dwm start).
                                             * Probe SAM account+group
                                             * creation, the session event
                                             * object, then call the export
                                             * itself LAST (signature is
                                             * winlogon-internal; a crash
                                             * here still leaves prior lines
                                             * flushed). */
                                            {
                                                typedef long (WINAPI *PFN_NetUserAdd197)(const WCHAR *, DWORD, BYTE *, DWORD *);
                                                typedef long (WINAPI *PFN_NetUserDel197)(const WCHAR *, const WCHAR *);
                                                typedef long (WINAPI *PFN_NetGroupAdd197)(const WCHAR *, DWORD, BYTE *, DWORD *);
                                                typedef long (WINAPI *PFN_NetGroupDel197)(const WCHAR *, const WCHAR *);
                                                HMODULE hNet197 = LoadLibraryW(L"netapi32.dll");
                                                PFN_NetUserAdd197 pUserAdd197 = hNet197 != NULL ? (PFN_NetUserAdd197)GetProcAddress(hNet197, "NetUserAdd") : NULL;
                                                PFN_NetUserDel197 pUserDel197 = hNet197 != NULL ? (PFN_NetUserDel197)GetProcAddress(hNet197, "NetUserDel") : NULL;
                                                PFN_NetGroupAdd197 pGroupAdd197 = hNet197 != NULL ? (PFN_NetGroupAdd197)GetProcAddress(hNet197, "NetLocalGroupAdd") : NULL;
                                                PFN_NetGroupDel197 pGroupDel197 = hNet197 != NULL ? (PFN_NetGroupDel197)GetProcAddress(hNet197, "NetLocalGroupDel") : NULL;
                                                if (pUserAdd197 != NULL) {
                                                    struct { WCHAR *name; WCHAR *password; DWORD age; DWORD priv; WCHAR *home; WCHAR *comment; DWORD flags; WCHAR *script; } ui197;
                                                    DWORD err197 = 0;
                                                    long rc197;
                                                    ZeroMemory(&ui197, sizeof(ui197));
                                                    ui197.name = (WCHAR *)L"DWM-0";
                                                    ui197.password = (WCHAR *)L"Micpe!2345";
                                                    ui197.priv = 1;
                                                    ui197.flags = 0x0201;
                                                    rc197 = pUserAdd197(NULL, 1, (BYTE *)&ui197, &err197);
                                                    EmitLang(f, "COM-PROBE-TF-DWM197 DWM197-USERADD rc=%ld parmerr=%lu", rc197, (unsigned long)err197);
                                                    if (rc197 == 0 && pUserDel197 != NULL) {
                                                        EmitLang(f, "COM-PROBE-TF-DWM197 DWM197-USERDEL rc=%ld", pUserDel197(NULL, L"DWM-0"));
                                                    }
                                                }
                                                if (pGroupAdd197 != NULL) {
                                                    struct { WCHAR *name; WCHAR *comment; } gi197;
                                                    DWORD err197 = 0;
                                                    long rc197;
                                                    gi197.name = (WCHAR *)L"Window Manager";
                                                    gi197.comment = (WCHAR *)L"probe";
                                                    rc197 = pGroupAdd197(NULL, 1, (BYTE *)&gi197, &err197);
                                                    EmitLang(f, "COM-PROBE-TF-DWM197 DWM197-GROUPADD rc=%ld parmerr=%lu", rc197, (unsigned long)err197);
                                                    if (rc197 == 0 && pGroupDel197 != NULL) {
                                                        EmitLang(f, "COM-PROBE-TF-DWM197 DWM197-GROUPDEL rc=%ld", pGroupDel197(NULL, L"Window Manager"));
                                                    }
                                                }
                                                if (hNet197 != NULL) FreeLibrary(hNet197);
                                            }
                                            {
                                                typedef long (WINAPI *PFN_NtCreateEvent197)(HANDLE *, DWORD, void *, DWORD, int);
                                                typedef long (WINAPI *PFN_RtlInitUS197)(void *, const WCHAR *);
                                                HMODULE hNt197 = LoadLibraryW(L"ntdll.dll");
                                                PFN_NtCreateEvent197 pNtEv197 = hNt197 != NULL ? (PFN_NtCreateEvent197)GetProcAddress(hNt197, "NtCreateEvent") : NULL;
                                                PFN_RtlInitUS197 pInit197 = hNt197 != NULL ? (PFN_RtlInitUS197)GetProcAddress(hNt197, "RtlInitUnicodeString") : NULL;
                                                if (pNtEv197 != NULL && pInit197 != NULL) {
                                                    struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } us197;
                                                    struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } oa197;
                                                    HANDLE hEv197 = NULL;
                                                    long st197;
                                                    pInit197(&us197, L"\\Sessions\\0\\Windows\\DwmCatastrophicShutdown");
                                                    ZeroMemory(&oa197, sizeof(oa197));
                                                    oa197.Length = sizeof(oa197);
                                                    oa197.ObjectName = &us197;
                                                    oa197.Attributes = 0x40;
                                                    st197 = pNtEv197(&hEv197, 0x1F0003, &oa197, 1, 0);
                                                    EmitLang(f, "COM-PROBE-TF-DWM197 DWM197-EVENT status=0x%08X h=%p", (unsigned int)st197, hEv197);
                                                    if (hEv197 != NULL) CloseHandle(hEv197);
                                                }
                                                if (hNt197 != NULL) FreeLibrary(hNt197);
                                            }
                                            {
                                                typedef int (WINAPI *PFN_DwmNotify197)(HANDLE);
                                                WCHAR path197[MAX_PATH];
                                                HMODULE hInit197;
                                                PFN_DwmNotify197 pNotify197;
                                                HANDLE tok197 = NULL;
                                                GetSystemDirectoryW(path197, MAX_PATH);
                                                lstrcatW(path197, L"\\MICPE\\dwminit-probe.dll");
                                                hInit197 = LoadLibraryW(path197);
                                                pNotify197 = hInit197 != NULL ? (PFN_DwmNotify197)GetProcAddress(hInit197, "DwmpNotifyUserLogon") : NULL;
                                                OpenProcessToken(GetCurrentProcess(), 0x0008, &tok197);
                                                EmitLang(f, "COM-PROBE-TF-DWM197 DWM197-NOTIFY-CALL h=%p fn=%p tok=%p", hInit197, (void *)pNotify197, tok197);
                                                if (pNotify197 != NULL) {
                                                    int r197;
                                                    SetLastError(0);
                                                    r197 = pNotify197(tok197);
                                                    EmitLang(f, "COM-PROBE-TF-DWM197 DWM197-NOTIFY ret=%d gle=%lu", r197, (unsigned long)GetLastError());
                                                }
                                                /* Repair-198: side-effect
                                                 * audit -- how far did
                                                 * DwmpNotifyUserLogon get?
                                                 * DWM-0 account created?
                                                 * dwm.exe running? session
                                                 * event present? */
                                                {
                                                    typedef long (WINAPI *PFN_NetUserGet198)(const WCHAR *, const WCHAR *, DWORD, BYTE **);
                                                    typedef long (WINAPI *PFN_NetFree198)(void *);
                                                    typedef int (WINAPI *PFN_DwmInitial198)(void);
                                                    HMODULE hNet198 = LoadLibraryW(L"netapi32.dll");
                                                    PFN_NetUserGet198 pGet198 = hNet198 != NULL ? (PFN_NetUserGet198)GetProcAddress(hNet198, "NetUserGetInfo") : NULL;
                                                    PFN_NetFree198 pFree198 = hNet198 != NULL ? (PFN_NetFree198)GetProcAddress(hNet198, "NetApiBufferFree") : NULL;
                                                    BYTE *buf198 = NULL;
                                                    long rc198 = -1;
                                                    DWORD pid198 = 0;
                                                    PFN_DwmInitial198 pInit198 = hInit197 != NULL ? (PFN_DwmInitial198)GetProcAddress(hInit197, "DwmpIsInitialSessionInteractive") : NULL;
                                                    if (pGet198 != NULL) {
                                                        rc198 = pGet198(NULL, L"DWM-0", 1, &buf198);
                                                        if (buf198 != NULL && pFree198 != NULL) pFree198(buf198);
                                                    }
                                                    ProcessPresent("dwm.exe", &pid198);
                                                    EmitLang(f, "COM-PROBE-TF-DWM198 DWM198-AUDIT userget=%ld dwmpid=%lu initial=%d",
                                                             rc198, (unsigned long)pid198,
                                                             pInit198 != NULL ? pInit198() : -1);
                                                    if (hNet198 != NULL) FreeLibrary(hNet198);
                                                }
                                                /* Repair-201: dwm.exe init
                                                 * prerequisites: D3D11 device
                                                 * creation (WARP + hardware)
                                                 * and win32k DWM registration
                                                 * entry (NtUserDwmKernelStartup
                                                 * is what dwm.exe calls to
                                                 * become the session DWM). */
                                                {
                                                    typedef long (WINAPI *PFN_D3D11Create201)(void *, DWORD, void *, DWORD, const DWORD *, DWORD, DWORD, void **, DWORD *, void **);
                                                    HMODULE hD3d201 = LoadLibraryW(L"d3d11.dll");
                                                    PFN_D3D11Create201 pD3d201 = hD3d201 != NULL ? (PFN_D3D11Create201)GetProcAddress(hD3d201, "D3D11CreateDevice") : NULL;
                                                    if (pD3d201 != NULL) {
                                                        void *dev201 = NULL, *ctx201 = NULL;
                                                        DWORD fl201 = 0;
                                                        long hr201;
                                                        hr201 = pD3d201(NULL, 5, NULL, 0, NULL, 0, 7, &dev201, &fl201, &ctx201);
                                                        EmitLang(f, "COM-PROBE-TF-DWM201 DWM201-D3D-WARP hr=0x%08X fl=0x%X", (unsigned int)hr201, fl201);
                                                        if (ctx201 != NULL) ((void (__stdcall *)(void *))(*(void ***)ctx201)[2])(ctx201);
                                                        if (dev201 != NULL) ((void (__stdcall *)(void *))(*(void ***)dev201)[2])(dev201);
                                                        dev201 = NULL; ctx201 = NULL; fl201 = 0;
                                                        hr201 = pD3d201(NULL, 1, NULL, 0, NULL, 0, 7, &dev201, &fl201, &ctx201);
                                                        EmitLang(f, "COM-PROBE-TF-DWM201 DWM201-D3D-HW hr=0x%08X fl=0x%X", (unsigned int)hr201, fl201);
                                                        if (ctx201 != NULL) ((void (__stdcall *)(void *))(*(void ***)ctx201)[2])(ctx201);
                                                        if (dev201 != NULL) ((void (__stdcall *)(void *))(*(void ***)dev201)[2])(dev201);
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-DWM201 DWM201-D3D-WARP d3d11-load-failed gle=%lu", (unsigned long)GetLastError());
                                                    }
                                                    if (hD3d201 != NULL) FreeLibrary(hD3d201);
                                                }
                                                {
                                                    typedef long (WINAPI *PFN_DwmKStart201)(void);
                                                    HMODULE hU201 = LoadLibraryW(L"win32u.dll");
                                                    PFN_DwmKStart201 pKs201 = hU201 != NULL ? (PFN_DwmKStart201)GetProcAddress(hU201, "NtUserDwmKernelStartup") : NULL;
                                                    if (pKs201 != NULL) {
                                                        long st201 = pKs201();
                                                        EmitLang(f, "COM-PROBE-TF-DWM201 DWM201-KSTART status=0x%08X", (unsigned int)st201);
                                                    } else {
                                                        EmitLang(f, "COM-PROBE-TF-DWM201 DWM201-KSTART fn-missing gle=%lu", (unsigned long)GetLastError());
                                                    }
                                                    if (hU201 != NULL) FreeLibrary(hU201);
                                                }
                                                /* Repair-203: DWM201 proved
                                                 * D3D (WARP+HW) and kernel
                                                 * DWM startup healthy, yet
                                                 * dwm.exe exits 0x80070005.
                                                 * List the session object
                                                 * directory (dwminit creates
                                                 * the DWM API port there)
                                                 * and launch dwm.exe under
                                                 * the debugger to capture
                                                 * its first-chance
                                                 * exceptions / debug
                                                 * strings on the failure
                                                 * path. */
                                                {
                                                    typedef long (WINAPI *PFN_NtOpenDir203)(HANDLE *, DWORD, void *);
                                                    typedef long (WINAPI *PFN_NtQDir203)(HANDLE, void *, DWORD, int, int, DWORD *, DWORD *);
                                                    typedef void (WINAPI *PFN_RtlInit203)(void *, const WCHAR *);
                                                    HMODULE hNt203 = LoadLibraryW(L"ntdll.dll");
                                                    PFN_NtOpenDir203 pOpen203 = hNt203 != NULL ? (PFN_NtOpenDir203)GetProcAddress(hNt203, "NtOpenDirectoryObject") : NULL;
                                                    PFN_NtQDir203 pQ203 = hNt203 != NULL ? (PFN_NtQDir203)GetProcAddress(hNt203, "NtQueryDirectoryObject") : NULL;
                                                    PFN_RtlInit203 pInit203 = hNt203 != NULL ? (PFN_RtlInit203)GetProcAddress(hNt203, "RtlInitUnicodeString") : NULL;
                                                    if (pOpen203 != NULL && pQ203 != NULL && pInit203 != NULL) {
                                                        struct { unsigned short Length; unsigned short MaximumLength; const WCHAR *Buffer; } us203;
                                                        struct { DWORD Length; HANDLE RootDirectory; void *ObjectName; DWORD Attributes; void *SD; void *SQoS; } oa203;
                                                        HANDLE hd203 = NULL;
                                                        pInit203(&us203, L"\\Sessions\\0\\Windows");
                                                        oa203.Length = sizeof(oa203);
                                                        oa203.RootDirectory = NULL;
                                                        oa203.ObjectName = &us203;
                                                        oa203.Attributes = 0x40;
                                                        oa203.SD = NULL;
                                                        oa203.SQoS = NULL;
                                                        long st203 = pOpen203(&hd203, 0x0001 | 0x0002, &oa203);
                                                        EmitLang(f, "COM-PROBE-TF-DWM203 DWM203-DIR status=0x%08X", (unsigned int)st203);
                                                        if (st203 == 0 && hd203 != NULL) {
                                                            BYTE buf203[4096];
                                                            DWORD ctx203 = 0;
                                                            DWORD ret203 = 0;
                                                            int guard203 = 0;
                                                            while (guard203++ < 8) {
                                                                long qs203 = pQ203(hd203, buf203, sizeof(buf203), 0, 0, &ctx203, &ret203);
                                                                if (qs203 != 0) break;
                                                                {
                                                                    BYTE *e203 = buf203;
                                                                    while (e203 < buf203 + sizeof(buf203)) {
                                                                        unsigned short nl203 = *(unsigned short *)e203;
                                                                        const WCHAR *nb203 = *(const WCHAR **)(e203 + 8);
                                                                        unsigned short tl203 = *(unsigned short *)(e203 + 16);
                                                                        const WCHAR *tb203 = *(const WCHAR **)(e203 + 24);
                                                                        if (nl203 == 0) break;
                                                                        EmitLang(f, "COM-PROBE-TF-DWM203 DWM203-DIR-ENTRY %.*ls %.*ls",
                                                                                 (int)(nl203 / 2), nb203 != NULL ? nb203 : L"?",
                                                                                 (int)(tl203 / 2), tb203 != NULL ? tb203 : L"?");
                                                                        e203 += 32;
                                                                    }
                                                                }
                                                            }
                                                            CloseHandle(hd203);
                                                        }
                                                    }
                                                    {
                                                        STARTUPINFOW si203;
                                                        PROCESS_INFORMATION pi203;
                                                        WCHAR dwm203[MAX_PATH];
                                                        GetSystemDirectoryW(dwm203, MAX_PATH);
                                                        lstrcatW(dwm203, L"\\dwm.exe");
                                                        memset(&si203, 0, sizeof(si203));
                                                        si203.cb = sizeof(si203);
                                                        memset(&pi203, 0, sizeof(pi203));
                                                        if (CreateProcessW(dwm203, NULL, NULL, NULL, FALSE, 0x00000001 /*DEBUG_PROCESS*/, NULL, NULL, &si203, &pi203)) {
                                                            DWORD t203 = GetTickCount();
                                                            int ev203 = 0;
                                                            DWORD exit203 = 0;
                                                            while (GetTickCount() - t203 < 12000 && ev203 < 60) {
                                                                DEBUG_EVENT de203;
                                                                if (!WaitForDebugEvent(&de203, 1000)) continue;
                                                                ev203++;
                                                                if (de203.dwDebugEventCode == 1 /*EXCEPTION*/) {
                                                                    EmitLang(f, "COM-PROBE-TF-DWM203 DWM203-DBG-EXC code=0x%08X addr=%p first=%d",
                                                                             (unsigned int)de203.u.Exception.ExceptionRecord.ExceptionCode,
                                                                             de203.u.Exception.ExceptionRecord.ExceptionAddress,
                                                                             de203.u.Exception.dwFirstChance);
                                                                } else if (de203.dwDebugEventCode == 8 /*OUTPUT_DEBUG_STRING*/) {
                                                                    char s203[256];
                                                                    DWORD rd203 = 0;
                                                                    WORD ln203 = de203.u.DebugString.nDebugStringLength;
                                                                    if (ln203 > 240) ln203 = 240;
                                                                    s203[0] = 0;
                                                                    if (ReadProcessMemory(pi203.hProcess, de203.u.DebugString.lpDebugStringData, s203, ln203, &rd203)) {
                                                                        s203[rd203 < 255 ? rd203 : 255] = 0;
                                                                        EmitLang(f, "COM-PROBE-TF-DWM203 DWM203-DBG-STR %s", s203);
                                                                    }
                                                                } else if (de203.dwDebugEventCode == 5 /*EXIT_PROCESS*/) {
                                                                    exit203 = de203.u.ExitProcess.dwExitCode;
                                                                    EmitLang(f, "COM-PROBE-TF-DWM203 DWM203-DBG-EXIT code=0x%08X", (unsigned int)exit203);
                                                                }
                                                                ContinueDebugEvent(de203.dwProcessId, de203.dwThreadId, 0x00010002 /*DBG_CONTINUE*/);
                                                                if (de203.dwDebugEventCode == 5) break;
                                                            }
                                                            EmitLang(f, "COM-PROBE-TF-DWM203 DWM203-DBG-DONE events=%d exit=0x%08X", ev203, (unsigned int)exit203);
                                                            TerminateProcess(pi203.hProcess, 1);
                                                            CloseHandle(pi203.hThread);
                                                            CloseHandle(pi203.hProcess);
                                                        } else {
                                                            EmitLang(f, "COM-PROBE-TF-DWM203 DWM203-DBG-LAUNCH failed gle=%lu", (unsigned long)GetLastError());
                                                        }
                                                    }
                                                    if (hNt203 != NULL) FreeLibrary(hNt203);
                                                }
                                                if (tok197 != NULL) CloseHandle(tok197);
                                                if (hInit197 != NULL) FreeLibrary(hInit197);
                                            }
                                        }
                                    }
                                }
                            }
                            ((IUnknown *)unk)->lpVtbl->Release((IUnknown *)unk);
                        }
                    }
                    flagVariants[0] = 0;
                    flagVariants[1] = 0x10000000;
                    for (vi = 0; vi < 2; vi++) {
                        sehCode = 0;
                        __try {
                            hr = ((PFN_ActivateProfile)pvtbl[10])(profiles,
                                &kCatTipKeyboard, 0x0804, &kClsidChsTip,
                                &kGuidChsProfile, flagVariants[vi]);
                        } __except (sehCode = GetExceptionCode(),
                                    EXCEPTION_EXECUTE_HANDLER) {
                            hr = (HRESULT)sehCode;
                        }
                        if (sehCode != 0) {
                            EmitLang(f, "COM-PROBE-TF-ACTIVATEFLAGS flags=0x%08X EXCEPTION code=0x%08X",
                                     (unsigned int)flagVariants[vi],
                                     (unsigned int)sehCode);
                        } else {
                            EmitLang(f, "COM-PROBE-TF-ACTIVATEFLAGS flags=0x%08X %s hr=0x%08X %s",
                                     (unsigned int)flagVariants[vi],
                                     SUCCEEDED(hr) ? "OK" : "ERR",
                                     (unsigned int)hr, HrName(hr));
                        }
                    }
                }
            }
        }
        ((IUnknown *)profiles)->lpVtbl->Release((IUnknown *)profiles);
    }
    if (docMgr != NULL) {
        ((IUnknown *)docMgr)->lpVtbl->Release((IUnknown *)docMgr);
    }
    if (tm != NULL) {
        ((IUnknown *)tm)->lpVtbl->Release((IUnknown *)tm);
    }
    FreeLibrary(hMsctf);
}

/* ---- Repair-44: LanguageBar gate discriminator ----
 * Round-44 offline report C (msutb-LanguageBar.md) convicted
 * the E_FAIL mechanism: LanguageBar's CreateInstance returns
 * its preset E_FAIL whenever the internal gate 0xdb38
 * ("ensure this thread has a language-bar tipbar") returns
 * FALSE. Two gates matter: gate A, TF_IsLanguageBarEnabled()
 * is FALSE (msctf's CtfActivated named event missing or not
 * set -- the CTF monitor never finished initializing, the
 * ctfmon crash chain); gate B, this thread has no tipbar yet
 * and the host-window helper returns NULL (structural: a
 * bare CoCreateInstance(CLSID_LanguageBar) on a thread
 * without a tipbar returns E_FAIL even on a healthy system).
 * Run 168's E_FAIL alone cannot separate them, so this
 * discriminator runs the report's section 7.1 sequence on
 * THIS thread (the STA main thread, same thread as every
 * activation above -- gate B's tipbar state is per-thread
 * TLS, so a different thread would measure nothing):
 *   1. TF_IsLanguageBarEnabled called directly (msctf
 *      export): FALSE convicts gate A outright.
 *   2. OpenEventW on the CtfActivated name without its
 *      session suffix (the suffix builder at msctf
 *      0x180010ad8 was not reproduced; the line is marked
 *      suffix=unknown and step 1 is the authority). A
 *      successful open is followed by WaitForSingleObject
 *      (h, 0) -- set vs merely existing is gate A's exact
 *      two-part test.
 *   3. Build the tipbar the way the real flow does: a
 *      hidden owner window + msutb's GetPopupTipbar export,
 *      then retry LanguageBar CoCreateInstance on the same
 *      thread. GetPopupTipbar (export RVA 0x19dd0) forwards
 *      (owner, type, p3) to the internal creator 0x180011cf8
 *      with CW_USEDEFAULT coordinates; verified by local
 *      disassembly this round: the gate's own internal call
 *      passes type=6, and the internal creator never reads
 *      its third argument in this build (r8 is written
 *      nowhere before use), so the probe passes
 *      (owner, 6, 0) -- the most conservative call the
 *      evidence supports. Reading: step1 TRUE + step3
 *      create S_OK -> gate B alone, E_FAIL was expected
 *      probe behaviour, no PE defect; step1 TRUE + tipbar
 *      hwnd 0 -> tipbar window creation itself fails (check
 *      window station / class registration); step1 TRUE +
 *      tipbar hwnd nonzero + create still E_FAIL ->
 *      contradicts the offline analysis, recheck TLS thread
 *      consistency. Every failure prints an ERR line and the
 *      probe continues: a discriminator step failing is
 *      data, not a probe failure. */
static LRESULT CALLBACK TipbarOwnerWndProc(HWND hwnd, UINT msg,
                                           WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void RunTipbarDiscrim(FILE *f)
{
    typedef BOOL (WINAPI *PFN_TF_IsLanguageBarEnabled)(void);
    typedef HWND (WINAPI *PFN_GetPopupTipbar)(HWND owner,
                                              DWORD type,
                                              DWORD_PTR p3);
    HMODULE hMsctf = NULL;
    HMODULE hMsutb = NULL;
    HWND hwndOwner = NULL;
    HWND hwndTipbar = NULL;
    int classRegistered = 0;

    /* Step 1: TF_IsLanguageBarEnabled, direct. */
    hMsctf = LoadLibraryW(L"msctf.dll");
    if (hMsctf == NULL) {
        EmitLang(f, "COM-PROBE-TIPBAR TF-IsLanguageBarEnabled ERR msctf-load gle=%lu",
                 (unsigned long)GetLastError());
    } else {
        PFN_TF_IsLanguageBarEnabled pfnEnabled =
            (PFN_TF_IsLanguageBarEnabled)GetProcAddress(
                hMsctf, "TF_IsLanguageBarEnabled");
        if (pfnEnabled == NULL) {
            EmitLang(f, "COM-PROBE-TIPBAR TF-IsLanguageBarEnabled ERR proc-missing gle=%lu",
                     (unsigned long)GetLastError());
        } else {
            BOOL enabled = pfnEnabled();
            EmitLang(f, "COM-PROBE-TIPBAR TF-IsLanguageBarEnabled ret=%d",
                     enabled ? 1 : 0);
        }
        FreeLibrary(hMsctf);
        hMsctf = NULL;
    }

    /* Step 2: the CtfActivated event, suffix unknown (step 1
     * is the authority; this records the raw event state). */
    {
        HANDLE hEvent = OpenEventW(SYNCHRONIZE, FALSE,
                                   L"Local\\MSCTF.CtfActivated");
        DWORD gle = GetLastError();
        if (hEvent != NULL) {
            DWORD wait = WaitForSingleObject(hEvent, 0);
            EmitLang(f, "COM-PROBE-TIPBAR CtfActivated-OpenEvent handle=0x%p err=0 wait=0x%08lX suffix=unknown",
                     (void *)hEvent, (unsigned long)wait);
            CloseHandle(hEvent);
        } else {
            EmitLang(f, "COM-PROBE-TIPBAR CtfActivated-OpenEvent handle=0x%p err=%lu suffix=unknown",
                     (void *)hEvent, (unsigned long)gle);
        }
        /* Repair-129: the real event name may carry a
         * session suffix; sweep the plausible names so a
         * naming miss is not mistaken for ctfmon inactivity
         * (run 263: err=2 on the bare name while
         * GetPopupTipbar returns a window). */
        {
            static const WCHAR *kEvNames129[6] = {
                L"Local\\MSCTF.CtfActivated1",
                L"Local\\MSCTF.CtfActivated-1",
                L"MSCTF.CtfActivated",
                L"Local\\CtfActivated",
                L"Global\\MSCTF.CtfActivated",
                L"Local\\MSCTF.CtfActivated0"};
            int ei;
            for (ei = 0; ei < 6; ei++) {
                HANDLE he = OpenEventW(SYNCHRONIZE, FALSE, kEvNames129[ei]);
                DWORD eg = GetLastError();
                DWORD ew = he != NULL ? WaitForSingleObject(he, 0) : 0xFFFFFFFFUL;
                EmitLang(f, "COM-PROBE-TIPBAR CtfActivatedVariant idx=%d %s err=%lu wait=0x%08lX",
                         ei, he != NULL ? "OPEN" : "ABSENT",
                         he != NULL ? 0UL : (unsigned long)eg,
                         (unsigned long)ew);
                if (he != NULL) CloseHandle(he);
            }
        }
        /* Repair-130: msctf.dll strings show the real names
         * carry a dot suffix ("Local\\MSCTF.CtfActivated.")
         * plus monitor/server sync objects. Sweep those. */
        {
            static const WCHAR *kEvNames130[6] = {
                L"Local\\MSCTF.CtfActivated.1",
                L"Local\\MSCTF.CtfActivated.0",
                L"Local\\MSCTF.CtfMonitorInitialized.1",
                L"Local\\MSCTF.CtfMonitorInitialized.0",
                L"Local\\MSCTF.CtfServerMutex",
                L"Local\\MSCTF.CtfMonitorInstMutex"};
            int ei;
            for (ei = 0; ei < 6; ei++) {
                HANDLE he = (ei < 4)
                    ? OpenEventW(SYNCHRONIZE, FALSE, kEvNames130[ei])
                    : OpenMutexW(SYNCHRONIZE, FALSE, kEvNames130[ei]);
                DWORD eg = GetLastError();
                DWORD ew = he != NULL ? WaitForSingleObject(he, 0) : 0xFFFFFFFFUL;
                EmitLang(f, "COM-PROBE-TIPBAR CtfSync130 idx=%d %s err=%lu wait=0x%08lX",
                         ei, he != NULL ? "OPEN" : "ABSENT",
                         he != NULL ? 0UL : (unsigned long)eg,
                         (unsigned long)ew);
                if (he != NULL) CloseHandle(he);
            }
        }
    }

    /* Step 3: hidden owner window -> GetPopupTipbar -> retry
     * LanguageBar create on this same thread. */
    {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = TipbarOwnerWndProc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"ComProbeTipbarOwner";
        if (RegisterClassW(&wc) != 0) {
            classRegistered = 1;
        } else if (GetLastError() == ERROR_CLASS_ALREADY_EXISTS) {
            classRegistered = 1;
        }
        if (!classRegistered) {
            EmitLang(f, "COM-PROBE-TIPBAR GetPopupTipbar ERR class-register gle=%lu",
                     (unsigned long)GetLastError());
        } else {
            hwndOwner = CreateWindowExW(0, L"ComProbeTipbarOwner",
                                        L"", WS_POPUP, 0, 0, 1, 1,
                                        NULL, NULL,
                                        GetModuleHandleW(NULL), NULL);
            if (hwndOwner == NULL) {
                EmitLang(f, "COM-PROBE-TIPBAR GetPopupTipbar ERR window-create gle=%lu",
                         (unsigned long)GetLastError());
            }
        }
    }
    if (hwndOwner != NULL) {
        hMsutb = LoadLibraryW(L"msutb.dll");
        if (hMsutb == NULL) {
            EmitLang(f, "COM-PROBE-TIPBAR GetPopupTipbar ERR msutb-load gle=%lu",
                     (unsigned long)GetLastError());
        } else {
            PFN_GetPopupTipbar pfnTipbar =
                (PFN_GetPopupTipbar)GetProcAddress(hMsutb,
                                                   "GetPopupTipbar");
            if (pfnTipbar == NULL) {
                EmitLang(f, "COM-PROBE-TIPBAR GetPopupTipbar ERR proc-missing gle=%lu",
                         (unsigned long)GetLastError());
            } else {
                DWORD gle = 0;
                SetLastError(0);
                hwndTipbar = pfnTipbar(hwndOwner, 6, 0);
                gle = GetLastError();
                EmitLang(f, "COM-PROBE-TIPBAR GetPopupTipbar hwnd=0x%p err=%lu",
                         (void *)hwndTipbar, (unsigned long)gle);
            }
        }
        /* Retry while the tipbar (if built) is alive and owned
         * by our window: destroying the owner first could
         * tear the tipbar down and re-close gate B. */
        {
            IUnknown *unk = NULL;
            HRESULT hrRetry = CoCreateInstance(
                &kEntries[3].clsid, NULL, CLSCTX_INPROC_SERVER,
                &kIID_IUnknown, (void **)&unk);
            EmitLang(f, "COM-PROBE-TIPBAR LanguageBar-after-tipbar hr=0x%08lX %s",
                     (unsigned long)hrRetry, HrName(hrRetry));
            if (unk != NULL) {
                unk->lpVtbl->Release(unk);
            }
        }
        if (hMsutb != NULL) {
            FreeLibrary(hMsutb);
        }
        DestroyWindow(hwndOwner);
    }
    if (classRegistered) {
        UnregisterClassW(L"ComProbeTipbarOwner",
                         GetModuleHandleW(NULL));
    }
}

static void RunLangBarForensics(FILE *f)
{
    printf("[BEGIN langbar-forensics]\n");
    if (f != NULL) { fprintf(f, "[BEGIN langbar-forensics]\n"); }
    ReportClsidReg(f, "ClassicLangBar",
                   "{3318360C-1AFC-4D09-A86B-9F9CB6DCEB9C}");
    ReportClsidReg(f, "LanguageBar",
                   "{540D8A8B-1C3F-4E32-8132-530F6A502090}");
    ReportClsidReg(f, "MsCtfMonitor",
                   "{01575CFE-9A55-4003-A5E1-F38D1EBDCBE1}");
    ReportTfLangBarMgr(f);
    /* Repair-103: sppsvc module census via K32 APIs --
     * Toolhelp Process32 names do not resolve on this
     * kernel32 and PE tasklist ignores /m <module>.
     * K32EnumProcesses + K32EnumProcessModules from
     * KernelBase (fallback kernel32). */
    {
        typedef BOOL (WINAPI *PFN_K32EnumProcesses)(DWORD *, DWORD, DWORD *);
        typedef BOOL (WINAPI *PFN_K32EnumProcessModules)(HANDLE, HMODULE *, DWORD, DWORD *);
        typedef DWORD (WINAPI *PFN_K32GetModuleBaseNameA)(HANDLE, HMODULE, char *, DWORD);
        typedef BOOL (WINAPI *PFN_QueryFullProcessImageNameA)(HANDLE, DWORD, char *, DWORD *);
        HMODULE kb = LoadLibraryW(L"kernelbase.dll");
        HMODULE k32b = GetModuleHandleW(L"kernel32.dll");
        PFN_K32EnumProcesses pEnumP = NULL;
        PFN_K32EnumProcessModules pEnumM = NULL;
        PFN_K32GetModuleBaseNameA pBase = NULL;
        PFN_QueryFullProcessImageNameA pImg = NULL;
        if (kb != NULL) {
            pEnumP = (PFN_K32EnumProcesses)(void *)GetProcAddress(kb, "K32EnumProcesses");
            pEnumM = (PFN_K32EnumProcessModules)(void *)GetProcAddress(kb, "K32EnumProcessModules");
            pBase = (PFN_K32GetModuleBaseNameA)(void *)GetProcAddress(kb, "K32GetModuleBaseNameA");
            pImg = (PFN_QueryFullProcessImageNameA)(void *)GetProcAddress(kb, "QueryFullProcessImageNameA");
        }
        if (pEnumP == NULL && k32b != NULL) pEnumP = (PFN_K32EnumProcesses)(void *)GetProcAddress(k32b, "K32EnumProcesses");
        if (pEnumM == NULL && k32b != NULL) pEnumM = (PFN_K32EnumProcessModules)(void *)GetProcAddress(k32b, "K32EnumProcessModules");
        if (pBase == NULL && k32b != NULL) pBase = (PFN_K32GetModuleBaseNameA)(void *)GetProcAddress(k32b, "K32GetModuleBaseNameA");
        if (pImg == NULL && k32b != NULL) pImg = (PFN_QueryFullProcessImageNameA)(void *)GetProcAddress(k32b, "QueryFullProcessImageNameA");
        DWORD sppPid2 = 0;
        int hasCx = 0, hasXl = 0, hasBc = 0, modCount2 = 0, procCount2 = 0;
        DWORD enumGle = 0;
        if (pEnumP != NULL && pImg != NULL) {
            DWORD pids[512];
            DWORD needed = 0;
            if (pEnumP(pids, (DWORD)sizeof(pids), &needed)) {
                DWORD n = needed / (DWORD)sizeof(DWORD);
                if (n > 512) n = 512;
                procCount2 = (int)n;
                for (DWORD i = 0; i < n; i++) {
                    if (pids[i] == 0) continue;
                    HANDLE hp = OpenProcess(0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/, FALSE, pids[i]);
                    if (hp == NULL) continue;
                    char img[260];
                    DWORD imgLen = (DWORD)sizeof(img);
                    if (pImg(hp, 0, img, &imgLen)) {
                        const char *base = img;
                        for (const char *c = img; *c != '\0'; c++) if (*c == '\\') base = c + 1;
                        if (_stricmp(base, "sppsvc.exe") == 0) sppPid2 = pids[i];
                    }
                    CloseHandle(hp);
                    if (sppPid2 != 0) break;
                }
            } else {
                enumGle = GetLastError();
            }
        }
        if (sppPid2 != 0 && pEnumM != NULL && pBase != NULL) {
            HANDLE hp = OpenProcess(0x0410 /*QUERY_INFORMATION|VM_READ*/, FALSE, sppPid2);
            if (hp != NULL) {
                HMODULE mods[256];
                DWORD mneeded = 0;
                if (pEnumM(hp, mods, (DWORD)sizeof(mods), &mneeded)) {
                    DWORD mn = mneeded / (DWORD)sizeof(HMODULE);
                    if (mn > 256) mn = 256;
                    modCount2 = (int)mn;
                    for (DWORD i = 0; i < mn; i++) {
                        char mn2[260];
                        if (pBase(hp, mods[i], mn2, (DWORD)sizeof(mn2)) != 0) {
                            if (_stricmp(mn2, "CRYPTXML.dll") == 0) hasCx = 1;
                            if (_stricmp(mn2, "XmlLite.dll") == 0) hasXl = 1;
                            if (_stricmp(mn2, "bcrypt.dll") == 0) hasBc = 1;
                        }
                    }
                }
                CloseHandle(hp);
            }
        }
        EmitLang(f, "COM-PROBE-SPPMOD2 pid=%lu mods=%d cryptxml=%d xmllite=%d bcrypt=%d procs=%d enumgle=%lu fn=%d%d%d%d",
                 (unsigned long)sppPid2, modCount2, hasCx, hasXl, hasBc,
                 procCount2, (unsigned long)enumGle,
                 pEnumP != NULL, pEnumM != NULL, pBase != NULL, pImg != NULL);
    }
    /* Repair-111: osppsvc module census. sppsvc is PPL-protected
     * (SPPMOD2 pid=0), but osppsvc is a plain service process, so
     * the same K32 route can name its loaded modules and split
     * "plugin DLL never loaded" from "loaded then exited 2". */
    {
        typedef BOOL (WINAPI *PFN_K32EnumProcesses111)(DWORD *, DWORD, DWORD *);
        typedef BOOL (WINAPI *PFN_K32EnumProcessModules111)(HANDLE, HMODULE *, DWORD, DWORD *);
        typedef DWORD (WINAPI *PFN_K32GetModuleBaseNameA111)(HANDLE, HMODULE, char *, DWORD);
        typedef BOOL (WINAPI *PFN_QueryFullProcessImageNameA111)(HANDLE, DWORD, char *, DWORD *);
        HMODULE k32c = GetModuleHandleA("kernel32.dll");
        HMODULE k32d = GetModuleHandleA("KernelBase.dll");
        PFN_K32EnumProcesses111 pEnumP1 = NULL;
        PFN_K32EnumProcessModules111 pEnumM1 = NULL;
        PFN_K32GetModuleBaseNameA111 pBase1 = NULL;
        PFN_QueryFullProcessImageNameA111 pImg1 = NULL;
        if (k32c != NULL) {
            pEnumP1 = (PFN_K32EnumProcesses111)(void *)GetProcAddress(k32c, "K32EnumProcesses");
            pEnumM1 = (PFN_K32EnumProcessModules111)(void *)GetProcAddress(k32c, "K32EnumProcessModules");
            pBase1 = (PFN_K32GetModuleBaseNameA111)(void *)GetProcAddress(k32c, "K32GetModuleBaseNameA");
            pImg1 = (PFN_QueryFullProcessImageNameA111)(void *)GetProcAddress(k32c, "QueryFullProcessImageNameA");
        }
        if (pEnumP1 == NULL && k32d != NULL) pEnumP1 = (PFN_K32EnumProcesses111)(void *)GetProcAddress(k32d, "K32EnumProcesses");
        if (pEnumM1 == NULL && k32d != NULL) pEnumM1 = (PFN_K32EnumProcessModules111)(void *)GetProcAddress(k32d, "K32EnumProcessModules");
        if (pBase1 == NULL && k32d != NULL) pBase1 = (PFN_K32GetModuleBaseNameA111)(void *)GetProcAddress(k32d, "K32GetModuleBaseNameA");
        if (pImg1 == NULL && k32d != NULL) pImg1 = (PFN_QueryFullProcessImageNameA111)(void *)GetProcAddress(k32d, "QueryFullProcessImageNameA");
        DWORD osppPid = 0;
        int hasObj = 0, hasCx1 = 0, hasRpc = 0, modCount1 = 0, procCount1 = 0;
        DWORD enumGle1 = 0, openGle1 = 0;
        if (pEnumP1 != NULL && pImg1 != NULL) {
            DWORD pids[512];
            DWORD needed = 0;
            if (pEnumP1(pids, (DWORD)sizeof(pids), &needed)) {
                DWORD n = needed / (DWORD)sizeof(DWORD);
                if (n > 512) n = 512;
                procCount1 = (int)n;
                for (DWORD i = 0; i < n; i++) {
                    if (pids[i] == 0) continue;
                    HANDLE hp = OpenProcess(0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/, FALSE, pids[i]);
                    if (hp == NULL) continue;
                    char img[260];
                    DWORD imgLen = (DWORD)sizeof(img);
                    if (pImg1(hp, 0, img, &imgLen)) {
                        const char *base = img;
                        for (const char *c = img; *c != '\0'; c++) if (*c == '\\') base = c + 1;
                        if (_stricmp(base, "osppsvc.exe") == 0) osppPid = pids[i];
                    }
                    CloseHandle(hp);
                    if (osppPid != 0) break;
                }
            } else {
                enumGle1 = GetLastError();
            }
        }
        if (osppPid != 0 && pEnumM1 != NULL && pBase1 != NULL) {
            HANDLE hp = OpenProcess(0x0410 /*QUERY_INFORMATION|VM_READ*/, FALSE, osppPid);
            if (hp != NULL) {
                HMODULE mods[256];
                DWORD mneeded = 0;
                if (pEnumM1(hp, mods, (DWORD)sizeof(mods), &mneeded)) {
                    DWORD mn = mneeded / (DWORD)sizeof(HMODULE);
                    if (mn > 256) mn = 256;
                    modCount1 = (int)mn;
                    for (DWORD i = 0; i < mn; i++) {
                        char mn2[260];
                        if (pBase1(hp, mods[i], mn2, (DWORD)sizeof(mn2)) != 0) {
                            if (_stricmp(mn2, "OSPPOBJS.DLL") == 0) hasObj = 1;
                            if (_stricmp(mn2, "CRYPTXML.dll") == 0) hasCx1 = 1;
                            if (_stricmp(mn2, "RPCRT4.dll") == 0) hasRpc = 1;
                        }
                    }
                }
                CloseHandle(hp);
            } else {
                openGle1 = GetLastError();
            }
        }
        EmitLang(f, "COM-PROBE-OSPPMOD pid=%lu mods=%d osppobjs=%d cryptxml=%d rpcrt4=%d procs=%d enumgle=%lu opengle=%lu fn=%d%d%d%d",
                 (unsigned long)osppPid, modCount1, hasObj, hasCx1, hasRpc,
                 procCount1, (unsigned long)enumGle1, (unsigned long)openGle1,
                 pEnumP1 != NULL, pEnumM1 != NULL, pBase1 != NULL, pImg1 != NULL);
    }
    /* Repair-112: ChsIME process census. The monitor + InputService
     * + msctf all load in ctfmon (run 219-246) yet the TIP never
     * activates in notepad; name whether the ChsIME server process
     * is running at all, and who its parent is (ctfmon-spawned
     * server vs never launched). */
    {
        typedef BOOL (WINAPI *PFN_K32EnumProcesses112)(DWORD *, DWORD, DWORD *);
        typedef BOOL (WINAPI *PFN_QueryFullProcessImageNameA112)(HANDLE, DWORD, char *, DWORD *);
        typedef LONG (WINAPI *PFN_NtQueryInformationProcess112)(HANDLE, DWORD, void *, DWORD, DWORD *);
        HMODULE k32e = GetModuleHandleA("kernel32.dll");
        HMODULE k32f = GetModuleHandleA("KernelBase.dll");
        HMODULE ntd = GetModuleHandleA("ntdll.dll");
        PFN_K32EnumProcesses112 pEnumP2 = NULL;
        PFN_QueryFullProcessImageNameA112 pImg2 = NULL;
        PFN_NtQueryInformationProcess112 pNtQ = NULL;
        if (k32e != NULL) {
            pEnumP2 = (PFN_K32EnumProcesses112)(void *)GetProcAddress(k32e, "K32EnumProcesses");
            pImg2 = (PFN_QueryFullProcessImageNameA112)(void *)GetProcAddress(k32e, "QueryFullProcessImageNameA");
        }
        if (pEnumP2 == NULL && k32f != NULL) pEnumP2 = (PFN_K32EnumProcesses112)(void *)GetProcAddress(k32f, "K32EnumProcesses");
        if (pImg2 == NULL && k32f != NULL) pImg2 = (PFN_QueryFullProcessImageNameA112)(void *)GetProcAddress(k32f, "QueryFullProcessImageNameA");
        if (ntd != NULL) pNtQ = (PFN_NtQueryInformationProcess112)(void *)GetProcAddress(ntd, "NtQueryInformationProcess");
        DWORD chsPid = 0, chsPpid = 0, ctfPid = 0;
        int procCount2 = 0;
        DWORD enumGle2 = 0;
        if (pEnumP2 != NULL && pImg2 != NULL) {
            DWORD pids[512];
            DWORD needed = 0;
            if (pEnumP2(pids, (DWORD)sizeof(pids), &needed)) {
                DWORD n = needed / (DWORD)sizeof(DWORD);
                if (n > 512) n = 512;
                procCount2 = (int)n;
                for (DWORD i = 0; i < n; i++) {
                    if (pids[i] == 0) continue;
                    HANDLE hp = OpenProcess(0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/, FALSE, pids[i]);
                    if (hp == NULL) continue;
                    char img[260];
                    DWORD imgLen = (DWORD)sizeof(img);
                    if (pImg2(hp, 0, img, &imgLen)) {
                        const char *base = img;
                        for (const char *c = img; *c != '\0'; c++) if (*c == '\\') base = c + 1;
                        if (_stricmp(base, "ChsIME.exe") == 0) {
                            chsPid = pids[i];
                            if (pNtQ != NULL) {
                                /* PROCESS_BASIC_INFORMATION (x64):
                                 * ExitStatus, PebBaseAddress,
                                 * AffinityMask, BasePriority,
                                 * UniqueProcessId,
                                 * InheritedFromUniqueProcessId --
                                 * ppid at offset 40 on x64. */
                                unsigned char pbi[48];
                                DWORD retLen = 0;
                                if (pNtQ(hp, 0 /*ProcessBasicInformation*/, pbi, (DWORD)sizeof(pbi), &retLen) >= 0 && retLen >= 48) {
                                    chsPpid = *(DWORD *)(pbi + 40);
                                }
                            }
                        }
                        if (_stricmp(base, "ctfmon.exe") == 0) ctfPid = pids[i];
                    }
                    CloseHandle(hp);
                }
            } else {
                enumGle2 = GetLastError();
            }
        }
        EmitLang(f, "COM-PROBE-CHSIME pid=%lu ppid=%lu ctfpid=%lu procs=%d enumgle=%lu fn=%d%d%d",
                 (unsigned long)chsPid, (unsigned long)chsPpid,
                 (unsigned long)ctfPid, procCount2,
                 (unsigned long)enumGle2,
                 pEnumP2 != NULL, pImg2 != NULL, pNtQ != NULL);
    }
    /* Repair-93: sppsvc module census -- is CRYPTXML
     * (license signature verification) loaded in the
     * service process, or does init stall before it? */
    {
        typedef struct {
            DWORD dwSize;
            DWORD cntUsage;
            DWORD th32ProcessID;
            ULONG_PTR th32DefaultHeapID;
            DWORD th32ModuleID;
            DWORD cntThreads;
            DWORD th32ParentProcessID;
            LONG pcPriClassBase;
            DWORD dwFlags;
            char szExeFile[260];
        } CP_PROCESSENTRY32A;
        typedef struct {
            DWORD dwSize;
            DWORD th32ModuleID;
            DWORD th32ProcessID;
            DWORD GlblcntUsage;
            DWORD ProccntUsage;
            BYTE *modBaseAddr;
            DWORD modBaseSize;
            HMODULE hModule;
            char szModule[256];
            char szExePath[260];
        } CP_MODULEENTRY32A;
        typedef HANDLE (WINAPI *PFN_CreateToolhelp32Snapshot)(DWORD, DWORD);
        typedef BOOL (WINAPI *PFN_Process32FirstA)(HANDLE, CP_PROCESSENTRY32A *);
        typedef BOOL (WINAPI *PFN_Process32NextA)(HANDLE, CP_PROCESSENTRY32A *);
        typedef BOOL (WINAPI *PFN_Module32FirstA)(HANDLE, CP_MODULEENTRY32A *);
        typedef BOOL (WINAPI *PFN_Module32NextA)(HANDLE, CP_MODULEENTRY32A *);
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        PFN_CreateToolhelp32Snapshot pSnap = k32 != NULL
            ? (PFN_CreateToolhelp32Snapshot)(void *)GetProcAddress(k32, "CreateToolhelp32Snapshot") : NULL;
        PFN_Process32FirstA pPFirst = k32 != NULL
            ? (PFN_Process32FirstA)(void *)GetProcAddress(k32, "Process32FirstA") : NULL;
        PFN_Process32NextA pPNext = k32 != NULL
            ? (PFN_Process32NextA)(void *)GetProcAddress(k32, "Process32NextA") : NULL;
        PFN_Module32FirstA pMFirst = k32 != NULL
            ? (PFN_Module32FirstA)(void *)GetProcAddress(k32, "Module32FirstA") : NULL;
        PFN_Module32NextA pMNext = k32 != NULL
            ? (PFN_Module32NextA)(void *)GetProcAddress(k32, "Module32NextA") : NULL;
        DWORD sppPid = 0;
        int hasCryptXml = 0, hasXmlLite = 0, hasBcrypt = 0, modCount = 0;
        DWORD snapGle = 0, firstGle = 0;
        int procCount = 0;
        if (pSnap != NULL && pPFirst != NULL && pPNext != NULL) {
            HANDLE snap = pSnap(0x2 /*TH32CS_SNAPPROCESS*/, 0);
            if (snap == INVALID_HANDLE_VALUE) {
                snapGle = GetLastError();
            } else {
                CP_PROCESSENTRY32A pe;
                pe.dwSize = (DWORD)sizeof(pe);
                if (pPFirst(snap, &pe)) {
                    do {
                        procCount++;
                        if (_stricmp(pe.szExeFile, "sppsvc.exe") == 0) { sppPid = pe.th32ProcessID; break; }
                    } while (pPNext(snap, &pe));
                } else {
                    firstGle = GetLastError();
                }
                CloseHandle(snap);
            }
        }
        if (sppPid != 0 && pSnap != NULL && pMFirst != NULL && pMNext != NULL) {
            HANDLE msnap = pSnap(0x8 /*TH32CS_SNAPMODULE*/, sppPid);
            if (msnap != INVALID_HANDLE_VALUE) {
                CP_MODULEENTRY32A me;
                me.dwSize = (DWORD)sizeof(me);
                if (pMFirst(msnap, &me)) {
                    do {
                        modCount++;
                        if (_stricmp(me.szModule, "CRYPTXML.dll") == 0) hasCryptXml = 1;
                        if (_stricmp(me.szModule, "XmlLite.dll") == 0) hasXmlLite = 1;
                        if (_stricmp(me.szModule, "bcrypt.dll") == 0) hasBcrypt = 1;
                    } while (pMNext(msnap, &me));
                }
                CloseHandle(msnap);
            }
        }
        EmitLang(f, "COM-PROBE-SPPMOD pid=%lu mods=%d cryptxml=%d xmllite=%d bcrypt=%d procs=%d snapgle=%lu firstgle=%lu fn=%d%d%d%d%d",
                 (unsigned long)sppPid, modCount, hasCryptXml, hasXmlLite, hasBcrypt,
                 procCount, (unsigned long)snapGle, (unsigned long)firstGle,
                 pSnap != NULL, pPFirst != NULL, pPNext != NULL, pMFirst != NULL, pMNext != NULL);
    }
    /* Repair-92: CNG machine persisted-key discriminator --
     * sppsvc token-store init creates its store key via
     * NCrypt (KeyIso writes MachineKeys); count stayed 0
     * while DPAPI machine scope works. Create+finalize+
     * delete a machine key named MicpeProbeKey. */
    {
        typedef void *NCRYPT_HANDLE;
        typedef LONG (WINAPI *PFN_NCryptOpenStorageProvider)(NCRYPT_HANDLE *, const WCHAR *, DWORD);
        typedef LONG (WINAPI *PFN_NCryptCreatePersistedKey)(NCRYPT_HANDLE, NCRYPT_HANDLE *, const WCHAR *, const WCHAR *, DWORD, DWORD);
        typedef LONG (WINAPI *PFN_NCryptFinalizeKey)(NCRYPT_HANDLE, DWORD);
        typedef LONG (WINAPI *PFN_NCryptDeleteKey)(NCRYPT_HANDLE, DWORD);
        typedef LONG (WINAPI *PFN_NCryptFreeObject)(NCRYPT_HANDLE);
        HMODULE nc = LoadLibraryW(L"ncrypt.dll");
        PFN_NCryptOpenStorageProvider pOpen = nc != NULL
            ? (PFN_NCryptOpenStorageProvider)(void *)GetProcAddress(nc, "NCryptOpenStorageProvider") : NULL;
        PFN_NCryptCreatePersistedKey pCreate = nc != NULL
            ? (PFN_NCryptCreatePersistedKey)(void *)GetProcAddress(nc, "NCryptCreatePersistedKey") : NULL;
        PFN_NCryptFinalizeKey pFin = nc != NULL
            ? (PFN_NCryptFinalizeKey)(void *)GetProcAddress(nc, "NCryptFinalizeKey") : NULL;
        PFN_NCryptDeleteKey pDel = nc != NULL
            ? (PFN_NCryptDeleteKey)(void *)GetProcAddress(nc, "NCryptDeleteKey") : NULL;
        PFN_NCryptFreeObject pFree = nc != NULL
            ? (PFN_NCryptFreeObject)(void *)GetProcAddress(nc, "NCryptFreeObject") : NULL;
        if (pOpen == NULL || pCreate == NULL || pFin == NULL || pDel == NULL || pFree == NULL) {
            EmitLang(f, "COM-PROBE-CNG ERR ncrypt=%s", nc != NULL ? "ok" : "missing");
        } else {
            NCRYPT_HANDLE prov = NULL, key = NULL;
            LONG stOpen = pOpen(&prov, L"Microsoft Software Key Storage Provider", 0);
            LONG stCreate = -1, stFin = -1, stDel = -1;
            if (stOpen == 0) {
                /* NCRYPT_MACHINE_KEY_FLAG = 0x20 */
                stCreate = pCreate(prov, &key, L"RSA", L"MicpeProbeKey", 0, 0x20);
                if (stCreate == 0) {
                    stFin = pFin(key, 0);
                    stDel = pDel(key, 0);
                }
            }
            EmitLang(f, "COM-PROBE-CNG open=0x%08X create=0x%08X finalize=0x%08X delete=0x%08X",
                     (unsigned int)stOpen, (unsigned int)stCreate,
                     (unsigned int)stFin, (unsigned int)stDel);
            if (prov != NULL) pFree(prov);
        }
    }
    /* Repair-89: DPAPI machine-scope discriminator -- run
     * 223 MACHINEKEYS-COUNT=0: sppsvc token-store init
     * needs a DPAPI machine key that never materializes.
     * Round-trip CryptProtectData(LOCAL_MACHINE). */
    {
        typedef struct { DWORD cbData; BYTE *pbData; } CPBLOB;
        typedef BOOL (WINAPI *PFN_CryptProtectData)(CPBLOB *, const WCHAR *,
            CPBLOB *, void *, void *, DWORD, CPBLOB *);
        typedef BOOL (WINAPI *PFN_CryptUnprotectData)(CPBLOB *, WCHAR **,
            CPBLOB *, void *, void *, DWORD, CPBLOB *);
        HMODULE c32 = LoadLibraryW(L"crypt32.dll");
        PFN_CryptProtectData pProt = c32 != NULL
            ? (PFN_CryptProtectData)(void *)GetProcAddress(c32, "CryptProtectData") : NULL;
        PFN_CryptUnprotectData pUnprot = c32 != NULL
            ? (PFN_CryptUnprotectData)(void *)GetProcAddress(c32, "CryptUnprotectData") : NULL;
        if (pProt == NULL || pUnprot == NULL) {
            EmitLang(f, "COM-PROBE-DPAPI ERR crypt32=%s prot=%s unprot=%s",
                     c32 != NULL ? "ok" : "missing",
                     pProt != NULL ? "ok" : "missing",
                     pUnprot != NULL ? "ok" : "missing");
        } else {
            static const char kPlain[] = "micpe-dpapi-probe";
            CPBLOB in, out, back;
            BOOL okP, okU = FALSE;
            DWORD gleP = 0, gleU = 0;
            in.cbData = (DWORD)sizeof(kPlain);
            in.pbData = (BYTE *)kPlain;
            out.cbData = 0; out.pbData = NULL;
            back.cbData = 0; back.pbData = NULL;
            okP = pProt(&in, L"micpe", NULL, NULL, NULL, 0x4 /*CRYPTPROTECT_LOCAL_MACHINE*/, &out);
            if (!okP) gleP = GetLastError();
            if (okP) {
                okU = pUnprot(&out, NULL, NULL, NULL, NULL, 0, &back);
                if (!okU) gleU = GetLastError();
            }
            EmitLang(f, "COM-PROBE-DPAPI protect=%s gle=%lu out=%lu unprotect=%s gle=%lu roundtrip=%s",
                     okP ? "OK" : "ERR", (unsigned long)gleP,
                     (unsigned long)out.cbData,
                     okU ? "OK" : "ERR", (unsigned long)gleU,
                     (okU && back.cbData == in.cbData &&
                      memcmp(back.pbData, kPlain, sizeof(kPlain)) == 0) ? "OK" : "NO");
            if (out.pbData != NULL) LocalFree(out.pbData);
            if (back.pbData != NULL) LocalFree(back.pbData);
        }
    }
    /* Repair-125: WMI discriminator -- slmgr /rilc died
     * with script error 429 (ActiveX cannot create object)
     * in run 259, which is the WMI GetObject path SPP
     * license installation rides on. Create the Wbem
     * locator and connect to root\cimv2 natively. */
    {
        static const GUID kClsidWbemLocator125 = {
            0x4590F811, 0x1D3A, 0x11D0,
            {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
        static const GUID kIidWbemLocator125 = {
            0xDC12A687, 0x737F, 0x11CF,
            {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
        void *loc = NULL;
        HRESULT hr = CoCreateInstance(&kClsidWbemLocator125, NULL,
            CLSCTX_INPROC_SERVER, &kIidWbemLocator125, &loc);
        EmitLang(f, "COM-PROBE-WMI locator %s hr=0x%08X %s obj=%s",
                 SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                 HrName(hr), loc != NULL ? "nonnull" : "null");
        if (loc != NULL) {
            /* IWbemLocator vtbl: QI/AddRef/Release/ConnectServer(3) */
            typedef HRESULT (WINAPI *PFN_ConnectServer125)(void *self,
                const WCHAR *strNetworkResource, const WCHAR *strUser,
                const WCHAR *strPassword, const WCHAR *strLocale,
                long lSecurityFlags, const WCHAR *strAuthority,
                void *pCtx, void **ppNamespace);
            void **lvtbl = *(void ***)loc;
            void *ns = NULL;
            hr = ((PFN_ConnectServer125)lvtbl[3])(loc, L"ROOT\\CIMV2",
                NULL, NULL, NULL, 0, NULL, NULL, &ns);
            EmitLang(f, "COM-PROBE-WMI connect %s hr=0x%08X %s ns=%s",
                     SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                     HrName(hr), ns != NULL ? "nonnull" : "null");
            if (ns != NULL)
                ((IUnknown *)ns)->lpVtbl->Release((IUnknown *)ns);
            ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc);
        }
        /* Repair-129: run 263 proved root\cimv2 connects.
         * The slmgr 429 must be the SPP WMI class layer:
         * query SoftwareLicensingService natively.
         * IWbemServices vtbl: ExecQuery is slot 20. */
        {
            void *loc2 = NULL;
            hr = CoCreateInstance(&kClsidWbemLocator125, NULL,
                CLSCTX_INPROC_SERVER, &kIidWbemLocator125, &loc2);
            if (SUCCEEDED(hr) && loc2 != NULL) {
                typedef HRESULT (WINAPI *PFN_ConnectServer125b)(void *self,
                    const WCHAR *strNetworkResource, const WCHAR *strUser,
                    const WCHAR *strPassword, const WCHAR *strLocale,
                    long lSecurityFlags, const WCHAR *strAuthority,
                    void *pCtx, void **ppNamespace);
                typedef HRESULT (WINAPI *PFN_ExecQuery129)(void *self,
                    const WCHAR *strQueryLanguage, const WCHAR *strQuery,
                    long lFlags, void *pCtx, void **ppEnum);
                void **lvtbl2 = *(void ***)loc2;
                void *ns2 = NULL;
                hr = ((PFN_ConnectServer125b)lvtbl2[3])(loc2, L"ROOT\\CIMV2",
                    NULL, NULL, NULL, 0, NULL, NULL, &ns2);
                if (SUCCEEDED(hr) && ns2 != NULL) {
                    void **svtbl = *(void ***)ns2;
                    void *en = NULL;
                    hr = ((PFN_ExecQuery129)svtbl[20])(ns2, L"WQL",
                        L"SELECT * FROM SoftwareLicensingService",
                        0x20 /*WBEM_FLAG_FORWARD_ONLY*/, NULL, &en);
                    EmitLang(f, "COM-PROBE-WMI sppclass %s hr=0x%08X %s enum=%s",
                             SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                             HrName(hr), en != NULL ? "nonnull" : "null");
                    if (en != NULL)
                        ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
                    /* Repair-132: SPP HWID generation queries
                     * CIMWin32 classes; a missing provider in
                     * the PE WMI set aborts token-store init
                     * silently. Query the HWID source classes. */
                    {
                        static const WCHAR *kHwid132[4] = {
                            L"SELECT UUID FROM Win32_ComputerSystemProduct",
                            L"SELECT SerialNumber FROM Win32_BaseBoard",
                            L"SELECT SerialNumber FROM Win32_BIOS",
                            L"SELECT SerialNumber FROM Win32_DiskDrive"};
                        int hi;
                        for (hi = 0; hi < 4; hi++) {
                            void *hen = NULL;
                            hr = ((PFN_ExecQuery129)svtbl[20])(ns2, L"WQL",
                                kHwid132[hi],
                                0x20 /*WBEM_FLAG_FORWARD_ONLY*/, NULL, &hen);
                            EmitLang(f, "COM-PROBE-WMI hwid idx=%d %s hr=0x%08X %s enum=%s",
                                     hi, SUCCEEDED(hr) ? "OK" : "ERR",
                                     (unsigned int)hr, HrName(hr),
                                     hen != NULL ? "nonnull" : "null");
                            if (hen != NULL)
                                ((IUnknown *)hen)->lpVtbl->Release((IUnknown *)hen);
                        }
                        /* Repair-133: run 267 HWID classes all
                         * returned WBEM_E_ACCESS_DENIED
                         * (0x80041003). Separate namespace
                         * access from class/provider access
                         * with a trivial class and a namespace
                         * enumeration. */
                        {
                            static const WCHAR *kCtl133[2] = {
                                L"SELECT Caption FROM Win32_OperatingSystem",
                                L"SELECT * FROM __Namespace"};
                            int ci;
                            for (ci = 0; ci < 2; ci++) {
                                void *cen = NULL;
                                hr = ((PFN_ExecQuery129)svtbl[20])(ns2, L"WQL",
                                    kCtl133[ci],
                                    0x20 /*WBEM_FLAG_FORWARD_ONLY*/, NULL, &cen);
                                EmitLang(f, "COM-PROBE-WMI ctl133 idx=%d %s hr=0x%08X %s enum=%s",
                                         ci, SUCCEEDED(hr) ? "OK" : "ERR",
                                         (unsigned int)hr, HrName(hr),
                                         cen != NULL ? "nonnull" : "null");
                                if (cen != NULL)
                                    ((IUnknown *)cen)->lpVtbl->Release((IUnknown *)cen);
                            }
                            /* Repair-136: run 270 provider classes
                             * still WBEM_E_ACCESS_DENIED after the
                             * namespace grant and CIMWin32 ship.
                             * Separate class access (GetObject)
                             * from query/provider instantiation,
                             * and raw COM activation of the
                             * CIMWin32 provider CLSID. */
                            {
                                typedef HRESULT (WINAPI *PFN_GetObject136)(
                                    void *, const WCHAR *, LONG, void *,
                                    void **, void **);
                                void *clsobj = NULL;
                                hr = ((PFN_GetObject136)svtbl[6])(ns2,
                                    L"Win32_ComputerSystemProduct",
                                    0, NULL, &clsobj, NULL);
                                EmitLang(f, "COM-PROBE-WMI getobj136 %s hr=0x%08X %s obj=%s",
                                         SUCCEEDED(hr) ? "OK" : "ERR",
                                         (unsigned int)hr, HrName(hr),
                                         clsobj != NULL ? "nonnull" : "null");
                                if (clsobj != NULL)
                                    ((IUnknown *)clsobj)->lpVtbl->Release((IUnknown *)clsobj);
                                /* Repair-142: read back the
                                 * namespace SD DACL natively
                                 * (typed-frame capture of the
                                 * prep script output kept
                                 * failing) and retry the HWID
                                 * query without FORWARD_ONLY. */
                                {
                                    void *secobj = NULL;
                                    hr = ((PFN_GetObject136)svtbl[6])(ns2,
                                        L"__SystemSecurity=@",
                                        0, NULL, &secobj, NULL);
                                    EmitLang(f, "COM-PROBE-WMI secobj142 %s hr=0x%08X %s obj=%s",
                                             SUCCEEDED(hr) ? "OK" : "ERR",
                                             (unsigned int)hr, HrName(hr),
                                             secobj != NULL ? "nonnull" : "null");
                                    if (secobj != NULL)
                                        ((IUnknown *)secobj)->lpVtbl->Release((IUnknown *)secobj);
                                    {
                                        void *qen = NULL;
                                        hr = ((PFN_ExecQuery129)svtbl[20])(ns2, L"WQL",
                                            L"SELECT UUID FROM Win32_ComputerSystemProduct",
                                            0, NULL, &qen);
                                        EmitLang(f, "COM-PROBE-WMI hwidnofwd142 %s hr=0x%08X %s enum=%s",
                                                 SUCCEEDED(hr) ? "OK" : "ERR",
                                                 (unsigned int)hr, HrName(hr),
                                                 qen != NULL ? "nonnull" : "null");
                                        if (qen != NULL)
                                            ((IUnknown *)qen)->lpVtbl->Release((IUnknown *)qen);
                                    }
                                }
                                {
                                    static const GUID kCimWin32_136 = {
                                        0xD63A5850, 0x8F16, 0x11CF,
                                        {0x9F, 0x47, 0x00, 0xAA, 0x00, 0xBF, 0x34, 0x5C}};
                                    static const GUID kIidUnknown136 = {
                                        0x00000000, 0x0000, 0x0000,
                                        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
                                    void *pobj = NULL;
                                    hr = CoCreateInstance(&kCimWin32_136, NULL,
                                        CLSCTX_INPROC_SERVER, &kIidUnknown136, &pobj);
                                    EmitLang(f, "COM-PROBE-WMI provact136 %s hr=0x%08X %s obj=%s",
                                             SUCCEEDED(hr) ? "OK" : "ERR",
                                             (unsigned int)hr, HrName(hr),
                                             pobj != NULL ? "nonnull" : "null");
                                    if (pobj != NULL)
                                        ((IUnknown *)pobj)->lpVtbl->Release((IUnknown *)pobj);
                                }
                            }
                        }
                    }
                    ((IUnknown *)ns2)->lpVtbl->Release((IUnknown *)ns2);
                } else {
                    EmitLang(f, "COM-PROBE-WMI sppclass ERR hr=0x%08X %s ns=null",
                             (unsigned int)hr, HrName(hr));
                }
                ((IUnknown *)loc2)->lpVtbl->Release((IUnknown *)loc2);
            }
        }
        /* Repair-131: CSppExtComObj activation. The SPP COM
         * server (SppExtComObj.Exe) hosts the license-install
         * phase; run 265 shipped without it. */
        {
            static const GUID kClsidSppExt131 = {
                0x3C296D07, 0x90AE, 0x4FAC,
                {0x86, 0xF9, 0x65, 0xEA, 0xA8, 0xB8, 0x2D, 0x22}};
            static const GUID kIidUnknown131 = {
                0x00000000, 0x0000, 0x0000,
                {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
            void *sobj = NULL;
            hr = CoCreateInstance(&kClsidSppExt131, NULL,
                CLSCTX_LOCAL_SERVER, &kIidUnknown131, &sobj);
            EmitLang(f, "COM-PROBE-SPP-EXTCOM %s hr=0x%08X %s obj=%s",
                     SUCCEEDED(hr) ? "OK" : "ERR", (unsigned int)hr,
                     HrName(hr), sobj != NULL ? "nonnull" : "null");
            if (sobj != NULL)
                ((IUnknown *)sobj)->lpVtbl->Release((IUnknown *)sobj);
        }
    }
    /* Repair-116: certificate-store discriminator --
     * sppsvc/osppsvc token-store init verifies signed
     * plugin manifests via CryptXML against the machine
     * ROOT/CA stores; a missing Microsoft root would fail
     * both services the same way. Count certs in the local
     * machine ROOT and CA stores and look for a Microsoft
     * Root Certificate Authority subject. crypt32 is
     * resolved dynamically (no link dependency). */
    {
        typedef void *HCERTSTORE116;
        typedef const void *PCCERT116;
        typedef HCERTSTORE116 (WINAPI *PFN_CertOpenStore116)(const char *,
            DWORD, void *, DWORD, const void *);
        typedef PCCERT116 (WINAPI *PFN_CertEnum116)(HCERTSTORE116, PCCERT116);
        typedef DWORD (WINAPI *PFN_CertGetName116)(PCCERT116, DWORD, DWORD,
            void *, char *, DWORD);
        typedef BOOL (WINAPI *PFN_CertClose116)(HCERTSTORE116, DWORD);
        HMODULE c32 = LoadLibraryW(L"crypt32.dll");
        PFN_CertOpenStore116 pOpen = c32 != NULL
            ? (PFN_CertOpenStore116)(void *)GetProcAddress(c32, "CertOpenStore") : NULL;
        PFN_CertEnum116 pEnum = c32 != NULL
            ? (PFN_CertEnum116)(void *)GetProcAddress(c32, "CertEnumCertificatesInStore") : NULL;
        PFN_CertGetName116 pName = c32 != NULL
            ? (PFN_CertGetName116)(void *)GetProcAddress(c32, "CertGetNameStringA") : NULL;
        PFN_CertClose116 pClose = c32 != NULL
            ? (PFN_CertClose116)(void *)GetProcAddress(c32, "CertCloseStore") : NULL;
        if (pOpen == NULL || pEnum == NULL || pName == NULL || pClose == NULL) {
            EmitLang(f, "COM-PROBE-CERTSTORE ERR crypt32=%s",
                     c32 != NULL ? "ok" : "missing");
        } else {
            static const char *kStores[2] = {"ROOT", "CA"};
            int si;
            for (si = 0; si < 2; si++) {
                /* CERT_SYSTEM_STORE_LOCAL_MACHINE = 0x20000;
                 * CERT_STORE_PROV_SYSTEM_A = 9; name type
                 * CERT_NAME_SIMPLE_DISPLAY_TYPE = 4 */
                HCERTSTORE116 store = pOpen((const char *)(uintptr_t)9, 0,
                    NULL, 0x20000, kStores[si]);
                int count = 0, msRoot = 0;
                PCCERT116 ctx = NULL;
                if (store != NULL) {
                    while ((ctx = pEnum(store, ctx)) != NULL) {
                        char name[256];
                        DWORD n = pName(ctx, 4, 0, NULL, name, sizeof(name));
                        count++;
                        if (n > 1 && strstr(name, "Microsoft Root Certificate Authority") != NULL) {
                            msRoot = 1;
                        }
                    }
                    pClose(store, 0);
                }
                EmitLang(f, "COM-PROBE-CERTSTORE store=%s open=%s count=%d msRoot=%d",
                         kStores[si], store != NULL ? "OK" : "ERR", count, msRoot);
            }
        }
    }
    ReportTfThreadMgr(f);
    ReportMods(f, "BEFORE-DIRECT", "ClassicLangBar");
    ReportDirect(f, &kEntries[2]);
    ReportMods(f, "AFTER-DIRECT", "ClassicLangBar");
    ReportMods(f, "BEFORE-DIRECT", "LanguageBar");
    ReportDirect(f, &kEntries[3]);
    ReportMods(f, "AFTER-DIRECT", "LanguageBar");
    /* Repair-44: gate A / gate B discriminator, same thread,
     * after the DIRECT/TF-LANGBARMGR evidence above. */
    RunTipbarDiscrim(f);
    printf("[END langbar-forensics]\n");
    if (f != NULL) { fprintf(f, "[END langbar-forensics]\n"); }
}


/* Repair-67: shell-open + icon discrimination (user real-PE
 * 2026-12-14: This PC click no reaction; TaskMgr icons
 * generic). R1 file window = IFileOpenDialog host: if
 * CoCreateInstance(FileOpenDialog) fails in PE, R1 cannot
 * work and the IShellView-host plan B is mandatory
 * (shell-side fix; builder reports this evidence).
 * SHGetFileInfo icon lines decide whether the system icon
 * chain works in PE or the shell must use built-in icons. */
static const GUID kCLSID_FileOpenDialog = {
    0xDC1C5A9C, 0xE88A, 0x4671,
    { 0x8D, 0x99, 0x70, 0xE2, 0xF2, 0xFB, 0x6A, 0xE7 }
};
static const GUID kIID_IFileOpenDialog = {
    0xD57C7288, 0xD4AD, 0x4768,
    { 0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60 }
};

typedef struct {
    HICON hIcon;
    int iIcon;
    DWORD dwAttributes;
    WCHAR szDisplayName[260];
    WCHAR szTypeName[80];
} ProbeShFileInfoW;

typedef DWORD_PTR (WINAPI *PFN_SHGetFileInfoW)(LPCWSTR, DWORD,
    ProbeShFileInfoW *, UINT, UINT);

static void RunShellDiscrim(FILE *f)
{
    HRESULT hrInit = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IUnknown *dlg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL,
                                  CLSCTX_INPROC_SERVER,
                                  &kIID_IFileOpenDialog,
                                  (void **)&dlg);
    printf("COM-PROBE-FILEDIALOG hr=0x%08X %s obj=%p\n",
           (unsigned)hr, HrName(hr), (void *)dlg);
    if (f != NULL) {
        fprintf(f, "COM-PROBE-FILEDIALOG hr=0x%08X %s obj=%p\n",
                (unsigned)hr, HrName(hr), (void *)dlg);
    }
    if (dlg != NULL) { dlg->lpVtbl->Release(dlg); }

    /* Repair-69: DefView discrimination for the v0.5.1 IShellView
       host failure (run 202: window opens, navigation fails
       0x80070057 E_INVALIDARG). Reproduce the shell's chain in
       isolation: desktop folder -> BindToObject(MyComputer,
       IShellFolder) -> CreateViewObject(IShellView) ->
       CreateViewWindow. The first failing hr separates a PE
       DefView/registration gap (builder) from host parameters
       (shell). All interfaces hand-declared (SDK shapes). */
    {
        static const GUID kIID_IShellFolder2 =
            { 0x000214E6, 0x0000, 0x0000,
              { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID kIID_IShellView2 =
            { 0x000214E3, 0x0000, 0x0000,
              { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        HMODULE sh = LoadLibraryW(L"shell32.dll");
        typedef HRESULT (WINAPI *PFN_SHGetDesktopFolder)(void **);
        typedef HRESULT (WINAPI *PFN_SHParseDisplayName)(const WCHAR *,
            void *, void **, ULONG, ULONG *);
        PFN_SHGetDesktopFolder pDesk = NULL;
        PFN_SHParseDisplayName pParse = NULL;
        void *desk = NULL, *pidl = NULL, *folder = NULL, *view = NULL;
        HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL;
        HWND hwndView = NULL;
        if (sh != NULL) {
            pDesk = (PFN_SHGetDesktopFolder)GetProcAddress(sh, "SHGetDesktopFolder");
            pParse = (PFN_SHParseDisplayName)GetProcAddress(sh, "SHParseDisplayName");
        }
        if (pDesk != NULL) { h1 = pDesk(&desk); }
        if (pParse != NULL) {
            h2 = pParse(L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
                        NULL, &pidl, 0, NULL);
        }
        if (SUCCEEDED(h1) && SUCCEEDED(h2) && desk != NULL) {
            /* IShellFolder::BindToObject is vtable slot 5
               (IUnknown 0-2, ParseDisplayName 3, EnumObjects 4). */
            typedef HRESULT (WINAPI *PFN_BindToObject)(void *, const void *,
                void *, const GUID *, void **);
            PFN_BindToObject pBind = *(PFN_BindToObject *)
                (*(void ***)desk + 5);
            h3 = pBind(desk, pidl, NULL, &kIID_IShellFolder2, &folder);
        }
        if (SUCCEEDED(h3) && folder != NULL) {
            /* IShellFolder::CreateViewObject is vtable slot 8
               (BindToObject 5, BindToStorage 6, CompareIDs 7). */
            typedef HRESULT (WINAPI *PFN_CreateViewObject)(void *, HWND,
                const GUID *, void **);
            PFN_CreateViewObject pCvo = *(PFN_CreateViewObject *)
                (*(void ***)folder + 8);
            h4 = pCvo(folder, NULL, &kIID_IShellView2, &view);
        }
        if (SUCCEEDED(h4) && view != NULL) {
            /* IShellView::CreateViewWindow is vtable slot 11
               (IUnknown 0-2, IOleWindow 3-4, TranslateAccelerator 5,
               EnableModeless 6, UIActivate 7, Refresh 8,
               CreateViewWindow 9 in the classic layout; probe
               both 9 and report). FOLDERSETTINGS: ViewMode
               FVM_ICON=1, fFlags 0. */
            typedef struct { UINT ViewMode; UINT fFlags; } ProbeFolderSettings;
            typedef HRESULT (WINAPI *PFN_CreateViewWindow)(void *, void *,
                const ProbeFolderSettings *, void *, RECT *, HWND *);
            ProbeFolderSettings fs;
            RECT rc;
            PFN_CreateViewWindow pCvw;
            fs.ViewMode = 1; fs.fFlags = 0;
            rc.left = 0; rc.top = 0; rc.right = 640; rc.bottom = 480;
            pCvw = *(PFN_CreateViewWindow *)(*(void ***)view + 9);
            h4 = pCvw(view, NULL, &fs, NULL, &rc, &hwndView);
            printf("COM-PROBE-DEFVIEW CreateViewWindow hr=0x%08X %s hwnd=%p\n",
                   (unsigned)h4, HrName(h4), (void *)hwndView);
            if (f != NULL) {
                fprintf(f, "COM-PROBE-DEFVIEW CreateViewWindow hr=0x%08X %s hwnd=%p\n",
                        (unsigned)h4, HrName(h4), (void *)hwndView);
            }
        }
        printf("COM-PROBE-DEFVIEW desktop=0x%08X parse=0x%08X bind=0x%08X viewobj=0x%08X\n",
               (unsigned)h1, (unsigned)h2, (unsigned)h3, (unsigned)h4);
        if (f != NULL) {
            fprintf(f, "COM-PROBE-DEFVIEW desktop=0x%08X parse=0x%08X bind=0x%08X viewobj=0x%08X\n",
                    (unsigned)h1, (unsigned)h2, (unsigned)h3, (unsigned)h4);
        }
        if (view != NULL) { ((IUnknown *)view)->lpVtbl->Release((IUnknown *)view); }
        if (folder != NULL) { ((IUnknown *)folder)->lpVtbl->Release((IUnknown *)folder); }
        if (desk != NULL) { ((IUnknown *)desk)->lpVtbl->Release((IUnknown *)desk); }
    }
    if (SUCCEEDED(hrInit)) { CoUninitialize(); }

    {
        HMODULE sh = LoadLibraryW(L"shell32.dll");
        PFN_SHGetFileInfoW pfn = NULL;
        static const WCHAR *targets[] = {
            L"X:\\Windows\\System32\\notepad.exe",
            L"X:\\Windows\\System32\\cmd.exe",
            L"X:\\Windows\\regedit.exe"
        };
        size_t ti;
        if (sh != NULL) {
            pfn = (PFN_SHGetFileInfoW)GetProcAddress(sh, "SHGetFileInfoW");
        }
        for (ti = 0; ti < 3; ti++) {
            ProbeShFileInfoW sfi;
            DWORD_PTR ret = 0;
            memset(&sfi, 0, sizeof(sfi));
            if (pfn != NULL) {
                /* SHGFI_ICON | SHGFI_LARGEICON = 0x100 | 0x0 */
                ret = pfn(targets[ti], 0, &sfi, sizeof(sfi), 0x100);
            }
            printf("COM-PROBE-ICON %ls ret=%lu hIcon=%p iIcon=%d\n",
                   targets[ti], (unsigned long)ret,
                   (void *)sfi.hIcon, sfi.iIcon);
            if (f != NULL) {
                fprintf(f, "COM-PROBE-ICON %ls ret=%lu hIcon=%p iIcon=%d\n",
                        targets[ti], (unsigned long)ret,
                        (void *)sfi.hIcon, sfi.iIcon);
            }
            if (sfi.hIcon != NULL) { DestroyIcon(sfi.hIcon); }
        }
    }
}

/* Repair-208aj (MEDIA218/SPP218/WMP218): run 396 -- x64
 * DOMDocument60 loadXML hr=0 but ok=0 (parse failure with
 * no parseError readback), DOMDocument30 loadXML SEH
 * 0xC0000005, x86 probe output never reached rescue (the
 * dwm stage that runs it was truncated and evtx-rescue's
 * copy list lacked com-probe-x86.txt), WMP still shows the
 * unspecified XML parse error with the actual MSXML
 * version it loaded unknown. SPP217 falsified the
 * ClipSVC-not-running theory (restart to RUNNING, SLOpen
 * still 0xC0020036, store ACL clean, policy reads hr=0).
 * This block, callable standalone (`com-probe.exe
 * media218` / `wmp218`, stdout only, no com-probe.txt
 * truncation) and from the main flow, records:
 *  - DOM30/DOM60 InprocServer32 + ThreadingModel in both
 *    registry trees (Classes\CLSID and
 *    Classes\WOW6432Node\CLSID) under both registry views
 *    (KEY_WOW64_64KEY / KEY_WOW64_32KEY), plus the
 *    Msxml2.DOMDocument[.3.0/.6.0] ProgID -> CLSID map as
 *    registered and as CLSIDFromProgID resolves it;
 *  - the static + delay import closure of msxml3/msxml6
 *    in System32 and SysWOW64 (PE import directory parsed
 *    from the file, so the other arch is readable too),
 *    each import checked for presence in both dirs --
 *    a missing dependency is data before any file add;
 *  - DOM30/DOM60 create + put_async(FALSE) + loadXML
 *    (vtbl 65; IXMLDOMNode incl. ownerDocument is 36
 *    methods after IDispatch, document methods start at
 *    43: load=58, parseError=60, async get/put=62/63,
 *    abort=64, loadXML=65) under SEH, then parseError
 *    (vtbl 60) errorCode/reason/line (IXMLDOMParseError
 *    slots 7/9/11) under SEH;
 *  - wmplayer.exe process census: pid, loaded modules
 *    matching msxml/wmp, top-level window title/class --
 *    which MSXML WMP actually loaded (WMP218);
 *  - SPP store census: every file under spp\store\2.0
 *    (name/size) + SHA256 of tokens.dat/data.dat/cache
 *    files, judging store-content corruption without
 *    blindly adding files (SPP218). The SPP event export
 *    rides evtx-rescue.cmd (wevtutil, every loop). */
static void Reg218(FILE *f, const char *tag, const WCHAR *path,
                   DWORD view, const char *viewName)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                            KEY_READ | view, &hk);
    wchar_t srv[300]; DWORD len = sizeof(srv); DWORD typ = 0;
    wchar_t tm[64]; DWORD tlen = sizeof(tm); DWORD ttyp = 0;
    LONG rcv = -1, rct = -1;
    char srvA[300] = "", tmA[64] = "";
    if (hk != NULL) {
        rcv = RegQueryValueExW(hk, NULL, NULL, &typ,
                               (LPBYTE)srv, &len);
        rct = RegQueryValueExW(hk, L"ThreadingModel", NULL,
                               &ttyp, (LPBYTE)tm, &tlen);
        RegCloseKey(hk);
    }
    if (rcv == 0) WideCharToMultiByte(CP_UTF8, 0, srv, -1,
                                      srvA, sizeof(srvA), NULL, NULL);
    if (rct == 0) WideCharToMultiByte(CP_UTF8, 0, tm, -1,
                                      tmA, sizeof(tmA), NULL, NULL);
    EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-REG %s view=%s open=%ld val=%ld type=%lu srv=%s tm=%s",
             tag, viewName, (long)rc, (long)rcv,
             (unsigned long)typ, srvA, tmA);
}

static DWORD RvaToOff218(const unsigned char *base, DWORD size,
                         DWORD rva, DWORD secOff, int nSec)
{
    int i;
    for (i = 0; i < nSec; i++) {
        const unsigned char *sec = base + secOff + i * 40;
        DWORD va, vsz, raw, rawsz;
        if (secOff + i * 40 + 40 > size) break;
        memcpy(&vsz, sec + 8, 4); memcpy(&va, sec + 12, 4);
        memcpy(&rawsz, sec + 16, 4); memcpy(&raw, sec + 20, 4);
        if (rva >= va && rva < va + (vsz > rawsz ? vsz : rawsz))
            return raw + (rva - va);
    }
    return rva < size ? rva : 0;
}

static void PeImports218(FILE *f, const WCHAR *path, const char *tag)
{
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
                            NULL, OPEN_EXISTING, 0, NULL);
    DWORD size = 0, got = 0, peOff = 0, secOff = 0;
    unsigned char *buf = NULL;
    int nSec = 0, kind;
    if (hf == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-IMPORT %s open=0 gle=%lu",
                 tag, (unsigned long)GetLastError());
        return;
    }
    size = GetFileSize(hf, NULL);
    if (size == 0 || size > 16 * 1024 * 1024) {
        EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-IMPORT %s size=%lu bad",
                 tag, (unsigned long)size);
        CloseHandle(hf);
        return;
    }
    buf = (unsigned char *)malloc(size);
    if (buf == NULL || !ReadFile(hf, buf, size, &got, NULL) ||
        got != size) {
        EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-IMPORT %s read=0 gle=%lu",
                 tag, (unsigned long)GetLastError());
        if (buf) free(buf);
        CloseHandle(hf);
        return;
    }
    CloseHandle(hf);
    if (size < 0x40 || buf[0] != 'M' || buf[1] != 'Z') goto bad218;
    memcpy(&peOff, buf + 0x3C, 4);
    if (peOff + 24 > size || memcmp(buf + peOff, "PE\0\0", 4) != 0)
        goto bad218;
    {
        WORD nSecW = 0, optSize = 0, magic = 0;
        DWORD dirBase;
        memcpy(&nSecW, buf + peOff + 6, 2);
        memcpy(&optSize, buf + peOff + 20, 2);
        nSec = nSecW;
        secOff = peOff + 24 + optSize;
        if (peOff + 24 + 2 > size) goto bad218;
        memcpy(&magic, buf + peOff + 24, 2);
        /* Data directories: PE32 opt+96, PE32+ opt+112. */
        dirBase = peOff + 24 + (magic == 0x20B ? 112 : 96);
        EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-IMPORT %s size=%lu magic=0x%X sections=%d",
                 tag, (unsigned long)size, magic, nSec);
        for (kind = 0; kind < 2; kind++) {
            /* kind 0 = import dir (1), kind 1 = delay (13);
             * delay descriptor is 32 bytes, name at +4. */
            DWORD dirIdx = kind == 0 ? 1 : 13;
            DWORD descSize = kind == 0 ? 20 : 32;
            DWORD rva = 0, off, di;
            if (dirBase + dirIdx * 8 + 8 > size) continue;
            memcpy(&rva, buf + dirBase + dirIdx * 8, 4);
            if (rva == 0) {
                EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-IMPORT %s %s none",
                         tag, kind == 0 ? "import" : "delay");
                continue;
            }
            off = RvaToOff218(buf, size, rva, secOff, nSec);
            for (di = 0; di < 128; di++) {
                DWORD nameRva = 0, nameOff;
                const char *name;
                char p32[MAX_PATH], p64[MAX_PATH];
                DWORD a32, a64;
                if (off + di * descSize + descSize > size) break;
                memcpy(&nameRva,
                       buf + off + di * descSize + (kind == 0 ? 12 : 4), 4);
                if (nameRva == 0) break;
                nameOff = RvaToOff218(buf, size, nameRva, secOff, nSec);
                if (nameOff == 0 || nameOff >= size) break;
                name = (const char *)(buf + nameOff);
                snprintf(p64, sizeof(p64),
                         "X:\\Windows\\System32\\%s", name);
                snprintf(p32, sizeof(p32),
                         "X:\\Windows\\SysWOW64\\%s", name);
                a64 = GetFileAttributesA(p64);
                a32 = GetFileAttributesA(p32);
                EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-IMPORT %s %s %s in64=%d in32=%d",
                         tag, kind == 0 ? "import" : "delay", name,
                         a64 != INVALID_FILE_ATTRIBUTES,
                         a32 != INVALID_FILE_ATTRIBUTES);
            }
        }
    }
    free(buf);
    return;
bad218:
    EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-IMPORT %s badpe size=%lu",
             tag, (unsigned long)size);
    free(buf);
}

static void Dom218(FILE *f, const char *tag, const WCHAR *clsidStr)
{
    typedef long (WINAPI *PFN_Cci218)(const void *, void *,
                                      unsigned long, const void *,
                                      void **);
    typedef long (WINAPI *PFN_Iid218)(const wchar_t *, void *);
    typedef unsigned long (WINAPI *PFN_Rel218)(void *);
    typedef long (WINAPI *PFN_LoadXml218)(void *, const wchar_t *,
                                          short *);
    typedef long (WINAPI *PFN_PutAsync218)(void *, short);
    typedef long (WINAPI *PFN_GetErr218)(void *, void **);
    typedef long (WINAPI *PFN_GetLong218)(void *, long *);
    typedef long (WINAPI *PFN_GetBstr218)(void *, wchar_t **);
    typedef wchar_t *(WINAPI *PFN_SysAlloc218)(const wchar_t *);
    typedef void (WINAPI *PFN_SysFree218)(wchar_t *);
    HMODULE hOle = LoadLibraryW(L"ole32.dll");
    HMODULE hOa = LoadLibraryW(L"oleaut32.dll");
    PFN_Cci218 pCci = hOle ? (PFN_Cci218)GetProcAddress(hOle, "CoCreateInstance") : NULL;
    PFN_Iid218 pIid = hOle ? (PFN_Iid218)GetProcAddress(hOle, "IIDFromString") : NULL;
    PFN_SysAlloc218 pAlloc = hOa ? (PFN_SysAlloc218)GetProcAddress(hOa, "SysAllocString") : NULL;
    PFN_SysFree218 pFree = hOa ? (PFN_SysFree218)GetProcAddress(hOa, "SysFreeString") : NULL;
    unsigned char clsid[16], iid[16];
    void *dom = NULL;
    long hrDom = -1, hrAsync = -1, hrXml = -1, hrErr = -1;
    long errCode = -999, errLine = -1;
    short okXml = 0;
    DWORD sehCci = 0, sehXml = 0, sehErr = 0;
    wchar_t *reason = NULL;
    if (pCci && pIid && pAlloc) {
        pIid(L"{2933BF81-7B36-11D2-B20E-00C04F983E60}", iid); /* 208ak: IID_IXMLDOMDocument, verified MS Learn/Wine msxml2.idl */
        pIid(clsidStr, clsid);
        __try {
            hrDom = pCci(clsid, NULL, 0x1, iid, &dom);
        } __except (sehCci = GetExceptionCode(),
                    EXCEPTION_EXECUTE_HANDLER) {
            hrDom = (long)sehCci;
        }
        if (hrDom == 0 && dom != NULL) {
            PFN_PutAsync218 pAsync =
                *(PFN_PutAsync218 *)((*(void ***)dom) + 63);
            PFN_LoadXml218 pLoad =
                *(PFN_LoadXml218 *)((*(void ***)dom) + 65);
            PFN_GetErr218 pErr =
                *(PFN_GetErr218 *)((*(void ***)dom) + 60);
            wchar_t *xml = pAlloc(L"<a><b>1</b></a>");
            __try {
                hrAsync = pAsync(dom, 0);
                hrXml = pLoad(dom, xml, &okXml);
            } __except (sehXml = GetExceptionCode(),
                        EXCEPTION_EXECUTE_HANDLER) {
                hrXml = (long)sehXml;
            }
            if (xml && pFree) pFree(xml);
            {
                void *perr = NULL;
                __try {
                    hrErr = pErr(dom, &perr);
                    if (hrErr == 0 && perr != NULL) {
                        PFN_GetLong218 pCode =
                            *(PFN_GetLong218 *)((*(void ***)perr) + 7);
                        PFN_GetBstr218 pReason =
                            *(PFN_GetBstr218 *)((*(void ***)perr) + 9);
                        PFN_GetLong218 pLine =
                            *(PFN_GetLong218 *)((*(void ***)perr) + 11);
                        pCode(perr, &errCode);
                        pReason(perr, &reason);
                        pLine(perr, &errLine);
                    }
                } __except (sehErr = GetExceptionCode(),
                            EXCEPTION_EXECUTE_HANDLER) {
                    hrErr = (long)sehErr;
                }
                if (perr != NULL) {
                    PFN_Rel218 rel =
                        *(PFN_Rel218 *)((*(void ***)perr) + 2);
                    DWORD sehRel = 0;
                    __try { rel(perr); }
                    __except (sehRel = GetExceptionCode(),
                              EXCEPTION_EXECUTE_HANDLER) { }
                }
            }
            {
                PFN_Rel218 rel = *(PFN_Rel218 *)((*(void ***)dom) + 2);
                DWORD sehRel = 0;
                __try { rel(dom); }
                __except (sehRel = GetExceptionCode(),
                          EXCEPTION_EXECUTE_HANDLER) { }
                if (sehRel != 0)
                    EmitLang(f, "COM-PROBE-TF-MEDIA219 MEDIA219-%s release-seh=0x%08lX",
                             tag, (unsigned long)sehRel);
            }
        }
    }
    EmitLang(f, "COM-PROBE-TF-MEDIA219 MEDIA219-%s dom=0x%08lX async=0x%08lX loadxml=0x%08lX ok=%d sehcci=0x%08lX sehxml=0x%08lX parseerr=0x%08lX errcode=%ld line=%ld",
             tag, (unsigned long)hrDom, (unsigned long)hrAsync,
             (unsigned long)hrXml, (int)okXml,
             (unsigned long)sehCci, (unsigned long)sehXml,
             (unsigned long)hrErr, errCode, errLine);
    if (reason != NULL) {
        EmitLang(f, "COM-PROBE-TF-MEDIA219 MEDIA219-%s reason=%ls",
                 tag, reason);
        if (pFree) pFree(reason);
    }
    if (hOa) FreeLibrary(hOa);
    if (hOle) FreeLibrary(hOle);
}

struct WmpWin218 { FILE *f; DWORD pid; int n; };
static BOOL CALLBACK WmpWinCb218(HWND hwnd, LPARAM lp)
{
    struct WmpWin218 *ctx = (struct WmpWin218 *)lp;
    DWORD pid = 0;
    wchar_t title[160], cls[96];
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != ctx->pid) return TRUE;
    title[0] = 0; cls[0] = 0;
    GetWindowTextW(hwnd, title, 160);
    GetClassNameW(hwnd, cls, 96);
    if (title[0] == 0 && !IsWindowVisible(hwnd)) return TRUE;
    ctx->n++;
    EmitLang(ctx->f, "COM-PROBE-TF-MEDIA218 MEDIA218-WMPWIN pid=%lu vis=%d class=%ls title=%ls",
             (unsigned long)pid, (int)IsWindowVisible(hwnd),
             cls, title);
    return TRUE;
}

static void Wmp218(FILE *f)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    int found = 0;
    EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-WMP-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    if (snap == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-WMP snap=0 gle=%lu",
                 (unsigned long)GetLastError());
        return;
    }
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            HANDLE msnap;
            MODULEENTRY32W me;
            int total = 0, shown = 0;
            struct WmpWin218 ctx;
            if (_wcsicmp(pe.szExeFile, L"wmplayer.exe") != 0)
                continue;
            found++;
            EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-WMP pid=%lu exe=%ls",
                     (unsigned long)pe.th32ProcessID, pe.szExeFile);
            msnap = CreateToolhelp32Snapshot(
                TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                pe.th32ProcessID);
            if (msnap == INVALID_HANDLE_VALUE) {
                EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-WMPMOD pid=%lu snap=0 gle=%lu",
                         (unsigned long)pe.th32ProcessID,
                         (unsigned long)GetLastError());
            } else {
                me.dwSize = sizeof(me);
                if (Module32FirstW(msnap, &me)) {
                    do {
                        wchar_t low[MAX_PATH];
                        int i;
                        total++;
                        for (i = 0; me.szModule[i] && i < MAX_PATH - 1; i++)
                            low[i] = (wchar_t)towlower(me.szModule[i]);
                        low[i] = 0;
                        if (wcsstr(low, L"msxml") || wcsstr(low, L"wmp") ||
                            wcsstr(low, L"wmvcore") ||
                            wcsstr(low, L"wmnetmgr")) {
                            shown++;
                            EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-WMPMOD pid=%lu mod=%ls path=%ls",
                                     (unsigned long)pe.th32ProcessID,
                                     me.szModule, me.szExePath);
                        }
                    } while (Module32NextW(msnap, &me));
                }
                CloseHandle(msnap);
            }
            EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-WMPMOD pid=%lu total=%d shown=%d",
                     (unsigned long)pe.th32ProcessID, total, shown);
            ctx.f = f; ctx.pid = pe.th32ProcessID; ctx.n = 0;
            EnumWindows(WmpWinCb218, (LPARAM)&ctx);
            EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-WMPWIN pid=%lu count=%d",
                     (unsigned long)pe.th32ProcessID, ctx.n);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-WMP found=%d", found);
}


/* Repair-208ak (MEDIA219/WMP219/SPP219): run 397 -- the
 * DOM probe requested IID_IUnknown from CCI then called
 * IXMLDOMDocument vtbl slots (63/65/60) on that pointer;
 * x64 DOM60 loadxml hr=0 ok=0 + parseError AV, DOM30 AV,
 * x86 garbage returns. IID_IXMLDOMDocument
 * {2933BF81-7B36-11D2-B20E-00C04F983E60} verified against
 * Microsoft Learn (IXMLDOMDocument Guid) and Wine
 * msxml2.idl uuid -- Dom218/MEDIA210/213/213E/217 now
 * request it, so MEDIA219-DOM30/60 re-judges loadXML +
 * parseError on both arches and the earlier loadXML
 * verdicts (210/213/217/218) are superseded by this run.
 * WMP219: run 397 wmplayer (64-bit, 72 modules) had no
 * msxml module and no visible main window at the single
 * sample -- judge which layer raises the XML error:
 * multi-sample module/window census (msxml ever loaded?),
 * first-run/preferences registry, skin + library files.
 * No config/file change without that evidence.
 * SPP219: store hash deterministic, no SPP events,
 * Operational channel absent (run 397) -- census the
 * sppsvc process modules, its service registration
 * (ImagePath/ObjectName/Parameters\ServiceDll) and the
 * SoftwareProtectionPlatform plugin registration, judging
 * the store-validation body itself. Office pre-import
 * stays unimplemented pending user approval. */
static void RegEnum219(FILE *f, const char *tag, HKEY root,
                       const WCHAR *path)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(root, path, 0, KEY_READ, &hk);
    DWORD i;
    EmitLang(f, "COM-PROBE-TF-REG219 REG219-%s open=%ld path=%ls",
             tag, (long)rc, path);
    if (hk == NULL) return;
    for (i = 0; i < 64; i++) {
        wchar_t name[160]; DWORD nlen = 160;
        unsigned char data[512]; DWORD dlen = sizeof(data);
        DWORD typ = 0;
        LONG rv = RegEnumValueW(hk, i, name, &nlen, NULL, &typ,
                                data, &dlen);
        if (rv != 0) break;
        if (typ == 1 || typ == 2) { /* REG_SZ/EXPAND_SZ */
            ((wchar_t *)data)[(dlen / 2 < 255) ? dlen / 2 : 255] = 0;
            EmitLang(f, "COM-PROBE-TF-REG219 REG219-%s val %ls type=%lu data=%ls",
                     tag, name, (unsigned long)typ, (wchar_t *)data);
        } else if (typ == 4 && dlen >= 4) { /* REG_DWORD */
            DWORD v = 0; memcpy(&v, data, 4);
            EmitLang(f, "COM-PROBE-TF-REG219 REG219-%s val %ls type=%lu dword=%lu",
                     tag, name, (unsigned long)typ, (unsigned long)v);
        } else {
            EmitLang(f, "COM-PROBE-TF-REG219 REG219-%s val %ls type=%lu len=%lu",
                     tag, name, (unsigned long)typ, (unsigned long)dlen);
        }
    }
    for (i = 0; i < 64; i++) {
        wchar_t name[160]; DWORD nlen = 160;
        if (RegEnumKeyExW(hk, i, name, &nlen, NULL, NULL,
                          NULL, NULL) != 0) break;
        EmitLang(f, "COM-PROBE-TF-REG219 REG219-%s subkey %ls", tag, name);
    }
    RegCloseKey(hk);
}

static void FilePat219(FILE *f, const char *tag, const WCHAR *pat)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    int n = 0;
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-FILE219 FILE219-%s pat=%ls ok=0 gle=%lu",
                 tag, pat, (unsigned long)GetLastError());
        return;
    }
    do {
        unsigned long long sz =
            ((unsigned long long)fd.nFileSizeHigh << 32) |
            fd.nFileSizeLow;
        if (n < 40)
            EmitLang(f, "COM-PROBE-TF-FILE219 FILE219-%s %ls dir=%d size=%llu",
                     tag, fd.cFileName,
                     (fd.dwFileAttributes &
                      FILE_ATTRIBUTE_DIRECTORY) != 0, sz);
        n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    EmitLang(f, "COM-PROBE-TF-FILE219 FILE219-%s pat=%ls ok=1 count=%d",
             tag, pat, n);
}

struct Proc219 { int found; int total; int msxml; int viswin; };
static void ProcCensus219(FILE *f, const char *tag,
                          const WCHAR *exe, int sample,
                          struct Proc219 *out)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    out->found = 0; out->total = 0; out->msxml = 0; out->viswin = 0;
    if (snap == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-PROC219 PROC219-%s sample=%d snap=0 gle=%lu",
                 tag, sample, (unsigned long)GetLastError());
        return;
    }
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            HANDLE msnap; MODULEENTRY32W me;
            int total = 0, msxml = 0;
            struct WmpWin218 ctx;
            if (_wcsicmp(pe.szExeFile, exe) != 0) continue;
            out->found++;
            msnap = CreateToolhelp32Snapshot(
                TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                pe.th32ProcessID);
            if (msnap == INVALID_HANDLE_VALUE) {
                EmitLang(f, "COM-PROBE-TF-PROC219 PROC219-%s sample=%d pid=%lu modsnap=0 gle=%lu",
                         tag, sample,
                         (unsigned long)pe.th32ProcessID,
                         (unsigned long)GetLastError());
            } else {
                me.dwSize = sizeof(me);
                if (Module32FirstW(msnap, &me)) {
                    do {
                        wchar_t low[MAX_PATH]; int i;
                        total++;
                        for (i = 0; me.szModule[i] &&
                             i < MAX_PATH - 1; i++)
                            low[i] = (wchar_t)towlower(me.szModule[i]);
                        low[i] = 0;
                        if (wcsstr(low, L"msxml")) msxml++;
                        if (wcsstr(low, L"msxml") ||
                            wcsstr(low, L"wmp") ||
                            wcsstr(low, L"spp") ||
                            wcsstr(low, L"slc") ||
                            wcsstr(low, L"clip") ||
                            wcsstr(low, L"license") ||
                            wcsstr(low, L"wmvcore"))
                            EmitLang(f, "COM-PROBE-TF-PROC219 PROC219-%s sample=%d pid=%lu mod=%ls path=%ls",
                                     tag, sample,
                                     (unsigned long)pe.th32ProcessID,
                                     me.szModule, me.szExePath);
                    } while (Module32NextW(msnap, &me));
                }
                CloseHandle(msnap);
            }
            out->total = total; out->msxml += msxml;
            ctx.f = f; ctx.pid = pe.th32ProcessID; ctx.n = 0;
            EnumWindows(WmpWinCb218, (LPARAM)&ctx);
            EmitLang(f, "COM-PROBE-TF-PROC219 PROC219-%s sample=%d pid=%lu modules=%d msxml=%d windows=%d",
                     tag, sample, (unsigned long)pe.th32ProcessID,
                     total, msxml, ctx.n);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    EmitLang(f, "COM-PROBE-TF-PROC219 PROC219-%s sample=%d found=%d",
             tag, sample, out->found);
}

static void RunWmp219(FILE *f)
{
    /* Multi-sample: t=0/+5s/+15s relative to probe start
     * (verifier launches test208.wav ~9s before). msxml
     * ever-loaded across samples separates "error before
     * MSXML load" from "loaded then unloaded". */
    static const int waits219[3] = { 0, 5000, 10000 };
    int i, msxmlEver = 0, foundEver = 0;
    struct Proc219 pc;
    EmitLang(f, "COM-PROBE-TF-WMP219 WMP219-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    for (i = 0; i < 3; i++) {
        if (waits219[i]) Sleep((DWORD)waits219[i]);
        ProcCensus219(f, "WMP219", L"wmplayer.exe", i, &pc);
        if (pc.msxml) msxmlEver = 1;
        if (pc.found) foundEver = 1;
    }
    EmitLang(f, "COM-PROBE-TF-WMP219 WMP219-SUMMARY samples=3 found_ever=%d msxml_ever=%d",
             foundEver, msxmlEver);
    RegEnum219(f, "WMP-HKCU-PREF", HKEY_CURRENT_USER,
               L"Software\\Microsoft\\MediaPlayer\\Preferences");
    RegEnum219(f, "WMP-HKCU", HKEY_CURRENT_USER,
               L"Software\\Microsoft\\MediaPlayer");
    RegEnum219(f, "WMP-HKLM-PREF", HKEY_LOCAL_MACHINE,
               L"SOFTWARE\\Microsoft\\MediaPlayer\\Preferences");
    RegEnum219(f, "WMP-HKLM-SETUP", HKEY_LOCAL_MACHINE,
               L"SOFTWARE\\Microsoft\\MediaPlayer\\Setup");
    RegEnum219(f, "WMP-HKLM", HKEY_LOCAL_MACHINE,
               L"SOFTWARE\\Microsoft\\MediaPlayer");
    FilePat219(f, "WMP-SKINS",
               L"X:\\Program Files\\Windows Media Player\\Skins\\*");
    FilePat219(f, "WMP-DIR",
               L"X:\\Program Files\\Windows Media Player\\*");
    {
        wchar_t pat[MAX_PATH];
        if (ExpandEnvironmentStringsW(
                L"%USERPROFILE%\\AppData\\Local\\Microsoft\\Media Player\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "WMP-LIB", pat);
        if (ExpandEnvironmentStringsW(
                L"%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows Media\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "WMP-LIB2", pat);
    }
    EmitLang(f, "COM-PROBE-TF-WMP219 WMP219-DONE");
}

static void RunSpp219(FILE *f)
{
    struct Proc219 pc;
    EmitLang(f, "COM-PROBE-TF-SPP219 SPP219-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    ProcCensus219(f, "SPP219-SPPSVC", L"sppsvc.exe", 0, &pc);
    RegEnum219(f, "SPP-SVC", HKEY_LOCAL_MACHINE,
               L"SYSTEM\\CurrentControlSet\\Services\\sppsvc");
    RegEnum219(f, "SPP-SVC-PARAM", HKEY_LOCAL_MACHINE,
               L"SYSTEM\\CurrentControlSet\\Services\\sppsvc\\Parameters");
    RegEnum219(f, "SPP-CLIP-PARAM", HKEY_LOCAL_MACHINE,
               L"SYSTEM\\CurrentControlSet\\Services\\ClipSVC\\Parameters");
    RegEnum219(f, "SPP-LICMGR-PARAM", HKEY_LOCAL_MACHINE,
               L"SYSTEM\\CurrentControlSet\\Services\\LicenseManager\\Parameters");
    RegEnum219(f, "SPP-PLATFORM", HKEY_LOCAL_MACHINE,
               L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform");
    RegEnum219(f, "SPP-PLUGINS", HKEY_LOCAL_MACHINE,
               L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform\\Plugins");
    FilePat219(f, "SPP-PLUGIN-FILES",
               L"X:\\Windows\\System32\\spp\\plugins\\*");
    FilePat219(f, "SPP-DIR", L"X:\\Windows\\System32\\spp\\*");
    EmitLang(f, "COM-PROBE-TF-SPP219 SPP219-DONE");
}

/* Repair-208al (WMP220/SPP220): run 398 -- wmplayer had
 * 72 modules, msxml_ever=0, 7 top-level windows of which
 * only 5 were emitted (the census skipped empty-title
 * invisible windows and only looked at wmplayer's pid),
 * while the frame showed the "XML parse error" dialog
 * (title = legacy WMP name, body child = XML error text).
 * A visible titled dialog owned by wmplayer would have
 * been emitted, so either another process owns it or the
 * verifier's _ensure_console closed it before the census
 * (close_covering_window X-clicks the covering window).
 * WMP220 therefore runs as a background watcher started
 * BEFORE the .wav launch: it samples ALL top-level
 * windows (visible + invisible) plus their children every
 * 2s until a window whose title/child text contains
 * "XML" appears, then emits the full census with the
 * owner pid/exe/class, the owner's module list, the
 * CurrentSkin registry face, the Revert.wmz skin package
 * entries (skin XML source), and wmp.dll/wmplayer.exe
 * import+delay-load XML-related function names (static
 * load-chain face). No file/config change without that
 * evidence. SPP220 is below RunSpp218. */

/* WM_GETTEXT with a timeout: a hung window must not hang
 * the watcher (GetWindowText blocks on the owner thread). */
static void Text220(HWND hwnd, wchar_t *buf, int cap)
{
    DWORD_PTR res = 0;
    buf[0] = 0;
    /* WM_GETTEXT=0x000D, SMTO_ABORTIFHUNG=0x0002. */
    SendMessageTimeoutW(hwnd, 0x000D, (WPARAM)cap, (LPARAM)buf,
                        0x0002, 200, &res);
    buf[cap - 1] = 0;
}

static void ExeName220(DWORD pid, wchar_t *buf, int cap)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    buf[0] = 0;
    if (snap == INVALID_HANDLE_VALUE) return;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                lstrcpynW(buf, pe.szExeFile, cap);
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

struct Win220 {
    FILE *f; int emit; int total; int vis; int match;
    DWORD matchPid; int childXml; int childEmit;
};
static BOOL CALLBACK ChildCb220(HWND hwnd, LPARAM lp)
{
    struct Win220 *ctx = (struct Win220 *)lp;
    wchar_t title[200], cls[96];
    title[0] = 0; cls[0] = 0;
    Text220(hwnd, title, 200);
    GetClassNameW(hwnd, cls, 96);
    if (wcsstr(title, L"XML") != NULL) ctx->childXml = 1;
    if (ctx->childEmit && (title[0] != 0 || IsWindowVisible(hwnd)))
        EmitLang(ctx->f,
                 "COM-PROBE-TF-WMP220 WMP220-CHILD hwnd=%p vis=%d id=%d class=%s text=%s",
                 (void *)hwnd, (int)IsWindowVisible(hwnd),
                 (int)GetDlgCtrlID(hwnd), Utf8W(cls),
                 Utf8W(title));
    return TRUE;
}
static BOOL CALLBACK TopCb220(HWND hwnd, LPARAM lp)
{
    struct Win220 *ctx = (struct Win220 *)lp;
    DWORD pid = 0;
    wchar_t title[200], cls[96], exe[MAX_PATH];
    RECT rc;
    int vis, isMatch;
    GetWindowThreadProcessId(hwnd, &pid);
    title[0] = 0; cls[0] = 0;
    Text220(hwnd, title, 200);
    GetClassNameW(hwnd, cls, 96);
    vis = IsWindowVisible(hwnd) ? 1 : 0;
    ctx->total++;
    if (vis) ctx->vis++;
    ctx->childXml = 0; ctx->childEmit = 0;
    EnumChildWindows(hwnd, ChildCb220, (LPARAM)ctx);
    isMatch = (wcsstr(title, L"XML") != NULL) || ctx->childXml;
    if (isMatch) {
        ctx->match++;
        if (ctx->matchPid == 0) ctx->matchPid = pid;
    }
    if (ctx->emit && (vis || isMatch || title[0] != 0)) {
        ExeName220(pid, exe, MAX_PATH);
        rc.left = rc.top = rc.right = rc.bottom = 0;
        GetWindowRect(hwnd, &rc);
        EmitLang(ctx->f,
                 "COM-PROBE-TF-WMP220 WMP220-TOP hwnd=%p pid=%lu exe=%s vis=%d match=%d rect=%ld,%ld,%ld,%ld class=%s title=%s",
                 (void *)hwnd, (unsigned long)pid, Utf8W(exe),
                 vis, isMatch, (long)rc.left, (long)rc.top,
                 (long)rc.right, (long)rc.bottom, Utf8W(cls),
                 Utf8W(title));
        ctx->childEmit = 1;
        EnumChildWindows(hwnd, ChildCb220, (LPARAM)ctx);
        ctx->childEmit = 0;
    }
    return TRUE;
}
static void ModCensus220(FILE *f, DWORD pid)
{
    HANDLE msnap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    MODULEENTRY32W me;
    int total = 0, xml = 0;
    if (msnap == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-OWNERMOD pid=%lu snap=0 gle=%lu",
                 (unsigned long)pid,
                 (unsigned long)GetLastError());
        return;
    }
    me.dwSize = sizeof(me);
    if (Module32FirstW(msnap, &me)) {
        do {
            wchar_t low[MAX_PATH]; int i;
            total++;
            for (i = 0; me.szModule[i] && i < MAX_PATH - 1; i++)
                low[i] = (wchar_t)towlower(me.szModule[i]);
            low[i] = 0;
            if (wcsstr(low, L"xml")) xml++;
            EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-OWNERMOD pid=%lu mod=%ls path=%ls",
                     (unsigned long)pid, me.szModule,
                     me.szExePath);
        } while (Module32NextW(msnap, &me));
    }
    CloseHandle(msnap);
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-OWNERMOD pid=%lu total=%d xmlmods=%d",
             (unsigned long)pid, total, xml);
}

/* Import + delay-load function names matching xml /
 * cocreate / loadlibrary (static XML load-chain face). */
static int NameHit220(const char *s)
{
    char low[160]; int i;
    for (i = 0; s[i] && i < 159; i++)
        low[i] = (char)tolower((unsigned char)s[i]);
    low[i] = 0;
    return strstr(low, "xml") != NULL ||
           strstr(low, "cocreate") != NULL ||
           strstr(low, "loadlibrary") != NULL;
}
static void PeFunc220(FILE *f, const WCHAR *path, const char *tag)
{
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
                            NULL, OPEN_EXISTING, 0, NULL);
    DWORD size = 0, got = 0, peOff = 0, secOff = 0;
    unsigned char *buf = NULL;
    int nSec = 0, kind, hits = 0, dlls = 0;
    if (hf == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-PEFUNC %s open=0 gle=%lu",
                 tag, (unsigned long)GetLastError());
        return;
    }
    size = GetFileSize(hf, NULL);
    if (size == 0 || size > 32 * 1024 * 1024) {
        EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-PEFUNC %s size=%lu bad",
                 tag, (unsigned long)size);
        CloseHandle(hf);
        return;
    }
    buf = (unsigned char *)malloc(size);
    if (buf == NULL || !ReadFile(hf, buf, size, &got, NULL) ||
        got != size) {
        EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-PEFUNC %s read=0 gle=%lu",
                 tag, (unsigned long)GetLastError());
        if (buf) free(buf);
        CloseHandle(hf);
        return;
    }
    CloseHandle(hf);
    if (size < 0x40 || buf[0] != 'M' || buf[1] != 'Z') goto done220;
    memcpy(&peOff, buf + 0x3C, 4);
    if (peOff + 24 > size || memcmp(buf + peOff, "PE\0\0", 4) != 0)
        goto done220;
    {
        WORD nSecW = 0, optSize = 0, magic = 0;
        DWORD dirBase;
        int thunkSz;
        memcpy(&nSecW, buf + peOff + 6, 2);
        memcpy(&optSize, buf + peOff + 20, 2);
        nSec = nSecW;
        secOff = peOff + 24 + optSize;
        memcpy(&magic, buf + peOff + 24, 2);
        thunkSz = (magic == 0x20B) ? 8 : 4;
        dirBase = peOff + 24 + (magic == 0x20B ? 112 : 96);
        for (kind = 0; kind < 2; kind++) {
            DWORD dirIdx = kind == 0 ? 1 : 13;
            DWORD descSize = kind == 0 ? 20 : 32;
            DWORD rva = 0, off, di;
            if (dirBase + dirIdx * 8 + 8 > size) continue;
            memcpy(&rva, buf + dirBase + dirIdx * 8, 4);
            if (rva == 0) continue;
            off = RvaToOff218(buf, size, rva, secOff, nSec);
            for (di = 0; di < 256; di++) {
                DWORD nameRva = 0, nameOff, thunkRva = 0, tOff, ti;
                const char *dll;
                if (off + di * descSize + descSize > size) break;
                memcpy(&nameRva,
                       buf + off + di * descSize +
                           (kind == 0 ? 12 : 4), 4);
                if (nameRva == 0) break;
                nameOff = RvaToOff218(buf, size, nameRva,
                                      secOff, nSec);
                if (nameOff == 0 || nameOff >= size) break;
                dll = (const char *)(buf + nameOff);
                dlls++;
                if (NameHit220(dll)) {
                    hits++;
                    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-PEFUNC %s %s dll=%s",
                             tag, kind == 0 ? "import" : "delay",
                             dll);
                }
                /* INT: import desc +0, delay desc +16;
                 * fall back to IAT (+16 / +12). */
                memcpy(&thunkRva,
                       buf + off + di * descSize +
                           (kind == 0 ? 0 : 16), 4);
                if (thunkRva == 0)
                    memcpy(&thunkRva,
                           buf + off + di * descSize +
                               (kind == 0 ? 16 : 12), 4);
                if (thunkRva == 0) continue;
                tOff = RvaToOff218(buf, size, thunkRva,
                                   secOff, nSec);
                for (ti = 0; ti < 4096; ti++) {
                    unsigned long long tv = 0;
                    DWORD fnOff;
                    const char *fn;
                    if (tOff + ti * (DWORD)thunkSz +
                            (DWORD)thunkSz > size) break;
                    memcpy(&tv, buf + tOff + ti * thunkSz,
                           thunkSz);
                    if (tv == 0) break;
                    if (tv & (thunkSz == 8
                                  ? 0x8000000000000000ULL
                                  : 0x80000000ULL)) continue;
                    fnOff = RvaToOff218(buf, size,
                                        (DWORD)(tv & 0x7FFFFFFF),
                                        secOff, nSec);
                    if (fnOff == 0 || fnOff + 2 >= size) continue;
                    fn = (const char *)(buf + fnOff + 2);
                    if (NameHit220(fn)) {
                        hits++;
                        EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-PEFUNC %s %s %s!%s",
                                 tag,
                                 kind == 0 ? "import" : "delay",
                                 dll, fn);
                    }
                }
            }
        }
    }
done220:
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-PEFUNC %s size=%lu dlls=%d hits=%d",
             tag, (unsigned long)size, dlls, hits);
    free(buf);
}

/* Revert.wmz skin package: central-directory entries.
 * .wmz is a zip; the skin definition (.wms, XML) rides
 * inside it. Entry method/sizes show whether the XML is
 * stored or deflated and how large it is. */
static void SkinZip220(FILE *f, const WCHAR *path)
{
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
                            NULL, OPEN_EXISTING, 0, NULL);
    DWORD size = 0, got = 0, i, cdOff = 0;
    unsigned char *buf = NULL;
    int entries = 0;
    if (hf == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-SKINZIP open=0 gle=%lu path=%ls",
                 (unsigned long)GetLastError(), path);
        return;
    }
    size = GetFileSize(hf, NULL);
    if (size == 0 || size > 16 * 1024 * 1024) {
        EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-SKINZIP size=%lu bad",
                 (unsigned long)size);
        CloseHandle(hf);
        return;
    }
    buf = (unsigned char *)malloc(size);
    if (buf == NULL || !ReadFile(hf, buf, size, &got, NULL) ||
        got != size) {
        EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-SKINZIP read=0 gle=%lu",
                 (unsigned long)GetLastError());
        if (buf) free(buf);
        CloseHandle(hf);
        return;
    }
    CloseHandle(hf);
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-SKINZIP size=%lu magic=%02X%02X%02X%02X",
             (unsigned long)size, buf[0], buf[1], buf[2], buf[3]);
    /* End-of-central-directory record scan (last 64K). */
    for (i = size >= 22 ? size - 22 : 0;; i--) {
        if (memcmp(buf + i, "PK\x05\x06", 4) == 0) {
            memcpy(&cdOff, buf + i + 16, 4);
            break;
        }
        if (i == 0 || size - i > 65558) break;
    }
    if (cdOff != 0 && cdOff < size) {
        DWORD off = cdOff;
        while (off + 46 <= size &&
               memcmp(buf + off, "PK\x01\x02", 4) == 0) {
            WORD method = 0, nameLen = 0, extraLen = 0,
                 commentLen = 0;
            DWORD comp = 0, uncomp = 0;
            char name[160];
            memcpy(&method, buf + off + 10, 2);
            memcpy(&comp, buf + off + 20, 4);
            memcpy(&uncomp, buf + off + 24, 4);
            memcpy(&nameLen, buf + off + 28, 2);
            memcpy(&extraLen, buf + off + 30, 2);
            memcpy(&commentLen, buf + off + 32, 2);
            if (off + 46 + nameLen > size) break;
            if (nameLen >= sizeof(name)) nameLen = sizeof(name) - 1;
            memcpy(name, buf + off + 46, nameLen);
            name[nameLen] = 0;
            EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-SKINZIP entry=%s method=%u comp=%lu uncomp=%lu",
                     name, method, (unsigned long)comp,
                     (unsigned long)uncomp);
            entries++;
            off += 46 + nameLen + extraLen + commentLen;
            if (entries > 200) break;
        }
    }
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-SKINZIP entries=%d cdoff=%lu",
             entries, (unsigned long)cdOff);
    free(buf);
}

static void SkinReg220(FILE *f)
{
    const struct { HKEY root; const WCHAR *path; } keys220[6] = {
        { HKEY_CURRENT_USER, L"Software\\Microsoft\\MediaPlayer\\Preferences" },
        { HKEY_CURRENT_USER, L"Software\\Microsoft\\MediaPlayer\\Player" },
        { HKEY_CURRENT_USER, L"Software\\Microsoft\\MediaPlayer" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\MediaPlayer\\Preferences" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\MediaPlayer\\Player" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\MediaPlayer" }
    };
    static const WCHAR *vals220[4] = {
        L"CurrentSkin", L"Skin", L"DefaultSkin", L"SkinsDir"
    };
    int i, j;
    for (i = 0; i < 6; i++) {
        HKEY hk = NULL;
        LONG rc = RegOpenKeyExW(keys220[i].root, keys220[i].path,
                                0, KEY_READ, &hk);
        for (j = 0; j < 4; j++) {
            wchar_t data[300]; DWORD len = sizeof(data);
            DWORD typ = 0; LONG rv = -1;
            data[0] = 0;
            if (hk != NULL)
                rv = RegQueryValueExW(hk, vals220[j], NULL, &typ,
                                      (LPBYTE)data, &len);
            if (rv == 0 && (typ == 1 || typ == 2))
                data[(len / 2 < 299) ? len / 2 : 299] = 0;
            else
                data[0] = 0;
            EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-SKINREG root=%s path=%ls val=%ls open=%ld rc=%ld type=%lu data=%ls",
                     keys220[i].root == HKEY_CURRENT_USER
                         ? "HKCU" : "HKLM",
                     keys220[i].path, vals220[j], (long)rc,
                     (long)rv, (unsigned long)typ, data);
        }
        if (hk != NULL) RegCloseKey(hk);
    }
    RegEnum219(f, "WMP-HKCU-PLAYER", HKEY_CURRENT_USER,
               L"Software\\Microsoft\\MediaPlayer\\Player");
    RegEnum219(f, "WMP-HKLM-PLAYER", HKEY_LOCAL_MACHINE,
               L"SOFTWARE\\Microsoft\\MediaPlayer\\Player");
}

static void RunWmp220(FILE *f)
{
    struct Win220 ctx;
    struct Proc219 pc;
    int sample, foundAt = -1;
    HWND fg;
    DWORD fgPid = 0;
    wchar_t fgTitle[200], fgCls[96], fgExe[MAX_PATH];
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Watch phase: started before the .wav launch by the
     * verifier. 25 samples x 2s; stop at first XML dialog. */
    for (sample = 0; sample < 25; sample++) {
        memset(&ctx, 0, sizeof(ctx));
        ctx.f = f;
        EnumWindows(TopCb220, (LPARAM)&ctx);
        EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-SAMPLE sample=%d total=%d vis=%d match=%d matchpid=%lu",
                 sample, ctx.total, ctx.vis, ctx.match,
                 (unsigned long)ctx.matchPid);
        if (ctx.match > 0) { foundAt = sample; break; }
        Sleep(2000);
    }
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-WATCH found_at=%d matchpid=%lu",
             foundAt, (unsigned long)ctx.matchPid);
    /* Full census while the dialog is (hopefully) still up:
     * every top-level window that is visible, titled, or
     * matching, plus all their children. */
    memset(&ctx, 0, sizeof(ctx));
    ctx.f = f; ctx.emit = 1;
    EnumWindows(TopCb220, (LPARAM)&ctx);
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-CENSUS total=%d vis=%d match=%d matchpid=%lu",
             ctx.total, ctx.vis, ctx.match,
             (unsigned long)ctx.matchPid);
    fg = GetForegroundWindow();
    fgTitle[0] = 0; fgCls[0] = 0; fgExe[0] = 0;
    if (fg != NULL) {
        GetWindowThreadProcessId(fg, &fgPid);
        Text220(fg, fgTitle, 200);
        GetClassNameW(fg, fgCls, 96);
        ExeName220(fgPid, fgExe, MAX_PATH);
    }
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-FOREGROUND hwnd=%p pid=%lu exe=%s class=%s title=%s",
             (void *)fg, (unsigned long)fgPid, Utf8W(fgExe),
             Utf8W(fgCls), Utf8W(fgTitle));
    if (ctx.matchPid != 0) ModCensus220(f, ctx.matchPid);
    ProcCensus219(f, "WMP220", L"wmplayer.exe", 0, &pc);
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-SUMMARY found_at=%d matchpid=%lu wmplayer_found=%d wmplayer_msxml=%d",
             foundAt, (unsigned long)ctx.matchPid, pc.found,
             pc.msxml);
    SkinReg220(f);
    SkinZip220(f, L"X:\\Program Files\\Windows Media Player\\Skins\\Revert.wmz");
    PeFunc220(f, L"X:\\Windows\\System32\\wmp.dll", "sys32-wmp.dll");
    PeFunc220(f, L"X:\\Program Files\\Windows Media Player\\wmplayer.exe",
              "wmplayer.exe");
    PeFunc220(f, L"X:\\Windows\\System32\\WmpDui.dll",
              "sys32-WmpDui.dll");
    {
        static const WCHAR *xmlFiles220[6] = {
            L"X:\\Windows\\System32\\xmllite.dll",
            L"X:\\Windows\\System32\\msxml3.dll",
            L"X:\\Windows\\System32\\msxml6.dll",
            L"X:\\Windows\\SysWOW64\\xmllite.dll",
            L"X:\\Windows\\SysWOW64\\msxml3.dll",
            L"X:\\Windows\\SysWOW64\\msxml6.dll"
        };
        int i;
        for (i = 0; i < 6; i++) {
            DWORD attr = GetFileAttributesW(xmlFiles220[i]);
            EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-XMLFILE %ls present=%d",
                     xmlFiles220[i],
                     attr != INVALID_FILE_ATTRIBUTES);
        }
    }
    EmitLang(f, "COM-PROBE-TF-WMP220 WMP220-DONE");
}


/* Repair-208am (WMP221): run 399 convicted the dialog as
 * wmplayer's own (matchpid=wmplayer, xmlmods=0) with
 * CurrentSkin absent in six places and Player\Skins values
 * unread; Revert.wmz skin XML is netgen.wms; wmp.dll's
 * import face has no XML DLL. Offline (install.wim
 * extracts, 2026-12-22): wmp.dll carries the
 * Msxml2.DOMDocument.3.0 CLSID {F5078F32-...} and
 * IID_IXMLDOMDocument as binary GUIDs and no msxml/xmllite
 * DLL name string -- XML goes through COM activation of
 * DOM30, not a dynamic load. netgen.wms (UTF-16LE BOM,
 * root THEME, 60676 B) parses clean offline. The install
 * Default NTUSER has no MediaPlayer key at all, so a
 * missing CurrentSkin is the normal first-run state and
 * is NOT by itself evidence for writing registry values.
 * WMP221 therefore: (1) dumps every value under HKCU/HKLM
 * Player\Skins (+ Player/Preferences), (2) inflates
 * netgen.wms in-probe and loadXMLs it through DOM30 and
 * DOM60 (the exact COM face wmp.dll uses), (3) censuses
 * wmploc.dll/wmp.dll resource types and probes the
 * res://wmploc/RT_TEXT/MainAppSkin.wsz default-skin
 * resource names wmp.dll references. No registry write
 * without evidence from this face. */
/* Repair-208am inflate221: minimal raw-DEFLATE (RFC 1951)
 * decoder for the netgen.wms entry inside Revert.wmz.
 * The probe has no zlib and cabinet.dll's Compression API
 * has no raw-deflate algorithm, so the skin XML parse
 * check needs its own decoder. Bounded: output buffer is
 * caller-sized (zip central directory uncomp size), any
 * overrun or bad code returns -1. Locally unit-tested
 * (gcc, Linux) against netgen.wms + stored/fixed/dynamic
 * streams before landing; CI cl.exe is the first MSVC
 * compile. */
struct Inf221 {
    const unsigned char *in;
    unsigned long inLen;
    unsigned long inPos;
    unsigned long bitBuf;
    int bitCnt;
    unsigned char *out;
    unsigned long outCap;
    unsigned long outPos;
};
static int InfBits221(struct Inf221 *s, int need)
{
    while (s->bitCnt < need) {
        if (s->inPos >= s->inLen) return -1;
        s->bitBuf |= (unsigned long)s->in[s->inPos++] << s->bitCnt;
        s->bitCnt += 8;
    }
    {
        int v = (int)(s->bitBuf & ((1UL << need) - 1UL));
        s->bitBuf >>= need;
        s->bitCnt -= need;
        return v;
    }
}
struct Huff221 {
    short counts[16];
    short symbols[288];
};
static int HuffBuild221(struct Huff221 *h, const unsigned char *lens,
                        int n)
{
    int i, len, offs[16];
    for (len = 0; len < 16; len++) h->counts[len] = 0;
    for (i = 0; i < n; i++) {
        if (lens[i] > 15) return -1;
        h->counts[lens[i]]++;
    }
    if (h->counts[0] == n) return -1;
    {
        int left = 1;
        for (len = 1; len < 16; len++) {
            left <<= 1;
            left -= h->counts[len];
            if (left < 0) return -1;
        }
    }
    offs[1] = 0;
    for (len = 1; len < 15; len++)
        offs[len + 1] = offs[len] + h->counts[len];
    for (i = 0; i < n; i++)
        if (lens[i] != 0) h->symbols[offs[lens[i]]++] = (short)i;
    return 0;
}
static int HuffDecode221(struct Inf221 *s, const struct Huff221 *h)
{
    int len, code = 0, first = 0, index = 0;
    for (len = 1; len < 16; len++) {
        int bit = InfBits221(s, 1);
        if (bit < 0) return -1;
        code |= bit;
        if (code - first < h->counts[len])
            return h->symbols[index + (code - first)];
        index += h->counts[len];
        first = (first + h->counts[len]) << 1;
        code <<= 1;
    }
    return -1;
}
static const short kLenBase221[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
};
static const unsigned char kLenExtra221[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
};
static const short kDistBase221[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129,
    193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097,
    6145, 8193, 12289, 16385, 24577
};
static const unsigned char kDistExtra221[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
};
static int InfBlock221(struct Inf221 *s, const struct Huff221 *lit,
                       const struct Huff221 *dist)
{
    for (;;) {
        int sym = HuffDecode221(s, lit);
        if (sym < 0) return -1;
        if (sym < 256) {
            if (s->outPos >= s->outCap) return -1;
            s->out[s->outPos++] = (unsigned char)sym;
        } else if (sym == 256) {
            return 0;
        } else {
            int li = sym - 257;
            int length, dsym, d;
            if (li >= 29) return -1;
            length = kLenBase221[li];
            if (kLenExtra221[li]) {
                int e = InfBits221(s, kLenExtra221[li]);
                if (e < 0) return -1;
                length += e;
            }
            dsym = HuffDecode221(s, dist);
            if (dsym < 0 || dsym >= 30) return -1;
            d = kDistBase221[dsym];
            if (kDistExtra221[dsym]) {
                int e = InfBits221(s, kDistExtra221[dsym]);
                if (e < 0) return -1;
                d += e;
            }
            if ((unsigned long)d > s->outPos) return -1;
            if (s->outPos + (unsigned long)length > s->outCap)
                return -1;
            while (length-- > 0) {
                s->out[s->outPos] = s->out[s->outPos - (unsigned long)d];
                s->outPos++;
            }
        }
    }
}
/* Returns output length, or -1 on any format error. */
static long Inflate221(const unsigned char *in, unsigned long inLen,
                       unsigned char *out, unsigned long outCap)
{
    struct Inf221 s;
    int finalBlock = 0;
    s.in = in; s.inLen = inLen; s.inPos = 0;
    s.bitBuf = 0; s.bitCnt = 0;
    s.out = out; s.outCap = outCap; s.outPos = 0;
    while (!finalBlock) {
        int type;
        finalBlock = InfBits221(&s, 1);
        type = InfBits221(&s, 2);
        if (finalBlock < 0 || type < 0) return -1;
        if (type == 0) {
            unsigned long len;
            s.bitBuf = 0; s.bitCnt = 0;
            if (s.inPos + 4 > s.inLen) return -1;
            len = s.in[s.inPos] | ((unsigned long)s.in[s.inPos + 1] << 8);
            if (len != (((unsigned long)(s.in[s.inPos + 2] |
                        ((unsigned long)s.in[s.inPos + 3] << 8)))
                        ^ 0xFFFFUL))
                return -1;
            s.inPos += 4;
            if (s.inPos + len > s.inLen ||
                s.outPos + len > s.outCap) return -1;
            memcpy(s.out + s.outPos, s.in + s.inPos, len);
            s.outPos += len;
            s.inPos += len;
        } else if (type == 1 || type == 2) {
            unsigned char litLens[288], distLens[32];
            struct Huff221 lit, dist;
            int i;
            if (type == 1) {
                for (i = 0; i < 144; i++) litLens[i] = 8;
                for (; i < 256; i++) litLens[i] = 9;
                for (; i < 280; i++) litLens[i] = 7;
                for (; i < 288; i++) litLens[i] = 8;
                for (i = 0; i < 32; i++) distLens[i] = 5;
            } else {
                static const unsigned char order221[19] = {
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5,
                    11, 4, 12, 3, 13, 2, 14, 1, 15
                };
                unsigned char codeLens[19];
                struct Huff221 codeHuff;
                int hlit = InfBits221(&s, 5);
                int hdist = InfBits221(&s, 5);
                int hclen = InfBits221(&s, 4);
                int total;
                if (hlit < 0 || hdist < 0 || hclen < 0) return -1;
                hlit += 257; hdist += 1; hclen += 4;
                if (hlit > 288 || hdist > 32) return -1;
                for (i = 0; i < 19; i++) codeLens[i] = 0;
                for (i = 0; i < hclen; i++) {
                    int v = InfBits221(&s, 3);
                    if (v < 0) return -1;
                    codeLens[order221[i]] = (unsigned char)v;
                }
                if (HuffBuild221(&codeHuff, codeLens, 19) != 0)
                    return -1;
                total = hlit + hdist;
                i = 0;
                while (i < total) {
                    int sym = HuffDecode221(&s, &codeHuff);
                    if (sym < 0) return -1;
                    if (sym < 16) {
                        if (i < hlit) litLens[i] = (unsigned char)sym;
                        else distLens[i - hlit] = (unsigned char)sym;
                        i++;
                    } else if (sym == 16) {
                        int rep, prev;
                        if (i == 0) return -1;
                        rep = InfBits221(&s, 2);
                        if (rep < 0) return -1;
                        rep += 3;
                        prev = (i <= hlit) ? litLens[i - 1]
                                           : distLens[i - hlit - 1];
                        if (i + rep > total) return -1;
                        while (rep-- > 0) {
                            if (i < hlit) litLens[i] = (unsigned char)prev;
                            else distLens[i - hlit] = (unsigned char)prev;
                            i++;
                        }
                    } else {
                        int rep = InfBits221(&s, sym == 17 ? 3 : 7);
                        if (rep < 0) return -1;
                        rep += sym == 17 ? 3 : 11;
                        if (i + rep > total) return -1;
                        while (rep-- > 0) {
                            if (i < hlit) litLens[i] = 0;
                            else distLens[i - hlit] = 0;
                            i++;
                        }
                    }
                }
                for (i = hdist; i < 32; i++) distLens[i] = 0;
            }
            if (HuffBuild221(&lit, litLens, 288) != 0) return -1;
            if (HuffBuild221(&dist, distLens, 32) != 0) return -1;
            if (InfBlock221(&s, &lit, &dist) != 0) return -1;
        } else {
            return -1;
        }
    }
    return (long)s.outPos;
}
static void Dom221(FILE *f, const char *tag, const WCHAR *clsidStr,
                   const wchar_t *xml, int xmlChars)
{
    typedef long (WINAPI *PFN_Cci221)(const void *, void *,
                                      unsigned long, const void *,
                                      void **);
    typedef long (WINAPI *PFN_Iid221)(const wchar_t *, void *);
    typedef unsigned long (WINAPI *PFN_Rel221)(void *);
    typedef long (WINAPI *PFN_LoadXml221)(void *, const wchar_t *,
                                          short *);
    typedef long (WINAPI *PFN_PutAsync221)(void *, short);
    typedef long (WINAPI *PFN_GetErr221)(void *, void **);
    typedef long (WINAPI *PFN_GetLong221)(void *, long *);
    typedef long (WINAPI *PFN_GetBstr221)(void *, wchar_t **);
    typedef wchar_t *(WINAPI *PFN_SysAllocLen221)(const wchar_t *,
                                                  unsigned int);
    typedef void (WINAPI *PFN_SysFree221)(wchar_t *);
    HMODULE hOle = LoadLibraryW(L"ole32.dll");
    HMODULE hOa = LoadLibraryW(L"oleaut32.dll");
    PFN_Cci221 pCci = hOle ? (PFN_Cci221)GetProcAddress(hOle, "CoCreateInstance") : NULL;
    PFN_Iid221 pIid = hOle ? (PFN_Iid221)GetProcAddress(hOle, "IIDFromString") : NULL;
    PFN_SysAllocLen221 pAlloc = hOa ? (PFN_SysAllocLen221)GetProcAddress(hOa, "SysAllocStringLen") : NULL;
    PFN_SysFree221 pFree = hOa ? (PFN_SysFree221)GetProcAddress(hOa, "SysFreeString") : NULL;
    unsigned char clsid[16], iid[16];
    void *dom = NULL;
    long hrDom = -1, hrAsync = -1, hrXml = -1, hrErr = -1;
    long errCode = -999, errLine = -1;
    short okXml = 0;
    DWORD sehCci = 0, sehXml = 0, sehErr = 0;
    wchar_t *reason = NULL;
    if (pCci && pIid && pAlloc) {
        pIid(L"{2933BF81-7B36-11D2-B20E-00C04F983E60}", iid);
        pIid(clsidStr, clsid);
        __try {
            hrDom = pCci(clsid, NULL, 0x1, iid, &dom);
        } __except (sehCci = GetExceptionCode(),
                    EXCEPTION_EXECUTE_HANDLER) {
            hrDom = (long)sehCci;
        }
        if (hrDom == 0 && dom != NULL) {
            PFN_PutAsync221 pAsync =
                *(PFN_PutAsync221 *)((*(void ***)dom) + 63);
            PFN_LoadXml221 pLoad =
                *(PFN_LoadXml221 *)((*(void ***)dom) + 65);
            PFN_GetErr221 pErr =
                *(PFN_GetErr221 *)((*(void ***)dom) + 60);
            wchar_t *bstr = pAlloc(xml, (unsigned int)xmlChars);
            __try {
                hrAsync = pAsync(dom, 0);
                hrXml = pLoad(dom, bstr, &okXml);
            } __except (sehXml = GetExceptionCode(),
                        EXCEPTION_EXECUTE_HANDLER) {
                hrXml = (long)sehXml;
            }
            if (bstr && pFree) pFree(bstr);
            {
                void *perr = NULL;
                __try {
                    hrErr = pErr(dom, &perr);
                    if (hrErr == 0 && perr != NULL) {
                        PFN_GetLong221 pCode =
                            *(PFN_GetLong221 *)((*(void ***)perr) + 7);
                        PFN_GetBstr221 pReason =
                            *(PFN_GetBstr221 *)((*(void ***)perr) + 9);
                        PFN_GetLong221 pLine =
                            *(PFN_GetLong221 *)((*(void ***)perr) + 11);
                        pCode(perr, &errCode);
                        pReason(perr, &reason);
                        pLine(perr, &errLine);
                    }
                } __except (sehErr = GetExceptionCode(),
                            EXCEPTION_EXECUTE_HANDLER) {
                    hrErr = (long)sehErr;
                }
                if (perr != NULL) {
                    PFN_Rel221 rel =
                        *(PFN_Rel221 *)((*(void ***)perr) + 2);
                    DWORD sehRel = 0;
                    __try { rel(perr); }
                    __except (sehRel = GetExceptionCode(),
                              EXCEPTION_EXECUTE_HANDLER) { }
                }
            }
            {
                PFN_Rel221 rel = *(PFN_Rel221 *)((*(void ***)dom) + 2);
                DWORD sehRel = 0;
                __try { rel(dom); }
                __except (sehRel = GetExceptionCode(),
                          EXCEPTION_EXECUTE_HANDLER) { }
                if (sehRel != 0)
                    EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-%s release-seh=0x%08lX",
                             tag, (unsigned long)sehRel);
            }
        }
    }
    EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-%s dom=0x%08lX async=0x%08lX loadxml=0x%08lX ok=%d sehcci=0x%08lX sehxml=0x%08lX parseerr=0x%08lX errcode=%ld line=%ld",
             tag, (unsigned long)hrDom, (unsigned long)hrAsync,
             (unsigned long)hrXml, (int)okXml,
             (unsigned long)sehCci, (unsigned long)sehXml,
             (unsigned long)hrErr, errCode, errLine);
    if (reason != NULL) {
        EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-%s reason=%s",
                 tag, Utf8W(reason));
        if (pFree) pFree(reason);
    }
    if (hOa) FreeLibrary(hOa);
    if (hOle) FreeLibrary(hOle);
}

static FILE *gRes221File = NULL;
static const char *gRes221Tag = NULL;
static BOOL CALLBACK ResTypeCb221(HMODULE h, LPWSTR type, LONG_PTR lp)
{
    (void)h; (void)lp;
    if ((ULONG_PTR)type < 0x10000)
        EmitLang(gRes221File,
                 "COM-PROBE-TF-WMP221 WMP221-RES %s type-id=%lu",
                 gRes221Tag, (unsigned long)(ULONG_PTR)type);
    else
        EmitLang(gRes221File,
                 "COM-PROBE-TF-WMP221 WMP221-RES %s type-name=%s",
                 gRes221Tag, Utf8W(type));
    return TRUE;
}
static void ResCensus221(FILE *f, const WCHAR *path, const char *tag)
{
    /* LOAD_LIBRARY_AS_DATAFILE=0x2 */
    HMODULE h = LoadLibraryExW(path, NULL, 0x2);
    static const WCHAR *names221[3] = {
        L"MainAppSkin.wsz", L"MainAppSkin2.wsz", L"corporate.wms"
    };
    static const WCHAR *types221[2] = { L"TEXT", L"RT_TEXT" };
    int i, j;
    EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-RES %s load=%d gle=%lu path=%s",
             tag, h != NULL, (unsigned long)GetLastError(),
             Utf8W(path));
    if (h == NULL) return;
    gRes221File = f; gRes221Tag = tag;
    EnumResourceTypesW(h, ResTypeCb221, 0);
    for (i = 0; i < 3; i++) {
        for (j = 0; j < 2; j++) {
            HRSRC r = FindResourceW(h, names221[i], types221[j]);
            EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-RES %s find name=%s type=%s found=%d size=%lu gle=%lu",
                     tag, Utf8W(names221[i]), Utf8W(types221[j]),
                     r != NULL,
                     r ? (unsigned long)SizeofResource(h, r) : 0UL,
                     (unsigned long)GetLastError());
        }
        {
            /* RT_HTML=23 as the numeric-type control. */
            HRSRC r = FindResourceW(h, names221[i],
                                    MAKEINTRESOURCEW(23));
            EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-RES %s find name=%s type=23 found=%d size=%lu gle=%lu",
                     tag, Utf8W(names221[i]), r != NULL,
                     r ? (unsigned long)SizeofResource(h, r) : 0UL,
                     (unsigned long)GetLastError());
        }
    }
    FreeLibrary(h);
}

/* Repair-208an (WMP222): offline PE resource scan of the
 * install.wim extracts (2026-12-23) convicted the carrier:
 * System32 wmploc.DLL is a 12K stub (MUI+version), its
 * zh-CN MUI carries types MUI/4/5/6/9/16/23 only, and
 * wmp.dll has no skin resources. The res://wmploc/RT_TEXT
 * default skins live in SystemResources\wmploc.DLL.mun
 * (9,069,056 B) under numeric type 256 (RT_TEXT in the
 * res: protocol; 257 = RT_IMAGE): MAINAPPSKIN2.WSZ
 * (76,847 B, lang 1033), PLAYER.WSZ, CORPORATE.WSZ.
 * There is no MAINAPPSKIN.WSZ / corporate.wms resource
 * in the .mun -- those wmp.dll strings are legacy names.
 * 208an lists the .mun in wmp-files.txt + hard-asserts
 * it; this census re-judges in PE: file presence/size,
 * type census, and FindResourceEx type=256 lang 1033/0
 * for the real names on both the .mun (direct datafile
 * load) and the System32 stub (loader .mun redirect). */
static void Res222(FILE *f, const WCHAR *path, const char *tag)
{
    static const WCHAR *names222[5] = {
        L"MAINAPPSKIN2.WSZ", L"PLAYER.WSZ", L"CORPORATE.WSZ",
        L"MainAppSkin.wsz", L"corporate.wms"
    };
    static const WORD langs222[2] = { 1033, 0 };
    HANDLE hf = CreateFileW(path, GENERIC_READ,
                            FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, 0, NULL);
    DWORD fsize = (hf == INVALID_HANDLE_VALUE)
        ? 0 : GetFileSize(hf, NULL);
    DWORD fgle = (hf == INVALID_HANDLE_VALUE)
        ? GetLastError() : 0;
    HMODULE h;
    int i, j;
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    EmitLang(f, "COM-PROBE-TF-WMP222 WMP222-RES %s file=%d size=%lu gle=%lu path=%s",
             tag, hf != INVALID_HANDLE_VALUE,
             (unsigned long)fsize, (unsigned long)fgle,
             Utf8W(path));
    h = LoadLibraryExW(path, NULL, 0x2 /* DATAFILE */);
    EmitLang(f, "COM-PROBE-TF-WMP222 WMP222-RES %s load=%d gle=%lu",
             tag, h != NULL, (unsigned long)GetLastError());
    if (h == NULL) return;
    for (i = 0; i < 5; i++) {
        for (j = 0; j < 2; j++) {
            HRSRC r = FindResourceExW(h, MAKEINTRESOURCEW(256),
                                      names222[i], langs222[j]);
            EmitLang(f, "COM-PROBE-TF-WMP222 WMP222-RES %s find name=%s type=256 lang=%u found=%d size=%lu gle=%lu",
                     tag, Utf8W(names222[i]),
                     (unsigned)langs222[j], r != NULL,
                     r ? (unsigned long)SizeofResource(h, r) : 0UL,
                     (unsigned long)GetLastError());
        }
    }
    FreeLibrary(h);
}

static void SkinParse221(FILE *f)
{
    const WCHAR *wmz =
        L"X:\\Program Files\\Windows Media Player\\Skins\\Revert.wmz";
    HANDLE hf = CreateFileW(wmz, GENERIC_READ, FILE_SHARE_READ,
                            NULL, OPEN_EXISTING, 0, NULL);
    DWORD size = 0, got = 0, off = 0;
    unsigned char *buf = NULL;
    int done = 0;
    if (hf == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-SKINPARSE open=0 gle=%lu",
                 (unsigned long)GetLastError());
        return;
    }
    size = GetFileSize(hf, NULL);
    if (size == 0 || size > 16 * 1024 * 1024) {
        EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-SKINPARSE size=%lu bad",
                 (unsigned long)size);
        CloseHandle(hf);
        return;
    }
    buf = (unsigned char *)malloc(size);
    if (buf == NULL || !ReadFile(hf, buf, size, &got, NULL) ||
        got != size) {
        EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-SKINPARSE read=0 gle=%lu",
                 (unsigned long)GetLastError());
        if (buf) free(buf);
        CloseHandle(hf);
        return;
    }
    CloseHandle(hf);
    /* Walk local file headers for netgen.wms. */
    while (!done && off + 30 <= size &&
           memcmp(buf + off, "PK\x03\x04", 4) == 0) {
        WORD method = 0, nameLen = 0, extraLen = 0;
        DWORD comp = 0, uncomp = 0, dataOff;
        char name[160];
        memcpy(&method, buf + off + 8, 2);
        memcpy(&comp, buf + off + 18, 4);
        memcpy(&uncomp, buf + off + 22, 4);
        memcpy(&nameLen, buf + off + 26, 2);
        memcpy(&extraLen, buf + off + 28, 2);
        if (off + 30 + nameLen > size) break;
        if (nameLen >= sizeof(name)) break;
        memcpy(name, buf + off + 30, nameLen);
        name[nameLen] = 0;
        dataOff = off + 30 + nameLen + extraLen;
        if (strcmp(name, "netgen.wms") == 0) {
            unsigned char *out = NULL;
            long inflated = -1;
            EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-SKINPARSE entry=%s method=%u comp=%lu uncomp=%lu dataoff=%lu",
                     name, method, (unsigned long)comp,
                     (unsigned long)uncomp, (unsigned long)dataOff);
            if (uncomp > 0 && uncomp <= 4 * 1024 * 1024 &&
                dataOff + comp <= size)
                out = (unsigned char *)malloc(uncomp + 2);
            if (out != NULL && method == 8)
                inflated = Inflate221(buf + dataOff, comp,
                                      out, uncomp);
            else if (out != NULL && method == 0 && comp == uncomp) {
                memcpy(out, buf + dataOff, uncomp);
                inflated = (long)uncomp;
            }
            EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-SKINPARSE inflated=%ld bom=%02X%02X",
                     inflated,
                     inflated >= 2 ? out[0] : 0,
                     inflated >= 2 ? out[1] : 0);
            if (out != NULL && inflated > 2 &&
                out[0] == 0xFF && out[1] == 0xFE) {
                int chars = (int)((inflated - 2) / 2);
                wchar_t *xml = (wchar_t *)(out + 2);
                out[inflated] = 0;
                out[inflated + 1] = 0;
                Dom221(f, "NETGEN-DOM30",
                       L"{F5078F32-C551-11D3-89B9-0000F81FE221}",
                       xml, chars);
                Dom221(f, "NETGEN-DOM60",
                       L"{88D96A05-F192-11D4-A65F-0040963251E5}",
                       xml, chars);
            }
            if (out) free(out);
            done = 1;
            break;
        }
        if (comp == 0 && uncomp == 0) break;
        off = dataOff + comp;
    }
    if (!done)
        EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-SKINPARSE entry=netgen.wms not-found");
    free(buf);
}

static void RunWmp221(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Every value under Player\Skins, both roots, plus the
     * Player/Preferences faces for context. RegEnum219
     * emits values + subkey names (REG219- tag). */
    RegEnum219(f, "WMP221-HKCU-SKINS", HKEY_CURRENT_USER,
               L"Software\\Microsoft\\MediaPlayer\\Player\\Skins");
    RegEnum219(f, "WMP221-HKLM-SKINS", HKEY_LOCAL_MACHINE,
               L"SOFTWARE\\Microsoft\\MediaPlayer\\Player\\Skins");
    RegEnum219(f, "WMP221-HKCU-PLAYER", HKEY_CURRENT_USER,
               L"Software\\Microsoft\\MediaPlayer\\Player");
    RegEnum219(f, "WMP221-HKCU-PREF", HKEY_CURRENT_USER,
               L"Software\\Microsoft\\MediaPlayer\\Preferences");
    SkinParse221(f);
    ResCensus221(f, L"X:\\Windows\\System32\\wmploc.DLL",
                 "wmploc.dll");
    ResCensus221(f, L"X:\\Windows\\System32\\wmp.dll", "wmp.dll");
    Res222(f, L"X:\\Windows\\SystemResources\\wmploc.DLL.mun",
           "wmploc.mun");
    Res222(f, L"X:\\Windows\\System32\\wmploc.DLL",
           "wmploc.dll");
    EmitLang(f, "COM-PROBE-TF-WMP221 WMP221-DONE");
}

static void RunMedia218(FILE *f)
{
    static const struct { const char *tag; const WCHAR *path; }
    regs218[] = {
        { "DOM30-64tree", L"SOFTWARE\\Classes\\CLSID\\{F5078F32-C551-11D3-89B9-0000F81FE221}\\InprocServer32" },
        { "DOM60-64tree", L"SOFTWARE\\Classes\\CLSID\\{88d96a05-f192-11d4-a65f-0040963251e5}\\InprocServer32" },
        { "DOM30-wowtree", L"SOFTWARE\\Classes\\WOW6432Node\\CLSID\\{F5078F32-C551-11D3-89B9-0000F81FE221}\\InprocServer32" },
        { "DOM60-wowtree", L"SOFTWARE\\Classes\\WOW6432Node\\CLSID\\{88d96a05-f192-11d4-a65f-0040963251e5}\\InprocServer32" },
        { "PROG30", L"SOFTWARE\\Classes\\Msxml2.DOMDocument.3.0\\CLSID" },
        { "PROG60", L"SOFTWARE\\Classes\\Msxml2.DOMDocument.6.0\\CLSID" },
        { "PROG", L"SOFTWARE\\Classes\\Msxml2.DOMDocument\\CLSID" },
        { "PROG30-wow", L"SOFTWARE\\Classes\\WOW6432Node\\Msxml2.DOMDocument.3.0\\CLSID" },
        { "PROG60-wow", L"SOFTWARE\\Classes\\WOW6432Node\\Msxml2.DOMDocument.6.0\\CLSID" },
    };
    size_t i;
    EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    for (i = 0; i < sizeof(regs218) / sizeof(regs218[0]); i++) {
        Reg218(f, regs218[i].tag, regs218[i].path,
               KEY_WOW64_64KEY, "64");
        Reg218(f, regs218[i].tag, regs218[i].path,
               KEY_WOW64_32KEY, "32");
    }
    {
        typedef long (WINAPI *PFN_Prog218)(const wchar_t *, void *);
        typedef long (WINAPI *PFN_Str218)(const void *, wchar_t **);
        typedef void (WINAPI *PFN_Free218)(void *);
        static const WCHAR *progs218[3] = {
            L"Msxml2.DOMDocument.3.0", L"Msxml2.DOMDocument.6.0",
            L"Msxml2.DOMDocument" };
        HMODULE hOle = LoadLibraryW(L"ole32.dll");
        PFN_Prog218 pProg = hOle ? (PFN_Prog218)GetProcAddress(hOle, "CLSIDFromProgID") : NULL;
        PFN_Str218 pStr = hOle ? (PFN_Str218)GetProcAddress(hOle, "StringFromCLSID") : NULL;
        PFN_Free218 pFree = hOle ? (PFN_Free218)GetProcAddress(hOle, "CoTaskMemFree") : NULL;
        for (i = 0; i < 3; i++) {
            unsigned char clsid[16];
            wchar_t *s = NULL;
            long hr = pProg ? pProg(progs218[i], clsid) : -1;
            if (hr == 0 && pStr) pStr(clsid, &s);
            EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-PROGID %ls hr=0x%08lX clsid=%ls",
                     progs218[i], (unsigned long)hr, s ? s : L"");
            if (s && pFree) pFree(s);
        }
        if (hOle) FreeLibrary(hOle);
    }
    PeImports218(f, L"X:\\Windows\\System32\\msxml3.dll", "sys32-msxml3");
    PeImports218(f, L"X:\\Windows\\System32\\msxml6.dll", "sys32-msxml6");
    PeImports218(f, L"X:\\Windows\\SysWOW64\\msxml3.dll", "wow64-msxml3");
    PeImports218(f, L"X:\\Windows\\SysWOW64\\msxml6.dll", "wow64-msxml6");
    Dom218(f, "DOM30", L"{F5078F32-C551-11D3-89B9-0000F81FE221}");
    Dom218(f, "DOM60", L"{88d96a05-f192-11d4-a65f-0040963251e5}");
    Wmp218(f);
    EmitLang(f, "COM-PROBE-TF-MEDIA218 MEDIA218-DONE ptrsize=%u",
             (unsigned)sizeof(void *));
}

static void SppHash218(FILE *f, const WCHAR *path, const char *tag)
{
    typedef int (WINAPI *PFN_Acq218)(void **, const wchar_t *,
                                     void *, DWORD, DWORD);
    typedef int (WINAPI *PFN_Hash218)(void *, unsigned int,
                                      void *, DWORD, void **);
    typedef int (WINAPI *PFN_Data218)(void *, const unsigned char *,
                                      DWORD, DWORD);
    typedef int (WINAPI *PFN_Param218)(void *, DWORD,
                                       unsigned char *, DWORD *, DWORD);
    typedef int (WINAPI *PFN_Destroy218)(void *);
    typedef int (WINAPI *PFN_Rel218b)(void *, DWORD);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_Acq218 pAcq = hAdv ? (PFN_Acq218)GetProcAddress(hAdv, "CryptAcquireContextW") : NULL;
    PFN_Hash218 pHash = hAdv ? (PFN_Hash218)GetProcAddress(hAdv, "CryptCreateHash") : NULL;
    PFN_Data218 pData = hAdv ? (PFN_Data218)GetProcAddress(hAdv, "CryptHashData") : NULL;
    PFN_Param218 pParam = hAdv ? (PFN_Param218)GetProcAddress(hAdv, "CryptGetHashParam") : NULL;
    PFN_Destroy218 pDestroy = hAdv ? (PFN_Destroy218)GetProcAddress(hAdv, "CryptDestroyHash") : NULL;
    PFN_Rel218b pRel = hAdv ? (PFN_Rel218b)GetProcAddress(hAdv, "CryptReleaseContext") : NULL;
    void *prov = NULL, *hash = NULL;
    HANDLE hf;
    unsigned char buf[8192], digest[32];
    DWORD got = 0, dlen = sizeof(digest);
    char hex[65];
    int i, ok = 0;
    hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                     OPEN_EXISTING, 0, NULL);
    if (hf == INVALID_HANDLE_VALUE || !pAcq || !pHash || !pData ||
        !pParam) {
        EmitLang(f, "COM-PROBE-TF-SPP218 SPP218-HASH %s ok=0 gle=%lu",
                 tag, (unsigned long)GetLastError());
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        if (hAdv) FreeLibrary(hAdv);
        return;
    }
    /* PROV_RSA_AES=24, CRYPT_VERIFYCONTEXT=0xF0000000,
     * CALG_SHA_256=0x800C, HP_HASHVAL=2. */
    if (pAcq(&prov, NULL, NULL, 24, 0xF0000000UL) &&
        pHash(prov, 0x800C, NULL, 0, &hash)) {
        ok = 1;
        while (ReadFile(hf, buf, sizeof(buf), &got, NULL) && got > 0) {
            if (!pData(hash, buf, got, 0)) { ok = 0; break; }
        }
        if (ok && !pParam(hash, 2, digest, &dlen, 0)) ok = 0;
    }
    CloseHandle(hf);
    if (ok) {
        for (i = 0; i < 32; i++)
            snprintf(hex + i * 2, 3, "%02x", digest[i]);
        hex[64] = 0;
        EmitLang(f, "COM-PROBE-TF-SPP218 SPP218-HASH %s ok=1 sha256=%s",
                 tag, hex);
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP218 SPP218-HASH %s ok=0 gle=%lu",
                 tag, (unsigned long)GetLastError());
    }
    if (hash && pDestroy) pDestroy(hash);
    if (prov && pRel) pRel(prov, 0);
    if (hAdv) FreeLibrary(hAdv);
}

static void RunSpp218(FILE *f)
{
    static const WCHAR *dirs218[2] = {
        L"X:\\Windows\\System32\\spp\\store\\2.0",
        L"X:\\Windows\\System32\\spp\\store" };
    int di;
    EmitLang(f, "COM-PROBE-TF-SPP218 SPP218-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    for (di = 0; di < 2; di++) {
        WCHAR pat[MAX_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE h;
        int n = 0;
        pat[0] = 0;
        lstrcatW(pat, dirs218[di]);
        lstrcatW(pat, L"\\*");
        h = FindFirstFileW(pat, &fd);
        if (h == INVALID_HANDLE_VALUE) {
            EmitLang(f, "COM-PROBE-TF-SPP218 SPP218-DIR %ls ok=0 gle=%lu",
                     dirs218[di], (unsigned long)GetLastError());
            continue;
        }
        do {
            unsigned long long sz =
                ((unsigned long long)fd.nFileSizeHigh << 32) |
                fd.nFileSizeLow;
            n++;
            EmitLang(f, "COM-PROBE-TF-SPP218 SPP218-FILE %ls\\%ls dir=%d size=%llu attr=0x%lX",
                     dirs218[di], fd.cFileName,
                     (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
                     sz, (unsigned long)fd.dwFileAttributes);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        EmitLang(f, "COM-PROBE-TF-SPP218 SPP218-DIR %ls ok=1 count=%d",
                 dirs218[di], n);
    }
    SppHash218(f, L"X:\\Windows\\System32\\spp\\store\\2.0\\tokens.dat",
               "tokens.dat");
    SppHash218(f, L"X:\\Windows\\System32\\spp\\store\\2.0\\data.dat",
               "data.dat");
    SppHash218(f, L"X:\\Windows\\System32\\spp\\store\\2.0\\cache\\cache.dat",
               "cache.dat");
    EmitLang(f, "COM-PROBE-TF-SPP218 SPP218-DONE");
}

/* Repair-208al (SPP220): run 398 registration face all
 * normal, sppsvc module census PPL-refused (gle=5), the
 * store-validation body itself unjudged. Judge the store
 * contents: tokens.dat/data.dat header bytes + printable
 * strings, plugin-manifests-signed inventory with SHA256
 * per file (hash chain vs the deterministic tokens.dat
 * hash from SPP218), and the Plugins registry Modules/
 * Objects entries each checked against the file it names
 * (plugin load evidence). No blind file adds; Office
 * pre-import stays unimplemented pending user approval. */
static void HexHead220(FILE *f, const WCHAR *path, const char *tag)
{
    HANDLE hf = CreateFileW(path, GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);
    unsigned char buf[4096];
    DWORD got = 0, i;
    unsigned long long size = 0;
    int strs = 0;
    if (hf == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-HEAD %s open=0 gle=%lu path=%ls",
                 tag, (unsigned long)GetLastError(), path);
        return;
    }
    {
        DWORD hi = 0, lo = GetFileSize(hf, &hi);
        size = ((unsigned long long)hi << 32) | lo;
    }
    if (!ReadFile(hf, buf, sizeof(buf), &got, NULL)) got = 0;
    CloseHandle(hf);
    EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-HEAD %s size=%llu read=%lu",
             tag, size, (unsigned long)got);
    for (i = 0; i < got && i < 128; i += 16) {
        char hex[64]; int j, n = 0;
        for (j = 0; j < 16 && i + (DWORD)j < got; j++)
            n += snprintf(hex + n, sizeof(hex) - n, "%02X ",
                          buf[i + j]);
        hex[n] = 0;
        EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-HEX %s off=%lu %s",
                 tag, (unsigned long)i, hex);
    }
    /* Printable ASCII strings >= 6 in the first 4K. */
    for (i = 0; i < got && strs < 24;) {
        DWORD start;
        if (buf[i] < 0x20 || buf[i] > 0x7E) { i++; continue; }
        start = i;
        while (i < got && buf[i] >= 0x20 && buf[i] <= 0x7E) i++;
        if (i - start >= 6) {
            char s[120]; DWORD len = i - start;
            if (len >= sizeof(s)) len = sizeof(s) - 1;
            memcpy(s, buf + start, len);
            s[len] = 0;
            EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-STR %s off=%lu %s",
                     tag, (unsigned long)start, s);
            strs++;
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-HEAD %s strings=%d",
             tag, strs);
}

static void Manifest220(FILE *f)
{
    const WCHAR *dir =
        L"X:\\Windows\\System32\\spp\\plugin-manifests-signed";
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int files = 0, dirs = 0;
    unsigned long long bytes = 0;
    pat[0] = 0;
    lstrcatW(pat, dir);
    lstrcatW(pat, L"\\*");
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-MANIFEST dir ok=0 gle=%lu",
                 (unsigned long)GetLastError());
        return;
    }
    do {
        unsigned long long sz =
            ((unsigned long long)fd.nFileSizeHigh << 32) |
            fd.nFileSizeLow;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.cFileName[0] != L'.') dirs++;
            continue;
        }
        files++;
        bytes += sz;
        EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-MANIFEST file=%ls size=%llu",
                 fd.cFileName, sz);
        {
            WCHAR full[MAX_PATH];
            char tagA[MAX_PATH];
            full[0] = 0;
            lstrcatW(full, dir);
            lstrcatW(full, L"\\");
            lstrcatW(full, fd.cFileName);
            WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1,
                                tagA, sizeof(tagA), NULL, NULL);
            SppHash218(f, full, tagA);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-MANIFEST files=%d dirs=%d bytes=%llu",
             files, dirs, bytes);
}

static void PluginKey220(FILE *f, const WCHAR *path,
                         const char *tag)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                            KEY_READ, &hk);
    DWORD i;
    EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-PLUGINS %s open=%ld path=%ls",
             tag, (long)rc, path);
    if (hk == NULL) return;
    for (i = 0; i < 64; i++) {
        wchar_t sub[160]; DWORD slen = 160;
        WCHAR subPath[512];
        HKEY sk = NULL;
        DWORD j;
        if (RegEnumKeyExW(hk, i, sub, &slen, NULL, NULL,
                          NULL, NULL) != 0) break;
        subPath[0] = 0;
        lstrcatW(subPath, path);
        lstrcatW(subPath, L"\\");
        lstrcatW(subPath, sub);
        EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-PLUGINS %s entry=%ls",
                 tag, sub);
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subPath, 0,
                          KEY_READ, &sk) != 0 || sk == NULL)
            continue;
        for (j = 0; j < 32; j++) {
            wchar_t name[160]; DWORD nlen = 160;
            unsigned char data[512]; DWORD dlen = sizeof(data);
            DWORD typ = 0;
            if (RegEnumValueW(sk, j, name, &nlen, NULL, &typ,
                              data, &dlen) != 0) break;
            if (typ == 1 || typ == 2) {
                wchar_t *val = (wchar_t *)data;
                val[(dlen / 2 < 255) ? dlen / 2 : 255] = 0;
                EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-PLUGINS %s entry=%ls val %ls=%ls",
                         tag, sub, name, val);
                /* A value naming a .dll: does the file it
                 * names exist where sppsvc would load it? */
                {
                    size_t vl = wcslen(val);
                    if (vl > 4 &&
                        _wcsicmp(val + vl - 4, L".dll") == 0) {
                        WCHAR cand[MAX_PATH];
                        DWORD a1, a2, a3;
                        cand[0] = 0;
                        lstrcatW(cand, L"X:\\Windows\\System32\\");
                        lstrcatW(cand, val);
                        a1 = GetFileAttributesW(cand);
                        cand[0] = 0;
                        lstrcatW(cand,
                                 L"X:\\Windows\\System32\\spp\\");
                        lstrcatW(cand, val);
                        a2 = GetFileAttributesW(cand);
                        a3 = GetFileAttributesW(val);
                        EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-PLUGINFILE %s entry=%ls dll=%ls in_system32=%d in_spp=%d as_given=%d",
                                 tag, sub, val,
                                 a1 != INVALID_FILE_ATTRIBUTES,
                                 a2 != INVALID_FILE_ATTRIBUTES,
                                 a3 != INVALID_FILE_ATTRIBUTES);
                    }
                }
            } else if (typ == 4 && dlen >= 4) {
                DWORD v = 0; memcpy(&v, data, 4);
                EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-PLUGINS %s entry=%ls val %ls dword=%lu",
                         tag, sub, name, (unsigned long)v);
            } else {
                EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-PLUGINS %s entry=%ls val %ls type=%lu len=%lu",
                         tag, sub, name, (unsigned long)typ,
                         (unsigned long)dlen);
            }
        }
        RegCloseKey(sk);
    }
    RegCloseKey(hk);
}

static void RunSpp220(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    HexHead220(f, L"X:\\Windows\\System32\\spp\\store\\2.0\\tokens.dat",
               "tokens.dat");
    HexHead220(f, L"X:\\Windows\\System32\\spp\\store\\2.0\\data.dat",
               "data.dat");
    Manifest220(f);
    PluginKey220(f,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform\\Plugins\\Modules",
        "Modules");
    PluginKey220(f,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform\\Plugins\\Objects",
        "Objects");
    FilePat219(f, "SPP220-TOKENS",
               L"X:\\Windows\\System32\\spp\\tokens\\*");
    FilePat219(f, "SPP220-TOKENS-SKUS",
               L"X:\\Windows\\System32\\spp\\tokens\\skus\\*");
    FilePat219(f, "SPP220-STORE-CACHE",
               L"X:\\Windows\\System32\\spp\\store\\2.0\\cache\\*");
    EmitLang(f, "COM-PROBE-TF-SPP220 SPP220-DONE");
}

/* Repair-208ap (SPP222): run 402 -- Word (6) persists;
 * tokens.dat deterministic 16452B, SLOpen 0xC0020036,
 * ClipSVC-running falsified, store ACL ok, slc policy
 * reads ok, sppsvc registration ok, spp file tree =
 * install. Offline 208ap (regipy, PE base vs install):
 * PE base has NO SoftwareProtectionPlatform key and NO
 * sppsvc key (builder copies both whole from install,
 * then LaunchProtected/DelayedAutoStart=0, ObjectName
 * LocalSystem); ClipSVC/LicenseManager/KeyIso service
 * keys byte-identical PE vs install (DependOnService
 * rpcss only); osppsvc + OfficeSoftwareProtection-
 * Platform absent in BOTH hives (Office setup creates
 * them; builder creates osppsvc + seeds plugin both
 * views). No offline evidence for any new file/reg
 *addition -- probe only. SPP222 maps the refusal surface:
 * every slc entry point hr (handle may be NULL when
 * SLOpen refuses -- that shape itself is data), the
 * osppsvc face (service/registry/ProgramData store/
 * process modules), DependOnService states, and the
 * WMI SoftwareLicensingService exact error. Windows
 * AppId 55c92734-... is from the offline install
 * hive (GenuineApps/ReferralData), not memory. */
static void Svc222(FILE *f, SC_HANDLE scm, const WCHAR *name)
{
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG) : NULL;
    DWORD gle = GetLastError();
    DWORD state = 0, pid = 0, win32exit = 0, start = 99;
    WCHAR deps[256]; deps[0] = 0;
    if (s != NULL) {
        unsigned char ss[256]; DWORD need = 0;
        if (QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO,
                ss, sizeof(ss), &need)) {
            DWORD *dw = (DWORD *)ss;
            state = dw[1]; win32exit = dw[4]; pid = dw[7];
        }
        {
            unsigned char qc[4096]; DWORD need2 = 0;
            if (QueryServiceConfigW(s, (LPQUERY_SERVICE_CONFIGW)qc,
                    sizeof(qc), &need2)) {
                LPQUERY_SERVICE_CONFIGW c =
                    (LPQUERY_SERVICE_CONFIGW)qc;
                const WCHAR *d = c->lpDependencies;
                size_t off = 0;
                start = c->dwStartType;
                if (d != NULL) {
                    while (*d && off < 240) {
                        size_t ln = wcslen(d);
                        if (off) deps[off++] = L',';
                        memcpy(deps + off, d, ln * sizeof(WCHAR));
                        off += ln; d += ln + 1;
                    }
                }
                deps[off] = 0;
                EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-SVC %ls ok=1 state=%lu pid=%lu win32exit=%lu start=%lu account=%ls image=%ls deps=%ls",
                         name, (unsigned long)state,
                         (unsigned long)pid,
                         (unsigned long)win32exit,
                         (unsigned long)start,
                         c->lpServiceStartName ?
                             c->lpServiceStartName : L"(null)",
                         c->lpBinaryPathName ?
                             c->lpBinaryPathName : L"(null)",
                         deps[0] ? deps : L"(none)");
            } else {
                EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-SVC %ls ok=1 state=%lu pid=%lu win32exit=%lu qc-gle=%lu",
                         name, (unsigned long)state,
                         (unsigned long)pid,
                         (unsigned long)win32exit,
                         (unsigned long)GetLastError());
            }
        }
        CloseServiceHandle(s);
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-SVC %ls ok=0 gle=%lu",
                 name, (unsigned long)gle);
    }
    /* dependency states, one level */
    if (deps[0] && scm != NULL) {
        WCHAR buf[256]; WCHAR *p = buf;
        wcscpy(buf, deps);
        while (*p) {
            WCHAR *comma = wcschr(p, L',');
            SC_HANDLE ds; DWORD dst = 0;
            if (comma) *comma = 0;
            if (p[0] != L'+' && p[0] != L'-') {
                ds = OpenServiceW(scm, p, SERVICE_QUERY_STATUS);
                if (ds != NULL) {
                    unsigned char ss2[256]; DWORD need3 = 0;
                    if (QueryServiceStatusEx(ds,
                            SC_STATUS_PROCESS_INFO, ss2,
                            sizeof(ss2), &need3))
                        dst = ((DWORD *)ss2)[1];
                    CloseServiceHandle(ds);
                }
                EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-DEP %ls->%ls state=%lu gle=%lu",
                         name, p, (unsigned long)dst,
                         (unsigned long)GetLastError());
            }
            if (!comma) break;
            p = comma + 1;
        }
    }
}

static void Guid222(char *dst, const unsigned char *g)
{
    DWORD d1; WORD d2, d3;
    memcpy(&d1, g, 4); memcpy(&d2, g + 4, 2);
    memcpy(&d3, g + 6, 2);
    sprintf(dst, "%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
            (unsigned long)d1, d2, d3, g[8], g[9],
            g[10], g[11], g[12], g[13], g[14], g[15]);
}

static void RunSpp222(FILE *f)
{
    static const GUID kWinApp222 = {
        0x55c92734, 0xd682, 0x4d71,
        {0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f}};
    static const GUID kZero222 = {0, 0, 0,
        {0, 0, 0, 0, 0, 0, 0, 0}};
    SC_HANDLE scm;
    struct Proc219 pc;
    EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    {
        const WCHAR *names[5] = { L"sppsvc", L"ClipSVC",
            L"LicenseManager", L"osppsvc", L"RpcSs" };
        int i;
        for (i = 0; i < 5; i++) Svc222(f, scm, names[i]);
    }
    if (scm != NULL) CloseServiceHandle(scm);
    /* osppsvc face */
    RegEnum219(f, "SPP222-OSPP-REG", HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform");
    RegEnum219(f, "SPP222-OSPP-REG-PLUGINS", HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins");
    RegEnum219(f, "SPP222-OSPP-REG-WOW", HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft\\OfficeSoftwareProtectionPlatform");
    RegEnum219(f, "SPP222-OSPP-REG-WOW-PLUGINS", HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins");
    RegEnum219(f, "SPP222-OSPP-SVC", HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\osppsvc");
    {
        wchar_t pat[MAX_PATH];
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP222-OSPP-STORE", pat);
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\tokens\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP222-OSPP-TOKENS", pat);
    }
    FilePat219(f, "SPP222-OSPP-STORE-X",
        L"X:\\ProgramData\\Microsoft\\OfficeSoftwareProtectionPlatform\\*");
    ProcCensus219(f, "SPP222-OSPPSVC", L"OSPPSVC.EXE", 0, &pc);
    /* slc refusal map */
    {
        typedef long (WINAPI *PFN_Open222)(void **);
        typedef long (WINAPI *PFN_Close222)(void *);
        typedef long (WINAPI *PFN_Lic222)(void *, const void *,
            const void *, const WCHAR *, unsigned int *, void **);
        typedef long (WINAPI *PFN_Info222)(void *, const void *,
            const WCHAR *, DWORD *, unsigned int *,
            unsigned char **);
        typedef long (WINAPI *PFN_List222)(void *, int,
            const void *, int, unsigned int *, void **);
        typedef long (WINAPI *PFN_WinDword222)(const WCHAR *,
            DWORD *);
        HMODULE hSlc = LoadLibraryW(L"slc.dll");
        DWORD gleLoad = GetLastError();
        PFN_Open222 pOpen = hSlc ? (PFN_Open222)
            GetProcAddress(hSlc, "SLOpen") : NULL;
        PFN_Close222 pClose = hSlc ? (PFN_Close222)
            GetProcAddress(hSlc, "SLClose") : NULL;
        PFN_Lic222 pLic = hSlc ? (PFN_Lic222)GetProcAddress(
            hSlc, "SLGetLicensingStatusInformation") : NULL;
        PFN_Info222 pSku = hSlc ? (PFN_Info222)GetProcAddress(
            hSlc, "SLGetProductSkuInformation") : NULL;
        PFN_Info222 pApp = hSlc ? (PFN_Info222)GetProcAddress(
            hSlc, "SLGetApplicationInformation") : NULL;
        PFN_List222 pList = hSlc ? (PFN_List222)GetProcAddress(
            hSlc, "SLGetSLIDList") : NULL;
        PFN_WinDword222 pWin = hSlc ? (PFN_WinDword222)
            GetProcAddress(hSlc,
                "SLGetWindowsInformationDWORD") : NULL;
        void *hSL = NULL;
        long hrOpen = -1;
        DWORD seh = 0;
        EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-SLC load=%s gle=%lu procs open=%s lic=%s sku=%s app=%s list=%s windword=%s",
                 hSlc ? "ok" : "null", (unsigned long)gleLoad,
                 pOpen ? "ok" : "null", pLic ? "ok" : "null",
                 pSku ? "ok" : "null", pApp ? "ok" : "null",
                 pList ? "ok" : "null", pWin ? "ok" : "null");
        if (pWin != NULL) {
            DWORD v = 0;
            long hrW = pWin(L"Kernel-ProductInfo", &v);
            EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-WINDOWSINFO hr=0x%08lX val=%lu",
                     (unsigned long)hrW, (unsigned long)v);
        }
        if (pOpen != NULL) {
            __try { hrOpen = pOpen(&hSL); }
            __except (seh = GetExceptionCode(),
                      EXCEPTION_EXECUTE_HANDLER) {
                hrOpen = (long)seh;
            }
        }
        EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-SLOPEN hr=0x%08lX h=%s seh=0x%08lX",
                 (unsigned long)hrOpen, hSL ? "ok" : "null",
                 (unsigned long)seh);
        /* licensing status: null ids, then Windows AppId */
        if (pLic != NULL) {
            int variant;
            for (variant = 0; variant < 2; variant++) {
                unsigned int n = 0; void *st = NULL;
                long hr; DWORD seh2 = 0;
                __try {
                    hr = pLic(hSL, variant ? &kWinApp222 : NULL,
                              NULL, NULL, &n, &st);
                } __except (seh2 = GetExceptionCode(),
                            EXCEPTION_EXECUTE_HANDLER) {
                    hr = (long)seh2;
                }
                EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-LICSTATUS variant=%s hr=0x%08lX n=%u estatus=%lu hrreason=0x%08lX seh=0x%08lX",
                         variant ? "winapp" : "nullids",
                         (unsigned long)hr, n,
                         (hr == 0 && n > 0 && st) ?
                             (unsigned long)((DWORD *)st)[4] : 0UL,
                         (hr == 0 && n > 0 && st) ?
                             (unsigned long)((long *)st)[7] : 0UL,
                         (unsigned long)seh2);
                if (st != NULL) LocalFree(st);
            }
        }
        /* SLID lists */
        {
            unsigned char firstSku[16];
            int haveSku = 0;
            if (pList != NULL) {
                struct { int q; const void *id; int r;
                         const char *tag; } q222[4];
                int qi;
                q222[0].q = 0; q222[0].id = &kZero222;
                q222[0].r = 0; q222[0].tag = "app-all";
                q222[1].q = 0; q222[1].id = NULL;
                q222[1].r = 0; q222[1].tag = "app-null";
                q222[2].q = 1; q222[2].id = &kZero222;
                q222[2].r = 1; q222[2].tag = "sku-all";
                q222[3].q = 0; q222[3].id = &kWinApp222;
                q222[3].r = 1; q222[3].tag = "winapp-skus";
                for (qi = 0; qi < 4; qi++) {
                    unsigned int n = 0; void *ids = NULL;
                    long hr; DWORD seh2 = 0;
                    char g0[64]; g0[0] = 0;
                    __try {
                        hr = pList(hSL, q222[qi].q, q222[qi].id,
                                   q222[qi].r, &n, &ids);
                    } __except (seh2 = GetExceptionCode(),
                                EXCEPTION_EXECUTE_HANDLER) {
                        hr = (long)seh2;
                    }
                    if (hr == 0 && n > 0 && ids != NULL) {
                        Guid222(g0, (unsigned char *)ids);
                        if (q222[qi].r == 1 && !haveSku) {
                            memcpy(firstSku, ids, 16);
                            haveSku = 1;
                        }
                    }
                    EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-SLIDLIST %s hr=0x%08lX n=%u first=%s seh=0x%08lX",
                             q222[qi].tag, (unsigned long)hr, n,
                             g0[0] ? g0 : "(none)",
                             (unsigned long)seh2);
                    if (ids != NULL) LocalFree(ids);
                }
            }
            /* application / sku information */
            if (pApp != NULL) {
                DWORD dt = 0; unsigned int cb = 0;
                unsigned char *val = NULL;
                long hr; DWORD seh2 = 0;
                __try {
                    hr = pApp(hSL, &kWinApp222, L"Name",
                              &dt, &cb, &val);
                } __except (seh2 = GetExceptionCode(),
                            EXCEPTION_EXECUTE_HANDLER) {
                    hr = (long)seh2;
                }
                EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-APPINFO winapp Name hr=0x%08lX type=%lu cb=%u val=%ls seh=0x%08lX",
                         (unsigned long)hr, (unsigned long)dt, cb,
                         (hr == 0 && val && dt == 1) ?
                             (WCHAR *)val : L"(none)",
                         (unsigned long)seh2);
                if (val != NULL) LocalFree(val);
            }
            if (pSku != NULL) {
                int variant;
                for (variant = 0; variant < 2; variant++) {
                    DWORD dt = 0; unsigned int cb = 0;
                    unsigned char *val = NULL;
                    long hr; DWORD seh2 = 0;
                    const void *skuId = variant ?
                        (haveSku ? (const void *)firstSku
                                 : (const void *)&kZero222)
                        : NULL;
                    __try {
                        hr = pSku(hSL, skuId, L"Name",
                                  &dt, &cb, &val);
                    } __except (seh2 = GetExceptionCode(),
                                EXCEPTION_EXECUTE_HANDLER) {
                        hr = (long)seh2;
                    }
                    EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-SKUINFO variant=%s hr=0x%08lX type=%lu cb=%u val=%ls seh=0x%08lX",
                             variant ? (haveSku ? "firstsku"
                                                : "zeroguid")
                                     : "nullid",
                             (unsigned long)hr,
                             (unsigned long)dt, cb,
                             (hr == 0 && val && dt == 1) ?
                                 (WCHAR *)val : L"(none)",
                             (unsigned long)seh2);
                    if (val != NULL) LocalFree(val);
                }
            }
        }
        if (hSL != NULL && pClose != NULL) {
            long hrC = pClose(hSL);
            EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-SLCLOSE hr=0x%08lX",
                     (unsigned long)hrC);
        }
        if (hSlc != NULL) FreeLibrary(hSlc);
    }
    /* WMI SoftwareLicensingService exact error */
    {
        static const GUID kLoc222 = {
            0x4590F811, 0x1D3A, 0x11D0,
            {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
        static const GUID kIidLoc222 = {
            0xDC12A687, 0x737F, 0x11CF,
            {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
        typedef HRESULT (WINAPI *PFN_Conn222)(void *,
            const WCHAR *, const WCHAR *, const WCHAR *,
            const WCHAR *, long, const WCHAR *, void *,
            void **);
        typedef HRESULT (WINAPI *PFN_Query222)(void *,
            const WCHAR *, const WCHAR *, long, void *,
            void **);
        typedef HRESULT (WINAPI *PFN_Next222)(void *, long,
            unsigned long, void **, unsigned long *);
        void *loc = NULL, *ns = NULL, *en = NULL;
        HRESULT hr = CoCreateInstance(&kLoc222, NULL,
            CLSCTX_INPROC_SERVER, &kIidLoc222, &loc);
        EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-WMI locator hr=0x%08X obj=%s",
                 (unsigned int)hr, loc ? "nonnull" : "null");
        if (loc != NULL) {
            hr = ((PFN_Conn222)(*(void ***)loc)[3])(loc,
                L"ROOT\\CIMV2", NULL, NULL, NULL, 0, NULL,
                NULL, &ns);
            EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-WMI connect hr=0x%08X ns=%s",
                     (unsigned int)hr, ns ? "nonnull" : "null");
            if (ns != NULL) {
                hr = ((PFN_Query222)(*(void ***)ns)[20])(ns,
                    L"WQL",
                    L"SELECT * FROM SoftwareLicensingService",
                    0x20, NULL, &en);
                EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-WMI query-service hr=0x%08X enum=%s",
                         (unsigned int)hr,
                         en ? "nonnull" : "null");
                if (en != NULL) {
                    void *obj = NULL; unsigned long got = 0;
                    HRESULT hrN = ((PFN_Next222)
                        (*(void ***)en)[4])(en, 10000, 1,
                                            &obj, &got);
                    EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-WMI next-service hr=0x%08X got=%lu obj=%s",
                             (unsigned int)hrN, got,
                             obj ? "nonnull" : "null");
                    if (obj != NULL)
                        ((IUnknown *)obj)->lpVtbl->Release(
                            (IUnknown *)obj);
                    ((IUnknown *)en)->lpVtbl->Release(
                        (IUnknown *)en);
                    en = NULL;
                }
                ((IUnknown *)ns)->lpVtbl->Release((IUnknown *)ns);
            }
            ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc);
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP222 SPP222-DONE");
}

/* Repair-208aq (SPP223): run 403 SPP222 -- SLOpen itself
 * refuses 0xC0020036 h=null; WMI SoftwareLicensingService
 * query hr=0x80041013 WBEM_E_PROVIDER_LOAD_FAILURE is an
 * independent second refusal face; osppsvc ran once
 * (ServiceSessionId written) but ProgramData OSPP holds
 * only cache\, no tokens store, process gone at probe.
 * Offline 208aq: sppwmi.mof (install.wim) registers
 * SppProvider CLSID {6ACB028E-48C0-4A44-964C-
 * E14567C578BA} HostingModel=NetworkServiceHost;
 * OSPPWMI.MOF registers OSppProvider {9E390D9E-7641-
 * 4819-BF38-8EEE08964681} also NetworkServiceHost.
 * sppwmi.dll (in spp-files.txt) imports SLC/sppc/
 * sppcext (sppcext in spp-files) + api-ms set;
 * OSPPSVC.EXE (ospp32) imports only ADVAPI32/KERNEL32/
 * msvcrt/RPCRT4/ntdll/ole32 -- no exotic closure.
 * SPP223 discriminates: provider CLSID registry census
 * (3 views), host DLL LoadLibrary gle, CoCreateInstance
 * provider CLSID in-proc hr, ordinary-class WMI query
 * (Win32_OperatingSystem) vs SPP/OSPP class queries,
 * __Win32Provider readback, WmiPrvSE census; osppsvc
 * foreground StartService + immediate/+15s census +
 * cache/tokens listing + Application event-source
 * census; SLOpen timed with sppsvc pid before/after
 * (crash-restart check). Probe only, no image change. */
static void SvcState223(FILE *f, const char *tag,
                        const WCHAR *name,
                        DWORD *pidOut)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_STATUS) : NULL;
    DWORD state = 0, pid = 0, exitc = 0, spec = 0;
    if (s != NULL) {
        unsigned char ss[256]; DWORD need = 0;
        if (QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO,
                ss, sizeof(ss), &need)) {
            DWORD *dw = (DWORD *)ss;
            state = dw[1]; exitc = dw[4]; spec = dw[5];
            pid = dw[7];
        }
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
    if (pidOut != NULL) *pidOut = pid;
    EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-SVC %s %ls state=%lu pid=%lu win32exit=%lu svcexit=%lu gle=%lu",
             tag, name, (unsigned long)state,
             (unsigned long)pid, (unsigned long)exitc,
             (unsigned long)spec,
             (unsigned long)GetLastError());
}

static void RegCensus223(FILE *f, const char *tag,
                         const WCHAR *path)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                            KEY_READ, &hk);
    DWORD i;
    EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-REG %s open=%ld path=%ls",
             tag, (long)rc, path);
    if (hk == NULL) return;
    for (i = 0; i < 32; i++) {
        wchar_t name[160]; DWORD nlen = 160;
        unsigned char data[1024]; DWORD dlen = sizeof(data);
        DWORD typ = 0;
        if (RegEnumValueW(hk, i, name, &nlen, NULL, &typ,
                          data, &dlen) != 0) break;
        if (typ == 1 || typ == 2) {
            ((wchar_t *)data)[(dlen / 2 < 511) ?
                dlen / 2 : 511] = 0;
            EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-REG %s val %ls type=%lu data=%ls",
                     tag, name[0] ? name : L"(default)",
                     (unsigned long)typ, (wchar_t *)data);
        } else if (typ == 4 && dlen >= 4) {
            DWORD v = 0; memcpy(&v, data, 4);
            EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-REG %s val %ls type=%lu dword=%lu",
                     tag, name[0] ? name : L"(default)",
                     (unsigned long)typ, (unsigned long)v);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-REG %s val %ls type=%lu len=%lu",
                     tag, name[0] ? name : L"(default)",
                     (unsigned long)typ, (unsigned long)dlen);
        }
    }
    for (i = 0; i < 32; i++) {
        wchar_t name[160]; DWORD nlen = 160;
        if (RegEnumKeyExW(hk, i, name, &nlen, NULL, NULL,
                          NULL, NULL) != 0) break;
        EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-REG %s subkey %ls",
                 tag, name);
    }
    RegCloseKey(hk);
}

static void Slopen223(FILE *f, const char *tag)
{
    typedef long (WINAPI *PFN_Open223)(void **);
    typedef long (WINAPI *PFN_Close223)(void *);
    HMODULE hSlc = LoadLibraryW(L"slc.dll");
    PFN_Open223 pOpen = hSlc ? (PFN_Open223)
        GetProcAddress(hSlc, "SLOpen") : NULL;
    PFN_Close223 pClose = hSlc ? (PFN_Close223)
        GetProcAddress(hSlc, "SLClose") : NULL;
    void *hSL = NULL;
    long hr = -1; DWORD seh = 0;
    DWORD pidBefore = 0, pidAfter = 0;
    ULONGLONG t0, t1;
    SvcState223(f, tag, L"sppsvc", &pidBefore);
    t0 = GetTickCount64();
    if (pOpen != NULL) {
        __try { hr = pOpen(&hSL); }
        __except (seh = GetExceptionCode(),
                  EXCEPTION_EXECUTE_HANDLER) {
            hr = (long)seh;
        }
    }
    t1 = GetTickCount64();
    SvcState223(f, tag, L"sppsvc", &pidAfter);
    EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-SLOPEN %s hr=0x%08lX h=%s seh=0x%08lX ms=%llu sppsvc-pid-before=%lu after=%lu",
             tag, (unsigned long)hr, hSL ? "ok" : "null",
             (unsigned long)seh,
             (unsigned long long)(t1 - t0),
             (unsigned long)pidBefore,
             (unsigned long)pidAfter);
    if (hSL != NULL && pClose != NULL) pClose(hSL);
    if (hSlc != NULL) FreeLibrary(hSlc);
}

static void WmiQuery223(FILE *f, void *ns, const char *tag,
                        const WCHAR *wql,
                        const WCHAR *prop1,
                        const WCHAR *prop2)
{
    typedef HRESULT (WINAPI *PFN_Query223)(void *,
        const WCHAR *, const WCHAR *, long, void *,
        void **);
    typedef HRESULT (WINAPI *PFN_Next223)(void *, long,
        unsigned long, void **, unsigned long *);
    typedef HRESULT (WINAPI *PFN_Get223)(void *,
        const WCHAR *, long, VARIANT *, long *, long *);
    void *en = NULL;
    HRESULT hr = ((PFN_Query223)(*(void ***)ns)[20])(ns,
        L"WQL", wql, 0x20, NULL, &en);
    EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-WMI %s query hr=0x%08X enum=%s",
             tag, (unsigned int)hr, en ? "nonnull" : "null");
    if (en == NULL) return;
    {
        void *obj = NULL; unsigned long got = 0;
        HRESULT hrN = ((PFN_Next223)(*(void ***)en)[4])(en,
            15000, 1, &obj, &got);
        EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-WMI %s next hr=0x%08X got=%lu obj=%s",
                 tag, (unsigned int)hrN, got,
                 obj ? "nonnull" : "null");
        if (obj != NULL) {
            const WCHAR *props[2];
            int i;
            props[0] = prop1; props[1] = prop2;
            for (i = 0; i < 2; i++) {
                VARIANT v; HRESULT hrG;
                if (props[i] == NULL) continue;
                VariantInit(&v);
                hrG = ((PFN_Get223)(*(void ***)obj)[4])(obj,
                    props[i], 0, &v, NULL, NULL);
                EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-WMI %s prop %ls hr=0x%08X vt=%u val=%ls",
                         tag, props[i], (unsigned int)hrG,
                         (unsigned)v.vt,
                         (hrG == 0 && v.vt == VT_BSTR &&
                          v.bstrVal) ? v.bstrVal : L"(none)");
                VariantClear(&v);
            }
            ((IUnknown *)obj)->lpVtbl->Release(
                (IUnknown *)obj);
        }
        ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
    }
}

static void RunSpp223(FILE *f)
{
    static const GUID kSppProv223 = {
        0x6ACB028E, 0x48C0, 0x4A44,
        {0x96, 0x4C, 0xE1, 0x45, 0x67, 0xC5, 0x78, 0xBA}};
    static const GUID kOsppProv223 = {
        0x9E390D9E, 0x7641, 0x4819,
        {0xBF, 0x38, 0x8E, 0xEE, 0x08, 0x96, 0x46, 0x81}};
    static const GUID kIidUnk223 = {
        0x00000000, 0x0000, 0x0000,
        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
    struct Proc219 pc;
    EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    Slopen223(f, "before");
    /* provider CLSID registry census, three views */
    RegCensus223(f, "sppprov-clsid",
        L"SOFTWARE\\Classes\\CLSID\\{6ACB028E-48C0-4A44-964C-E14567C578BA}");
    RegCensus223(f, "sppprov-inproc",
        L"SOFTWARE\\Classes\\CLSID\\{6ACB028E-48C0-4A44-964C-E14567C578BA}\\InprocServer32");
    RegCensus223(f, "sppprov-wow",
        L"SOFTWARE\\WOW6432Node\\Classes\\CLSID\\{6ACB028E-48C0-4A44-964C-E14567C578BA}\\InprocServer32");
    RegCensus223(f, "sppprov-clswow",
        L"SOFTWARE\\Classes\\WOW6432Node\\CLSID\\{6ACB028E-48C0-4A44-964C-E14567C578BA}\\InprocServer32");
    RegCensus223(f, "osppprov-inproc",
        L"SOFTWARE\\Classes\\CLSID\\{9E390D9E-7641-4819-BF38-8EEE08964681}\\InprocServer32");
    RegCensus223(f, "osppprov-wow",
        L"SOFTWARE\\WOW6432Node\\Classes\\CLSID\\{9E390D9E-7641-4819-BF38-8EEE08964681}\\InprocServer32");
    /* host DLL load + in-proc activation (probe = SYSTEM;
     * WMI host is NetworkService -- contrast is data) */
    {
        HMODULE h1 = LoadLibraryW(
            L"X:\\Windows\\System32\\sppwmi.dll");
        DWORD gle1 = GetLastError();
        void *gco = h1 ? (void *)GetProcAddress(h1,
            "DllGetClassObject") : NULL;
        EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-DLL sppwmi load=%s gle=%lu DllGetClassObject=%s",
                 h1 ? "ok" : "null", (unsigned long)gle1,
                 gco ? "ok" : "null");
        if (h1 != NULL) FreeLibrary(h1);
    }
    {
        void *obj = NULL;
        HRESULT hr = CoCreateInstance(&kSppProv223, NULL,
            CLSCTX_INPROC_SERVER, &kIidUnk223, &obj);
        EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-COCREATE sppprov inproc hr=0x%08X obj=%s",
                 (unsigned int)hr, obj ? "nonnull" : "null");
        if (obj != NULL)
            ((IUnknown *)obj)->lpVtbl->Release(
                (IUnknown *)obj);
    }
    {
        void *obj = NULL;
        HRESULT hr = CoCreateInstance(&kOsppProv223, NULL,
            CLSCTX_INPROC_SERVER, &kIidUnk223, &obj);
        EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-COCREATE osppprov inproc hr=0x%08X obj=%s",
                 (unsigned int)hr, obj ? "nonnull" : "null");
        if (obj != NULL)
            ((IUnknown *)obj)->lpVtbl->Release(
                (IUnknown *)obj);
    }
    ProcCensus219(f, "SPP223-WMIPRVSE", L"WmiPrvSE.exe",
                  0, &pc);
    /* WMI queries: ordinary class vs SPP/OSPP classes */
    {
        static const GUID kLoc223 = {
            0x4590F811, 0x1D3A, 0x11D0,
            {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E,
             0x24}};
        static const GUID kIidLoc223 = {
            0xDC12A687, 0x737F, 0x11CF,
            {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E,
             0x24}};
        typedef HRESULT (WINAPI *PFN_Conn223)(void *,
            const WCHAR *, const WCHAR *, const WCHAR *,
            const WCHAR *, long, const WCHAR *, void *,
            void **);
        void *loc = NULL, *ns = NULL;
        HRESULT hr = CoCreateInstance(&kLoc223, NULL,
            CLSCTX_INPROC_SERVER, &kIidLoc223, &loc);
        EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-WMI locator hr=0x%08X obj=%s",
                 (unsigned int)hr, loc ? "nonnull" : "null");
        if (loc != NULL) {
            hr = ((PFN_Conn223)(*(void ***)loc)[3])(loc,
                L"ROOT\\CIMV2", NULL, NULL, NULL, 0, NULL,
                NULL, &ns);
            EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-WMI connect hr=0x%08X ns=%s",
                     (unsigned int)hr,
                     ns ? "nonnull" : "null");
            if (ns != NULL) {
                WmiQuery223(f, ns, "os",
                    L"SELECT Caption,Version FROM Win32_OperatingSystem",
                    L"Caption", L"Version");
                WmiQuery223(f, ns, "prov-spp",
                    L"SELECT Name,ClsId,HostingModel FROM __Win32Provider WHERE Name='SppProvider'",
                    L"ClsId", L"HostingModel");
                WmiQuery223(f, ns, "prov-ospp",
                    L"SELECT Name,ClsId,HostingModel FROM __Win32Provider WHERE Name='OSppProvider'",
                    L"ClsId", L"HostingModel");
                WmiQuery223(f, ns, "svc-spp",
                    L"SELECT * FROM SoftwareLicensingService",
                    L"Version", NULL);
                WmiQuery223(f, ns, "svc-ospp",
                    L"SELECT * FROM OfficeSoftwareProtectionService",
                    L"Version", NULL);
                ((IUnknown *)ns)->lpVtbl->Release(
                    (IUnknown *)ns);
            }
            ((IUnknown *)loc)->lpVtbl->Release(
                (IUnknown *)loc);
        }
    }
    /* osppsvc foreground discrimination */
    SvcState223(f, "ospp-before", L"osppsvc", NULL);
    {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
            SC_MANAGER_CONNECT);
        SC_HANDLE s = scm ? OpenServiceW(scm, L"osppsvc",
            SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
        BOOL started = FALSE;
        DWORD gle = GetLastError();
        if (s != NULL) {
            started = StartServiceW(s, 0, NULL);
            gle = GetLastError();
            CloseServiceHandle(s);
        }
        if (scm != NULL) CloseServiceHandle(scm);
        EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-OSPP-START started=%d gle=%lu",
                 started ? 1 : 0, (unsigned long)gle);
    }
    SvcState223(f, "ospp-immediate", L"osppsvc", NULL);
    ProcCensus219(f, "SPP223-OSPPSVC-0", L"OSPPSVC.EXE",
                  0, &pc);
    Sleep(15000);
    SvcState223(f, "ospp-15s", L"osppsvc", NULL);
    ProcCensus219(f, "SPP223-OSPPSVC-15", L"OSPPSVC.EXE",
                  15, &pc);
    {
        wchar_t pat[MAX_PATH];
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP223-OSPP-STORE", pat);
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\cache\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP223-OSPP-CACHE", pat);
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\tokens\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP223-OSPP-TOKENS", pat);
    }
    /* Application event-source census (legacy API) */
    {
        HANDLE hLog = OpenEventLogW(NULL, L"Application");
        DWORD gle = GetLastError();
        int scanned = 0, matched = 0, shown = 0;
        EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-EVTLOG open=%s gle=%lu",
                 hLog ? "ok" : "null", (unsigned long)gle);
        if (hLog != NULL) {
            static unsigned char buf[65536];
            DWORD read = 0, need = 0;
            while (scanned < 2000 &&
                   ReadEventLogW(hLog,
                       EVENTLOG_BACKWARDS_READ |
                       EVENTLOG_SEQUENTIAL_READ,
                       0, buf, sizeof(buf), &read, &need)) {
                DWORD off = 0;
                while (off + sizeof(EVENTLOGRECORD) <= read) {
                    EVENTLOGRECORD *rec =
                        (EVENTLOGRECORD *)(buf + off);
                    const WCHAR *src;
                    wchar_t low[128];
                    int i;
                    if (rec->Length == 0) break;
                    src = (const WCHAR *)((unsigned char *)
                        rec + sizeof(EVENTLOGRECORD));
                    for (i = 0; src[i] && i < 127; i++)
                        low[i] = (wchar_t)towlower(src[i]);
                    low[i] = 0;
                    scanned++;
                    if (wcsstr(low, L"ospp") ||
                        wcsstr(low, L"office") ||
                        wcsstr(low, L"spp") ||
                        wcsstr(low, L"licens")) {
                        matched++;
                        if (shown < 10) {
                            shown++;
                            EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-EVTLOG match src=%ls id=%lu type=%u time=%lu",
                                     src,
                                     (unsigned long)(rec->EventID & 0xFFFF),
                                     (unsigned)rec->EventType,
                                     (unsigned long)rec->TimeGenerated);
                        }
                    }
                    off += rec->Length;
                }
                if (read == 0) break;
            }
            EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-EVTLOG scanned=%d matched=%d gle=%lu",
                     scanned, matched,
                     (unsigned long)GetLastError());
            CloseEventLog(hLog);
        }
    }
    Slopen223(f, "after-ospp");
    EmitLang(f, "COM-PROBE-TF-SPP223 SPP223-DONE");
}

/* Repair-208ar (SPP224): run 404 SPP223 -- provider body
 * all green in-proc (SYSTEM probe) yet WMI queries fail
 * host-side: SoftwareLicensingService 0x80041013,
 * Win32_OperatingSystem 0x80041003 ACCESS_DENIED,
 * WmiPrvSE running with no spp module. Offline 208ar:
 * CIMOM registry install vs PE base vs PE final differs
 * only in Autorecover MOFs list (mofcomp covers); the
 * namespace security descriptor lives in the wbem
 * Repository OBJECTS.DATA (PE 17.3MB vs install 24.1MB),
 * not the registry -- so read it back in-PE via
 * __SystemSecurity GetSecurityDescriptor. ospp64: slim
 * pkg (pinned SHA256) carries the full ospp64 set,
 * OSPPWMI.DLL is PE32+ importing osppc/osppcext from
 * its own directory, MOF byte-identical to ospp32;
 * 208ar stages it to Program Files\Common Files\...
 * (mirror of ospp32 staging) + 64-bit CLSID seed, and
 * SPP224 CoCreates it to discriminate. osppsvc: full
 * module census (plugin DLLs?) + tokens-dir pre-create
 * contrast (session-only). sppsvc: ALPC/pipe handle
 * census (PPL denial recorded, not fatal). */
static void TokCensus224(FILE *f, const char *tag, DWORD pid)
{
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                            FALSE, pid);
    DWORD gleP = GetLastError();
    HANDLE ht = NULL;
    DWORD gleT = 0;
    wchar_t user[256] = L"(none)", dom[256] = L"(none)";
    DWORD session = 0xFFFFFFFF, integ = 0, privN = 0, privEn = 0;
    if (hp != NULL) {
        if (!OpenProcessToken(hp, TOKEN_QUERY, &ht))
            gleT = GetLastError();
    }
    if (ht != NULL) {
        unsigned char buf[1024]; DWORD need = 0;
        if (GetTokenInformation(ht, TokenUser, buf,
                sizeof(buf), &need)) {
            SID *sid = (SID *)((TOKEN_USER *)buf)->User.Sid;
            DWORD ul = 256, dl = 256; SID_NAME_USE use;
            LookupAccountSidW(NULL, sid, user, &ul, dom, &dl,
                              &use);
        }
        need = 0;
        if (GetTokenInformation(ht, TokenSessionId, &session,
                sizeof(session), &need)) { }
        need = 0;
        if (GetTokenInformation(ht, TokenIntegrityLevel, buf,
                sizeof(buf), &need)) {
            SID *sid = (SID *)((TOKEN_MANDATORY_LABEL *)buf)
                           ->Label.Sid;
            unsigned char *cnt = GetSidSubAuthorityCount(sid);
            if (cnt != NULL && *cnt > 0)
                integ = *GetSidSubAuthority(sid, *cnt - 1);
        }
        need = 0;
        if (GetTokenInformation(ht, TokenPrivileges, buf,
                sizeof(buf), &need)) {
            TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)buf;
            DWORD i;
            privN = tp->PrivilegeCount;
            for (i = 0; i < tp->PrivilegeCount; i++)
                if (tp->Privileges[i].Attributes &
                    SE_PRIVILEGE_ENABLED) privEn++;
        }
        CloseHandle(ht);
    }
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-TOKEN %s pid=%lu openproc-gle=%lu opentok-gle=%lu user=%ls\\%ls session=%lu integrity=0x%lX priv=%lu/%lu",
             tag, (unsigned long)pid, (unsigned long)gleP,
             (unsigned long)gleT, dom, user,
             (unsigned long)session, (unsigned long)integ,
             (unsigned long)privEn, (unsigned long)privN);
    if (hp != NULL) CloseHandle(hp);
}

static void ProcTok224(FILE *f, const char *tag,
                       const WCHAR *exe)
{
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe; int found = 0;
    if (snap == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-PROC %s snap=0 gle=%lu",
                 tag, (unsigned long)GetLastError());
        return;
    }
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exe) != 0) continue;
            found++;
            EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-PROC %s pid=%lu parent=%lu threads=%lu",
                     tag, (unsigned long)pe.th32ProcessID,
                     (unsigned long)pe.th32ParentProcessID,
                     (unsigned long)pe.cntThreads);
            TokCensus224(f, tag, pe.th32ProcessID);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-PROC %s found=%d",
             tag, found);
}

static void WmiQuery224(FILE *f, void *ns, const char *tag,
                        const WCHAR *wql,
                        const WCHAR *prop1)
{
    typedef HRESULT (WINAPI *PFN_Query224)(void *,
        const WCHAR *, const WCHAR *, long, void *,
        void **);
    typedef HRESULT (WINAPI *PFN_Next224)(void *, long,
        unsigned long, void **, unsigned long *);
    typedef HRESULT (WINAPI *PFN_Get224)(void *,
        const WCHAR *, long, VARIANT *, long *, long *);
    void *en = NULL;
    HRESULT hr = ((PFN_Query224)(*(void ***)ns)[20])(ns,
        L"WQL", wql, 0x20, NULL, &en);
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-WMI %s query hr=0x%08X enum=%s",
             tag, (unsigned int)hr, en ? "nonnull" : "null");
    if (en == NULL) return;
    {
        void *obj = NULL; unsigned long got = 0;
        HRESULT hrN = ((PFN_Next224)(*(void ***)en)[4])(en,
            8000, 1, &obj, &got);
        EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-WMI %s next hr=0x%08X got=%lu obj=%s",
                 tag, (unsigned int)hrN, got,
                 obj ? "nonnull" : "null");
        if (obj != NULL) {
            if (prop1 != NULL) {
                VARIANT v; HRESULT hrG;
                VariantInit(&v);
                hrG = ((PFN_Get224)(*(void ***)obj)[4])(obj,
                    prop1, 0, &v, NULL, NULL);
                EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-WMI %s prop %ls hr=0x%08X vt=%u val=%ls",
                         tag, prop1, (unsigned int)hrG,
                         (unsigned)v.vt,
                         (hrG == 0 && v.vt == VT_BSTR &&
                          v.bstrVal) ? v.bstrVal : L"(none)");
                VariantClear(&v);
            }
            ((IUnknown *)obj)->lpVtbl->Release(
                (IUnknown *)obj);
        }
        ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
    }
}

static void WmiSecDesc224(FILE *f, void *ns, const char *tag)
{
    /* IWbemServices slots: GetObject=6, ExecMethod=24.
     * __SystemSecurity=@ GetSecurityDescriptor returns
     * out-param SD as VT_ARRAY|VT_UI1 (namespace ACL). */
    typedef HRESULT (WINAPI *PFN_GetObj224)(void *,
        const WCHAR *, long, void *, void **, void **);
    typedef HRESULT (WINAPI *PFN_Exec224)(void *,
        const WCHAR *, const WCHAR *, long, void *,
        void *, void **, void **);
    typedef HRESULT (WINAPI *PFN_Get224)(void *,
        const WCHAR *, long, VARIANT *, long *, long *);
    void *obj = NULL, *out = NULL;
    HRESULT hr = ((PFN_GetObj224)(*(void ***)ns)[6])(ns,
        L"__SystemSecurity=@", 0, NULL, &obj, NULL);
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-NSSEC %s getobject hr=0x%08X obj=%s",
             tag, (unsigned int)hr, obj ? "nonnull" : "null");
    if (obj != NULL)
        ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
    hr = ((PFN_Exec224)(*(void ***)ns)[24])(ns,
        L"__SystemSecurity=@", L"GetSecurityDescriptor",
        0, NULL, NULL, &out, NULL);
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-NSSEC %s execmethod hr=0x%08X out=%s",
             tag, (unsigned int)hr, out ? "nonnull" : "null");
    if (out == NULL) return;
    {
        VARIANT v; HRESULT hrG;
        VariantInit(&v);
        hrG = ((PFN_Get224)(*(void ***)out)[4])(out, L"SD",
            0, &v, NULL, NULL);
        EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-NSSEC %s SD hr=0x%08X vt=0x%X",
                 tag, (unsigned int)hrG, (unsigned)v.vt);
        if (hrG == 0 && (v.vt & VT_ARRAY) && v.parray) {
            LONG lo = 0, hi = -1;
            if (SafeArrayGetLBound(v.parray, 1, &lo) == 0 &&
                SafeArrayGetUBound(v.parray, 1, &hi) == 0) {
                unsigned char *data = NULL;
                long n = hi - lo + 1, i, shown;
                char hex[600];
                EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-NSSEC %s SD len=%ld",
                         tag, n);
                if (SafeArrayAccessData(v.parray,
                        (void **)&data) == 0 && data) {
                    shown = n > 200 ? 200 : n;
                    hex[0] = 0;
                    for (i = 0; i < shown; i++) {
                        char b[4];
                        snprintf(b, sizeof(b), "%02X",
                                 data[i]);
                        strcat(hex, b);
                    }
                    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-NSSEC %s SDhex=%s",
                             tag, hex);
                    SafeArrayUnaccessData(v.parray);
                }
            }
        }
        VariantClear(&v);
        VariantInit(&v);
        hrG = ((PFN_Get224)(*(void ***)out)[4])(out,
            L"ReturnValue", 0, &v, NULL, NULL);
        EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-NSSEC %s returnvalue hr=0x%08X vt=%u val=%ld",
                 tag, (unsigned int)hrG, (unsigned)v.vt,
                 v.vt == VT_I4 ? (long)v.lVal : -1L);
        VariantClear(&v);
        ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
    }
}

static void ModCensus224(FILE *f, const char *tag,
                         const WCHAR *exe)
{
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe; int found = 0;
    if (snap == INVALID_HANDLE_VALUE) return;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            HANDLE msnap; MODULEENTRY32W me;
            int total = 0, objs = 0, ppc = 0, pext = 0;
            if (_wcsicmp(pe.szExeFile, exe) != 0) continue;
            found++;
            msnap = CreateToolhelp32Snapshot(
                TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                pe.th32ProcessID);
            if (msnap == INVALID_HANDLE_VALUE) {
                EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-MODS %s pid=%lu modsnap=0 gle=%lu",
                         tag,
                         (unsigned long)pe.th32ProcessID,
                         (unsigned long)GetLastError());
                continue;
            }
            me.dwSize = sizeof(me);
            if (Module32FirstW(msnap, &me)) {
                do {
                    wchar_t low[MAX_PATH]; int i;
                    total++;
                    for (i = 0; me.szModule[i] &&
                         i < MAX_PATH - 1; i++)
                        low[i] = (wchar_t)towlower(
                            me.szModule[i]);
                    low[i] = 0;
                    if (wcsstr(low, L"osppobjs")) objs++;
                    if (wcsstr(low, L"osppc.dll")) ppc++;
                    if (wcsstr(low, L"osppcext")) pext++;
                    if (total <= 80)
                        EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-MODS %s pid=%lu mod=%ls",
                                 tag,
                                 (unsigned long)
                                     pe.th32ProcessID,
                                 me.szModule);
                } while (Module32NextW(msnap, &me));
            }
            CloseHandle(msnap);
            EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-MODS %s pid=%lu modules=%d osppobjs=%d osppc=%d osppcext=%d",
                     tag, (unsigned long)pe.th32ProcessID,
                     total, objs, ppc, pext);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-MODS %s found=%d",
             tag, found);
}

static DWORD SvcPid224(const WCHAR *name, DWORD *stateOut)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_STATUS) : NULL;
    DWORD state = 0, pid = 0;
    if (s != NULL) {
        unsigned char ss[256]; DWORD need = 0;
        if (QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO,
                ss, sizeof(ss), &need)) {
            DWORD *dw = (DWORD *)ss;
            state = dw[1]; pid = dw[7];
        }
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
    if (stateOut != NULL) *stateOut = state;
    return pid;
}

static void OsppRun224(FILE *f, const char *tag)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, L"osppsvc",
        SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
    BOOL started = FALSE; DWORD gle = GetLastError();
    int i; DWORD state = 0;
    if (s != NULL) {
        started = StartServiceW(s, 0, NULL);
        gle = GetLastError();
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-OSPP %s start started=%d gle=%lu",
             tag, started ? 1 : 0, (unsigned long)gle);
    ModCensus224(f, tag, L"OSPPSVC.EXE");
    Sleep(5000);
    ModCensus224(f, tag, L"OSPPSVC.EXE");
    for (i = 0; i < 10; i++) {
        SvcPid224(L"osppsvc", &state);
        if (state == 1) break;
        Sleep(2000);
    }
    SvcState223(f, tag, L"osppsvc", NULL);
    {
        wchar_t pat[MAX_PATH];
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP224-OSPP-STORE", pat);
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\cache\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP224-OSPP-CACHE", pat);
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\tokens\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP224-OSPP-TOKENS", pat);
    }
}

static void SppHandles224(FILE *f)
{
    /* Narrow: sppsvc ALPC/pipe endpoint census via
     * SystemExtendedHandleInformation (class 64). PPL
     * may deny OpenProcess/DuplicateHandle -- gle is
     * the evidence, never fatal. */
    typedef long (WINAPI *PFN_QSI224)(int, void *,
        unsigned long, unsigned long *);
    typedef long (WINAPI *PFN_QO224)(HANDLE, int, void *,
        unsigned long, unsigned long *);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    PFN_QSI224 pQsi = nt ? (PFN_QSI224)GetProcAddress(
        nt, "NtQuerySystemInformation") : NULL;
    PFN_QO224 pQo = nt ? (PFN_QO224)GetProcAddress(
        nt, "NtQueryObject") : NULL;
    DWORD pid = SvcPid224(L"sppsvc", NULL);
    HANDLE hp;
    unsigned char *buf = NULL;
    unsigned long cap = 1 << 20, need = 0;
    long st = -1;
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-HANDLES sppsvc pid=%lu qsi=%s qo=%s",
             (unsigned long)pid, pQsi ? "ok" : "null",
             pQo ? "ok" : "null");
    if (pid == 0 || pQsi == NULL) return;
    hp = OpenProcess(PROCESS_DUP_HANDLE |
                     PROCESS_QUERY_LIMITED_INFORMATION,
                     FALSE, pid);
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-HANDLES openprocess=%s gle=%lu",
             hp ? "ok" : "null",
             (unsigned long)GetLastError());
    for (;;) {
        free(buf);
        buf = (unsigned char *)malloc(cap);
        if (buf == NULL) return;
        st = pQsi(64, buf, cap, &need);
        if (st != (long)0xC0000004L) break;
        cap = need + 65536;
        if (cap > (64UL << 20)) break;
    }
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-HANDLES qsi status=0x%08lX cap=%lu",
             (unsigned long)st, cap);
    if (st != 0) { free(buf); if (hp) CloseHandle(hp); return; }
    {
        ULONG_PTR total = *(ULONG_PTR *)buf;
        unsigned char *ent = buf + 2 * sizeof(ULONG_PTR);
        size_t esz = sizeof(void *) * 3 + 4 + 2 + 2 + 4 + 4;
        ULONG_PTR i; int mine = 0, tried = 0, dupFail = 0;
        int alpc = 0, file = 0, shown = 0;
        for (i = 0; i < total; i++) {
            unsigned char *e = ent + i * esz;
            ULONG_PTR epid = *(ULONG_PTR *)(e +
                sizeof(void *));
            ULONG_PTR hval;
            HANDLE dup = NULL;
            unsigned char tbuf[512];
            unsigned long tneed = 0;
            long tst;
            wchar_t tname[64] = L"";
            if (epid != (ULONG_PTR)pid) continue;
            mine++;
            if (hp == NULL || tried >= 300) continue;
            hval = *(ULONG_PTR *)(e + 2 * sizeof(void *));
            tried++;
            if (!DuplicateHandle(hp, (HANDLE)hval,
                    GetCurrentProcess(), &dup, 0, FALSE,
                    DUPLICATE_SAME_ACCESS)) {
                dupFail++;
                continue;
            }
            tst = pQo ? pQo(dup, 2, tbuf, sizeof(tbuf),
                            &tneed) : -1;
            if (tst == 0) {
                /* OBJECT_TYPE_INFORMATION: TypeName first
                 * (UNICODE_STRING layout, hand-declared:
                 * windows.h does not carry the type) */
                struct Us224 { unsigned short Length;
                    unsigned short MaximumLength;
                    wchar_t *Buffer; } *us =
                    (struct Us224 *)tbuf;
                if (us->Buffer && us->Length > 0 &&
                    us->Length < 120) {
                    memcpy(tname, us->Buffer, us->Length);
                    tname[us->Length / 2] = 0;
                }
            }
            if (_wcsicmp(tname, L"ALPC Port") == 0) alpc++;
            if (_wcsicmp(tname, L"File") == 0) file++;
            if (shown < 40 &&
                (_wcsicmp(tname, L"ALPC Port") == 0 ||
                 _wcsicmp(tname, L"File") == 0)) {
                unsigned char nbuf[1024];
                unsigned long nneed = 0;
                long nst = pQo ? pQo(dup, 1, nbuf,
                    sizeof(nbuf), &nneed) : -1;
                wchar_t oname[256] = L"(none)";
                if (nst == 0) {
                    struct Us224 { unsigned short Length;
                        unsigned short MaximumLength;
                        wchar_t *Buffer; } *us =
                        (struct Us224 *)nbuf;
                    if (us->Buffer && us->Length > 0 &&
                        us->Length < 500) {
                        memcpy(oname, us->Buffer,
                               us->Length);
                        oname[us->Length / 2] = 0;
                    }
                }
                if (nst == 0 && oname[0] != 0) {
                    shown++;
                    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-HANDLES h=0x%llX type=%ls name=%ls",
                             (unsigned long long)hval,
                             tname, oname);
                }
            }
            CloseHandle(dup);
        }
        EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-HANDLES mine=%d tried=%d dupfail=%d alpc=%d file=%d shown=%d",
                 mine, tried, dupFail, alpc, file, shown);
    }
    free(buf);
    if (hp != NULL) CloseHandle(hp);
}

/* Repair-208as (SPP225): run 405 -- WMI provider-host
 * generic layer failure (CIMWin32 0x80041003, SPP/OSPP
 * 0x80041013, repository reads fine), osppsvc plugin
 * DLLs never load, sppsvc OpenProcess gle=5.
 * Offline 208as (spp225-offline/FINDINGS.txt):
 *  - DCOM: Microsoft\Ole + WBEM AppID {8BC3F05E-...}
 *    (LocalService=winmgmt, LaunchPermission) identical
 *    install vs PE base; Classes\AppID 535 vs 143 but
 *    common entries 0 diffs -> no AppID copy evidence.
 *  - osppsvc: OSPPSVC.EXE strings carry ManifestFile
 *    AND PluginFile; seed only ever wrote ManifestFile
 *    (Windows SPP Modules shape carries both). 208as
 *    seeds PluginFile both views + readback assert.
 *  - __SystemSecurity GetSecurityDescriptor([out] SD[])
 *    / GetSD([out] SD[]): run405 exec hr=0 rv=0 but
 *    Get("SD") 0x80041002 -> enumerate out-param names.
 * SPP225: DCOM local-server activation grading, proxy
 * blanket + provider-registration queries, NSSEC
 * alternate read, WMI-Activity/Application event log,
 * WmiPrvSE/winmgmt cmdlines; osppsvc Plugins census
 * both views, service config, plugin DLL manual load
 * (ospp64 here, ospp32 in x86 arm), cert-store counts,
 * module poll during run; sppsvc handles after
 * SeDebugPrivilege + full-table pid filter. */
static void RegTree225(FILE *f, const char *tag,
                       const WCHAR *path, int depth)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                            KEY_READ, &hk);
    DWORD i;
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-REG %s open=%ld depth=%d path=%ls",
             tag, (long)rc, depth, path);
    if (hk == NULL) return;
    for (i = 0; i < 24; i++) {
        wchar_t name[160]; DWORD nlen = 160;
        unsigned char data[1024]; DWORD dlen = sizeof(data);
        DWORD typ = 0;
        if (RegEnumValueW(hk, i, name, &nlen, NULL, &typ,
                          data, &dlen) != 0) break;
        if (typ == 1 || typ == 2 || typ == 7) {
            ((wchar_t *)data)[(dlen / 2 < 511) ?
                dlen / 2 : 511] = 0;
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-REG %s val %ls type=%lu data=%.200ls",
                     tag, name[0] ? name : L"(default)",
                     (unsigned long)typ, (wchar_t *)data);
        } else if (typ == 4 && dlen >= 4) {
            DWORD v = 0; memcpy(&v, data, 4);
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-REG %s val %ls type=%lu dword=%lu",
                     tag, name[0] ? name : L"(default)",
                     (unsigned long)typ, (unsigned long)v);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-REG %s val %ls type=%lu len=%lu",
                     tag, name[0] ? name : L"(default)",
                     (unsigned long)typ, (unsigned long)dlen);
        }
    }
    if (depth > 0) {
        for (i = 0; i < 24; i++) {
            wchar_t name[200]; DWORD nlen = 200;
            wchar_t sub[640];
            if (RegEnumKeyExW(hk, i, name, &nlen, NULL,
                              NULL, NULL, NULL) != 0) break;
            _snwprintf(sub, 639, L"%s\\%s", path, name);
            sub[639] = 0;
            RegTree225(f, tag, sub, depth - 1);
        }
    }
    RegCloseKey(hk);
}

static void SvcConfig225(FILE *f, const WCHAR *name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS) : NULL;
    unsigned char buf[4096]; DWORD need = 0;
    BOOL ok = FALSE; DWORD gle = GetLastError();
    if (s != NULL) {
        ok = QueryServiceConfigW(s,
            (QUERY_SERVICE_CONFIGW *)buf, sizeof(buf), &need);
        gle = GetLastError();
    }
    if (ok) {
        QUERY_SERVICE_CONFIGW *qc =
            (QUERY_SERVICE_CONFIGW *)buf;
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-SVCCFG %ls type=%lu start=%lu errctl=%lu image=%ls account=%ls deps=%ls",
                 name, (unsigned long)qc->dwServiceType,
                 (unsigned long)qc->dwStartType,
                 (unsigned long)qc->dwErrorControl,
                 qc->lpBinaryPathName ?
                     qc->lpBinaryPathName : L"(null)",
                 qc->lpServiceStartName ?
                     qc->lpServiceStartName : L"(null)",
                 qc->lpDependencies ?
                     qc->lpDependencies : L"(null)");
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-SVCCFG %ls ok=0 gle=%lu need=%lu",
                 name, (unsigned long)gle,
                 (unsigned long)need);
    }
    if (s != NULL) CloseServiceHandle(s);
    if (scm != NULL) CloseServiceHandle(scm);
}

static void ProcCmd225(FILE *f, const char *tag,
                       const WCHAR *exe)
{
    typedef long (WINAPI *PFN_QIP225)(HANDLE, int, void *,
        unsigned long, unsigned long *);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    PFN_QIP225 pQip = nt ? (PFN_QIP225)GetProcAddress(
        nt, "NtQueryInformationProcess") : NULL;
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe; int found = 0;
    if (snap == INVALID_HANDLE_VALUE) return;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            HANDLE hp; unsigned char buf[2048];
            unsigned long need = 0; long st = -1;
            wchar_t cmd[512] = L"(none)";
            if (_wcsicmp(pe.szExeFile, exe) != 0) continue;
            found++;
            hp = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                pe.th32ProcessID);
            if (hp != NULL && pQip != NULL) {
                /* ProcessCommandLine = 60 (Win8.1+) */
                st = pQip(hp, 60, buf, sizeof(buf), &need);
                if (st == 0) {
                    struct Us225 { unsigned short Length;
                        unsigned short MaximumLength;
                        wchar_t *Buffer; } *us =
                        (struct Us225 *)buf;
                    if (us->Buffer && us->Length > 0 &&
                        us->Length < 1000) {
                        memcpy(cmd, us->Buffer,
                               us->Length);
                        cmd[us->Length / 2] = 0;
                    }
                }
            }
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-CMD %s pid=%lu parent=%lu open=%s qip=0x%08lX cmd=%.300ls",
                     tag, (unsigned long)pe.th32ProcessID,
                     (unsigned long)pe.th32ParentProcessID,
                     hp ? "ok" : "null",
                     (unsigned long)st, cmd);
            if (hp != NULL) CloseHandle(hp);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-CMD %s found=%d",
             tag, found);
}

static void Evt225(FILE *f, const char *tag,
                   const WCHAR *channel,
                   const WCHAR *query, int maxEv)
{
    typedef void *(WINAPI *PFN_EvtQ225)(void *,
        const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *PFN_EvtN225)(void *, DWORD,
        void **, DWORD, DWORD, DWORD *);
    typedef BOOL (WINAPI *PFN_EvtR225)(void *, void *,
        DWORD, DWORD, void *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *PFN_EvtC225)(void *);
    HMODULE hw = LoadLibraryW(L"wevtapi.dll");
    PFN_EvtQ225 pQ = hw ? (PFN_EvtQ225)GetProcAddress(
        hw, "EvtQuery") : NULL;
    PFN_EvtN225 pN = hw ? (PFN_EvtN225)GetProcAddress(
        hw, "EvtNext") : NULL;
    PFN_EvtR225 pR = hw ? (PFN_EvtR225)GetProcAddress(
        hw, "EvtRender") : NULL;
    PFN_EvtC225 pC = hw ? (PFN_EvtC225)GetProcAddress(
        hw, "EvtClose") : NULL;
    void *hq = NULL; DWORD gle = 0; int shown = 0;
    if (pQ != NULL) {
        hq = pQ(NULL, channel, query,
                0x201 /*ChannelPath|ReverseDirection*/);
        gle = GetLastError();
    }
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-EVT %s chan=%ls query=%s h=%s gle=%lu",
             tag, channel, query ? "set" : "null",
             hq ? "ok" : "null", (unsigned long)gle);
    while (hq != NULL && pN != NULL && shown < maxEv) {
        void *hev = NULL; DWORD ret = 0;
        wchar_t xml[4096]; DWORD used = 0, props = 0;
        const wchar_t *prov, *eid, *tc;
        wchar_t provS[128] = L"?", eidS[32] = L"?";
        wchar_t tcS[64] = L"?";
        if (!pN(hq, 1, &hev, 3000, 0, &ret) ||
            ret != 1 || hev == NULL) {
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-EVT %s next-end gle=%lu shown=%d",
                     tag, (unsigned long)GetLastError(),
                     shown);
            break;
        }
        xml[0] = 0;
        if (pR != NULL)
            pR(NULL, hev, 1 /*EvtRenderEventXml*/,
               sizeof(xml) - 2, xml, &used, &props);
        xml[4095] = 0;
        prov = wcsstr(xml, L"Provider Name='");
        if (prov == NULL) prov = wcsstr(xml,
                                        L"Provider Name=\"");
        if (prov != NULL) {
            const wchar_t *e;
            prov += 15;
            e = wcschr(prov, prov[-1]);
            if (e != NULL && e - prov < 120) {
                memcpy(provS, prov,
                       (e - prov) * sizeof(wchar_t));
                provS[e - prov] = 0;
            }
        }
        eid = wcsstr(xml, L"<EventID");
        if (eid != NULL) {
            const wchar_t *gt = wcschr(eid, L'>');
            const wchar_t *lt = gt ? wcschr(gt, L'<')
                                   : NULL;
            if (gt != NULL && lt != NULL &&
                lt - gt - 1 < 30 && lt > gt + 1) {
                memcpy(eidS, gt + 1,
                       (lt - gt - 1) * sizeof(wchar_t));
                eidS[lt - gt - 1] = 0;
            }
        }
        tc = wcsstr(xml, L"SystemTime='");
        if (tc == NULL) tc = wcsstr(xml, L"SystemTime=\"");
        if (tc != NULL) {
            const wchar_t *e;
            tc += 12;
            e = wcschr(tc, tc[-1]);
            if (e != NULL && e - tc < 60) {
                memcpy(tcS, tc,
                       (e - tc) * sizeof(wchar_t));
                tcS[e - tc] = 0;
            }
        }
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-EVT %s ev=%d provider=%ls eventid=%ls time=%ls",
                 tag, shown, provS, eidS, tcS);
        shown++;
        if (pC != NULL) pC(hev);
    }
    if (hq != NULL && pC != NULL) pC(hq);
    if (hw != NULL) FreeLibrary(hw);
}

static void WmiQuery225(FILE *f, void *ns, const char *tag,
                        const WCHAR *wql,
                        const WCHAR *prop1)
{
    typedef HRESULT (WINAPI *PFN_Query225)(void *,
        const WCHAR *, const WCHAR *, long, void *,
        void **);
    typedef HRESULT (WINAPI *PFN_Next225)(void *, long,
        unsigned long, void **, unsigned long *);
    typedef HRESULT (WINAPI *PFN_Get225)(void *,
        const WCHAR *, long, VARIANT *, long *, long *);
    void *en = NULL;
    HRESULT hr = ((PFN_Query225)(*(void ***)ns)[20])(ns,
        L"WQL", wql, 0x20, NULL, &en);
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-WMI %s query hr=0x%08X enum=%s",
             tag, (unsigned int)hr, en ? "nonnull" : "null");
    if (en == NULL) return;
    {
        void *obj = NULL; unsigned long got = 0;
        HRESULT hrN = ((PFN_Next225)(*(void ***)en)[4])(en,
            8000, 1, &obj, &got);
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-WMI %s next hr=0x%08X got=%lu obj=%s",
                 tag, (unsigned int)hrN, got,
                 obj ? "nonnull" : "null");
        if (obj != NULL) {
            if (prop1 != NULL) {
                VARIANT v; HRESULT hrG;
                VariantInit(&v);
                hrG = ((PFN_Get225)(*(void ***)obj)[4])(obj,
                    prop1, 0, &v, NULL, NULL);
                EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-WMI %s prop %ls hr=0x%08X vt=%u val=%.160ls",
                         tag, prop1, (unsigned int)hrG,
                         (unsigned)v.vt,
                         (hrG == 0 && v.vt == VT_BSTR &&
                          v.bstrVal) ? v.bstrVal : L"(none)");
                VariantClear(&v);
            }
            ((IUnknown *)obj)->lpVtbl->Release(
                (IUnknown *)obj);
        }
        ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
    }
}

static void NsSec225(FILE *f, void *ns)
{
    /* IWbemServices GetObject=6 ExecMethod=24;
     * IWbemClassObject Get=4 GetNames=7 GetMethod=19. */
    typedef HRESULT (WINAPI *PFN_GetObj225)(void *,
        const WCHAR *, long, void *, void **, void **);
    typedef HRESULT (WINAPI *PFN_Exec225)(void *,
        const WCHAR *, const WCHAR *, long, void *,
        void *, void **, void **);
    typedef HRESULT (WINAPI *PFN_Get225)(void *,
        const WCHAR *, long, VARIANT *, long *, long *);
    typedef HRESULT (WINAPI *PFN_Names225)(void *,
        const WCHAR *, long, VARIANT *, void **);
    typedef HRESULT (WINAPI *PFN_GetMeth225)(void *,
        const WCHAR *, long, void **, void **);
    static const WCHAR *methods[2] = {
        L"GetSecurityDescriptor", L"GetSD" };
    void *cls = NULL;
    HRESULT hr = ((PFN_GetObj225)(*(void ***)ns)[6])(ns,
        L"__SystemSecurity", 0, NULL, &cls, NULL);
    int mi;
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-NSSEC class-getobject hr=0x%08X obj=%s",
             (unsigned int)hr, cls ? "nonnull" : "null");
    if (cls != NULL) {
        for (mi = 0; mi < 2; mi++) {
            void *in = NULL, *outd = NULL;
            hr = ((PFN_GetMeth225)(*(void ***)cls)[19])(
                cls, methods[mi], 0, &in, &outd);
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-NSSEC getmethod %ls hr=0x%08X in=%s outdef=%s",
                     methods[mi], (unsigned int)hr,
                     in ? "nonnull" : "null",
                     outd ? "nonnull" : "null");
            if (in != NULL)
                ((IUnknown *)in)->lpVtbl->Release(
                    (IUnknown *)in);
            if (outd != NULL)
                ((IUnknown *)outd)->lpVtbl->Release(
                    (IUnknown *)outd);
        }
        ((IUnknown *)cls)->lpVtbl->Release((IUnknown *)cls);
    }
    for (mi = 0; mi < 2; mi++) {
        void *out = NULL;
        hr = ((PFN_Exec225)(*(void ***)ns)[24])(ns,
            L"__SystemSecurity=@", methods[mi],
            0, NULL, NULL, &out, NULL);
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-NSSEC exec %ls hr=0x%08X out=%s",
                 methods[mi], (unsigned int)hr,
                 out ? "nonnull" : "null");
        if (out == NULL) continue;
        {
            void *names = NULL;
            HRESULT hrNm = ((PFN_Names225)
                (*(void ***)out)[7])(out, NULL, 0, NULL,
                                     &names);
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-NSSEC exec %ls getnames hr=0x%08X names=%s",
                     methods[mi], (unsigned int)hrNm,
                     names ? "nonnull" : "null");
            if (names != NULL) {
                LONG lo = 0, hi = -1, i;
                if (SafeArrayGetLBound((SAFEARRAY *)names,
                        1, &lo) == 0 &&
                    SafeArrayGetUBound((SAFEARRAY *)names,
                        1, &hi) == 0) {
                    for (i = lo; i <= hi && i < lo + 16;
                         i++) {
                        BSTR nm = NULL;
                        VARIANT v; HRESULT hrG;
                        if (SafeArrayGetElement(
                                (SAFEARRAY *)names, &i,
                                &nm) != 0 || nm == NULL)
                            continue;
                        VariantInit(&v);
                        hrG = ((PFN_Get225)
                            (*(void ***)out)[4])(out, nm,
                                0, &v, NULL, NULL);
                        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-NSSEC exec %ls prop %ls hr=0x%08X vt=0x%X ival=%ld",
                                 methods[mi], nm,
                                 (unsigned int)hrG,
                                 (unsigned)v.vt,
                                 v.vt == VT_I4 ?
                                     (long)v.lVal : -1L);
                        if (hrG == 0 && (v.vt & VT_ARRAY) &&
                            v.parray) {
                            LONG alo = 0, ahi = -1;
                            if (SafeArrayGetLBound(v.parray,
                                    1, &alo) == 0 &&
                                SafeArrayGetUBound(v.parray,
                                    1, &ahi) == 0) {
                                unsigned char *data = NULL;
                                long n = ahi - alo + 1;
                                char hex[520]; long j, shown;
                                EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-NSSEC exec %ls prop %ls arraylen=%ld",
                                         methods[mi], nm, n);
                                if (SafeArrayAccessData(
                                        v.parray,
                                        (void **)&data) == 0 &&
                                    data) {
                                    shown = n > 240 ? 240 : n;
                                    hex[0] = 0;
                                    for (j = 0; j < shown;
                                         j++) {
                                        char b[4];
                                        snprintf(b, sizeof(b),
                                                 "%02X",
                                                 data[j]);
                                        strcat(hex, b);
                                    }
                                    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-NSSEC SDhex=%s",
                                             hex);
                                    SafeArrayUnaccessData(
                                        v.parray);
                                }
                            }
                        }
                        VariantClear(&v);
                        SysFreeString(nm);
                    }
                }
                SafeArrayDestroy((SAFEARRAY *)names);
            }
            ((IUnknown *)out)->lpVtbl->Release(
                (IUnknown *)out);
        }
    }
}

static int ModCount225(DWORD pid, int *objsOut)
{
    HANDLE msnap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    MODULEENTRY32W me; int total = 0, objs = 0;
    if (objsOut != NULL) *objsOut = 0;
    if (msnap == INVALID_HANDLE_VALUE) return -1;
    me.dwSize = sizeof(me);
    if (Module32FirstW(msnap, &me)) {
        do {
            wchar_t low[MAX_PATH]; int i;
            total++;
            for (i = 0; me.szModule[i] &&
                 i < MAX_PATH - 1; i++)
                low[i] = (wchar_t)towlower(me.szModule[i]);
            low[i] = 0;
            if (wcsstr(low, L"osppobjs") ||
                wcsstr(low, L"osppc.dll") ||
                wcsstr(low, L"osppcext")) objs++;
        } while (Module32NextW(msnap, &me));
    }
    CloseHandle(msnap);
    if (objsOut != NULL) *objsOut = objs;
    return total;
}

static void CertCount225(FILE *f, const WCHAR *store)
{
    typedef void *(WINAPI *PFN_CertOpen225)(void *,
        const WCHAR *);
    typedef const void *(WINAPI *PFN_CertEnum225)(void *,
        const void *);
    typedef BOOL (WINAPI *PFN_CertClose225)(void *,
        DWORD);
    HMODULE hc = LoadLibraryW(L"crypt32.dll");
    PFN_CertOpen225 pOpen = hc ? (PFN_CertOpen225)
        GetProcAddress(hc, "CertOpenSystemStoreW") : NULL;
    PFN_CertEnum225 pEnum = hc ? (PFN_CertEnum225)
        GetProcAddress(hc,
            "CertEnumCertificatesInStore") : NULL;
    PFN_CertClose225 pClose = hc ? (PFN_CertClose225)
        GetProcAddress(hc, "CertCloseStore") : NULL;
    void *hs = pOpen ? pOpen(NULL, store) : NULL;
    DWORD gle = GetLastError();
    int n = 0;
    if (hs != NULL && pEnum != NULL) {
        const void *ctx = NULL;
        while ((ctx = pEnum(hs, ctx)) != NULL) {
            n++;
            if (n > 2000) break;
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-CERT store=%ls open=%s gle=%lu certs=%d",
             store, hs ? "ok" : "null",
             (unsigned long)gle, n);
    if (hs != NULL && pClose != NULL) pClose(hs, 0);
    if (hc != NULL) FreeLibrary(hc);
}

static void SppHandles225(FILE *f)
{
    typedef long (WINAPI *PFN_QSI225)(int, void *,
        unsigned long, unsigned long *);
    typedef long (WINAPI *PFN_QO225)(HANDLE, int, void *,
        unsigned long, unsigned long *);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    PFN_QSI225 pQsi = nt ? (PFN_QSI225)GetProcAddress(
        nt, "NtQuerySystemInformation") : NULL;
    PFN_QO225 pQo = nt ? (PFN_QO225)GetProcAddress(
        nt, "NtQueryObject") : NULL;
    DWORD pid = SvcPid224(L"sppsvc", NULL);
    HANDLE hTok = NULL; BOOL adjOk = FALSE;
    DWORD adjGle = 0; LUID luid; BOOL lookOk = FALSE;
    HANDLE hp; unsigned char *buf = NULL;
    unsigned long cap = 1 << 20, need = 0;
    long st = -1;
    if (OpenProcessToken(GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok)) {
        lookOk = LookupPrivilegeValueW(NULL,
            L"SeDebugPrivilege", &luid);
        if (lookOk) {
            TOKEN_PRIVILEGES tp;
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes =
                SE_PRIVILEGE_ENABLED;
            adjOk = AdjustTokenPrivileges(hTok, FALSE,
                        &tp, 0, NULL, NULL);
            adjGle = GetLastError();
        }
        CloseHandle(hTok);
    }
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-HANDLES sedebug look=%d adjust=%d gle=%lu sppsvc-pid=%lu",
             lookOk ? 1 : 0, adjOk ? 1 : 0,
             (unsigned long)adjGle, (unsigned long)pid);
    if (pid == 0 || pQsi == NULL) return;
    hp = OpenProcess(PROCESS_DUP_HANDLE |
                     PROCESS_QUERY_LIMITED_INFORMATION,
                     FALSE, pid);
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-HANDLES openprocess=%s gle=%lu",
             hp ? "ok" : "null",
             (unsigned long)GetLastError());
    for (;;) {
        free(buf);
        buf = (unsigned char *)malloc(cap);
        if (buf == NULL) return;
        st = pQsi(64, buf, cap, &need);
        if (st != (long)0xC0000004L) break;
        cap = need + 65536;
        if (cap > (64UL << 20)) break;
    }
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-HANDLES qsi64 status=0x%08lX cap=%lu",
             (unsigned long)st, cap);
    if (st != 0) { free(buf); if (hp) CloseHandle(hp); return; }
    {
        ULONG_PTR total = *(ULONG_PTR *)buf;
        unsigned char *ent = buf + 2 * sizeof(ULONG_PTR);
        size_t esz = sizeof(void *) * 3 + 4 + 2 + 2 + 4 + 4;
        ULONG_PTR i; int mine = 0, tried = 0, dupFail = 0;
        int alpc = 0, file = 0, shown = 0;
        int typeIdx[512]; int typeCnt[512]; int nTypes = 0;
        memset(typeCnt, 0, sizeof(typeCnt));
        for (i = 0; i < total; i++) {
            unsigned char *e = ent + i * esz;
            ULONG_PTR epid = *(ULONG_PTR *)(e +
                sizeof(void *));
            unsigned short tidx;
            int t;
            if (epid != (ULONG_PTR)pid) continue;
            mine++;
            tidx = *(unsigned short *)(e +
                sizeof(void *) * 3 + 4 + 2);
            for (t = 0; t < nTypes; t++)
                if (typeIdx[t] == (int)tidx) break;
            if (t == nTypes && nTypes < 512) {
                typeIdx[nTypes] = (int)tidx;
                typeCnt[nTypes] = 0;
                nTypes++;
            }
            if (t < nTypes) typeCnt[t]++;
            if (hp == NULL || tried >= 300) continue;
            {
                ULONG_PTR hval = *(ULONG_PTR *)(e +
                    2 * sizeof(void *));
                HANDLE dup = NULL;
                unsigned char tbuf[512];
                unsigned long tneed = 0;
                long tst;
                wchar_t tname[64] = L"";
                tried++;
                if (!DuplicateHandle(hp, (HANDLE)hval,
                        GetCurrentProcess(), &dup, 0,
                        FALSE, DUPLICATE_SAME_ACCESS)) {
                    dupFail++;
                    continue;
                }
                tst = pQo ? pQo(dup, 2, tbuf, sizeof(tbuf),
                                &tneed) : -1;
                if (tst == 0) {
                    struct Us225 { unsigned short Length;
                        unsigned short MaximumLength;
                        wchar_t *Buffer; } *us =
                        (struct Us225 *)tbuf;
                    if (us->Buffer && us->Length > 0 &&
                        us->Length < 120) {
                        memcpy(tname, us->Buffer,
                               us->Length);
                        tname[us->Length / 2] = 0;
                    }
                }
                if (_wcsicmp(tname, L"ALPC Port") == 0)
                    alpc++;
                if (_wcsicmp(tname, L"File") == 0) file++;
                if (shown < 40 &&
                    (_wcsicmp(tname, L"ALPC Port") == 0 ||
                     _wcsicmp(tname, L"File") == 0)) {
                    unsigned char nbuf[1024];
                    unsigned long nneed = 0;
                    long nst = pQo ? pQo(dup, 1, nbuf,
                        sizeof(nbuf), &nneed) : -1;
                    wchar_t oname[256] = L"(none)";
                    if (nst == 0) {
                        struct Us225 {
                            unsigned short Length;
                            unsigned short MaximumLength;
                            wchar_t *Buffer; } *us =
                            (struct Us225 *)nbuf;
                        if (us->Buffer && us->Length > 0 &&
                            us->Length < 500) {
                            memcpy(oname, us->Buffer,
                                   us->Length);
                            oname[us->Length / 2] = 0;
                        }
                    }
                    if (nst == 0 && oname[0] != 0) {
                        shown++;
                        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-HANDLES h=0x%llX type=%ls name=%.200ls",
                                 (unsigned long long)hval,
                                 tname, oname);
                    }
                }
                CloseHandle(dup);
            }
        }
        {
            int t;
            for (t = 0; t < nTypes; t++)
                EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-HANDLES typeidx=%d count=%d",
                         typeIdx[t], typeCnt[t]);
        }
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-HANDLES mine=%d tried=%d dupfail=%d alpc=%d file=%d shown=%d",
                 mine, tried, dupFail, alpc, file, shown);
    }
    free(buf);
    if (hp != NULL) CloseHandle(hp);
}

static void RunSpp225(FILE *f)
{
    static const GUID kLoc225 = {
        0x4590F811, 0x1D3A, 0x11D0,
        {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
    static const GUID kIidLoc225 = {
        0xDC12A687, 0x737F, 0x11CF,
        {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
    static const GUID kSppProv225 = {
        0x6ACB028E, 0x48C0, 0x4A44,
        {0x96, 0x4C, 0xE1, 0x45, 0x67, 0xC5, 0x78, 0xBA}};
    static const GUID kOsppProv225 = {
        0x9E390D9E, 0x7641, 0x4819,
        {0xBF, 0x38, 0x8E, 0xEE, 0x08, 0x96, 0x46, 0x81}};
    static const GUID kIidUnk225 = {
        0x00000000, 0x0000, 0x0000,
        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
    typedef HRESULT (WINAPI *PFN_Conn225)(void *,
        const WCHAR *, const WCHAR *, const WCHAR *,
        const WCHAR *, long, const WCHAR *, void *,
        void **);
    typedef HRESULT (WINAPI *PFN_GetObj225)(void *,
        const WCHAR *, long, void *, void **, void **);
    void *loc = NULL, *ns = NULL, *obj = NULL;
    HRESULT hr;
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* DCOM activation face in-machine */
    RegTree225(f, "wbem-appid",
        L"SOFTWARE\\Classes\\AppID\\{8BC3F05E-D86B-11D0-A075-00C04FB68820}",
        0);
    RegTree225(f, "ole", L"SOFTWARE\\Microsoft\\Ole", 0);
    SvcConfig225(f, L"Winmgmt");
    ProcCmd225(f, "wmiprvse", L"WmiPrvSE.exe");
    ProcCmd225(f, "winmgmt-host", L"svchost.exe");
    hr = CoCreateInstance(&kLoc225, NULL,
        CLSCTX_LOCAL_SERVER, &kIidLoc225, &obj);
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-DCOM locator-localserver hr=0x%08X obj=%s",
             (unsigned int)hr, obj ? "nonnull" : "null");
    if (obj != NULL) {
        ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
        obj = NULL;
    }
    hr = CoCreateInstance(&kSppProv225, NULL,
        CLSCTX_LOCAL_SERVER, &kIidUnk225, &obj);
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-DCOM sppprov-localserver hr=0x%08X obj=%s",
             (unsigned int)hr, obj ? "nonnull" : "null");
    if (obj != NULL) {
        ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
        obj = NULL;
    }
    hr = CoCreateInstance(&kOsppProv225, NULL,
        CLSCTX_LOCAL_SERVER, &kIidUnk225, &obj);
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-DCOM osppprov-localserver hr=0x%08X obj=%s",
             (unsigned int)hr, obj ? "nonnull" : "null");
    if (obj != NULL) {
        ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
        obj = NULL;
    }
    hr = CoCreateInstance(&kLoc225, NULL,
        CLSCTX_INPROC_SERVER, &kIidLoc225, &loc);
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-WMI locator hr=0x%08X obj=%s",
             (unsigned int)hr, loc ? "nonnull" : "null");
    if (loc != NULL) {
        hr = ((PFN_Conn225)(*(void ***)loc)[3])(loc,
            L"ROOT\\CIMV2", NULL, NULL, NULL, 0, NULL,
            NULL, &ns);
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-WMI connect-cimv2 hr=0x%08X ns=%s",
                 (unsigned int)hr, ns ? "nonnull" : "null");
        if (ns != NULL) {
            void *cls = NULL;
            hr = CoSetProxyBlanket(ns,
                10 /*RPC_C_AUTHN_WINNT*/,
                0 /*RPC_C_AUTHZ_NONE*/, NULL,
                6 /*RPC_C_AUTHN_LEVEL_PKT_PRIVACY*/,
                3 /*RPC_C_IMP_LEVEL_IMPERSONATE*/,
                NULL, 0);
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-WMI setproxyblanket hr=0x%08X",
                     (unsigned int)hr);
            hr = ((PFN_GetObj225)(*(void ***)ns)[6])(ns,
                L"Win32_OperatingSystem", 0, NULL, &cls,
                NULL);
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-WMI getobject-class-os hr=0x%08X obj=%s",
                     (unsigned int)hr,
                     cls ? "nonnull" : "null");
            if (cls != NULL)
                ((IUnknown *)cls)->lpVtbl->Release(
                    (IUnknown *)cls);
            WmiQuery225(f, ns, "reg-cimwin32",
                L"SELECT Provider FROM __InstanceProviderRegistration WHERE Provider='CIMWin32'",
                L"Provider");
            WmiQuery225(f, ns, "reg-spp",
                L"SELECT Provider FROM __InstanceProviderRegistration WHERE Provider='SppProvider'",
                L"Provider");
            WmiQuery225(f, ns, "reg-ospp",
                L"SELECT Provider FROM __InstanceProviderRegistration WHERE Provider='OSppProvider'",
                L"Provider");
            WmiQuery225(f, ns, "prov-cimwin32",
                L"SELECT Name,HostingModel,ClsId FROM __Win32Provider WHERE Name='CIMWin32'",
                L"HostingModel");
            WmiQuery225(f, ns, "os-blanket",
                L"SELECT Caption FROM Win32_OperatingSystem",
                L"Caption");
            WmiQuery225(f, ns, "spp-blanket",
                L"SELECT * FROM SoftwareLicensingService",
                L"Version");
            WmiQuery225(f, ns, "ospp-blanket",
                L"SELECT * FROM OfficeSoftwareProtectionService",
                L"Version");
            NsSec225(f, ns);
            ((IUnknown *)ns)->lpVtbl->Release(
                (IUnknown *)ns);
        }
        ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc);
    }
    Evt225(f, "wmi-activity",
        L"Microsoft-Windows-WMI-Activity/Operational",
        NULL, 12);
    Evt225(f, "app-wmi",
        L"Application",
        L"*[System[Provider[@Name='Microsoft-Windows-WMI']]]",
        6);
    Evt225(f, "app-ospp",
        L"Application",
        L"*[System[Provider[@Name='Office Software Protection Platform Service']]]",
        6);
    Evt225(f, "app-recent", L"Application", NULL, 8);
    /* osppsvc plugin face */
    RegTree225(f, "ospp-base",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform",
        0);
    RegTree225(f, "ospp-plugins",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins",
        2);
    RegTree225(f, "ospp-plugins-wow",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins",
        2);
    SvcConfig225(f, L"osppsvc");
    {
        static const WCHAR *dirs[2] = {
            L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\",
            L"X:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\" };
        static const char *dtags[2] = { "ospp32", "ospp64" };
        static const WCHAR *files[7] = {
            L"OSPPSVC.EXE", L"OSPPC.DLL", L"OSPPCEXT.DLL",
            L"OSPPOBJS.DLL", L"OSPPWMI.DLL", L"OSPPWMI.MOF",
            L"osppobjs-spp-plugin-manifest-signed.xrm-ms" };
        int d, i;
        for (d = 0; d < 2; d++) {
            for (i = 0; i < 7; i++) {
                wchar_t path[MAX_PATH];
                WIN32_FILE_ATTRIBUTE_DATA fad;
                BOOL ok;
                _snwprintf(path, MAX_PATH - 1, L"%s%s",
                           dirs[d], files[i]);
                path[MAX_PATH - 1] = 0;
                ok = GetFileAttributesExW(path,
                    GetFileExInfoStandard, &fad);
                EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-FILE %s %ls ok=%d gle=%lu size=%llu",
                         dtags[d], files[i], ok ? 1 : 0,
                         (unsigned long)GetLastError(),
                         ok ? (((unsigned long long)
                             fad.nFileSizeHigh << 32) |
                             fad.nFileSizeLow) : 0ULL);
            }
        }
    }
    {
        static const WCHAR *loads[2] = {
            L"X:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL",
            L"X:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPC.DLL" };
        static const char *ltags[2] = {
            "osppobjs64", "osppc64" };
        int i;
        for (i = 0; i < 2; i++) {
            HMODULE h = LoadLibraryW(loads[i]);
            DWORD gle = GetLastError();
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-LOAD %s load=%s gle=%lu",
                     ltags[i], h ? "ok" : "null",
                     (unsigned long)gle);
            if (h != NULL) FreeLibrary(h);
        }
    }
    CertCount225(f, L"ROOT");
    CertCount225(f, L"CA");
    {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
            SC_MANAGER_CONNECT);
        SC_HANDLE s = scm ? OpenServiceW(scm, L"osppsvc",
            SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
        BOOL started = FALSE; DWORD gle = GetLastError();
        int i, everObjs = 0, maxMods = 0;
        if (s != NULL) {
            started = StartServiceW(s, 0, NULL);
            gle = GetLastError();
            CloseServiceHandle(s);
        }
        if (scm != NULL) CloseServiceHandle(scm);
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-OSPP start started=%d gle=%lu",
                 started ? 1 : 0, (unsigned long)gle);
        for (i = 0; i < 12; i++) {
            DWORD state = 0;
            DWORD pid = SvcPid224(L"osppsvc", &state);
            int objs = 0;
            int mods = pid ? ModCount225(pid, &objs) : -1;
            if (objs > everObjs) everObjs = objs;
            if (mods > maxMods) maxMods = mods;
            EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-OSPP poll=%d state=%lu pid=%lu modules=%d plugmods=%d",
                     i, (unsigned long)state,
                     (unsigned long)pid, mods, objs);
            if (state == 1 && i >= 2) break;
            Sleep(1000);
        }
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-OSPP poll-summary maxmods=%d everplugmods=%d",
                 maxMods, everObjs);
        ProcCmd225(f, "osppsvc", L"OSPPSVC.EXE");
        SvcState223(f, "ospp-225", L"osppsvc", NULL);
        {
            wchar_t pat[MAX_PATH];
            if (ExpandEnvironmentStringsW(
                    L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\*",
                    pat, MAX_PATH) > 0)
                FilePat219(f, "SPP225-OSPP-STORE", pat);
            if (ExpandEnvironmentStringsW(
                    L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\cache\\*",
                    pat, MAX_PATH) > 0)
                FilePat219(f, "SPP225-OSPP-CACHE", pat);
            if (ExpandEnvironmentStringsW(
                    L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\tokens\\*",
                    pat, MAX_PATH) > 0)
                FilePat219(f, "SPP225-OSPP-TOKENS", pat);
        }
    }
    SppHandles225(f);
    Slopen223(f, "225-after");
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225-DONE");
}

static void RunSpp225x86(FILE *f)
{
    /* x86 arm: osppsvc is 32-bit; manual plugin load in
     * a 32-bit process replicates its loader face. */
    static const WCHAR *loads[3] = {
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPC.DLL",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPCEXT.DLL" };
    static const char *ltags[3] = {
        "osppobjs32", "osppc32", "osppcext32" };
    int i;
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    RegTree225(f, "ospp-plugins-x86view",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins",
        2);
    for (i = 0; i < 3; i++) {
        HMODULE h = LoadLibraryW(loads[i]);
        DWORD gle = GetLastError();
        EmitLang(f, "COM-PROBE-TF-SPP225 SPP225X-LOAD %s load=%s gle=%lu",
                 ltags[i], h ? "ok" : "null",
                 (unsigned long)gle);
        if (h != NULL) FreeLibrary(h);
    }
    EmitLang(f, "COM-PROBE-TF-SPP225 SPP225X-DONE");
}

/* Repair-208at (SPP226): run 406 -- blanket (WINNT/
 * PKT_PRIVACY/IMPERSONATE) made Win32_OperatingSystem
 * hr=0, SPP class 0xC0020036 (provider loaded, refusal
 * in SPP body), OSPP class 0xC0000022; PluginFile seed
 * did not heal osppsvc (poll0 self-exit, plugins 0,
 * store empty).
 * Offline 208at (spp226-offline/FINDINGS.txt):
 *  - Shape: Windows SPP = Plugins\Modules\<guid> +
 *    Plugins\Objects\<uri>{IsService,ModuleId}; OSPP
 *    seed had only ActivePlugins + Plugins\{guid}.
 *    OSPPSVC.EXE strings carry Modules/Objects/
 *    ModuleId/IsService. 208at seeds Modules+Objects
 *    (17 manifest objects, IsService=<type>1 proven
 *    28/28 on SPP) both views + hard readback.
 *  - Manifest: moduleHashSha256 == Authenticode
 *    SHA256 of OSPPOBJS.DLL exactly (both arch);
 *    XMLDSig RSA-SHA1 with bare RSA KeyInfo (no X509)
 *    => trusted key embedded in osppsvc, cert stores
 *    are not the manifest chain.
 *  - run406 Application.evtx BIOS==UEFI byte-identical
 *    runner template residue, zero osppsvc strings:
 *    no PE exit evidence in rescued evtx.
 * SPP226: blanket single-parameter matrix (fresh
 * connect per combo, OS/SPP/OSPP query hr), OSPP
 * class before/after osppsvc start (good blanket),
 * osppsvc plugin face (Modules/Objects/ActivePlugins
 * in-machine census, manifest+DLL file SHA256,
 * WinVerifyTrust, altered-search-path loads in x86
 * arm + osppcext64 here, start poll + store census),
 * SLOpen retry. WMI always blanket-first except the
 * explicit no-blanket baseline combo. */
typedef struct {
    DWORD cbStruct;
    const WCHAR *pcwszFilePath;
    HANDLE hFile;
    GUID *pgKnownSubject;
} WvtFileInfo226;
typedef struct {
    DWORD cbStruct;
    void *pPolicyCallbackData;
    void *pSIPClientData;
    DWORD dwUIChoice;
    DWORD fdwRevocationChecks;
    DWORD dwUnionChoice;
    WvtFileInfo226 *pFile;
    DWORD dwStateAction;
    HANDLE hWVTStateData;
    WCHAR *pwszURLReference;
    DWORD dwProvFlags;
    DWORD dwUIContext;
    void *pSignatureSettings;
} WvtData226;

static HRESULT WmiQueryHr226(FILE *f, void *ns,
                             const char *tag,
                             const WCHAR *wql)
{
    typedef HRESULT (WINAPI *PFN_Query226)(void *,
        const WCHAR *, const WCHAR *, long, void *,
        void **);
    typedef HRESULT (WINAPI *PFN_Next226)(void *, long,
        unsigned long, void **, unsigned long *);
    void *en = NULL;
    HRESULT hr = ((PFN_Query226)(*(void ***)ns)[20])(ns,
        L"WQL", wql, 0x20, NULL, &en);
    HRESULT hrN = (HRESULT)0xFFFFFFFF;
    unsigned long got = 0;
    if (en != NULL) {
        void *obj = NULL;
        hrN = ((PFN_Next226)(*(void ***)en)[4])(en,
            8000, 1, &obj, &got);
        if (obj != NULL)
            ((IUnknown *)obj)->lpVtbl->Release(
                (IUnknown *)obj);
        ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
    }
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-WMI %s query hr=0x%08X next hr=0x%08X got=%lu",
             tag, (unsigned int)hr, (unsigned int)hrN, got);
    return hr;
}

static void BlanketCombo226(FILE *f, void *loc,
                            const char *tag,
                            int useBlanket,
                            DWORD authn, DWORD level,
                            DWORD imp)
{
    typedef HRESULT (WINAPI *PFN_Conn226)(void *,
        const WCHAR *, const WCHAR *, const WCHAR *,
        const WCHAR *, long, const WCHAR *, void *,
        void **);
    void *ns = NULL;
    HRESULT hr = ((PFN_Conn226)(*(void ***)loc)[3])(loc,
        L"ROOT\\CIMV2", NULL, NULL, NULL, 0, NULL,
        NULL, &ns);
    char sub[96];
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-BLANKET %s connect hr=0x%08X ns=%s",
             tag, (unsigned int)hr, ns ? "nonnull" : "null");
    if (ns == NULL) return;
    if (useBlanket) {
        hr = CoSetProxyBlanket(ns, authn,
            0 /*RPC_C_AUTHZ_NONE*/, NULL, level, imp,
            NULL, 0);
        EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-BLANKET %s setproxyblanket authn=%lu level=%lu imp=%lu hr=0x%08X",
                 tag, (unsigned long)authn,
                 (unsigned long)level,
                 (unsigned long)imp, (unsigned int)hr);
    }
    _snprintf(sub, sizeof(sub) - 1, "%s-os", tag);
    sub[sizeof(sub) - 1] = 0;
    WmiQueryHr226(f, ns, sub,
        L"SELECT Caption FROM Win32_OperatingSystem");
    _snprintf(sub, sizeof(sub) - 1, "%s-spp", tag);
    sub[sizeof(sub) - 1] = 0;
    WmiQueryHr226(f, ns, sub,
        L"SELECT * FROM SoftwareLicensingService");
    _snprintf(sub, sizeof(sub) - 1, "%s-ospp", tag);
    sub[sizeof(sub) - 1] = 0;
    WmiQueryHr226(f, ns, sub,
        L"SELECT * FROM OfficeSoftwareProtectionService");
    ((IUnknown *)ns)->lpVtbl->Release((IUnknown *)ns);
}

static void RegVal226(FILE *f, const char *tag,
                      const WCHAR *path,
                      const WCHAR *name)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                            KEY_READ, &hk);
    wchar_t data[512];
    DWORD dlen = sizeof(data), typ = 0;
    LONG rc2 = -1;
    data[0] = 0;
    if (hk != NULL) {
        rc2 = RegQueryValueExW(hk, name, NULL, &typ,
                               (unsigned char *)data,
                               &dlen);
        RegCloseKey(hk);
    }
    if (rc2 == 0 && typ == 4 && dlen >= 4) {
        DWORD v = 0;
        memcpy(&v, data, 4);
        EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-REG %s %ls type=%lu dword=%lu open=%ld",
                 tag, name, (unsigned long)typ,
                 (unsigned long)v, (long)rc);
    } else {
        data[511] = 0;
        EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-REG %s %ls type=%lu data=%.200ls open=%ld query=%ld",
                 tag, name, (unsigned long)typ,
                 rc2 == 0 ? data : L"(none)",
                 (long)rc, (long)rc2);
    }
}

static void FileSha256226(FILE *f, const char *tag,
                          const WCHAR *path)
{
    typedef BOOL (WINAPI *PFN_CryptAcquire226)(
        void **, const WCHAR *, const WCHAR *, DWORD,
        DWORD);
    typedef BOOL (WINAPI *PFN_CryptCreateHash226)(
        void *, unsigned int, void *, DWORD, void **);
    typedef BOOL (WINAPI *PFN_CryptHashData226)(
        void *, const unsigned char *, DWORD, DWORD);
    typedef BOOL (WINAPI *PFN_CryptGetHashParam226)(
        void *, DWORD, unsigned char *, DWORD *, DWORD);
    typedef BOOL (WINAPI *PFN_CryptDestroy226)(void *);
    HMODULE hc = LoadLibraryW(L"advapi32.dll");
    PFN_CryptAcquire226 pAcq = hc ?
        (PFN_CryptAcquire226)GetProcAddress(hc,
            "CryptAcquireContextW") : NULL;
    PFN_CryptCreateHash226 pCreate = hc ?
        (PFN_CryptCreateHash226)GetProcAddress(hc,
            "CryptCreateHash") : NULL;
    PFN_CryptHashData226 pHash = hc ?
        (PFN_CryptHashData226)GetProcAddress(hc,
            "CryptHashData") : NULL;
    PFN_CryptGetHashParam226 pParam = hc ?
        (PFN_CryptGetHashParam226)GetProcAddress(hc,
            "CryptGetHashParam") : NULL;
    PFN_CryptDestroy226 pDestroyHash = hc ?
        (PFN_CryptDestroy226)GetProcAddress(hc,
            "CryptDestroyHash") : NULL;
    PFN_CryptDestroy226 pRelease = hc ?
        (PFN_CryptDestroy226)GetProcAddress(hc,
            "CryptReleaseContext") : NULL;
    HANDLE hf = CreateFileW(path, GENERIC_READ,
        FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD gle = GetLastError();
    unsigned long long total = 0;
    char hex[80];
    hex[0] = 0;
    if (hf != INVALID_HANDLE_VALUE && pAcq != NULL &&
        pCreate != NULL && pHash != NULL &&
        pParam != NULL) {
        void *prov = NULL, *hash = NULL;
        if (pAcq(&prov, NULL, NULL, 24 /*PROV_RSA_AES*/,
                 0xF0000000 /*CRYPT_VERIFYCONTEXT*/) &&
            pCreate(prov, 0x800C /*CALG_SHA_256*/, NULL,
                    0, &hash)) {
            unsigned char buf[16384];
            DWORD rd = 0;
            while (ReadFile(hf, buf, sizeof(buf), &rd,
                            NULL) && rd > 0) {
                pHash(hash, buf, rd, 0);
                total += rd;
            }
            {
                unsigned char digest[32];
                DWORD dlen = sizeof(digest);
                int i;
                if (pParam(hash, 2 /*HP_HASHVAL*/,
                           digest, &dlen, 0)) {
                    for (i = 0; i < 32; i++)
                        _snprintf(hex + i * 2, 3, "%02x",
                                  digest[i]);
                    hex[64] = 0;
                }
            }
            if (pDestroyHash != NULL) pDestroyHash(hash);
        }
        if (prov != NULL && pRelease != NULL)
            pRelease(prov);
    }
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    if (hc != NULL) FreeLibrary(hc);
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-FILE %s size=%llu gle=%lu sha256=%s",
             tag, total, (unsigned long)gle,
             hex[0] ? hex : "(none)");
}

static void WinVerify226(FILE *f, const char *tag,
                         const WCHAR *path)
{
    typedef long (WINAPI *PFN_Wvt226)(HANDLE, GUID *,
                                      void *);
    static GUID kAction226 = {
        0x00AAC56B, 0xCD44, 0x11D0,
        {0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}};
    HMODULE hw = LoadLibraryW(L"wintrust.dll");
    PFN_Wvt226 pWvt = hw ? (PFN_Wvt226)GetProcAddress(
        hw, "WinVerifyTrust") : NULL;
    WvtFileInfo226 fi;
    WvtData226 wd;
    long rc = -1;
    memset(&fi, 0, sizeof(fi));
    memset(&wd, 0, sizeof(wd));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path;
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = 2; /* WTD_UI_NONE */
    wd.fdwRevocationChecks = 0; /* WTD_REVOKE_NONE */
    wd.dwUnionChoice = 1; /* WTD_CHOICE_FILE */
    wd.pFile = &fi;
    wd.dwStateAction = 1; /* WTD_STATEACTION_VERIFY */
    if (pWvt != NULL)
        rc = pWvt((HANDLE)(LONG_PTR)-1, &kAction226, &wd);
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-WVT %s rc=0x%08lX gle=%lu",
             tag, (unsigned long)rc,
             (unsigned long)GetLastError());
    if (pWvt != NULL) {
        wd.dwStateAction = 2; /* WTD_STATEACTION_CLOSE */
        pWvt((HANDLE)(LONG_PTR)-1, &kAction226, &wd);
    }
    if (hw != NULL) FreeLibrary(hw);
}

static void RunSpp226(FILE *f)
{
    static const GUID kLoc226 = {
        0x4590F811, 0x1D3A, 0x11D0,
        {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
    static const GUID kIidLoc226 = {
        0xDC12A687, 0x737F, 0x11CF,
        {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
    static const WCHAR *objUris226[17] = {
        L"msft:spp\\volume\\services\\kms\\licenserenewal\\1.0",
        L"msft:rm\\algorithm\\hwid\\4.0",
        L"msft:rm\\algorithm\\phone\\1.0",
        L"msft:rm\\algorithm\\volume\\1.0",
        L"msft:rm\\algorithm\\pkey\\2005",
        L"msft:rm\\algorithm\\pkey\\2009",
        L"msft:rm\\algorithm\\pkey\\detect",
        L"msft:spp\\statecollector\\pkey",
        L"msft:rm\\algorithm\\vmd\\1.0",
        L"msft:rm\\algorithm\\flags\\1.0",
        L"msft:spp\\licenseacquisition\\sequence\\1.0",
        L"msft:spp\\licenseacquisition\\payloadhandler\\spc\\1.0",
        L"msft:spp\\licenseacquisition\\payloadhandler\\rac\\1.0",
        L"msft:spp\\licenseacquisition\\payloadhandler\\pkc\\1.0",
        L"msft:spp\\licenseacquisition\\payloadhandler\\eul\\1.0",
        L"msft:spp\\licenseacquisition\\payloadhandler\\pa\\1.0",
        L"msft:spp\\TaskScheduler\\1.0" };
    void *loc = NULL;
    HRESULT hr;
    DWORD state = 0;
    DWORD pid;
    int i;
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    pid = SvcPid224(L"osppsvc", &state);
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-OSPP pre state=%lu pid=%lu",
             (unsigned long)state, (unsigned long)pid);
    /* plugin registry census, both views */
    RegVal226(f, "plugins",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins",
        L"ActivePlugins");
    RegVal226(f, "modules",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins\\Modules\\ba38975c-7786-44bc-b924-147c77920328",
        L"ManifestFile");
    RegVal226(f, "modules",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins\\Modules\\ba38975c-7786-44bc-b924-147c77920328",
        L"PluginFile");
    RegVal226(f, "modules-wow",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins\\Modules\\ba38975c-7786-44bc-b924-147c77920328",
        L"PluginFile");
    for (i = 0; i < 17; i++) {
        wchar_t path[640];
        char tag[32];
        _snwprintf(path, 639,
            L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins\\Objects\\%s",
            objUris226[i]);
        path[639] = 0;
        _snprintf(tag, sizeof(tag) - 1, "objects-%d", i);
        tag[sizeof(tag) - 1] = 0;
        RegVal226(f, tag, path, L"IsService");
        RegVal226(f, tag, path, L"ModuleId");
    }
    /* manifest + DLL identity and trust face */
    FileSha256226(f, "manifest32",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\osppobjs-spp-plugin-manifest-signed.xrm-ms");
    FileSha256226(f, "osppobjs32",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL");
    FileSha256226(f, "manifest64",
        L"X:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\osppobjs-spp-plugin-manifest-signed.xrm-ms");
    WinVerify226(f, "osppobjs32",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL");
    WinVerify226(f, "osppsvc32",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPSVC.EXE");
    WinVerify226(f, "osppobjs64",
        L"X:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL");
    WinVerify226(f, "manifest32",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\osppobjs-spp-plugin-manifest-signed.xrm-ms");
    {
        HMODULE h = LoadLibraryExW(
            L"X:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPCEXT.DLL",
            NULL, 0x8 /*LOAD_WITH_ALTERED_SEARCH_PATH*/);
        DWORD gle = GetLastError();
        EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-LOAD osppcext64-altered load=%s gle=%lu",
                 h ? "ok" : "null", (unsigned long)gle);
        if (h != NULL) FreeLibrary(h);
    }
    /* blanket single-parameter matrix */
    hr = CoCreateInstance(&kLoc226, NULL,
        CLSCTX_INPROC_SERVER, &kIidLoc226, &loc);
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-WMI locator hr=0x%08X obj=%s",
             (unsigned int)hr, loc ? "nonnull" : "null");
    if (loc != NULL) {
        /* authn: WINNT=10 DEFAULT=0xFFFFFFFF;
         * level: NONE=1 CONNECT=2 PKT_PRIVACY=6
         *        DEFAULT=0;
         * imp: IDENTIFY=2 IMPERSONATE=3 DEFAULT=0 */
        BlanketCombo226(f, loc, "none", 0, 0, 0, 0);
        BlanketCombo226(f, loc, "authn-only", 1,
                        10, 0, 0);
        BlanketCombo226(f, loc, "level-imp-defaultauthn",
                        1, 0xFFFFFFFFUL, 6, 3);
        BlanketCombo226(f, loc, "imp-identify", 1,
                        10, 6, 2);
        BlanketCombo226(f, loc, "level-connect", 1,
                        10, 2, 3);
        BlanketCombo226(f, loc, "level-none", 1,
                        10, 1, 3);
        BlanketCombo226(f, loc, "good-pre-ospp", 1,
                        10, 6, 3);
        pid = SvcPid224(L"osppsvc", &state);
        EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-OSPP post-matrix state=%lu pid=%lu",
                 (unsigned long)state,
                 (unsigned long)pid);
        /* osppsvc start + poll + store, then WMI retry */
        {
            SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                SC_MANAGER_CONNECT);
            SC_HANDLE s = scm ? OpenServiceW(scm,
                L"osppsvc",
                SERVICE_START | SERVICE_QUERY_STATUS)
                : NULL;
            BOOL started = FALSE;
            DWORD gle = GetLastError();
            int everObjs = 0, maxMods = 0;
            if (s != NULL) {
                started = StartServiceW(s, 0, NULL);
                gle = GetLastError();
                CloseServiceHandle(s);
            }
            if (scm != NULL) CloseServiceHandle(scm);
            EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-OSPP start started=%d gle=%lu",
                     started ? 1 : 0,
                     (unsigned long)gle);
            for (i = 0; i < 15; i++) {
                DWORD st2 = 0;
                DWORD pid2 = SvcPid224(L"osppsvc", &st2);
                int objs = 0;
                int mods = pid2 ?
                    ModCount225(pid2, &objs) : -1;
                if (objs > everObjs) everObjs = objs;
                if (mods > maxMods) maxMods = mods;
                EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-OSPP poll=%d state=%lu pid=%lu modules=%d plugmods=%d",
                         i, (unsigned long)st2,
                         (unsigned long)pid2, mods, objs);
                if (st2 == 1 && i >= 3) break;
                Sleep(1000);
            }
            EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-OSPP poll-summary maxmods=%d everplugmods=%d",
                     maxMods, everObjs);
            SvcState223(f, "ospp-226", L"osppsvc", NULL);
            {
                wchar_t pat[MAX_PATH];
                if (ExpandEnvironmentStringsW(
                        L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\*",
                        pat, MAX_PATH) > 0)
                    FilePat219(f, "SPP226-OSPP-STORE",
                               pat);
                if (ExpandEnvironmentStringsW(
                        L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\cache\\*",
                        pat, MAX_PATH) > 0)
                    FilePat219(f, "SPP226-OSPP-CACHE",
                               pat);
                if (ExpandEnvironmentStringsW(
                        L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\tokens\\*",
                        pat, MAX_PATH) > 0)
                    FilePat219(f, "SPP226-OSPP-TOKENS",
                               pat);
                if (ExpandEnvironmentStringsW(
                        L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\SAM\\*",
                        pat, MAX_PATH) > 0)
                    FilePat219(f, "SPP226-OSPP-SAM",
                               pat);
            }
        }
        BlanketCombo226(f, loc, "good-post-ospp", 1,
                        10, 6, 3);
        ((IUnknown *)loc)->lpVtbl->Release(
            (IUnknown *)loc);
    }
    Slopen223(f, "226-after");
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226-DONE");
}

/* Repair-208au (SPP227): osppcext32 altered-search-path
 * load still gle=126 in run 407 (both firmwares), so the
 * missing module is a real dependency, not a probe search
 * path artifact. Offline import face: OSPPCEXT imports
 * WinSCard.dll + WINHTTP + osppc.dll; winhttp32 is in
 * wow64-files.txt, WinSCard32 was cut by the wow64 trim
 * (smartcard) and is in no file list. 208au adds
 * SysWOW64\\WinSCard.dll to wow64-files.txt with a hard
 * final-image assertion; this census verifies the landing
 * in-machine and itemizes the import-closure candidates
 * so a still-126 load names the next missing module
 * instead of guessing. */
static void FileCensus227(FILE *f, const char *tag,
                          const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA fd;
    BOOL ok = GetFileAttributesExW(path,
        GetFileExInfoStandard, &fd);
    DWORD gle = GetLastError();
    unsigned long long size = ok ?
        (((unsigned long long)fd.nFileSizeHigh << 32) |
         fd.nFileSizeLow) : 0;
    EmitLang(f, "COM-PROBE-TF-SPP227 SPP227-CENSUS %s present=%d size=%llu gle=%lu",
             tag, ok ? 1 : 0, size, (unsigned long)gle);
}

static void RunSpp226x86(FILE *f)
{
    /* x86 arm: osppcext32 gle=126 in run 406 was plain
     * LoadLibrary (same-dir osppc.dll dependency not on
     * search path). Altered search path discriminates
     * probe artifact vs real dependency break. */
    static const WCHAR *loads[3] = {
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPC.DLL",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPCEXT.DLL" };
    static const char *ltags[3] = {
        "osppobjs32", "osppc32", "osppcext32" };
    int i;
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Repair-208au SPP227 census, before any load. */
    {
        static const WCHAR *cpaths[18] = {
            L"X:\\Windows\\SysWOW64\\WinSCard.dll",
            L"X:\\Windows\\Sysnative\\WinSCard.dll",
            L"X:\\Windows\\SysWOW64\\winhttp.dll",
            L"X:\\Windows\\SysWOW64\\kernel32.dll",
            L"X:\\Windows\\SysWOW64\\KernelBase.dll",
            L"X:\\Windows\\SysWOW64\\advapi32.dll",
            L"X:\\Windows\\SysWOW64\\sechost.dll",
            L"X:\\Windows\\SysWOW64\\rpcrt4.dll",
            L"X:\\Windows\\SysWOW64\\crypt32.dll",
            L"X:\\Windows\\SysWOW64\\secur32.dll",
            L"X:\\Windows\\SysWOW64\\sspicli.dll",
            L"X:\\Windows\\SysWOW64\\wtsapi32.dll",
            L"X:\\Windows\\SysWOW64\\bcrypt.dll",
            L"X:\\Windows\\SysWOW64\\ncrypt.dll",
            L"X:\\Windows\\SysWOW64\\msvcrt.dll",
            L"X:\\Windows\\SysWOW64\\ucrtbase.dll",
            L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPCEXT.DLL",
            L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPWMI.DLL" };
        static const char *ctags[18] = {
            "winscard32", "winscard64-sysnative",
            "winhttp32", "kernel32-32", "kernelbase32",
            "advapi32-32", "sechost32", "rpcrt4-32",
            "crypt32-32", "secur32-32", "sspicli32",
            "wtsapi32-32", "bcrypt32", "ncrypt32",
            "msvcrt32", "ucrtbase32", "osppcext32-file",
            "osppwmi32-file" };
        int ci;
        for (ci = 0; ci < 18; ci++)
            FileCensus227(f, ctags[ci], cpaths[ci]);
        {
            HMODULE hw227 = LoadLibraryW(L"WinSCard.dll");
            DWORD gle227 = GetLastError();
            EmitLang(f, "COM-PROBE-TF-SPP227 SPP227-LOAD winscard32 load=%s gle=%lu",
                     hw227 ? "ok" : "null",
                     (unsigned long)gle227);
            if (hw227 != NULL) FreeLibrary(hw227);
        }
        EmitLang(f, "COM-PROBE-TF-SPP227 SPP227-DONE");
    }
    for (i = 0; i < 3; i++) {
        HMODULE h = LoadLibraryExW(loads[i], NULL,
            0x8 /*LOAD_WITH_ALTERED_SEARCH_PATH*/);
        DWORD gle = GetLastError();
        EmitLang(f, "COM-PROBE-TF-SPP226 SPP226X-LOAD %s-altered load=%s gle=%lu",
                 ltags[i], h ? "ok" : "null",
                 (unsigned long)gle);
        if (h != NULL) FreeLibrary(h);
    }
    WinVerify226(f, "osppobjs32-x86",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL");
    EmitLang(f, "COM-PROBE-TF-SPP226 SPP226X-DONE");
}

/* Repair-208av (SPP228): run 408 -- Modules/Objects seed
 * census correct in-machine, manifest/DLL WVT rc=0, yet
 * osppsvc self-exits with zero plugin modules and empty
 * store; OSPP class 0xC0000022 before/after start; SPP
 * SLOpen/WMI 0xC0020036. Offline (spp228-offline/
 * FINDINGS.txt):
 *  - 0xC0020036 = EPT_NT_NOT_REGISTERED: RPC endpoint
 *    mapper has no endpoint for the interface. sppsvc
 *    runs but may never register its RPC endpoint
 *    (service-objects init incomplete), a different
 *    layer from OSPP 0xC0000022 STATUS_ACCESS_DENIED.
 *  - ActivePlugins seed is {guid-with-braces} while the
 *    Modules key / Objects ModuleId are guid-no-braces;
 *    SPP Plugins has no ActivePlugins value at all. If
 *    activation matches ActivePlugins entries against
 *    module ids, the braced entry never matches.
 *  - osppsvc ObjectName=LocalSystem was an unverified
 *    assumption; real osppsvc runs as NetworkService
 *    (S-1-5-20 strings in OSPPSVC.EXE). Account/token
 *    check is a second candidate.
 * SPP228 (x64, runs BEFORE SPP226 so pre-state is
 * pristine): service config census (image/account/
 * SID-type/privileges), ActivePlugins raw readback both
 * views, manifest/plugin path resolution census, RPC
 * endpoint-mapper census, timed SLOpen + WMI SPP/OSPP
 * sequence, then in-probe variants with restore --
 * as-is / ActivePlugins-no-braces / ActivePlugins-
 * deleted / account=NetworkService -- each start +
 * poll modules/plugmods/store + cmdline/token/RPC
 * census while running. A healing variant is next
 * round's baked seed; nothing is baked on speculation.
 * x86 arm: WOW-view ActivePlugins + path resolution. */
static void SvcCfg228(FILE *f, const WCHAR *name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)
        : NULL;
    unsigned char buf[4096]; DWORD need = 0;
    BOOL ok = FALSE; DWORD gle = GetLastError();
    if (s != NULL) {
        ok = QueryServiceConfigW(s,
            (QUERY_SERVICE_CONFIGW *)buf, sizeof(buf),
            &need);
        gle = GetLastError();
    }
    if (ok) {
        QUERY_SERVICE_CONFIGW *qc =
            (QUERY_SERVICE_CONFIGW *)buf;
        EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-SVCCFG %ls type=%lu start=%lu errctl=%lu image=%ls account=%ls deps=%ls",
                 name, (unsigned long)qc->dwServiceType,
                 (unsigned long)qc->dwStartType,
                 (unsigned long)qc->dwErrorControl,
                 qc->lpBinaryPathName ?
                     qc->lpBinaryPathName : L"(null)",
                 qc->lpServiceStartName ?
                     qc->lpServiceStartName : L"(null)",
                 qc->lpDependencies ?
                     qc->lpDependencies : L"(null)");
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-SVCCFG %ls ok=0 gle=%lu need=%lu",
                 name, (unsigned long)gle,
                 (unsigned long)need);
    }
    if (s != NULL) {
        /* Config2 levels: SID info=5, required
         * privileges=6, delayed auto-start=3,
         * launch protected=12. */
        static const DWORD lv228[4] = { 5, 6, 3, 12 };
        int li;
        for (li = 0; li < 4; li++) {
            unsigned char b2[2048]; DWORD need2 = 0;
            BOOL ok2 = QueryServiceConfig2W(s,
                lv228[li], b2, sizeof(b2), &need2);
            DWORD gle2 = GetLastError();
            DWORD v2 = 0;
            if (ok2 && need2 >= 4)
                memcpy(&v2, b2, 4);
            EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-SVCCFG2 %ls level=%lu ok=%d gle=%lu need=%lu firstdword=%lu priv=%.200ls",
                     name, (unsigned long)lv228[li],
                     ok2 ? 1 : 0, (unsigned long)gle2,
                     (unsigned long)need2,
                     (unsigned long)v2,
                     (ok2 && lv228[li] == 6) ?
                         (WCHAR *)b2 : L"(n/a)");
        }
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
}

static void Token228(FILE *f, const char *tag, DWORD pid)
{
    typedef BOOL (WINAPI *PFN_Csid228)(void *,
        WCHAR **);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_Csid228 pCsid = hAdv ? (PFN_Csid228)
        GetProcAddress(hAdv, "ConvertSidToStringSidW")
        : NULL;
    HANDLE hp = pid ? OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)
        : NULL;
    DWORD gleOpen = GetLastError();
    HANDLE ht = NULL;
    BOOL tokOk = FALSE;
    wchar_t user[256] = L"(none)";
    DWORD session = 0xFFFFFFFFUL;
    unsigned long integ = 0;
    int groups = -1, privEnabled = -1;
    if (hp != NULL)
        tokOk = OpenProcessToken(hp, TOKEN_QUERY, &ht);
    if (tokOk && ht != NULL) {
        unsigned char buf[4096]; DWORD len = 0;
        if (GetTokenInformation(ht, TokenUser, buf,
                sizeof(buf), &len)) {
            void *sid = *(void **)buf;
            WCHAR *sidStr = NULL;
            if (pCsid != NULL && sid != NULL &&
                pCsid(sid, &sidStr) && sidStr != NULL) {
                _snwprintf(user, 255, L"%s", sidStr);
                user[255] = 0;
                LocalFree(sidStr);
            }
        }
        len = 0;
        GetTokenInformation(ht, TokenSessionId,
            &session, sizeof(session), &len);
        len = 0;
        if (GetTokenInformation(ht,
                TokenIntegrityLevel, buf, sizeof(buf),
                &len)) {
            void *sid = *(void **)buf;
            if (sid != NULL) {
                unsigned char *b = (unsigned char *)sid;
                int sub = b[1];
                if (sub > 0)
                    memcpy(&integ,
                        b + 8 + (sub - 1) * 4, 4);
            }
        }
        len = 0;
        if (GetTokenInformation(ht, TokenGroups, buf,
                sizeof(buf), &len))
            groups = (int)*(DWORD *)buf;
        len = 0;
        if (GetTokenInformation(ht, TokenPrivileges,
                buf, sizeof(buf), &len)) {
            DWORD n = *(DWORD *)buf, i;
            privEnabled = 0;
            for (i = 0; i < n && i < 64; i++) {
                DWORD attr = 0;
                memcpy(&attr,
                    buf + 4 + i * 12 + 8, 4);
                if (attr & 2 /*SE_PRIVILEGE_ENABLED*/)
                    privEnabled++;
            }
        }
        CloseHandle(ht);
    }
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-TOKEN %s pid=%lu open=%s gle=%lu token=%d user=%ls session=%lu integrity=0x%lX groups=%d priv-enabled=%d",
             tag, (unsigned long)pid,
             hp ? "ok" : "null",
             (unsigned long)gleOpen, tokOk ? 1 : 0,
             user, (unsigned long)session, integ,
             groups, privEnabled);
    if (hp != NULL) CloseHandle(hp);
    if (hAdv != NULL) FreeLibrary(hAdv);
}

static void RpcEp228(FILE *f, const char *tag)
{
    typedef long (WINAPI *PFN_EpBegin228)(void *,
        unsigned long, void *, unsigned long,
        unsigned char *, void **);
    typedef long (WINAPI *PFN_EpNext228)(void *,
        void *, void **, unsigned char **, WCHAR **);
    typedef long (WINAPI *PFN_BindStr228)(void *,
        WCHAR **);
    typedef long (WINAPI *PFN_StrFree228)(WCHAR **);
    typedef long (WINAPI *PFN_BindFree228)(void **);
    typedef long (WINAPI *PFN_EpDone228)(void **);
    HMODULE hrpc = LoadLibraryW(L"rpcrt4.dll");
    PFN_EpBegin228 pBegin = hrpc ? (PFN_EpBegin228)
        GetProcAddress(hrpc, "RpcMgmtEpEltInqBegin")
        : NULL;
    PFN_EpNext228 pNext = hrpc ? (PFN_EpNext228)
        GetProcAddress(hrpc, "RpcMgmtEpEltInqNextW")
        : NULL;
    PFN_BindStr228 pBindStr = hrpc ? (PFN_BindStr228)
        GetProcAddress(hrpc,
            "RpcBindingToStringBindingW") : NULL;
    PFN_StrFree228 pStrFree = hrpc ? (PFN_StrFree228)
        GetProcAddress(hrpc, "RpcStringFreeW") : NULL;
    PFN_BindFree228 pBindFree = hrpc ?
        (PFN_BindFree228)GetProcAddress(hrpc,
            "RpcBindingFree") : NULL;
    PFN_EpDone228 pDone = hrpc ? (PFN_EpDone228)
        GetProcAddress(hrpc, "RpcMgmtEpEltInqDone")
        : NULL;
    void *ctx = NULL;
    long rc = -1;
    int total = 0, ncalrpc = 0, matched = 0;
    if (pBegin != NULL)
        rc = pBegin(NULL, 0 /*RPC_C_EP_ALL_ELTS*/,
                    NULL, 0, NULL, &ctx);
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-RPCEP %s begin rc=%ld ctx=%s",
             tag, rc, ctx ? "nonnull" : "null");
    if (ctx != NULL && pNext != NULL) {
        int guard;
        for (guard = 0; guard < 512; guard++) {
            struct IfId228 { GUID Uuid;
                unsigned short VersMajor;
                unsigned short VersMinor; } ifid;
            void *binding = NULL;
            unsigned char *objUuid = NULL;
            WCHAR *annot = NULL;
            WCHAR *bindStr = NULL;
            long rcN;
            memset(&ifid, 0, sizeof(ifid));
            rcN = pNext(ctx, &ifid, &binding,
                        &objUuid, &annot);
            if (rcN != 0) {
                EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-RPCEP %s next-end rc=%ld total=%d ncalrpc=%d matched=%d",
                         tag, rcN, total, ncalrpc,
                         matched);
                break;
            }
            total++;
            if (binding != NULL && pBindStr != NULL)
                pBindStr(binding, &bindStr);
            if (bindStr != NULL &&
                wcsstr(bindStr, L"ncalrpc") != NULL)
                ncalrpc++;
            if ((annot != NULL &&
                 (wcsstr(annot, L"spp") != NULL ||
                  wcsstr(annot, L"SPP") != NULL ||
                  wcsstr(annot, L"ospp") != NULL ||
                  wcsstr(annot, L"OSPP") != NULL)) ||
                (bindStr != NULL &&
                 (wcsstr(bindStr, L"spp") != NULL ||
                  wcsstr(bindStr, L"SPP") != NULL ||
                  wcsstr(bindStr, L"ospp") != NULL ||
                  wcsstr(bindStr, L"OSPP") != NULL))) {
                matched++;
                if (matched <= 40)
                    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-RPCEP %s match if=%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X v=%u.%u binding=%ls annot=%ls",
                             tag,
                             (unsigned long)ifid.Uuid.Data1,
                             ifid.Uuid.Data2,
                             ifid.Uuid.Data3,
                             ifid.Uuid.Data4[0],
                             ifid.Uuid.Data4[1],
                             ifid.Uuid.Data4[2],
                             ifid.Uuid.Data4[3],
                             ifid.Uuid.Data4[4],
                             ifid.Uuid.Data4[5],
                             ifid.Uuid.Data4[6],
                             ifid.Uuid.Data4[7],
                             ifid.VersMajor,
                             ifid.VersMinor,
                             bindStr ? bindStr : L"(null)",
                             annot ? annot : L"(null)");
            }
            if (bindStr != NULL && pStrFree != NULL)
                pStrFree(&bindStr);
            if (annot != NULL && pStrFree != NULL)
                pStrFree(&annot);
            if (binding != NULL && pBindFree != NULL)
                pBindFree(&binding);
        }
        if (pDone != NULL) pDone(&ctx);
    }
    if (hrpc != NULL) FreeLibrary(hrpc);
}

static void Path228(FILE *f, const char *tag,
                    const WCHAR *path)
{
    wchar_t expanded[640], full[640];
    DWORD nExp = ExpandEnvironmentStringsW(path,
        expanded, 640);
    DWORD gleExp = GetLastError();
    DWORD nFull = 0;
    WIN32_FILE_ATTRIBUTE_DATA fd;
    BOOL attrOk = FALSE;
    DWORD gleAttr = 0;
    HANDLE hf = INVALID_HANDLE_VALUE;
    DWORD gleOpen = 0, rd = 0;
    unsigned char head[4] = { 0, 0, 0, 0 };
    expanded[639] = 0;
    full[0] = 0;
    if (nExp > 0 && nExp < 640) {
        nFull = GetFullPathNameW(expanded, 640, full,
                                 NULL);
        full[639] = 0;
        attrOk = GetFileAttributesExW(expanded,
            GetFileExInfoStandard, &fd);
        gleAttr = GetLastError();
        hf = CreateFileW(expanded, GENERIC_READ,
            FILE_SHARE_READ, NULL, OPEN_EXISTING, 0,
            NULL);
        gleOpen = GetLastError();
        if (hf != INVALID_HANDLE_VALUE) {
            ReadFile(hf, head, 4, &rd, NULL);
            CloseHandle(hf);
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-PATH %s in=%.200ls expanded=%.200ls full=%.200ls attr=%d gle-attr=%lu size=%llu open=%s gle-open=%lu head=%02X%02X%02X%02X gle-exp=%lu nfull=%lu",
             tag, path,
             nExp ? expanded : L"(expand-failed)",
             full[0] ? full : L"(none)",
             attrOk ? 1 : 0, (unsigned long)gleAttr,
             attrOk ? (((unsigned long long)
                 fd.nFileSizeHigh << 32) |
                 fd.nFileSizeLow) : 0,
             hf != INVALID_HANDLE_VALUE ?
                 "ok" : "null",
             (unsigned long)gleOpen,
             head[0], head[1], head[2], head[3],
             (unsigned long)gleExp,
             (unsigned long)nFull);
}

static void ActivePlugins228(FILE *f, const char *tag,
                             const WCHAR *path)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path,
        0, KEY_READ, &hk);
    wchar_t data[1024];
    DWORD dlen = sizeof(data), typ = 0;
    LONG rc2 = -1;
    int entries = 0;
    data[0] = 0;
    if (hk != NULL) {
        rc2 = RegQueryValueExW(hk, L"ActivePlugins",
            NULL, &typ, (unsigned char *)data, &dlen);
        RegCloseKey(hk);
    }
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-ACTIVE %s open=%ld query=%ld type=%lu len=%lu",
             tag, (long)rc, (long)rc2,
             (unsigned long)typ, (unsigned long)dlen);
    if (rc2 == 0 && dlen >= 2) {
        const wchar_t *p = data;
        const wchar_t *end = data + dlen / 2;
        data[1023] = 0;
        while (p < end && *p != 0 && entries < 16) {
            EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-ACTIVE %s entry=%d value=%.200ls",
                     tag, entries, p);
            entries++;
            p += wcslen(p) + 1;
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-ACTIVE %s entries=%d",
             tag, entries);
}

/* mode: 0 = {guid} (seed shape, restore target),
 * 1 = guid-no-braces, 2 = delete value. Both views. */
static void SetActive228(FILE *f, int mode)
{
    static const WCHAR *views228[2] = {
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins" };
    static const char *vtags228[2] = { "native",
                                       "wow" };
    int vi;
    for (vi = 0; vi < 2; vi++) {
        HKEY hk = NULL;
        LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            views228[vi], 0,
            KEY_SET_VALUE | KEY_QUERY_VALUE, &hk);
        LONG rc2 = -1;
        if (hk != NULL) {
            if (mode == 2) {
                rc2 = RegDeleteValueW(hk,
                    L"ActivePlugins");
            } else {
                static const wchar_t braced228[] =
                    L"{ba38975c-7786-44bc-b924-147c77920328}\0";
                static const wchar_t plain228[] =
                    L"ba38975c-7786-44bc-b924-147c77920328\0";
                const wchar_t *val = mode == 1 ?
                    plain228 : braced228;
                DWORD bytes = (DWORD)((wcslen(val) + 2)
                    * sizeof(wchar_t));
                rc2 = RegSetValueExW(hk,
                    L"ActivePlugins", 0,
                    7 /*REG_MULTI_SZ*/,
                    (const unsigned char *)val, bytes);
            }
            RegCloseKey(hk);
        }
        EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-SETACTIVE mode=%d view=%s open=%ld set=%ld",
                 mode, vtags228[vi], (long)rc,
                 (long)rc2);
    }
}

static void WaitStopped228(FILE *f, const char *tag)
{
    int i;
    for (i = 0; i < 12; i++) {
        DWORD state = 0;
        SvcPid224(L"osppsvc", &state);
        if (state == 1) break;
        Sleep(1000);
    }
    SvcState223(f, tag, L"osppsvc", NULL);
}

static void OsppVariant228(FILE *f, const char *tag)
{
    SC_HANDLE scm;
    SC_HANDLE s;
    BOOL started = FALSE;
    DWORD gle = 0;
    int i, everPlug = 0, maxMods = 0, censused = 0;
    WaitStopped228(f, tag);
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    s = scm ? OpenServiceW(scm, L"osppsvc",
        SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
    if (s != NULL) {
        started = StartServiceW(s, 0, NULL);
        gle = GetLastError();
        CloseServiceHandle(s);
    } else {
        gle = GetLastError();
    }
    if (scm != NULL) CloseServiceHandle(scm);
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-VARIANT %s start started=%d gle=%lu",
             tag, started ? 1 : 0, (unsigned long)gle);
    for (i = 0; i < 10; i++) {
        DWORD st2 = 0;
        DWORD pid2 = SvcPid224(L"osppsvc", &st2);
        int plug = 0;
        int mods = pid2 ? ModCount225(pid2, &plug) : -1;
        if (plug > everPlug) everPlug = plug;
        if (mods > maxMods) maxMods = mods;
        EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-VARIANT %s poll=%d state=%lu pid=%lu modules=%d plugmods=%d",
                 tag, i, (unsigned long)st2,
                 (unsigned long)pid2, mods, plug);
        if (pid2 != 0 && !censused) {
            censused = 1;
            ProcCmd225(f, tag, L"OSPPSVC.EXE");
            Token228(f, tag, pid2);
            RpcEp228(f, tag);
        }
        if (st2 == 1 && i >= 3) break;
        Sleep(1000);
    }
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-VARIANT %s poll-summary maxmods=%d everplugmods=%d",
             tag, maxMods, everPlug);
    WaitStopped228(f, tag);
    {
        wchar_t pat[MAX_PATH];
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP228-OSPP-STORE", pat);
    }
}

static void Timed228(FILE *f, void *loc,
                     const char *tag)
{
    typedef HRESULT (WINAPI *PFN_Conn228)(void *,
        const WCHAR *, const WCHAR *, const WCHAR *,
        const WCHAR *, long, const WCHAR *, void *,
        void **);
    void *ns = NULL;
    HRESULT hr;
    ULONGLONG t0, t1;
    char sub[96];
    DWORD stSpp = 0, stOspp = 0;
    DWORD pidSpp = SvcPid224(L"sppsvc", &stSpp);
    DWORD pidOspp = SvcPid224(L"osppsvc", &stOspp);
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-TIMED %s pre sppsvc-state=%lu pid=%lu osppsvc-state=%lu pid=%lu",
             tag, (unsigned long)stSpp,
             (unsigned long)pidSpp,
             (unsigned long)stOspp,
             (unsigned long)pidOspp);
    _snprintf(sub, sizeof(sub) - 1, "228-%s", tag);
    sub[sizeof(sub) - 1] = 0;
    t0 = GetTickCount64();
    Slopen223(f, sub);
    t1 = GetTickCount64();
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-TIMED %s slopen-wall-ms=%llu",
             tag, (unsigned long long)(t1 - t0));
    if (loc == NULL) return;
    hr = ((PFN_Conn228)(*(void ***)loc)[3])(loc,
        L"ROOT\\CIMV2", NULL, NULL, NULL, 0, NULL,
        NULL, &ns);
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-TIMED %s connect hr=0x%08X ns=%s",
             tag, (unsigned int)hr,
             ns ? "nonnull" : "null");
    if (ns == NULL) return;
    hr = CoSetProxyBlanket(ns, 10 /*WINNT*/,
        0 /*RPC_C_AUTHZ_NONE*/, NULL,
        6 /*PKT_PRIVACY*/, 3 /*IMPERSONATE*/,
        NULL, 0);
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-TIMED %s blanket hr=0x%08X",
             tag, (unsigned int)hr);
    _snprintf(sub, sizeof(sub) - 1, "228-%s-spp", tag);
    sub[sizeof(sub) - 1] = 0;
    t0 = GetTickCount64();
    WmiQueryHr226(f, ns, sub,
        L"SELECT * FROM SoftwareLicensingService");
    t1 = GetTickCount64();
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-TIMED %s wmi-spp-wall-ms=%llu",
             tag, (unsigned long long)(t1 - t0));
    _snprintf(sub, sizeof(sub) - 1, "228-%s-ospp",
              tag);
    sub[sizeof(sub) - 1] = 0;
    t0 = GetTickCount64();
    WmiQueryHr226(f, ns, sub,
        L"SELECT * FROM OfficeSoftwareProtectionService");
    t1 = GetTickCount64();
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-TIMED %s wmi-ospp-wall-ms=%llu",
             tag, (unsigned long long)(t1 - t0));
    ((IUnknown *)ns)->lpVtbl->Release((IUnknown *)ns);
    pidSpp = SvcPid224(L"sppsvc", &stSpp);
    pidOspp = SvcPid224(L"osppsvc", &stOspp);
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-TIMED %s post sppsvc-state=%lu pid=%lu osppsvc-state=%lu pid=%lu",
             tag, (unsigned long)stSpp,
             (unsigned long)pidSpp,
             (unsigned long)stOspp,
             (unsigned long)pidOspp);
}

static void RunSpp228(FILE *f)
{
    static const GUID kLoc228 = {
        0x4590F811, 0x1D3A, 0x11D0,
        {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
    static const GUID kIidLoc228 = {
        0xDC12A687, 0x737F, 0x11CF,
        {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
    void *loc = NULL;
    HRESULT hr;
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    SvcCfg228(f, L"osppsvc");
    SvcCfg228(f, L"sppsvc");
    SvcState223(f, "228-pre", L"osppsvc", NULL);
    SvcState223(f, "228-pre", L"sppsvc", NULL);
    Token228(f, "228-self", GetCurrentProcessId());
    ActivePlugins228(f, "native",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins");
    ActivePlugins228(f, "wow",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins");
    /* manifest/plugin path resolution census: seed
     * literal X: shape vs env-var shapes. */
    Path228(f, "manifest-seed",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\osppobjs-spp-plugin-manifest-signed.xrm-ms");
    Path228(f, "plugin-seed",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL");
    Path228(f, "manifest-env",
        L"%ProgramFiles(x86)%\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\osppobjs-spp-plugin-manifest-signed.xrm-ms");
    Path228(f, "plugin-env",
        L"%ProgramFiles(x86)%\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL");
    Path228(f, "osppsvc-exe",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPSVC.EXE");
    RpcEp228(f, "228-pre");
    hr = CoCreateInstance(&kLoc228, NULL,
        CLSCTX_INPROC_SERVER, &kIidLoc228, &loc);
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-WMI locator hr=0x%08X obj=%s",
             (unsigned int)hr, loc ? "nonnull" : "null");
    Timed228(f, loc, "pre");
    /* Variants, each restored before the next. */
    OsppVariant228(f, "228-asis");
    Timed228(f, loc, "post-asis");
    SetActive228(f, 1);
    ActivePlugins228(f, "native-nobraces",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins");
    OsppVariant228(f, "228-nobraces");
    SetActive228(f, 2);
    OsppVariant228(f, "228-noactive");
    SetActive228(f, 0);
    ActivePlugins228(f, "native-restored",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins");
    /* Account variant: NetworkService, then restore
     * LocalSystem whatever happens. */
    {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
            SC_MANAGER_CONNECT);
        SC_HANDLE s = scm ? OpenServiceW(scm,
            L"osppsvc", SERVICE_CHANGE_CONFIG |
            SERVICE_QUERY_CONFIG) : NULL;
        BOOL chg = FALSE;
        DWORD gle = GetLastError();
        WaitStopped228(f, "228-acct-pre");
        if (s != NULL) {
            chg = ChangeServiceConfigW(s,
                0xFFFFFFFFUL, 0xFFFFFFFFUL,
                0xFFFFFFFFUL, NULL, NULL, NULL, NULL,
                L"NT AUTHORITY\\NetworkService",
                NULL, NULL);
            gle = GetLastError();
        }
        EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-ACCT to-networkservice ok=%d gle=%lu",
                 chg ? 1 : 0, (unsigned long)gle);
        if (s != NULL) CloseServiceHandle(s);
        if (scm != NULL) CloseServiceHandle(scm);
        SvcCfg228(f, L"osppsvc");
        if (chg)
            OsppVariant228(f, "228-netservice");
        scm = OpenSCManagerW(NULL, NULL,
            SC_MANAGER_CONNECT);
        s = scm ? OpenServiceW(scm, L"osppsvc",
            SERVICE_CHANGE_CONFIG |
            SERVICE_QUERY_CONFIG) : NULL;
        chg = FALSE;
        gle = GetLastError();
        WaitStopped228(f, "228-acct-restore-pre");
        if (s != NULL) {
            chg = ChangeServiceConfigW(s,
                0xFFFFFFFFUL, 0xFFFFFFFFUL,
                0xFFFFFFFFUL, NULL, NULL, NULL, NULL,
                L"LocalSystem", NULL, NULL);
            gle = GetLastError();
        }
        EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-ACCT restore-localsystem ok=%d gle=%lu",
                 chg ? 1 : 0, (unsigned long)gle);
        if (s != NULL) CloseServiceHandle(s);
        if (scm != NULL) CloseServiceHandle(scm);
        SvcCfg228(f, L"osppsvc");
    }
    Timed228(f, loc, "final");
    RpcEp228(f, "228-final");
    if (loc != NULL)
        ((IUnknown *)loc)->lpVtbl->Release(
            (IUnknown *)loc);
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228-DONE");
}

static void RunSpp228x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    Token228(f, "228x-self", GetCurrentProcessId());
    /* 32-bit view: SOFTWARE\Microsoft\... is redirected
     * to WOW6432Node by WOW64. */
    ActivePlugins228(f, "x86-view",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins");
    Path228(f, "x86-manifest-seed",
        L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\osppobjs-spp-plugin-manifest-signed.xrm-ms");
    Path228(f, "x86-manifest-env",
        L"%ProgramFiles(x86)%\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\osppobjs-spp-plugin-manifest-signed.xrm-ms");
    EmitLang(f, "COM-PROBE-TF-SPP228 SPP228X-DONE");
}

/* Repair-208aw (SPP229): run 409 -- SPP228 four variants
 * all failed to heal osppsvc plugin load; RPC census showed
 * ncalrpc:[SPPCTransportEndpoint-00001] always registered
 * yet SLOpen still 0xC0020036, census IfId printed
 * 00000000-0000-0000-AC7D-B60A2C3520E1 v1.0. Offline
 * (spp229-offline/FINDINGS.txt):
 *  - sppsvc.exe MIDL InterfaceId is
 *    9435CC56-1D9C-4924-AC7D-B60A2C3520E1 v1.0 (Data4 hit
 *    unique, NDR transfer syntax follows). Census Data4 /
 *    version / binding / annotation are real; Data1..3
 *    zeroed is either the mapper element's true shape or
 *    a probe parse offset -- unjudged.
 *  - SPP228 SVCCFG2 level=6 misparse: the required-
 *    privileges info struct holds an LPWSTR pointer, not
 *    an inline string; SPP228 printed pointer bytes.
 *    "osppsvc required-privileges empty" is unjudged.
 *    Level=5 SID type is an inline DWORD: osppsvc=0,
 *    sppsvc=1 stands.
 * SPP229 (x64, after SPP228): correct level=5/6 census +
 * registry raw values for osppsvc/sppsvc; RPC raw-IfId
 * census + match-by-if (expected vs zero-head UUID) +
 * RpcMgmtInqIfIds server interface list on the SPP
 * binding; osppsvc variants with restore -- arm A SID
 * type=1, arm B SID type=1 + required-privileges copied
 * from sppsvc's own list -- each start + poll modules /
 * plugmods / store / exit codes / token / OSPP endpoint
 * while running. A healing arm is next round's baked
 * seed; nothing is baked on speculation. */
static void SvcCfg229(FILE *f, const WCHAR *name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_CONFIG) : NULL;
    if (s != NULL) {
        unsigned char b5[64]; DWORD need5 = 0;
        BOOL ok5 = QueryServiceConfig2W(s, 5, b5,
            sizeof(b5), &need5);
        DWORD gle5 = GetLastError();
        DWORD sidType = 0xFFFFFFFFUL;
        if (ok5 && need5 >= 4) memcpy(&sidType, b5, 4);
        EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-SID %ls ok=%d gle=%lu need=%lu sidtype=%lu",
                 name, ok5 ? 1 : 0, (unsigned long)gle5,
                 (unsigned long)need5,
                 (unsigned long)sidType);
        {
            unsigned char b6[4096]; DWORD need6 = 0;
            BOOL ok6 = QueryServiceConfig2W(s, 6, b6,
                sizeof(b6), &need6);
            DWORD gle6 = GetLastError();
            const WCHAR *msz = NULL;
            int entries = 0;
            if (ok6 && need6 >= sizeof(void *))
                memcpy(&msz, b6, sizeof(void *));
            EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-PRIV %ls ok=%d gle=%lu need=%lu ptr=%s",
                     name, ok6 ? 1 : 0,
                     (unsigned long)gle6,
                     (unsigned long)need6,
                     msz ? "nonnull" : "null");
            if (msz != NULL) {
                const WCHAR *p = msz;
                while (*p != 0 && entries < 32) {
                    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-PRIV %ls entry=%d value=%s",
                             name, entries, Utf8W(p));
                    entries++;
                    p += wcslen(p) + 1;
                }
            }
            EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-PRIV %ls entries=%d",
                     name, entries);
        }
        CloseServiceHandle(s);
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-SID %ls open=0 gle=%lu",
                 name, (unsigned long)GetLastError());
    }
    if (scm != NULL) CloseServiceHandle(scm);
    {
        wchar_t key[256];
        HKEY hk = NULL;
        LONG rc;
        _snwprintf(key, 255,
            L"SYSTEM\\CurrentControlSet\\Services\\%s",
            name);
        key[255] = 0;
        rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0,
            KEY_READ, &hk);
        if (hk != NULL) {
            DWORD v = 0, vlen = sizeof(v), typ = 0;
            LONG rc2 = RegQueryValueExW(hk,
                L"ServiceSidType", NULL, &typ,
                (unsigned char *)&v, &vlen);
            wchar_t data[2048];
            DWORD dlen = sizeof(data), dtyp = 0;
            LONG rc3;
            int entries = 0;
            data[0] = 0;
            rc3 = RegQueryValueExW(hk,
                L"RequiredPrivileges", NULL, &dtyp,
                (unsigned char *)data, &dlen);
            EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-REG %ls open=%ld sidtype-rc=%ld sidtype=%lu priv-rc=%ld priv-type=%lu priv-len=%lu",
                     name, (long)rc, (long)rc2,
                     (unsigned long)v, (long)rc3,
                     (unsigned long)dtyp,
                     (unsigned long)dlen);
            if (rc3 == 0 && dlen >= 2) {
                const wchar_t *p = data;
                const wchar_t *end = data + dlen / 2;
                data[2047] = 0;
                while (p < end && *p != 0 &&
                       entries < 32) {
                    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-REG %ls priv-entry=%d value=%s",
                             name, entries, Utf8W(p));
                    entries++;
                    p += wcslen(p) + 1;
                }
            }
            EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-REG %ls priv-entries=%d",
                     name, entries);
            RegCloseKey(hk);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-REG %ls open=%ld",
                     name, (long)rc);
        }
    }
}

/* Copy sppsvc required-privileges multi-sz bytes.
 * Returns byte count including final double NUL, 0 on
 * failure/empty. */
static DWORD GetPriv229(const WCHAR *name, WCHAR *out,
                        DWORD capWchars)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_CONFIG) : NULL;
    DWORD bytes = 0;
    if (s != NULL) {
        unsigned char b6[4096]; DWORD need6 = 0;
        if (QueryServiceConfig2W(s, 6, b6, sizeof(b6),
                &need6) && need6 >= sizeof(void *)) {
            const WCHAR *msz = NULL;
            memcpy(&msz, b6, sizeof(void *));
            if (msz != NULL && *msz != 0) {
                const WCHAR *p = msz;
                DWORD total = 1;
                while (*p != 0) {
                    total += (DWORD)wcslen(p) + 1;
                    p += wcslen(p) + 1;
                }
                if (total <= capWchars) {
                    memcpy(out, msz,
                        total * sizeof(WCHAR));
                    bytes = total * sizeof(WCHAR);
                }
            }
        }
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
    return bytes;
}

static void SetSid229(FILE *f, const char *tag,
                      DWORD sidType)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, L"osppsvc",
        SERVICE_CHANGE_CONFIG) : NULL;
    BOOL ok = FALSE;
    DWORD gle = GetLastError();
    if (s != NULL) {
        DWORD v = sidType;
        ok = ChangeServiceConfig2W(s, 5, &v);
        gle = GetLastError();
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-SETSID %s sidtype=%lu ok=%d gle=%lu",
             tag, (unsigned long)sidType, ok ? 1 : 0,
             (unsigned long)gle);
}

static void SetPriv229(FILE *f, const char *tag,
                       WCHAR *msz)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, L"osppsvc",
        SERVICE_CHANGE_CONFIG) : NULL;
    BOOL ok = FALSE;
    DWORD gle = GetLastError();
    if (s != NULL) {
        WCHAR *p = msz;
        ok = ChangeServiceConfig2W(s, 6, &p);
        gle = GetLastError();
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-SETPRIV %s ok=%d gle=%lu",
             tag, ok ? 1 : 0, (unsigned long)gle);
}

static void SvcExit229(FILE *f, const char *tag,
                       const WCHAR *name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
        SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_STATUS) : NULL;
    unsigned char buf[sizeof(SERVICE_STATUS_PROCESS)];
    DWORD need = 0;
    BOOL ok = FALSE;
    DWORD gle = GetLastError();
    if (s != NULL) {
        ok = QueryServiceStatusEx(s,
            SC_STATUS_PROCESS_INFO, buf, sizeof(buf),
            &need);
        gle = GetLastError();
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
    if (ok) {
        SERVICE_STATUS_PROCESS *ssp =
            (SERVICE_STATUS_PROCESS *)buf;
        EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-EXIT %s %ls state=%lu pid=%lu win32exit=%lu svcexit=%lu checkpoint=%lu waithint=%lu",
                 tag, name,
                 (unsigned long)ssp->dwCurrentState,
                 (unsigned long)ssp->dwProcessId,
                 (unsigned long)ssp->dwWin32ExitCode,
                 (unsigned long)
                     ssp->dwServiceSpecificExitCode,
                 (unsigned long)ssp->dwCheckPoint,
                 (unsigned long)ssp->dwWaitHint);
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-EXIT %s %ls ok=0 gle=%lu",
                 tag, name, (unsigned long)gle);
    }
}

typedef long (WINAPI *PFN_EpBegin229)(void *,
    unsigned long, void *, unsigned long,
    unsigned char *, void **);
typedef long (WINAPI *PFN_EpNext229)(void *, void *,
    void **, unsigned char **, WCHAR **);
typedef long (WINAPI *PFN_BindStr229)(void *, WCHAR **);
typedef long (WINAPI *PFN_StrFree229)(WCHAR **);
typedef long (WINAPI *PFN_BindFree229)(void **);
typedef long (WINAPI *PFN_EpDone229)(void **);
typedef long (WINAPI *PFN_BindFromStr229)(WCHAR *,
    void **);
typedef long (WINAPI *PFN_Listening229)(void *);
typedef long (WINAPI *PFN_InqIfIds229)(void *,
    void **);

struct IfId229 { GUID Uuid; unsigned short VersMajor;
                 unsigned short VersMinor; };

static void Rpc229(FILE *f, const char *tag)
{
    HMODULE hrpc = LoadLibraryW(L"rpcrt4.dll");
    PFN_EpBegin229 pBegin = hrpc ? (PFN_EpBegin229)
        GetProcAddress(hrpc, "RpcMgmtEpEltInqBegin")
        : NULL;
    PFN_EpNext229 pNext = hrpc ? (PFN_EpNext229)
        GetProcAddress(hrpc, "RpcMgmtEpEltInqNextW")
        : NULL;
    PFN_BindStr229 pBindStr = hrpc ? (PFN_BindStr229)
        GetProcAddress(hrpc,
            "RpcBindingToStringBindingW") : NULL;
    PFN_StrFree229 pStrFree = hrpc ? (PFN_StrFree229)
        GetProcAddress(hrpc, "RpcStringFreeW") : NULL;
    PFN_BindFree229 pBindFree = hrpc ?
        (PFN_BindFree229)GetProcAddress(hrpc,
            "RpcBindingFree") : NULL;
    PFN_EpDone229 pDone = hrpc ? (PFN_EpDone229)
        GetProcAddress(hrpc, "RpcMgmtEpEltInqDone")
        : NULL;
    PFN_BindFromStr229 pBindFrom = hrpc ?
        (PFN_BindFromStr229)GetProcAddress(hrpc,
            "RpcBindingFromStringBindingW") : NULL;
    PFN_Listening229 pListen = hrpc ?
        (PFN_Listening229)GetProcAddress(hrpc,
            "RpcMgmtIsServerListening") : NULL;
    PFN_InqIfIds229 pInqIf = hrpc ?
        (PFN_InqIfIds229)GetProcAddress(hrpc,
            "RpcMgmtInqIfIds") : NULL;
    /* Raw census: matched element + first 3 ncalrpc
     * samples, IfId as raw hex (parse-offset check). */
    if (pBegin != NULL && pNext != NULL) {
        void *ctx = NULL;
        long rc = pBegin(NULL, 0, NULL, 0, NULL, &ctx);
        int total = 0, samples = 0, matched = 0;
        EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-RPCEP %s begin rc=%ld",
                 tag, rc);
        if (ctx != NULL) {
            int guard;
            for (guard = 0; guard < 512; guard++) {
                struct IfId229 ifid;
                void *binding = NULL;
                unsigned char *objUuid = NULL;
                WCHAR *annot = NULL;
                WCHAR *bindStr = NULL;
                long rcN;
                int isMatch, isNcal;
                memset(&ifid, 0xA5, sizeof(ifid));
                rcN = pNext(ctx, &ifid, &binding,
                            &objUuid, &annot);
                if (rcN != 0) {
                    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-RPCEP %s next-end rc=%ld total=%d matched=%d",
                             tag, rcN, total, matched);
                    break;
                }
                total++;
                if (binding != NULL && pBindStr != NULL)
                    pBindStr(binding, &bindStr);
                isNcal = bindStr != NULL &&
                    wcsstr(bindStr, L"ncalrpc") != NULL;
                isMatch = (annot != NULL &&
                    (wcsstr(annot, L"SPP") != NULL ||
                     wcsstr(annot, L"OSPP") != NULL)) ||
                    (bindStr != NULL &&
                    (wcsstr(bindStr, L"SPP") != NULL ||
                     wcsstr(bindStr, L"OSPP") != NULL));
                if (isMatch) matched++;
                if (isMatch || (isNcal && samples < 3)) {
                    unsigned char *raw =
                        (unsigned char *)&ifid;
                    if (!isMatch) samples++;
                    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-RPCEP %s %s raw=%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X if=%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X v=%u.%u binding=%s annot=%s obj=%s",
                             tag,
                             isMatch ? "match" : "sample",
                             raw[0], raw[1], raw[2],
                             raw[3], raw[4], raw[5],
                             raw[6], raw[7], raw[8],
                             raw[9], raw[10], raw[11],
                             raw[12], raw[13], raw[14],
                             raw[15], raw[16], raw[17],
                             raw[18], raw[19],
                             (unsigned long)
                                 ifid.Uuid.Data1,
                             ifid.Uuid.Data2,
                             ifid.Uuid.Data3,
                             ifid.Uuid.Data4[0],
                             ifid.Uuid.Data4[1],
                             ifid.Uuid.Data4[2],
                             ifid.Uuid.Data4[3],
                             ifid.Uuid.Data4[4],
                             ifid.Uuid.Data4[5],
                             ifid.Uuid.Data4[6],
                             ifid.Uuid.Data4[7],
                             ifid.VersMajor,
                             ifid.VersMinor,
                             Utf8W(bindStr ? bindStr :
                                 L"(null)"),
                             Utf8W(annot ? annot :
                                 L"(null)"),
                             objUuid ? "nonnull" :
                                 "null");
                }
                if (bindStr != NULL && pStrFree != NULL)
                    pStrFree(&bindStr);
                if (annot != NULL && pStrFree != NULL)
                    pStrFree(&annot);
                if (binding != NULL &&
                    pBindFree != NULL)
                    pBindFree(&binding);
            }
            if (pDone != NULL) pDone(&ctx);
        }
    }
    /* Match-by-if: expected MIDL UUID vs zero-head shape
     * as printed by SPP228. RPC_C_EP_MATCH_BY_IF=1. */
    if (pBegin != NULL && pNext != NULL) {
        static const struct IfId229 kExpect229 = {
            { 0x9435CC56UL, 0x1D9C, 0x4924,
              { 0xAC, 0x7D, 0xB6, 0x0A, 0x2C, 0x35,
                0x20, 0xE1 } }, 1, 0 };
        static const struct IfId229 kZero229 = {
            { 0x00000000UL, 0x0000, 0x0000,
              { 0xAC, 0x7D, 0xB6, 0x0A, 0x2C, 0x35,
                0x20, 0xE1 } }, 1, 0 };
        const struct IfId229 *queries[2];
        const char *qtags[2];
        int qi;
        queries[0] = &kExpect229; qtags[0] = "expected";
        queries[1] = &kZero229; qtags[1] = "zerohead";
        for (qi = 0; qi < 2; qi++) {
            void *ctx = NULL;
            long rc = pBegin(NULL, 1,
                (void *)queries[qi], 0, NULL, &ctx);
            int found = 0;
            long rcN = -1;
            WCHAR *bindStr = NULL;
            WCHAR *annot = NULL;
            if (ctx != NULL) {
                struct IfId229 ifid;
                void *binding = NULL;
                unsigned char *objUuid = NULL;
                memset(&ifid, 0, sizeof(ifid));
                rcN = pNext(ctx, &ifid, &binding,
                            &objUuid, &annot);
                if (rcN == 0) {
                    found = 1;
                    if (binding != NULL &&
                        pBindStr != NULL)
                        pBindStr(binding, &bindStr);
                }
                if (binding != NULL &&
                    pBindFree != NULL)
                    pBindFree(&binding);
                if (pDone != NULL) pDone(&ctx);
            }
            EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-MATCHIF %s %s begin-rc=%ld next-rc=%ld found=%d binding=%s annot=%s",
                     tag, qtags[qi], rc, rcN, found,
                     Utf8W(bindStr ? bindStr :
                         L"(null)"),
                     Utf8W(annot ? annot : L"(null)"));
            if (bindStr != NULL && pStrFree != NULL)
                pStrFree(&bindStr);
            if (annot != NULL && pStrFree != NULL)
                pStrFree(&annot);
        }
    }
    /* Server-side interface list on both bindings:
     * mapper registration vs RpcServerRegisterIf. */
    if (pBindFrom != NULL) {
        static const WCHAR *eps229[2] = {
            L"ncalrpc:[SPPCTransportEndpoint-00001]",
            L"ncalrpc:[OSPPCTransportEndpoint-00001]" };
        static const char *etags229[2] = { "spp",
                                           "ospp" };
        int ei;
        for (ei = 0; ei < 2; ei++) {
            void *binding = NULL;
            long rcB = pBindFrom(
                (WCHAR *)eps229[ei], &binding);
            long rcL = -1, rcI = -1;
            int ifCount = -1;
            if (binding != NULL && pListen != NULL)
                rcL = pListen(binding);
            if (binding != NULL && pInqIf != NULL) {
                void *vec = NULL;
                rcI = pInqIf(binding, &vec);
                if (rcI == 0 && vec != NULL) {
                    /* RPC_IF_ID_VECTOR: ULONG Count;
                     * RPC_IF_ID *IfId[1]; */
                    unsigned long count = 0;
                    void **arr;
                    unsigned long ii;
                    memcpy(&count, vec, 4);
                    ifCount = (int)count;
                    arr = (void **)((unsigned char *)vec
                        + sizeof(void *));
                    for (ii = 0; ii < count &&
                         ii < 32; ii++) {
                        struct IfId229 *one =
                            (struct IfId229 *)arr[ii];
                        if (one != NULL)
                            EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-SERVERIF %s %s idx=%lu if=%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X v=%u.%u",
                                     tag, etags229[ei],
                                     ii,
                                     (unsigned long)
                                         one->Uuid.Data1,
                                     one->Uuid.Data2,
                                     one->Uuid.Data3,
                                     one->Uuid.Data4[0],
                                     one->Uuid.Data4[1],
                                     one->Uuid.Data4[2],
                                     one->Uuid.Data4[3],
                                     one->Uuid.Data4[4],
                                     one->Uuid.Data4[5],
                                     one->Uuid.Data4[6],
                                     one->Uuid.Data4[7],
                                     one->VersMajor,
                                     one->VersMinor);
                    }
                    /* RPC_IF_ID_VECTOR free via
                     * RpcMgmtInqIfIds counterpart is
                     * RpcIfInqIdFree in some SDKs; leak
                     * the small vector in-probe. */
                }
            }
            EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-SERVERIF %s %s bind-rc=%ld listening-rc=%ld inqif-rc=%ld ifcount=%d",
                     tag, etags229[ei], rcB, rcL, rcI,
                     ifCount);
            if (binding != NULL && pBindFree != NULL)
                pBindFree(&binding);
        }
    }
    if (hrpc != NULL) FreeLibrary(hrpc);
}

static void OsppVariant229(FILE *f, const char *tag)
{
    SC_HANDLE scm;
    SC_HANDLE s;
    BOOL started = FALSE;
    DWORD gle = 0;
    int i, everPlug = 0, maxMods = 0, censused = 0;
    WaitStopped228(f, tag);
    SvcExit229(f, tag, L"osppsvc");
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    s = scm ? OpenServiceW(scm, L"osppsvc",
        SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
    if (s != NULL) {
        started = StartServiceW(s, 0, NULL);
        gle = GetLastError();
        CloseServiceHandle(s);
    } else {
        gle = GetLastError();
    }
    if (scm != NULL) CloseServiceHandle(scm);
    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-VARIANT %s start started=%d gle=%lu",
             tag, started ? 1 : 0, (unsigned long)gle);
    for (i = 0; i < 10; i++) {
        DWORD st2 = 0;
        DWORD pid2 = SvcPid224(L"osppsvc", &st2);
        int plug = 0;
        int mods = pid2 ? ModCount225(pid2, &plug) : -1;
        if (plug > everPlug) everPlug = plug;
        if (mods > maxMods) maxMods = mods;
        EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-VARIANT %s poll=%d state=%lu pid=%lu modules=%d plugmods=%d",
                 tag, i, (unsigned long)st2,
                 (unsigned long)pid2, mods, plug);
        if (pid2 != 0 && !censused) {
            censused = 1;
            ProcCmd225(f, tag, L"OSPPSVC.EXE");
            Token228(f, tag, pid2);
            Rpc229(f, tag);
        }
        if (st2 == 1 && i >= 3) break;
        Sleep(1000);
    }
    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-VARIANT %s poll-summary maxmods=%d everplugmods=%d",
             tag, maxMods, everPlug);
    WaitStopped228(f, tag);
    SvcExit229(f, tag, L"osppsvc");
    {
        wchar_t pat[MAX_PATH];
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\*",
                pat, MAX_PATH) > 0)
            FilePat219(f, "SPP229-OSPP-STORE", pat);
    }
}

static void RunSpp229(FILE *f)
{
    static WCHAR privCopy229[2048];
    static WCHAR privEmpty229[2] = { 0, 0 };
    DWORD privBytes;
    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    SvcCfg229(f, L"osppsvc");
    SvcCfg229(f, L"sppsvc");
    SvcExit229(f, "229-pre", L"osppsvc");
    SvcExit229(f, "229-pre", L"sppsvc");
    Rpc229(f, "229-pre");
    /* Arm A: SID type=1 only, restore 0. */
    SetSid229(f, "229-armA", 1);
    SvcCfg229(f, L"osppsvc");
    OsppVariant229(f, "229-sid1");
    SetSid229(f, "229-armA-restore", 0);
    SvcCfg229(f, L"osppsvc");
    /* Arm B: SID type=1 + sppsvc required-privileges
     * copied byte-for-byte, restore both. */
    privBytes = GetPriv229(L"sppsvc", privCopy229, 2048);
    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-PRIVCOPY sppsvc-bytes=%lu",
             (unsigned long)privBytes);
    SetSid229(f, "229-armB", 1);
    if (privBytes > 0)
        SetPriv229(f, "229-armB", privCopy229);
    SvcCfg229(f, L"osppsvc");
    OsppVariant229(f, "229-sid1priv");
    SetPriv229(f, "229-armB-restore", privEmpty229);
    SetSid229(f, "229-armB-restore", 0);
    SvcCfg229(f, L"osppsvc");
    Rpc229(f, "229-final");
    Slopen223(f, "229-final");
    EmitLang(f, "COM-PROBE-TF-SPP229 SPP229-DONE");
}

/* Repair-208ax (SPP230): run 410 convicted the layer --
 * sppsvc endpoint in the mapper with the correct IfId,
 * but RpcMgmtIsServerListening/InqIfIds on the SPP
 * binding always rc=1717 (server interface never registered),
 * osppsvc running registers the same interface rc=0 yet
 * plugin modules always 0 and win32exit=2 on self-exit.
 * SID/privileges/account/braces/ActivePlugins-shape/
 * Modules-Objects-shape all excluded. SPP230 (x64 first,
 * before SPP228/229/226 so osppsvc state is pristine;
 * x86 arm for 32-bit plugin loads) discriminates the
 * internal-init layer, in-machine only, nothing baked:
 *  1. sppsvc process face: SeDebug + OpenProcess masks,
 *     Toolhelp module snapshot, exclusive-share file test
 *     on sppobjs/sppwinob/clipc (loaded image sections
 *     refuse share=0; shell32 = loaded control, a file
 *     the probe itself holds = method control),
 *     NtQuerySystemInformation process/thread census
 *     (self row validates the offsets), token census.
 *  2. Seed shape compact census: SPP + OSPP both views
 *     (base values, Plugins values, Modules entries with
 *     expanded Manifest/Plugin file existence+size,
 *     Objects leaf count / IsService=1 count / distinct
 *     ModuleIds) -- shape vs install, one screen.
 *  3. Service config full (QueryServiceConfig + config2
 *     description/failure/delayed/preshutdown).
 *  4. Store/file face: SPP TokenStore/CacheStore dirs,
 *     profile-path variants, OSPP store tree, ACL owner
 *     + DACL ACEs on store/plugin paths, env vars +
 *     Session Manager Environment values.
 *  5. PE import census in-machine for sppsvc/sppobjs/
 *     sppwinob/OSPPSVC/OSPPOBJS/OSPPC (each imported DLL
 *     presence in own dir / System32 / SysWOW64) +
 *     LoadLibraryEx altered-search tests (x64 sppobjs/
 *     sppwinob/clipc; x86 osppobjs/osppc/osppcext):
 *     gle=126 names a missing dependency directly.
 *  6. osppsvc baseline run with FULL module list while
 *     running + thread census + token, then SAM-dir
 *     pre-create variant (OSPPSVC strings carry
 *     %ALLUSERSPROFILE%\...\SAM\ and Cache\; store has
 *     only cache, SAM absent gle=3 run 410; pre-creating
 *     SAM was never tried -- tokens-dir was, SPP224).
 *     Created SAM removed again if still empty; a healing
 *     variant is recorded only, baked next round.
 *  7. Direct console launch of OSPPSVC.EXE (import-load
 *     failure would surface as 0xC0000135 exit, dispatcher
 *     failure as 1063) + Rpc229 census + SLOpen retry. */

static DWORD Expand230(const WCHAR *in, WCHAR *out,
                       DWORD cap)
{
    DWORD n = ExpandEnvironmentStringsW(in, out, cap);
    if (n == 0 || n > cap) {
        lstrcpynW(out, in, (int)cap);
        return 0;
    }
    return n;
}

static void FileInfo230(FILE *f, const char *tag,
                        const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA ad;
    BOOL ok = GetFileAttributesExW(path,
        GetFileExInfoStandard, &ad);
    DWORD gle = GetLastError();
    unsigned long long sz = ok ?
        (((unsigned long long)ad.nFileSizeHigh << 32) |
         ad.nFileSizeLow) : 0;
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-FILE %s ok=%d gle=%lu attr=0x%08lX size=%llu path=%ls",
             tag, ok ? 1 : 0, (unsigned long)gle,
             ok ? (unsigned long)ad.dwFileAttributes : 0UL,
             sz, path);
}

static void DirList230(FILE *f, const char *tag,
                       const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0;
    _snwprintf(pat, MAX_PATH - 1, L"%s\\*", dir);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-DIR %s ok=0 gle=%lu dir=%ls",
                 tag, (unsigned long)GetLastError(), dir);
        return;
    }
    do {
        unsigned long long sz =
            ((unsigned long long)fd.nFileSizeHigh << 32) |
            fd.nFileSizeLow;
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-DIR %s entry=%ls dir=%d size=%llu",
                 tag, fd.cFileName,
                 (fd.dwFileAttributes &
                  FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0, sz);
        n++;
    } while (n < 60 && FindNextFileW(h, &fd));
    FindClose(h);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-DIR %s ok=1 count=%d dir=%ls",
             tag, n, dir);
}

static void ShareTest230(FILE *f, const char *label,
                         const WCHAR *path)
{
    HANDLE h0 = CreateFileW(path, GENERIC_READ, 0, NULL,
                            OPEN_EXISTING, 0, NULL);
    DWORD g0 = GetLastError();
    HANDLE h1;
    DWORD g1;
    if (h0 != INVALID_HANDLE_VALUE) CloseHandle(h0);
    h1 = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
                     NULL, OPEN_EXISTING, 0, NULL);
    g1 = GetLastError();
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SHARE %s share0-ok=%d share0-gle=%lu shareRead-ok=%d shareRead-gle=%lu path=%ls",
             label,
             h0 != INVALID_HANDLE_VALUE ? 1 : 0,
             (unsigned long)g0,
             h1 != INVALID_HANDLE_VALUE ? 1 : 0,
             (unsigned long)g1, path);
}

static void Acl230(FILE *f, const char *tag,
                   const WCHAR *path)
{
    typedef DWORD (WINAPI *PFN_Gnsi230)(const WCHAR *,
        int, DWORD, void **, void **, void **, void **,
        void **);
    typedef BOOL (WINAPI *PFN_Csid230)(void *, WCHAR **);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_Gnsi230 pGnsi = hAdv ? (PFN_Gnsi230)
        GetProcAddress(hAdv, "GetNamedSecurityInfoW")
        : NULL;
    PFN_Csid230 pCsid = hAdv ? (PFN_Csid230)
        GetProcAddress(hAdv, "ConvertSidToStringSidW")
        : NULL;
    void *owner = NULL, *dacl = NULL, *sd = NULL;
    DWORD rc = pGnsi ? pGnsi(path, 1 /*SE_FILE_OBJECT*/,
        0x00000001 | 0x00000004 /*OWNER|DACL*/,
        &owner, NULL, &dacl, NULL, &sd) : 0xFFFFFFFFUL;
    WCHAR ownerStr[128];
    int aceCount = -1, i;
    ownerStr[0] = 0;
    if (rc == 0 && owner != NULL && pCsid != NULL) {
        WCHAR *s = NULL;
        if (pCsid(owner, &s) && s != NULL) {
            lstrcpynW(ownerStr, s, 128);
            LocalFree(s);
        }
    }
    if (rc == 0 && dacl != NULL)
        aceCount = (int)*(unsigned short *)
            ((unsigned char *)dacl + 4);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-ACL %s rc=%lu owner=%ls aces=%d path=%ls",
             tag, (unsigned long)rc, ownerStr, aceCount,
             path);
    if (rc == 0 && dacl != NULL && aceCount > 0) {
        unsigned char *ace = (unsigned char *)dacl + 8;
        for (i = 0; i < aceCount && i < 16; i++) {
            unsigned char type = ace[0];
            unsigned char flags = ace[1];
            unsigned short size =
                *(unsigned short *)(ace + 2);
            DWORD mask = *(DWORD *)(ace + 4);
            WCHAR sidStr[128];
            sidStr[0] = 0;
            if (pCsid != NULL) {
                WCHAR *s = NULL;
                if (pCsid(ace + 8, &s) && s != NULL) {
                    lstrcpynW(sidStr, s, 128);
                    LocalFree(s);
                }
            }
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-ACL %s ace=%d type=%u flags=0x%02X mask=0x%08lX sid=%ls",
                     tag, i, (unsigned)type,
                     (unsigned)flags,
                     (unsigned long)mask, sidStr);
            if (size < 8) break;
            ace += size;
        }
    }
    if (sd != NULL) LocalFree(sd);
    if (hAdv != NULL) FreeLibrary(hAdv);
}

static void RegVals230(FILE *f, const char *label,
                       HKEY hk)
{
    DWORD idx;
    for (idx = 0; idx < 32; idx++) {
        WCHAR name[128];
        DWORD nameLen = 128, type = 0, len = 1024;
        static unsigned char data[1024];
        LONG rc = RegEnumValueW(hk, idx, name, &nameLen,
                                NULL, &type, data, &len);
        if (rc != 0) break;
        if (type == 1 || type == 2) {
            ((WCHAR *)data)[511] = 0;
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-REG %s val=%ls type=%lu data=%ls",
                     label, name, (unsigned long)type,
                     (WCHAR *)data);
        } else if (type == 7) {
            ((WCHAR *)data)[511] = 0;
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-REG %s val=%ls type=7 first=%ls len=%lu",
                     label, name, (WCHAR *)data,
                     (unsigned long)len);
        } else if (type == 4 && len >= 4) {
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-REG %s val=%ls type=4 dword=%lu",
                     label, name,
                     (unsigned long)*(DWORD *)data);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-REG %s val=%ls type=%lu len=%lu",
                     label, name, (unsigned long)type,
                     (unsigned long)len);
        }
    }
}

static int ObjWalk230(HKEY hk, int depth, int *svc1,
                      WCHAR (*ids)[64], int *nIds)
{
    DWORD idx;
    int leaves = 0;
    DWORD type = 0, len = 4, isSvc = 0xFFFFFFFFUL;
    WCHAR modId[64];
    DWORD modLen = sizeof(modId);
    LONG rcSvc = RegQueryValueExW(hk, L"IsService", NULL,
                                  &type,
                                  (unsigned char *)&isSvc,
                                  &len);
    LONG rcMod = RegQueryValueExW(hk, L"ModuleId", NULL,
                                  &type,
                                  (unsigned char *)modId,
                                  &modLen);
    if (rcSvc == 0 && rcMod == 0) {
        int i, seen = 0;
        modId[63] = 0;
        leaves++;
        if (isSvc == 1) (*svc1)++;
        for (i = 0; i < *nIds; i++)
            if (_wcsicmp(ids[i], modId) == 0) seen = 1;
        if (!seen && *nIds < 8) {
            lstrcpynW(ids[*nIds], modId, 64);
            (*nIds)++;
        }
    }
    if (depth >= 8) return leaves;
    for (idx = 0; idx < 64; idx++) {
        WCHAR sub[128];
        DWORD subLen = 128;
        HKEY hSub = NULL;
        if (RegEnumKeyExW(hk, idx, sub, &subLen, NULL,
                          NULL, NULL, NULL) != 0)
            break;
        if (RegOpenKeyExW(hk, sub, 0, KEY_READ,
                          &hSub) == 0) {
            leaves += ObjWalk230(hSub, depth + 1, svc1,
                                 ids, nIds);
            RegCloseKey(hSub);
        }
    }
    return leaves;
}

static void SeedCensus230(FILE *f, const char *label,
                          const WCHAR *base)
{
    HKEY hk = NULL, hPlug = NULL, hMod = NULL,
         hObj = NULL;
    WCHAR path[MAX_PATH];
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0,
                            KEY_READ, &hk);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SEED %s base-open=%ld path=%ls",
             label, (long)rc, base);
    if (rc != 0) return;
    RegVals230(f, label, hk);
    _snwprintf(path, MAX_PATH - 1, L"%s\\Plugins", base);
    path[MAX_PATH - 1] = 0;
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                       KEY_READ, &hPlug);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SEED %s plugins-open=%ld",
             label, (long)rc);
    if (rc == 0) {
        char lab2[64];
        DWORD idx;
        snprintf(lab2, sizeof(lab2), "%s-plugins", label);
        RegVals230(f, lab2, hPlug);
        for (idx = 0; idx < 16; idx++) {
            WCHAR sub[128];
            DWORD subLen = 128;
            if (RegEnumKeyExW(hPlug, idx, sub, &subLen,
                              NULL, NULL, NULL,
                              NULL) != 0)
                break;
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SEED %s plugins-subkey=%ls",
                     label, sub);
        }
    }
    _snwprintf(path, MAX_PATH - 1,
               L"%s\\Plugins\\Modules", base);
    path[MAX_PATH - 1] = 0;
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                       KEY_READ, &hMod);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SEED %s modules-open=%ld",
             label, (long)rc);
    if (rc == 0) {
        DWORD idx;
        for (idx = 0; idx < 16; idx++) {
            WCHAR sub[128];
            DWORD subLen = 128;
            HKEY hEntry = NULL;
            if (RegEnumKeyExW(hMod, idx, sub, &subLen,
                              NULL, NULL, NULL,
                              NULL) != 0)
                break;
            if (RegOpenKeyExW(hMod, sub, 0, KEY_READ,
                              &hEntry) == 0) {
                const WCHAR *names[2];
                int ni;
                names[0] = L"ManifestFile";
                names[1] = L"PluginFile";
                for (ni = 0; ni < 2; ni++) {
                    WCHAR val[MAX_PATH], exp[MAX_PATH];
                    DWORD type = 0;
                    DWORD len = sizeof(val);
                    LONG qrc = RegQueryValueExW(hEntry,
                        names[ni], NULL, &type,
                        (unsigned char *)val, &len);
                    if (qrc == 0) {
                        WIN32_FILE_ATTRIBUTE_DATA ad;
                        BOOL ok;
                        val[MAX_PATH - 1] = 0;
                        Expand230(val, exp, MAX_PATH);
                        ok = GetFileAttributesExW(exp,
                            GetFileExInfoStandard, &ad);
                        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SEED %s module=%ls %ls=%ls expanded=%ls exists=%d gle=%lu size=%lu",
                                 label, sub, names[ni],
                                 val, exp, ok ? 1 : 0,
                                 (unsigned long)
                                     GetLastError(),
                                 ok ? (unsigned long)
                                     ad.nFileSizeLow : 0UL);
                    } else {
                        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SEED %s module=%ls %ls query-rc=%ld",
                                 label, sub, names[ni],
                                 (long)qrc);
                    }
                }
                RegCloseKey(hEntry);
            }
        }
    }
    _snwprintf(path, MAX_PATH - 1,
               L"%s\\Plugins\\Objects", base);
    path[MAX_PATH - 1] = 0;
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0,
                       KEY_READ, &hObj);
    if (rc == 0) {
        static WCHAR ids[8][64];
        int svc1 = 0, nIds = 0, leaves, i;
        leaves = ObjWalk230(hObj, 0, &svc1, ids, &nIds);
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SEED %s objects-open=0 leaves=%d isservice1=%d distinct-moduleids=%d",
                 label, leaves, svc1, nIds);
        for (i = 0; i < nIds; i++)
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SEED %s objects-moduleid=%ls",
                     label, ids[i]);
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SEED %s objects-open=%ld",
                 label, (long)rc);
    }
    if (hObj != NULL) RegCloseKey(hObj);
    if (hMod != NULL) RegCloseKey(hMod);
    if (hPlug != NULL) RegCloseKey(hPlug);
    RegCloseKey(hk);
}

static void SvcConfig230(FILE *f, const WCHAR *name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                                   SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)
        : NULL;
    static unsigned char buf[8192];
    DWORD need = 0;
    BOOL ok = FALSE;
    if (s != NULL)
        ok = QueryServiceConfigW(s,
            (QUERY_SERVICE_CONFIGW *)buf, sizeof(buf),
            &need);
    if (ok) {
        QUERY_SERVICE_CONFIGW *c =
            (QUERY_SERVICE_CONFIGW *)buf;
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SVCCFG %ls type=%lu start=%lu errctl=%lu image=%ls group=%ls tag=%lu deps=%ls account=%ls display=%ls",
                 name,
                 (unsigned long)c->dwServiceType,
                 (unsigned long)c->dwStartType,
                 (unsigned long)c->dwErrorControl,
                 c->lpBinaryPathName ?
                     c->lpBinaryPathName : L"(null)",
                 c->lpLoadOrderGroup ?
                     c->lpLoadOrderGroup : L"(null)",
                 (unsigned long)c->dwTagId,
                 c->lpDependencies ?
                     c->lpDependencies : L"(null)",
                 c->lpServiceStartName ?
                     c->lpServiceStartName : L"(null)",
                 c->lpDisplayName ?
                     c->lpDisplayName : L"(null)");
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SVCCFG %ls ok=0 gle=%lu need=%lu",
                 name, (unsigned long)GetLastError(),
                 (unsigned long)need);
    }
    if (s != NULL) {
        static const DWORD levels[4] = { 1, 2, 3, 7 };
        int i;
        for (i = 0; i < 4; i++) {
            DWORD need2 = 0;
            BOOL ok2 = QueryServiceConfig2W(s, levels[i],
                buf, sizeof(buf), &need2);
            DWORD gle = GetLastError();
            if (ok2 && levels[i] == 1) {
                WCHAR *desc = *(WCHAR **)buf;
                EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SVCCFG2 %ls level=1 desc=%.120ls",
                         name, desc ? desc : L"(null)");
            } else if (ok2 && levels[i] == 2) {
                DWORD *dw = (DWORD *)buf;
                EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SVCCFG2 %ls level=2 resetperiod=%lu actions=%lu",
                         name, (unsigned long)dw[0],
                         (unsigned long)dw[3]);
            } else {
                EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SVCCFG2 %ls level=%lu ok=%d gle=%lu firstdword=%lu need=%lu",
                         name, (unsigned long)levels[i],
                         ok2 ? 1 : 0,
                         (unsigned long)gle,
                         ok2 ? (unsigned long)
                             *(DWORD *)buf : 0UL,
                         (unsigned long)need2);
            }
        }
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
}

static void SvcExit230(FILE *f, const char *tag,
                       const WCHAR *name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                                   SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, name,
        SERVICE_QUERY_STATUS) : NULL;
    unsigned char ss[256];
    DWORD need = 0;
    BOOL ok = FALSE;
    if (s != NULL) {
        ok = QueryServiceStatusEx(s,
            SC_STATUS_PROCESS_INFO, ss, sizeof(ss), &need);
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
    if (ok) {
        DWORD *dw = (DWORD *)ss;
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-EXIT %s %ls state=%lu pid=%lu win32exit=%lu svcexit=%lu checkpoint=%lu waithint=%lu",
                 tag, name, (unsigned long)dw[1],
                 (unsigned long)dw[7],
                 (unsigned long)dw[4],
                 (unsigned long)dw[5],
                 (unsigned long)dw[8],
                 (unsigned long)dw[9]);
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-EXIT %s %ls ok=0 gle=%lu",
                 tag, name,
                 (unsigned long)GetLastError());
    }
}

static void ProcSys230(FILE *f, const char *label,
                       DWORD pid)
{
    typedef long (WINAPI *PFN_Qsi230)(int, void *,
        unsigned long, unsigned long *);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    PFN_Qsi230 pQsi = nt ? (PFN_Qsi230)GetProcAddress(
        nt, "NtQuerySystemInformation") : NULL;
    unsigned long cap = 4UL << 20, need = 0;
    unsigned char *buf = (unsigned char *)HeapAlloc(
        GetProcessHeap(), 0, cap);
    long st = -1;
    int found = 0;
    if (pQsi != NULL && buf != NULL)
        st = pQsi(5 /*SystemProcessInformation*/, buf,
                  cap, &need);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-PROC %s pid=%lu qsi-status=0x%08lX need=%lu",
             label, (unsigned long)pid,
             (unsigned long)st, need);
    if (st == 0 && buf != NULL) {
        unsigned char *p = buf;
        int guard = 0;
        while (guard++ < 4096) {
            DWORD next = *(DWORD *)p;
            DWORD threads = *(DWORD *)(p + 4);
            unsigned long long createT =
                *(unsigned long long *)(p + 32);
            unsigned long long userT =
                *(unsigned long long *)(p + 40);
            unsigned long long kernelT =
                *(unsigned long long *)(p + 48);
            unsigned short nameLen =
                *(unsigned short *)(p + 56);
            WCHAR *nameBuf = *(WCHAR **)(p + 64);
            long basePrio = *(long *)(p + 72);
            DWORD thisPid = (DWORD)(ULONG_PTR)
                *(void **)(p + 80);
            DWORD parent = (DWORD)(ULONG_PTR)
                *(void **)(p + 88);
            DWORD handles = *(DWORD *)(p + 96);
            DWORD session = *(DWORD *)(p + 100);
            unsigned long long ws =
                *(unsigned long long *)(p + 144);
            unsigned long long priv =
                *(unsigned long long *)(p + 200);
            unsigned long long rdOps =
                *(unsigned long long *)(p + 208);
            unsigned long long wrOps =
                *(unsigned long long *)(p + 216);
            unsigned long long rdBytes =
                *(unsigned long long *)(p + 232);
            unsigned long long wrBytes =
                *(unsigned long long *)(p + 240);
            if (thisPid == pid) {
                WCHAR name[64];
                DWORD ti;
                found = 1;
                name[0] = 0;
                if (nameBuf != NULL && nameLen > 0) {
                    int nch = nameLen / 2;
                    if (nch > 63) nch = 63;
                    memcpy(name, nameBuf,
                           (size_t)nch * sizeof(WCHAR));
                    name[nch] = 0;
                }
                EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-PROC %s image=%ls parent=%lu threads=%lu handles=%lu session=%lu baseprio=%ld create=%llu user100ns=%llu kernel100ns=%llu ws=%llu private=%llu rdops=%llu wrops=%llu rdbytes=%llu wrbytes=%llu",
                         label, name,
                         (unsigned long)parent,
                         (unsigned long)threads,
                         (unsigned long)handles,
                         (unsigned long)session, basePrio,
                         createT, userT, kernelT, ws, priv,
                         rdOps, wrOps, rdBytes, wrBytes);
                for (ti = 0; ti < threads && ti < 24;
                     ti++) {
                    unsigned char *t = p + 256 +
                        (size_t)ti * 80;
                    unsigned long long tKernel =
                        *(unsigned long long *)t;
                    unsigned long long tUser =
                        *(unsigned long long *)(t + 8);
                    DWORD waitTime = *(DWORD *)(t + 24);
                    void *startAddr = *(void **)(t + 32);
                    DWORD tPid = (DWORD)(ULONG_PTR)
                        *(void **)(t + 40);
                    DWORD tTid = (DWORD)(ULONG_PTR)
                        *(void **)(t + 48);
                    long prio = *(long *)(t + 56);
                    DWORD ctxSw = *(DWORD *)(t + 64);
                    DWORD tState = *(DWORD *)(t + 68);
                    DWORD waitReason =
                        *(DWORD *)(t + 72);
                    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-THREAD %s idx=%lu tid=%lu tpid=%lu state=%lu waitreason=%lu prio=%ld ctxsw=%lu waittime=%lu start=0x%p user100ns=%llu kernel100ns=%llu",
                             label, (unsigned long)ti,
                             (unsigned long)tTid,
                             (unsigned long)tPid,
                             (unsigned long)tState,
                             (unsigned long)waitReason,
                             prio, (unsigned long)ctxSw,
                             (unsigned long)waitTime,
                             startAddr, tUser, tKernel);
                }
                break;
            }
            if (next == 0) break;
            p += next;
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-PROC %s found=%d",
             label, found);
    if (buf != NULL) HeapFree(GetProcessHeap(), 0, buf);
}

static void ModList230(FILE *f, const char *label,
                       DWORD pid)
{
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    DWORD gle = GetLastError();
    MODULEENTRY32W me;
    int n = 0, plug = 0;
    if (snap == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-MODS %s pid=%lu snap=0 gle=%lu",
                 label, (unsigned long)pid,
                 (unsigned long)gle);
        return;
    }
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            WCHAR low[MAX_PATH];
            int i;
            for (i = 0; me.szModule[i] &&
                 i < MAX_PATH - 1; i++)
                low[i] = (WCHAR)towlower(me.szModule[i]);
            low[i] = 0;
            if (wcsstr(low, L"sppobjs") ||
                wcsstr(low, L"sppwinob") ||
                wcsstr(low, L"osppobjs") ||
                wcsstr(low, L"osppc") ||
                wcsstr(low, L"clipc"))
                plug++;
            if (n < 80)
                EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-MODS %s mod=%ls path=%ls",
                         label, me.szModule, me.szExePath);
            n++;
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-MODS %s pid=%lu modules=%d plugmods=%d",
             label, (unsigned long)pid, n, plug);
}

static void Token230(FILE *f, const char *label,
                     DWORD pid)
{
    typedef BOOL (WINAPI *PFN_Csid230)(void *, WCHAR **);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_Csid230 pCsid = hAdv ? (PFN_Csid230)
        GetProcAddress(hAdv, "ConvertSidToStringSidW")
        : NULL;
    HANDLE hTok = NULL;
    BOOL lookOk = FALSE, adjOk = FALSE;
    DWORD adjGle = 0;
    LUID luid;
    static const DWORD masks[3] = {
        0x1000 /*QUERY_LIMITED*/,
        0x0400 | 0x0010 /*QUERY_INFORMATION|VM_READ*/,
        0x1FFFFF /*ALL_ACCESS-ish*/ };
    int mi;
    if (OpenProcessToken(GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &hTok)) {
        lookOk = LookupPrivilegeValueW(NULL,
            L"SeDebugPrivilege", &luid);
        if (lookOk) {
            TOKEN_PRIVILEGES tp;
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes =
                SE_PRIVILEGE_ENABLED;
            adjOk = AdjustTokenPrivileges(hTok, FALSE,
                        &tp, 0, NULL, NULL);
            adjGle = GetLastError();
        }
        CloseHandle(hTok);
    }
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-TOKEN %s sedebug look=%d adjust=%d gle=%lu",
             label, lookOk ? 1 : 0, adjOk ? 1 : 0,
             (unsigned long)adjGle);
    for (mi = 0; mi < 3; mi++) {
        HANDLE hp = pid ? OpenProcess(masks[mi], FALSE,
                                      pid) : NULL;
        DWORD gle = GetLastError();
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-TOKEN %s openproc mask=0x%08lX ok=%d gle=%lu",
                 label, (unsigned long)masks[mi],
                 hp ? 1 : 0, (unsigned long)gle);
        if (hp != NULL) {
            HANDLE ht = NULL;
            BOOL tokOk = OpenProcessToken(hp, TOKEN_QUERY,
                                          &ht);
            DWORD tokGle = GetLastError();
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-TOKEN %s opentoken ok=%d gle=%lu",
                     label, tokOk ? 1 : 0,
                     (unsigned long)tokGle);
            if (tokOk && ht != NULL) {
                static unsigned char buf[8192];
                DWORD len = 0;
                if (GetTokenInformation(ht, TokenUser,
                        buf, sizeof(buf), &len)) {
                    void *sid = *(void **)buf;
                    WCHAR *s = NULL;
                    if (pCsid && sid && pCsid(sid, &s) &&
                        s) {
                        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-TOKEN %s user=%ls",
                                 label, s);
                        LocalFree(s);
                    }
                }
                len = 0;
                if (GetTokenInformation(ht, TokenGroups,
                        buf, sizeof(buf), &len)) {
                    DWORD n = *(DWORD *)buf, i;
                    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-TOKEN %s groups=%lu",
                             label, (unsigned long)n);
                    for (i = 0; i < n && i < 16; i++) {
                        void *sid = *(void **)(buf + 8 +
                            (size_t)i * 16);
                        DWORD attr = *(DWORD *)(buf + 8 +
                            (size_t)i * 16 + 8);
                        WCHAR *s = NULL;
                        if (pCsid && sid &&
                            pCsid(sid, &s) && s) {
                            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-TOKEN %s group=%ls attr=0x%08lX",
                                     label, s,
                                     (unsigned long)attr);
                            LocalFree(s);
                        }
                    }
                }
                len = 0;
                if (GetTokenInformation(ht,
                        TokenPrivileges, buf, sizeof(buf),
                        &len)) {
                    DWORD n = *(DWORD *)buf, i;
                    int enabled = 0;
                    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-TOKEN %s privs=%lu",
                             label, (unsigned long)n);
                    for (i = 0; i < n && i < 64; i++) {
                        LUID pl;
                        DWORD attr;
                        WCHAR pname[128];
                        DWORD plen = 128;
                        memcpy(&pl, buf + 4 +
                               (size_t)i * 12, 8);
                        memcpy(&attr, buf + 4 +
                               (size_t)i * 12 + 8, 4);
                        if (attr & SE_PRIVILEGE_ENABLED)
                            enabled++;
                        if (LookupPrivilegeNameW(NULL, &pl,
                                pname, &plen))
                            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-TOKEN %s priv=%ls attr=0x%08lX",
                                     label, pname,
                                     (unsigned long)attr);
                    }
                    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-TOKEN %s priv-enabled=%d",
                             label, enabled);
                }
                CloseHandle(ht);
            }
            CloseHandle(hp);
            break;
        }
    }
    if (hAdv != NULL) FreeLibrary(hAdv);
}

static DWORD RvaOff230(const unsigned char *d, DWORD size,
                       DWORD rva, DWORD secOff,
                       int nsec, DWORD optSize)
{
    int i;
    (void)size;
    for (i = 0; i < nsec; i++) {
        const unsigned char *s = d + secOff +
            (size_t)i * 40;
        DWORD vs = *(const DWORD *)(s + 8);
        DWORD va = *(const DWORD *)(s + 12);
        DWORD rs = *(const DWORD *)(s + 16);
        DWORD rp = *(const DWORD *)(s + 20);
        DWORD span = vs > rs ? vs : rs;
        (void)optSize;
        if (rva >= va && rva < va + span)
            return rp + (rva - va);
    }
    return 0;
}

static void ImportCensus230(FILE *f, const char *label,
                            const WCHAR *path)
{
    HANDLE h = CreateFileW(path, GENERIC_READ,
        FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD gle = GetLastError();
    DWORD size = 0, got = 0;
    unsigned char *d = NULL;
    WCHAR dir[MAX_PATH], sysDir[MAX_PATH],
          wowDir[MAX_PATH];
    int i, nImp = 0, nMissing = 0;
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-IMPORT %s open=0 gle=%lu path=%ls",
                 label, (unsigned long)gle, path);
        return;
    }
    size = GetFileSize(h, NULL);
    if (size == 0 || size > (16UL << 20)) {
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-IMPORT %s size=%lu skip=1 path=%ls",
                 label, (unsigned long)size, path);
        CloseHandle(h);
        return;
    }
    d = (unsigned char *)HeapAlloc(GetProcessHeap(), 0,
                                   size);
    if (d == NULL || !ReadFile(h, d, size, &got, NULL) ||
        got != size) {
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-IMPORT %s read=0 gle=%lu path=%ls",
                 label, (unsigned long)GetLastError(),
                 path);
        if (d != NULL) HeapFree(GetProcessHeap(), 0, d);
        CloseHandle(h);
        return;
    }
    CloseHandle(h);
    lstrcpynW(dir, path, MAX_PATH);
    for (i = lstrlenW(dir) - 1; i > 0; i--)
        if (dir[i] == L'\\') { dir[i] = 0; break; }
    Expand230(L"%SystemRoot%\\System32", sysDir, MAX_PATH);
    Expand230(L"%SystemRoot%\\SysWOW64", wowDir, MAX_PATH);
    if (size > 0x40 && d[0] == 'M' && d[1] == 'Z') {
        DWORD pe = *(DWORD *)(d + 0x3c);
        if (pe + 24 < size &&
            memcmp(d + pe, "PE\0\0", 4) == 0) {
            int nsec = *(unsigned short *)(d + pe + 6);
            DWORD optSize =
                *(unsigned short *)(d + pe + 20);
            DWORD opt = pe + 24;
            unsigned short magic =
                *(unsigned short *)(d + opt);
            DWORD dd = opt + (magic == 0x20b ? 112 : 96);
            DWORD secOff = opt + optSize;
            static const int dirIdx[2] = { 1, 13 };
            int di;
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-IMPORT %s pe=1 magic=0x%04X sections=%d size=%lu path=%ls",
                     label, (unsigned)magic, nsec,
                     (unsigned long)size, path);
            for (di = 0; di < 2; di++) {
                DWORD rva = *(DWORD *)(d + dd +
                    dirIdx[di] * 8);
                DWORD off = rva ? RvaOff230(d, size, rva,
                    secOff, nsec, optSize) : 0;
                DWORD entSize = di == 0 ? 20 : 32;
                DWORD nameOff = di == 0 ? 12 : 4;
                int guard = 0;
                if (off == 0) continue;
                while (guard++ < 96 &&
                       off + entSize <= size) {
                    DWORD nameRva = *(DWORD *)(d + off +
                                               nameOff);
                    DWORD nameFileOff;
                    char dllA[128];
                    WCHAR dllW[128], cand[MAX_PATH];
                    int inDir, inSys, inWow, apiset;
                    if (nameRva == 0) break;
                    nameFileOff = RvaOff230(d, size,
                        nameRva, secOff, nsec, optSize);
                    if (nameFileOff == 0 ||
                        nameFileOff >= size)
                        break;
                    lstrcpynA(dllA,
                        (const char *)(d + nameFileOff),
                        128);
                    MultiByteToWideChar(65001, 0, dllA,
                        -1, dllW, 128);
                    apiset = (_strnicmp(dllA, "api-ms-",
                                        7) == 0 ||
                              _strnicmp(dllA, "ext-ms-",
                                        7) == 0);
                    _snwprintf(cand, MAX_PATH - 1,
                               L"%s\\%s", dir, dllW);
                    cand[MAX_PATH - 1] = 0;
                    inDir = GetFileAttributesW(cand) !=
                        INVALID_FILE_ATTRIBUTES;
                    _snwprintf(cand, MAX_PATH - 1,
                               L"%s\\%s", sysDir, dllW);
                    cand[MAX_PATH - 1] = 0;
                    inSys = GetFileAttributesW(cand) !=
                        INVALID_FILE_ATTRIBUTES;
                    _snwprintf(cand, MAX_PATH - 1,
                               L"%s\\%s", wowDir, dllW);
                    cand[MAX_PATH - 1] = 0;
                    inWow = GetFileAttributesW(cand) !=
                        INVALID_FILE_ATTRIBUTES;
                    nImp++;
                    if (!apiset && !inDir && !inSys &&
                        !inWow)
                        nMissing++;
                    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-IMPORT %s %s dll=%s apiset=%d indir=%d insys32=%d insyswow64=%d",
                             label,
                             di == 0 ? "import" : "delay",
                             dllA, apiset, inDir, inSys,
                             inWow);
                    off += entSize;
                }
            }
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-IMPORT %s summary imports=%d missing-nonapiset=%d",
             label, nImp, nMissing);
    HeapFree(GetProcessHeap(), 0, d);
}

static void LoadTest230(FILE *f, const char *label,
                        const WCHAR *path)
{
    HMODULE h = LoadLibraryExW(path, NULL,
        LOAD_WITH_ALTERED_SEARCH_PATH);
    DWORD gle = GetLastError();
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-LOAD %s load=%s gle=%lu path=%ls",
             label, h ? "ok" : "null",
             (unsigned long)gle, path);
    if (h != NULL) FreeLibrary(h);
}

static void OsppRun230(FILE *f, const char *tag)
{
    SC_HANDLE scm;
    SC_HANDLE s;
    BOOL started = FALSE;
    DWORD gle = 0;
    int i, everPlug = 0, maxMods = 0, censused = 0;
    WCHAR storeDir[MAX_PATH];
    WaitStopped228(f, tag);
    SvcExit230(f, tag, L"osppsvc");
    Expand230(L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform",
              storeDir, MAX_PATH);
    DirList230(f, tag, storeDir);
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    s = scm ? OpenServiceW(scm, L"osppsvc",
        SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
    if (s != NULL) {
        started = StartServiceW(s, 0, NULL);
        gle = GetLastError();
        CloseServiceHandle(s);
    } else {
        gle = GetLastError();
    }
    if (scm != NULL) CloseServiceHandle(scm);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-OSPP %s start started=%d gle=%lu",
             tag, started ? 1 : 0, (unsigned long)gle);
    for (i = 0; i < 10; i++) {
        DWORD st2 = 0;
        DWORD pid2 = SvcPid224(L"osppsvc", &st2);
        int plug = 0;
        int mods = pid2 ? ModCount225(pid2, &plug) : -1;
        if (plug > everPlug) everPlug = plug;
        if (mods > maxMods) maxMods = mods;
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-OSPP %s poll=%d state=%lu pid=%lu modules=%d plugmods=%d",
                 tag, i, (unsigned long)st2,
                 (unsigned long)pid2, mods, plug);
        if (pid2 != 0 && !censused) {
            censused = 1;
            ModList230(f, tag, pid2);
            ProcSys230(f, tag, pid2);
            Token230(f, tag, pid2);
        }
        if (st2 == 1 && i >= 3) break;
        Sleep(1000);
    }
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-OSPP %s poll-summary maxmods=%d everplugmods=%d",
             tag, maxMods, everPlug);
    WaitStopped228(f, tag);
    SvcExit230(f, tag, L"osppsvc");
    DirList230(f, tag, storeDir);
    {
        WCHAR sub[MAX_PATH];
        _snwprintf(sub, MAX_PATH - 1, L"%s\\cache",
                   storeDir);
        sub[MAX_PATH - 1] = 0;
        DirList230(f, tag, sub);
        _snwprintf(sub, MAX_PATH - 1, L"%s\\SAM",
                   storeDir);
        sub[MAX_PATH - 1] = 0;
        DirList230(f, tag, sub);
    }
}

/* Repair-208ay SPP231: common-init discrimination.
 * Run 411 (both firmwares): sppsvc seeds/token/ACL/config
 * all normal, init thread exited, interface rc=1717,
 * SLOpen 0xC0020036; osppsvc exits after crypto init,
 * before plugin load; SAM/SID/priv/account/file faces
 * excluded. Both binaries carry SLSvcInit_TokenStore /
 * SecureTokenStore / plugin-manifest signature strings
 * (offline), so the shared early-init surface is:
 * (a) SPP event publisher/channel self-report,
 * (b) plugin image actually mapped in sppsvc (PPL denies
 *     module snapshot; ETW kernel ImageLoad DC rundown
 *     enumerates already-loaded images without opening
 *     the process), (c) handle table of sppsvc,
 * (d) machine-key / SecureTokenStore backing store,
 * (e) plugin manifest/DLL signature surface.
 * osppsvc is started once under the ETW trace (pristine
 * first start this boot for the probe; SPP230's later
 * baseline becomes a second start). Healing variants are
 * recorded only, baked next round. */
static DWORD g231_sppPid, g231_osppPid, g231_selfPid;
static volatile long g231_total, g231_imgLoad, g231_dc;
static volatile long g231_sppHits, g231_osppHits;
static volatile long g231_selfHits, g231_plugHits;
struct Ent231 { DWORD pid; DWORD opcode; int plug; WCHAR name[160]; };
static struct Ent231 g231_ents[512];
static volatile long g231_nent;

static void WINAPI EtwCb231(EVENT_RECORD *rec)
{
    static const GUID kImgProv = {
        0x2cb15d1d, 0x5fc1, 0x11d2,
        {0xab,0xe1,0x00,0xa0,0xc9,0x11,0xf5,0x18} };
    DWORD opcode, pid, udlen;
    unsigned char *ud;
    InterlockedIncrement(&g231_total);
    if (memcmp(&rec->EventHeader.ProviderId, &kImgProv,
               sizeof(GUID)) != 0) return;
    opcode = rec->EventHeader.EventDescriptor.Opcode;
    udlen = rec->UserDataLength;
    ud = (unsigned char *)rec->UserData;
    if (ud == NULL || udlen < 64) return;
    /* ImageLoad payload x64: ImageBase8 ImageSize8
     * ProcessId4 Checksum4 TimeDateStamp4 Reserved0 4
     * DefaultBase8 Reserved1..4 16, then WCHAR FileName[].
     * DC rundown uses the same shape. */
    pid = *(DWORD *)(ud + 16);
    InterlockedIncrement(&g231_imgLoad);
    if (opcode == 3 || opcode == 4)
        InterlockedIncrement(&g231_dc);
    {
        WCHAR nm[160];
        const WCHAR *fn = (const WCHAR *)(ud + 56);
        DWORD maxc = (udlen - 56) / 2, i;
        int isPlug = 0;
        if (maxc > 159) maxc = 159;
        for (i = 0; i < maxc && fn[i]; i++) nm[i] = fn[i];
        nm[i] = 0;
        if (wcsstr(nm, L"sppobjs") || wcsstr(nm, L"sppwinob") ||
            wcsstr(nm, L"SPPOBJS") || wcsstr(nm, L"SPPWINOB") ||
            wcsstr(nm, L"osppobjs") || wcsstr(nm, L"OSPPOBJS") ||
            wcsstr(nm, L"osppc") || wcsstr(nm, L"OSPPC") ||
            wcsstr(nm, L"Clipc") || wcsstr(nm, L"clipc"))
            isPlug = 1;
        if (isPlug) InterlockedIncrement(&g231_plugHits);
        if (pid == g231_sppPid && pid)
            InterlockedIncrement(&g231_sppHits);
        if (pid == g231_osppPid && pid)
            InterlockedIncrement(&g231_osppHits);
        if (pid == g231_selfPid && pid)
            InterlockedIncrement(&g231_selfHits);
        /* Repair-208az: also store every non-DC load/
         * unload (opcode 10/2) so osppsvc's modules are
         * captured even before the poll learns its pid;
         * run 412 plug entries were truncated away by
         * the 80-entry print cap. */
        if (isPlug || opcode == 10 || opcode == 2 ||
            (pid && (pid == g231_sppPid ||
                     pid == g231_selfPid ||
                     pid == g231_osppPid))) {
            long idx = InterlockedIncrement(&g231_nent) - 1;
            if (idx < 512) {
                g231_ents[idx].pid = pid;
                g231_ents[idx].opcode = opcode;
                g231_ents[idx].plug = isPlug;
                wcscpy(g231_ents[idx].name, nm);
            }
        }
    }
}

static DWORD WINAPI EtwThread231(void *arg)
{
    typedef TRACEHANDLE (WINAPI *PFN_OpenTrace231)(
        EVENT_TRACE_LOGFILEW *);
    typedef ULONG (WINAPI *PFN_ProcTrace231)(
        TRACEHANDLE *, ULONG, LPFILETIME, LPFILETIME);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_OpenTrace231 pOpen = hAdv ? (PFN_OpenTrace231)
        GetProcAddress(hAdv, "OpenTraceW") : NULL;
    PFN_ProcTrace231 pProc = hAdv ? (PFN_ProcTrace231)
        GetProcAddress(hAdv, "ProcessTrace") : NULL;
    EVENT_TRACE_LOGFILEW logfile;
    TRACEHANDLE hTrace;
    memset(&logfile, 0, sizeof(logfile));
    logfile.LoggerName = (WCHAR *)L"NT Kernel Logger";
    logfile.LogFileMode = PROCESS_TRACE_MODE_REAL_TIME |
                          PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = EtwCb231;
    if (pOpen == NULL || pProc == NULL) return 1;
    hTrace = pOpen(&logfile);
    *(TRACEHANDLE *)arg = hTrace;
    if (hTrace == (TRACEHANDLE)INVALID_HANDLE_VALUE)
        return 2;
    pProc(&hTrace, 1, NULL, NULL);
    return 0;
}

static void Evt231(FILE *f, const char *tag,
                   const WCHAR *channel,
                   const WCHAR *query, int maxEv)
{
    typedef void *(WINAPI *PFN_EvtQ231)(void *,
        const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *PFN_EvtN231)(void *, DWORD,
        void **, DWORD, DWORD, DWORD *);
    typedef BOOL (WINAPI *PFN_EvtR231)(void *, void *,
        DWORD, DWORD, void *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *PFN_EvtC231)(void *);
    HMODULE hw = LoadLibraryW(L"wevtapi.dll");
    PFN_EvtQ231 pQ = hw ? (PFN_EvtQ231)GetProcAddress(
        hw, "EvtQuery") : NULL;
    PFN_EvtN231 pN = hw ? (PFN_EvtN231)GetProcAddress(
        hw, "EvtNext") : NULL;
    PFN_EvtR231 pR = hw ? (PFN_EvtR231)GetProcAddress(
        hw, "EvtRender") : NULL;
    PFN_EvtC231 pC = hw ? (PFN_EvtC231)GetProcAddress(
        hw, "EvtClose") : NULL;
    void *hq = NULL; DWORD gle = 0; int shown = 0;
    if (pQ != NULL) {
        hq = pQ(NULL, channel, query, 0x201);
        gle = GetLastError();
    }
    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-EVT %s chan=%ls h=%s gle=%lu",
             tag, channel, hq ? "ok" : "null",
             (unsigned long)gle);
    while (hq != NULL && pN != NULL && shown < maxEv) {
        void *hev = NULL; DWORD ret = 0;
        static wchar_t xml[8192];
        DWORD used = 0, props = 0;
        const wchar_t *prov, *eid, *tc, *msg;
        wchar_t provS[128] = L"?", eidS[32] = L"?";
        wchar_t tcS[64] = L"?", msgS[200] = L"";
        if (!pN(hq, 1, &hev, 3000, 0, &ret) ||
            ret != 1 || hev == NULL) {
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-EVT %s next-end gle=%lu shown=%d",
                     tag, (unsigned long)GetLastError(),
                     shown);
            break;
        }
        xml[0] = 0;
        if (pR != NULL)
            pR(NULL, hev, 1, sizeof(xml) - 2, xml,
               &used, &props);
        xml[8191] = 0;
        prov = wcsstr(xml, L"Provider Name='");
        if (prov == NULL) prov = wcsstr(xml,
                                        L"Provider Name=\"");
        if (prov != NULL) {
            const wchar_t *e;
            prov += 15;
            e = wcschr(prov, prov[-1]);
            if (e != NULL && e - prov < 120) {
                memcpy(provS, prov,
                       (e - prov) * sizeof(wchar_t));
                provS[e - prov] = 0;
            }
        }
        eid = wcsstr(xml, L"<EventID");
        if (eid != NULL) {
            const wchar_t *gt = wcschr(eid, L'>');
            const wchar_t *lt = gt ? wcschr(gt, L'<')
                                   : NULL;
            if (gt != NULL && lt != NULL &&
                lt - gt - 1 < 30 && lt > gt + 1) {
                memcpy(eidS, gt + 1,
                       (lt - gt - 1) * sizeof(wchar_t));
                eidS[lt - gt - 1] = 0;
            }
        }
        tc = wcsstr(xml, L"SystemTime='");
        if (tc == NULL) tc = wcsstr(xml, L"SystemTime=\"");
        if (tc != NULL) {
            const wchar_t *e;
            tc += 12;
            e = wcschr(tc, tc[-1]);
            if (e != NULL && e - tc < 60) {
                memcpy(tcS, tc,
                       (e - tc) * sizeof(wchar_t));
                tcS[e - tc] = 0;
            }
        }
        /* First <Data> payload (service name / error). */
        msg = wcsstr(xml, L"<Data>");
        if (msg != NULL) {
            const wchar_t *e = wcsstr(msg + 6, L"</Data>");
            if (e != NULL && e - (msg + 6) < 190) {
                DWORD i;
                memcpy(msgS, msg + 6,
                       (e - (msg + 6)) * sizeof(wchar_t));
                msgS[e - (msg + 6)] = 0;
                for (i = 0; msgS[i]; i++)
                    if (msgS[i] == L'\r' || msgS[i] == L'\n')
                        msgS[i] = L' ';
            }
        }
        EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-EVT %s ev=%d provider=%ls eventid=%ls time=%ls data=%ls",
                 tag, shown, provS, eidS, tcS, msgS);
        shown++;
        if (pC != NULL) pC(hev);
    }
    if (hq != NULL && pC != NULL) pC(hq);
    if (hw != NULL) FreeLibrary(hw);
}

static void Dir231(FILE *f, const char *tag,
                   const WCHAR *path)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0;
    _snwprintf(pat, MAX_PATH - 1, L"%s\\*", path);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-DIR %s path=%ls open=0 gle=%lu",
                 tag, path, (unsigned long)GetLastError());
        return;
    }
    do {
        if (wcscmp(fd.cFileName, L".") != 0 &&
            wcscmp(fd.cFileName, L"..") != 0) {
            if (n < 12)
                EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-DIR %s entry=%ls size=%llu dir=%d",
                         tag, fd.cFileName,
                         ((unsigned long long)
                          fd.nFileSizeHigh << 32) |
                         fd.nFileSizeLow,
                         (fd.dwFileAttributes &
                          FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0);
            n++;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-DIR %s path=%ls count=%d",
             tag, path, n);
}

static void RunSpp231(FILE *f)
{
    DWORD sppState = 0, osppState = 0;
    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    g231_sppPid = SvcPid224(L"sppsvc", &sppState);
    g231_osppPid = SvcPid224(L"osppsvc", &osppState);
    g231_selfPid = GetCurrentProcessId();
    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-SVC sppsvc pid=%lu state=%lu osppsvc pid=%lu state=%lu self=%lu",
             (unsigned long)g231_sppPid,
             (unsigned long)sppState,
             (unsigned long)g231_osppPid,
             (unsigned long)osppState,
             (unsigned long)g231_selfPid);
    /* (a) publisher / channel registration face */
    {
        typedef void *(WINAPI *PFN_PubMeta231)(void *,
            const WCHAR *, const WCHAR *, DWORD, DWORD);
        typedef void *(WINAPI *PFN_ChanCfg231)(void *,
            const WCHAR *, DWORD);
        typedef BOOL (WINAPI *PFN_EvtC231b)(void *);
        HMODULE hw = LoadLibraryW(L"wevtapi.dll");
        PFN_PubMeta231 pPub = hw ? (PFN_PubMeta231)
            GetProcAddress(hw,
                "EvtOpenPublisherMetadata") : NULL;
        PFN_ChanCfg231 pChan = hw ? (PFN_ChanCfg231)
            GetProcAddress(hw,
                "EvtOpenChannelConfig") : NULL;
        PFN_EvtC231b pC = hw ? (PFN_EvtC231b)
            GetProcAddress(hw, "EvtClose") : NULL;
        static const WCHAR *pubs[3] = {
            L"{e23b33b0-c8c9-472c-a5f9-f2bdfea0f156}",
            L"Microsoft-Windows-Security-SPP",
            L"{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}" };
        static const WCHAR *chans[3] = {
            L"Application", L"System", L"Security" };
        int i;
        for (i = 0; i < 3; i++) {
            void *h = pPub ? pPub(NULL, pubs[i], NULL,
                                  0, 0) : NULL;
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-PUBMETA %ls h=%s gle=%lu",
                     pubs[i], h ? "ok" : "null",
                     (unsigned long)GetLastError());
            if (h && pC) pC(h);
        }
        for (i = 0; i < 3; i++) {
            void *h = pChan ? pChan(NULL, chans[i], 0)
                             : NULL;
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-CHANCFG %ls h=%s gle=%lu",
                     chans[i], h ? "ok" : "null",
                     (unsigned long)GetLastError());
            if (h && pC) pC(h);
        }
        if (hw) FreeLibrary(hw);
    }
    /* (a2) service self-report in event logs */
    Evt231(f, "app-spp", L"Application",
        L"*[System[Provider[@Name='Microsoft-Windows-Security-SPP']]]", 8);
    Evt231(f, "app-ospp", L"Application",
        L"*[System[Provider[@Name='Office Software Protection Platform Service']]]", 8);
    Evt231(f, "sys-scm", L"System",
        L"*[System[Provider[@Name='Service Control Manager']]]", 10);
    Evt231(f, "app-recent", L"Application", NULL, 12);
    Evt231(f, "sys-recent", L"System", NULL, 12);
    /* (d) machine-key / token-store backing face */
    {
        WCHAR p[MAX_PATH];
        HKEY hk = NULL;
        ExpandEnvironmentStringsW(
            L"%ProgramData%\\Microsoft\\Crypto\\RSA\\MachineKeys",
            p, MAX_PATH);
        Dir231(f, "machinekeys", p);
        ExpandEnvironmentStringsW(
            L"%SystemRoot%\\ServiceProfiles\\NetworkService\\AppData\\Roaming\\Microsoft\\Crypto\\RSA",
            p, MAX_PATH);
        Dir231(f, "netservice-rsa", p);
        ExpandEnvironmentStringsW(
            L"%SystemRoot%\\ServiceProfiles\\NetworkService\\AppData\\Roaming\\Microsoft\\Protect",
            p, MAX_PATH);
        Dir231(f, "netservice-protect", p);
        ExpandEnvironmentStringsW(
            L"%ProgramData%\\Microsoft\\Crypto\\SystemKeys",
            p, MAX_PATH);
        Dir231(f, "systemkeys", p);
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\WPA",
                          0, KEY_READ, &hk) == 0) {
            DWORD idx = 0;
            WCHAR name[256];
            for (;;) {
                DWORD nl = 256, type = 0, dl = 0;
                LONG rc = RegEnumValueW(hk, idx, name,
                    &nl, NULL, &type, NULL, &dl);
                if (rc != 0) break;
                EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-WPA value=%ls type=%lu len=%lu",
                         name, (unsigned long)type,
                         (unsigned long)dl);
                idx++;
                if (idx > 20) break;
            }
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-WPA values=%lu",
                     (unsigned long)idx);
            RegCloseKey(hk);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-WPA open=0 gle=%lu",
                     (unsigned long)GetLastError());
        }
    }
    /* (d2) machine keyset create/delete control: tests
     * MachineKeys writability without touching SPP keys. */
    {
        typedef BOOL (WINAPI *PFN_CryptCtx231)(
            unsigned long long *, const WCHAR *,
            const WCHAR *, DWORD, DWORD);
        typedef BOOL (WINAPI *PFN_CryptRel231)(
            unsigned long long, DWORD);
        HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
        PFN_CryptCtx231 pCtx = hAdv ? (PFN_CryptCtx231)
            GetProcAddress(hAdv,
                "CryptAcquireContextW") : NULL;
        PFN_CryptRel231 pRel = hAdv ? (PFN_CryptRel231)
            GetProcAddress(hAdv,
                "CryptReleaseContext") : NULL;
        unsigned long long prov = 0;
        BOOL ok = FALSE; DWORD gle = 0;
        if (pCtx != NULL) {
            /* PROV_RSA_AES=24, CRYPT_MACHINE_KEYSET=
             * 0x20, CRYPT_NEWKEYSET=0x8 */
            ok = pCtx(&prov, L"MICPE-SPP231-TEST",
                L"Microsoft Enhanced RSA and AES Cryptographic Provider",
                24, 0x20 | 0x8);
            gle = GetLastError();
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-MACHINEKEY create ok=%d gle=%lu",
                     ok ? 1 : 0, (unsigned long)gle);
            if (ok && pRel) pRel(prov, 0);
            prov = 0;
            /* CRYPT_DELETEKEYSET=0x10 */
            ok = pCtx(&prov, L"MICPE-SPP231-TEST",
                L"Microsoft Enhanced RSA and AES Cryptographic Provider",
                24, 0x20 | 0x10);
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-MACHINEKEY delete ok=%d gle=%lu",
                     ok ? 1 : 0,
                     (unsigned long)GetLastError());
        }
        if (hAdv) FreeLibrary(hAdv);
    }
    /* (e) signature surface: WinVerifyTrust on plugin
     * DLLs / service exes (manifest XML sig needs
     * CryptXML; DLL authenticode is the reachable face). */
    {
        typedef LONG (WINAPI *PFN_Wvt231)(HWND, GUID *,
                                          WINTRUST_DATA *);
        HMODULE hWin = LoadLibraryW(L"wintrust.dll");
        PFN_Wvt231 pWvt = hWin ? (PFN_Wvt231)
            GetProcAddress(hWin, "WinVerifyTrust") : NULL;
        static const WCHAR *files[5] = {
            L"%SystemRoot%\\System32\\sppsvc.exe",
            L"%SystemRoot%\\System32\\sppobjs.dll",
            L"%SystemRoot%\\System32\\sppwinob.dll",
            L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPSVC.EXE",
            L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL" };
        static GUID actionGuid = { /* WINTRUST_ACTION_
            GENERIC_VERIFY_V2 */
            0x00aac56b, 0xcd44, 0x11d0,
            {0x8c,0xc2,0x00,0xc0,0x4f,0xc2,0x95,0xee} };
        int i;
        EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-WVT wintrust=%s proc=%s",
                 hWin ? "ok" : "null",
                 pWvt ? "ok" : "null");
        for (i = 0; i < 5 && pWvt != NULL; i++) {
            WCHAR path[MAX_PATH];
            WINTRUST_FILE_INFO fileInfo;
            WINTRUST_DATA trustData;
            LONG rc;
            ExpandEnvironmentStringsW(files[i], path,
                                      MAX_PATH);
            memset(&fileInfo, 0, sizeof(fileInfo));
            fileInfo.cbStruct = sizeof(fileInfo);
            fileInfo.pcwszFilePath = path;
            memset(&trustData, 0, sizeof(trustData));
            trustData.cbStruct = sizeof(trustData);
            trustData.dwUIChoice = WTD_UI_NONE;
            trustData.fdwRevocationChecks =
                WTD_REVOKE_NONE;
            trustData.dwUnionChoice = WTD_CHOICE_FILE;
            trustData.pFile = &fileInfo;
            trustData.dwStateAction = WTD_STATEACTION_VERIFY;
            trustData.dwProvFlags =
                WTD_CACHE_ONLY_URL_RETRIEVAL;
            rc = pWvt(NULL, &actionGuid, &trustData);
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-WVT %ls rc=0x%08lX",
                     path, (unsigned long)rc);
            trustData.dwStateAction = WTD_STATEACTION_CLOSE;
            pWvt(NULL, &actionGuid, &trustData);
        }
        if (hWin) FreeLibrary(hWin);
    }
    /* (c) sppsvc handle table (PPL may deny dup) */
    {
        typedef LONG (WINAPI *PFN_NtQsi231)(DWORD, void *,
            unsigned long, unsigned long *);
        HMODULE hNt = LoadLibraryW(L"ntdll.dll");
        PFN_NtQsi231 pQsi = hNt ? (PFN_NtQsi231)
            GetProcAddress(hNt,
                "NtQuerySystemInformation") : NULL;
        unsigned long need = 0;
        unsigned char *buf = NULL;
        LONG st = -1;
        if (pQsi != NULL) {
            /* SystemExtendedHandleInformation = 64.
             * Repair-208az retry loop: run 412 single
             * shot st=0xC0000004 (length race); grow
             * the buffer and retry up to 8 times. */
            int attempt231;
            unsigned long cap231 = 0;
            st = pQsi(64, NULL, 0, &need);
            for (attempt231 = 0; attempt231 < 8;
                 attempt231++) {
                if (need == 0 ||
                    need >= 64 * 1024 * 1024)
                    break;
                cap231 = need + 65536 +
                         attempt231 * 262144;
                free(buf);
                buf = (unsigned char *)malloc(cap231);
                if (buf == NULL) break;
                st = pQsi(64, buf, cap231, &need);
                EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-HANDLES attempt=%d st=0x%08lX need=%lu cap=%lu",
                         attempt231,
                         (unsigned long)st, need,
                         cap231);
                if (st == 0) break;
                if (st != (LONG)0xC0000004) break;
            }
        }
        EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-HANDLES qsi st=0x%08lX need=%lu buf=%s",
                 (unsigned long)st, need,
                 buf ? "ok" : "null");
        if (buf != NULL && st == 0) {
            /* SYSTEM_HANDLE_INFORMATION_EX: NumberOfHandles
             * (ULONG_PTR) Reserved(ULONG_PTR) then entries
             * SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX 40B:
             * Object ptr, UniqueProcessId ptr, HandleValue
             * ptr, GrantedAccess4, CreatorBackTrace2,
             * ObjectTypeIndex2, HandleAttributes4,
             * Reserved4. */
            unsigned long long total =
                *(unsigned long long *)(buf + 0);
            unsigned long long i;
            long mine = 0;
            DWORD typeHist[64];
            memset(typeHist, 0, sizeof(typeHist));
            for (i = 0; i < total; i++) {
                unsigned char *e = buf + 16 + i * 40;
                DWORD pid = (DWORD)
                    *(unsigned long long *)(e + 8);
                if (pid == g231_sppPid && pid) {
                    WORD ti = *(WORD *)(e + 30);
                    mine++;
                    if (ti < 64) typeHist[ti]++;
                }
            }
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-HANDLES total=%llu sppsvc=%ld",
                     total, mine);
            for (i = 0; i < 64; i++)
                if (typeHist[i])
                    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-HANDLES typeidx=%llu count=%lu",
                             i, (unsigned long)typeHist[i]);
            free(buf);
        }
        {
            HANDLE hp = OpenProcess(0x0040 /*DUP_HANDLE*/ |
                0x1000 /*QUERY_LIMITED*/, FALSE,
                g231_sppPid);
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-HANDLES openprocess dup+limited h=%s gle=%lu",
                     hp ? "ok" : "null",
                     (unsigned long)GetLastError());
            if (hp) CloseHandle(hp);
        }
        if (hNt) FreeLibrary(hNt);
    }
    /* (b) ETW kernel ImageLoad rundown + osppsvc start
     * under trace + self LoadLibrary control. */
    {
        typedef ULONG (WINAPI *PFN_StartTrace231)(
            TRACEHANDLE *, const WCHAR *,
            EVENT_TRACE_PROPERTIES *);
        typedef ULONG (WINAPI *PFN_CtrlTrace231)(
            TRACEHANDLE, const WCHAR *,
            EVENT_TRACE_PROPERTIES *, ULONG);
        HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
        PFN_StartTrace231 pStart = hAdv ?
            (PFN_StartTrace231)GetProcAddress(hAdv,
                "StartTraceW") : NULL;
        PFN_CtrlTrace231 pCtrl = hAdv ?
            (PFN_CtrlTrace231)GetProcAddress(hAdv,
                "ControlTraceW") : NULL;
        static unsigned char propsBuf[
            sizeof(EVENT_TRACE_PROPERTIES) + 256];
        EVENT_TRACE_PROPERTIES *props =
            (EVENT_TRACE_PROPERTIES *)propsBuf;
        TRACEHANDLE hSession = 0, hTrace = 0;
        ULONG rc = 0xFFFFFFFFUL;
        HANDLE th = NULL;
        memset(propsBuf, 0, sizeof(propsBuf));
        props->Wnode.BufferSize = sizeof(propsBuf);
        props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props->Wnode.ClientContext = 1;
        props->BufferSize = 64;
        props->MinimumBuffers = 8;
        props->MaximumBuffers = 32;
        props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props->EnableFlags = EVENT_TRACE_FLAG_IMAGE_LOAD |
                             EVENT_TRACE_FLAG_PROCESS;
        props->LoggerNameOffset =
            sizeof(EVENT_TRACE_PROPERTIES);
        if (pStart != NULL)
            rc = pStart(&hSession, L"NT Kernel Logger",
                        props);
        EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW starttrace rc=%lu session=%llu",
                 (unsigned long)rc,
                 (unsigned long long)hSession);
        if (rc == 0) {
            DWORD tid = 0;
            th = CreateThread(NULL, 0, EtwThread231,
                              &hTrace, 0, &tid);
            Sleep(8000); /* DC rundown */
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW after-rundown total=%ld imgload=%ld dc=%ld spp=%ld self=%ld plug=%ld nent=%ld",
                     g231_total, g231_imgLoad, g231_dc,
                     g231_sppHits, g231_selfHits,
                     g231_plugHits, g231_nent);
            /* self control: load sppobjs in probe */
            {
                WCHAR path[MAX_PATH];
                HMODULE hm;
                ExpandEnvironmentStringsW(
                    L"%SystemRoot%\\System32\\sppobjs.dll",
                    path, MAX_PATH);
                hm = LoadLibraryExW(path, NULL, 0);
                EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW self-load sppobjs h=%s gle=%lu",
                         hm ? "ok" : "null",
                         (unsigned long)GetLastError());
                Sleep(3000);
                if (hm) FreeLibrary(hm);
            }
            /* osppsvc start under trace */
            {
                SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                    SC_MANAGER_CONNECT);
                SC_HANDLE s = scm ? OpenServiceW(scm,
                    L"osppsvc",
                    SERVICE_START |
                    SERVICE_QUERY_STATUS) : NULL;
                BOOL started = FALSE;
                DWORD gle = GetLastError();
                int i;
                if (s != NULL) {
                    started = StartServiceW(s, 0, NULL);
                    gle = GetLastError();
                    CloseServiceHandle(s);
                }
                if (scm) CloseServiceHandle(scm);
                EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW osppsvc-start started=%d gle=%lu",
                         started ? 1 : 0,
                         (unsigned long)gle);
                for (i = 0; i < 10; i++) {
                    DWORD st2 = 0;
                    DWORD pid = SvcPid224(L"osppsvc",
                                          &st2);
                    if (pid) g231_osppPid = pid;
                    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW ospp-poll=%d state=%lu pid=%lu ospphits=%ld plug=%ld",
                             i, (unsigned long)st2,
                             (unsigned long)pid,
                             g231_osppHits, g231_plugHits);
                    if (st2 == 1 && i >= 3) break;
                    Sleep(1500);
                }
            }
            Sleep(3000);
            if (pCtrl != NULL) {
                ULONG rc2 = pCtrl(hSession,
                    L"NT Kernel Logger", props,
                    EVENT_TRACE_CONTROL_STOP);
                EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW stoptrace rc=%lu",
                         (unsigned long)rc2);
            }
            if (th != NULL) {
                DWORD wr = WaitForSingleObject(th, 15000);
                EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW thread wait=%lu trace=%llu",
                         (unsigned long)wr,
                         (unsigned long long)hTrace);
                CloseHandle(th);
            }
            EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW final total=%ld imgload=%ld dc=%ld spp=%ld ospp=%ld self=%ld plug=%ld nent=%ld",
                     g231_total, g231_imgLoad, g231_dc,
                     g231_sppHits, g231_osppHits,
                     g231_selfHits, g231_plugHits,
                     g231_nent);
            {
                /* Repair-208az plug-priority print: plug
                 * entries first, then osppsvc pid, sppsvc
                 * pid, self pid, rest; cap 200 (run 412
                 * osppsvc plug names never printed). */
                static char printed231[512];
                long i, shown = 0;
                int pass;
                memset(printed231, 0, sizeof(printed231));
                for (pass = 0; pass < 5; pass++) {
                    for (i = 0; i < g231_nent && i < 512;
                         i++) {
                        int take = 0;
                        if (printed231[i]) continue;
                        if (pass == 0)
                            take = g231_ents[i].plug;
                        else if (pass == 1)
                            take = g231_osppPid &&
                                g231_ents[i].pid ==
                                g231_osppPid;
                        else if (pass == 2)
                            take = g231_sppPid &&
                                g231_ents[i].pid ==
                                g231_sppPid;
                        else if (pass == 3)
                            take = g231_ents[i].pid ==
                                g231_selfPid;
                        else
                            take = 1;
                        if (!take) continue;
                        if (shown >= 200) break;
                        printed231[i] = 1;
                        EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW ent pass=%d plug=%d pid=%lu opcode=%lu name=%ls",
                                 pass,
                                 g231_ents[i].plug,
                                 (unsigned long)
                                 g231_ents[i].pid,
                                 (unsigned long)
                                 g231_ents[i].opcode,
                                 g231_ents[i].name);
                        shown++;
                    }
                }
                EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-ETW ent-shown=%ld nent=%ld ospppid=%lu",
                         shown, g231_nent,
                         (unsigned long)g231_osppPid);
            }
        }
        if (hAdv) FreeLibrary(hAdv);
    }
    /* post: fresh self-report + SLOpen retest */
    Evt231(f, "app-spp-after", L"Application",
        L"*[System[Provider[@Name='Microsoft-Windows-Security-SPP']]]", 4);
    Evt231(f, "app-ospp-after", L"Application",
        L"*[System[Provider[@Name='Office Software Protection Platform Service']]]", 4);
    g231_sppPid = SvcPid224(L"sppsvc", &sppState);
    g231_osppPid = SvcPid224(L"osppsvc", &osppState);
    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-SVC-AFTER sppsvc pid=%lu state=%lu osppsvc pid=%lu state=%lu",
             (unsigned long)g231_sppPid,
             (unsigned long)sppState,
             (unsigned long)g231_osppPid,
             (unsigned long)osppState);
    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231-DONE");
}

static void RunSpp231x86(FILE *f)
{
    WCHAR p[MAX_PATH];
    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft\\Crypto\\RSA\\MachineKeys",
        p, MAX_PATH);
    Dir231(f, "x86-machinekeys", p);
    Evt231(f, "x86-app-ospp", L"Application",
        L"*[System[Provider[@Name='Office Software Protection Platform Service']]]", 4);
    EmitLang(f, "COM-PROBE-TF-SPP231 SPP231X-DONE");
}

/* Repair-208az SPP232: SecureTokenStore backend variant
 * ladder. Run 412 (both firmwares): sppsvc plugin images
 * ARE mapped (ETW rundown sppobjs/sppwinob/Clipc), yet
 * RpcMgmtInqIfIds rc=1717 and SLOpen 0xC0020036 -- init
 * dies after plugin load, in the plugin-object/token-store
 * segment. Backend census: MachineKeys empty but writable,
 * NetworkService RSA/Protect dirs missing, SystemKeys
 * missing, SYSTEM\WPA zero values; sppsvc/osppsvc run as
 * LocalSystem in PE while install sppsvc is NetworkService
 * (spp222-offline install dump). Cumulative ladder, each
 * arm restarts sppsvc and re-checks interface registration
 * (Rpc229 InqIfIds) + SLOpen + osppsvc poll; the arm that
 * heals names the missing backend piece. Everything is
 * restored at the end (account, dirs, keyset, WPA subkey)
 * and a final pristine restart re-checks the baseline --
 * a healing arm is recorded only, baked next round.
 * Office pre-import still waits for user approval. */
static void DirCount232(FILE *f, const char *tag,
                        const WCHAR *path)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0;
    _snwprintf(pat, MAX_PATH - 1, L"%s\\*", path);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-DIR %s open=0 gle=%lu path=%ls",
                 tag, (unsigned long)GetLastError(), path);
        return;
    }
    do {
        if (wcscmp(fd.cFileName, L".") != 0 &&
            wcscmp(fd.cFileName, L"..") != 0) {
            if (n < 8)
                EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-DIR %s entry=%ls size=%llu dir=%d",
                         tag, fd.cFileName,
                         ((unsigned long long)
                          fd.nFileSizeHigh << 32) |
                         fd.nFileSizeLow,
                         (fd.dwFileAttributes &
                          FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0);
            n++;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-DIR %s count=%d path=%ls",
             tag, n, path);
}

static void Census232(FILE *f, const char *tag)
{
    static const WCHAR *dirs232[6] = {
        L"%ProgramData%\\Microsoft\\Crypto\\RSA\\MachineKeys",
        L"%SystemRoot%\\ServiceProfiles\\NetworkService\\AppData\\Roaming\\Microsoft\\Crypto\\RSA",
        L"%SystemRoot%\\ServiceProfiles\\NetworkService\\AppData\\Roaming\\Microsoft\\Protect",
        L"%ProgramData%\\Microsoft\\Crypto\\SystemKeys",
        L"%SystemRoot%\\System32\\config\\systemprofile\\AppData\\Roaming\\Microsoft\\Crypto\\RSA",
        L"%SystemRoot%\\System32\\config\\systemprofile\\AppData\\Roaming\\Microsoft\\Protect" };
    static const char *dtags232[6] = {
        "machinekeys", "netservice-rsa",
        "netservice-protect", "systemkeys",
        "systemprofile-rsa", "systemprofile-protect" };
    int i;
    HKEY hk = NULL;
    for (i = 0; i < 6; i++) {
        WCHAR p[MAX_PATH];
        char t232[64];
        ExpandEnvironmentStringsW(dirs232[i], p, MAX_PATH);
        _snprintf(t232, sizeof(t232) - 1, "%s-%s", tag,
                  dtags232[i]);
        t232[sizeof(t232) - 1] = 0;
        DirCount232(f, t232, p);
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\WPA",
                      0, KEY_READ, &hk) == 0) {
        DWORD sub = 0, vals = 0, idx;
        RegQueryInfoKeyW(hk, NULL, NULL, NULL, &sub,
                         NULL, NULL, &vals, NULL, NULL,
                         NULL, NULL);
        EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-WPA %s subkeys=%lu values=%lu",
                 tag, (unsigned long)sub,
                 (unsigned long)vals);
        for (idx = 0; idx < sub && idx < 8; idx++) {
            WCHAR name[256];
            DWORD nl = 256;
            if (RegEnumKeyExW(hk, idx, name, &nl, NULL,
                              NULL, NULL, NULL) == 0)
                EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-WPA %s subkey=%ls",
                         tag, name);
        }
        RegCloseKey(hk);
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-WPA %s open=0 gle=%lu",
                 tag, (unsigned long)GetLastError());
    }
}

static int MkDir232(FILE *f, const char *tag,
                    const WCHAR *path)
{
    typedef BOOL (WINAPI *PFN_Sddl232)(const WCHAR *,
        DWORD, void **, unsigned long *);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_Sddl232 pSddl = hAdv ? (PFN_Sddl232)
        GetProcAddress(hAdv,
            "ConvertStringSecurityDescriptorToSecurityDescriptorW")
        : NULL;
    void *sd = NULL;
    SECURITY_ATTRIBUTES sa;
    BOOL ok;
    DWORD gle;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    if (pSddl != NULL &&
        pSddl(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;NS)(A;OICI;FA;;;BA)",
              1, &sd, NULL))
        sa.lpSecurityDescriptor = sd;
    ok = CreateDirectoryW(path, sd ? &sa : NULL);
    gle = GetLastError();
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-MKDIR %s ok=%d gle=%lu sddl=%s path=%ls",
             tag, ok ? 1 : 0, (unsigned long)gle,
             sd ? "ok" : "null", path);
    if (sd != NULL) LocalFree(sd);
    if (hAdv != NULL) FreeLibrary(hAdv);
    return ok || gle == 183; /* ERROR_ALREADY_EXISTS */
}

static int RmTree232(const WCHAR *path)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int removed = 0;
    _snwprintf(pat, MAX_PATH - 1, L"%s\\*", path);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            WCHAR child[MAX_PATH];
            if (wcscmp(fd.cFileName, L".") == 0 ||
                wcscmp(fd.cFileName, L"..") == 0)
                continue;
            _snwprintf(child, MAX_PATH - 1, L"%s\\%s",
                       path, fd.cFileName);
            child[MAX_PATH - 1] = 0;
            if (fd.dwFileAttributes &
                FILE_ATTRIBUTE_DIRECTORY)
                removed += RmTree232(child);
            else if (DeleteFileW(child))
                removed++;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (RemoveDirectoryW(path)) removed++;
    return removed;
}

static void RestartSpp232(FILE *f, const char *tag)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                                   SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, L"sppsvc",
        SERVICE_STOP | SERVICE_START |
        SERVICE_QUERY_STATUS) : NULL;
    SERVICE_STATUS ctl;
    BOOL ok;
    DWORD gle, state = 0, pid;
    int i;
    memset(&ctl, 0, sizeof(ctl));
    ok = s ? ControlService(s, SERVICE_CONTROL_STOP,
                            &ctl) : FALSE;
    gle = GetLastError();
    for (i = 0; i < 40 && s != NULL; i++) {
        unsigned char ss[256];
        DWORD need = 0;
        if (QueryServiceStatusEx(s,
                SC_STATUS_PROCESS_INFO, ss, sizeof(ss),
                &need))
            state = ((DWORD *)ss)[1];
        if (state == SERVICE_STOPPED) break;
        Sleep(500);
    }
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-ARM %s sppsvc-stop ok=%d gle=%lu state=%lu waits=%d",
             tag, ok ? 1 : 0, (unsigned long)gle,
             (unsigned long)state, i);
    ok = s ? StartServiceW(s, 0, NULL) : FALSE;
    gle = GetLastError();
    state = 0;
    for (i = 0; i < 60 && s != NULL; i++) {
        unsigned char ss[256];
        DWORD need = 0;
        if (QueryServiceStatusEx(s,
                SC_STATUS_PROCESS_INFO, ss, sizeof(ss),
                &need))
            state = ((DWORD *)ss)[1];
        if (state == SERVICE_RUNNING) break;
        Sleep(500);
    }
    if (s != NULL) CloseServiceHandle(s);
    if (scm != NULL) CloseServiceHandle(scm);
    Sleep(6000); /* init segment runs past plugin load */
    pid = SvcPid224(L"sppsvc", &state);
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-ARM %s sppsvc-start ok=%d gle=%lu state=%lu pid=%lu waits=%d",
             tag, ok ? 1 : 0, (unsigned long)gle,
             (unsigned long)state, (unsigned long)pid, i);
    Rpc229(f, tag);
    Slopen223(f, tag);
}

static void OsppPoll232(FILE *f, const char *tag)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                                   SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, L"osppsvc",
        SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
    BOOL started = s ? StartServiceW(s, 0, NULL) : FALSE;
    DWORD gle = GetLastError();
    int i, everPlug = 0, maxMods = 0;
    if (s != NULL) CloseServiceHandle(s);
    if (scm != NULL) CloseServiceHandle(scm);
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-ARM %s osppsvc-start started=%d gle=%lu",
             tag, started ? 1 : 0, (unsigned long)gle);
    for (i = 0; i < 8; i++) {
        DWORD st2 = 0;
        DWORD pid2 = SvcPid224(L"osppsvc", &st2);
        int plug = 0;
        int mods = pid2 ? ModCount225(pid2, &plug) : -1;
        if (plug > everPlug) everPlug = plug;
        if (mods > maxMods) maxMods = mods;
        EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-ARM %s ospp-poll=%d state=%lu pid=%lu modules=%d plugmods=%d",
                 tag, i, (unsigned long)st2,
                 (unsigned long)pid2, mods, plug);
        if (st2 == 1 && i >= 3) break;
        Sleep(1000);
    }
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-ARM %s ospp-summary maxmods=%d everplugmods=%d",
             tag, maxMods, everPlug);
    {
        WCHAR p[MAX_PATH];
        char t232[64];
        ExpandEnvironmentStringsW(
            L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform",
            p, MAX_PATH);
        _snprintf(t232, sizeof(t232) - 1, "%s-osppstore",
                  tag);
        t232[sizeof(t232) - 1] = 0;
        DirCount232(f, t232, p);
    }
}

static void SetAcct232(FILE *f, const char *tag,
                       const WCHAR *svc,
                       const WCHAR *acct)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                                   SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, svc,
        SERVICE_CHANGE_CONFIG |
        SERVICE_QUERY_CONFIG) : NULL;
    BOOL ok = FALSE;
    DWORD gle = GetLastError();
    if (s != NULL) {
        ok = ChangeServiceConfigW(s, SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL,
            NULL, NULL, NULL, acct, NULL, NULL);
        gle = GetLastError();
    }
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-ACCT %s %ls to=%ls ok=%d gle=%lu",
             tag, svc, acct, ok ? 1 : 0,
             (unsigned long)gle);
    if (s != NULL) {
        unsigned char buf[4096];
        DWORD need = 0;
        if (QueryServiceConfigW(s,
                (QUERY_SERVICE_CONFIGW *)buf, sizeof(buf),
                &need)) {
            QUERY_SERVICE_CONFIGW *cfg =
                (QUERY_SERVICE_CONFIGW *)buf;
            EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-ACCT %s %ls readback account=%ls",
                     tag, svc,
                     cfg->lpServiceStartName ?
                     cfg->lpServiceStartName : L"(null)");
        }
        CloseServiceHandle(s);
    }
    if (scm != NULL) CloseServiceHandle(scm);
}

static void MachineKey232(FILE *f, const char *tag,
                          int create)
{
    typedef BOOL (WINAPI *PFN_CryptCtx232)(
        unsigned long long *, const WCHAR *,
        const WCHAR *, DWORD, DWORD);
    typedef BOOL (WINAPI *PFN_CryptRel232)(
        unsigned long long, DWORD);
    typedef BOOL (WINAPI *PFN_CryptGen232)(
        unsigned long long, DWORD, DWORD,
        unsigned long long *);
    typedef BOOL (WINAPI *PFN_CryptDestroy232)(
        unsigned long long);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_CryptCtx232 pCtx = hAdv ? (PFN_CryptCtx232)
        GetProcAddress(hAdv, "CryptAcquireContextW")
        : NULL;
    PFN_CryptRel232 pRel = hAdv ? (PFN_CryptRel232)
        GetProcAddress(hAdv, "CryptReleaseContext")
        : NULL;
    PFN_CryptGen232 pGen = hAdv ? (PFN_CryptGen232)
        GetProcAddress(hAdv, "CryptGenKey") : NULL;
    PFN_CryptDestroy232 pDes = hAdv ?
        (PFN_CryptDestroy232)GetProcAddress(hAdv,
            "CryptDestroyKey") : NULL;
    unsigned long long prov = 0, key = 0;
    BOOL ok = FALSE;
    DWORD gle = 0;
    if (pCtx != NULL) {
        /* PROV_RSA_AES=24, MACHINE_KEYSET=0x20,
         * NEWKEYSET=0x8, DELETEKEYSET=0x10 */
        ok = pCtx(&prov, L"MICPE-SPP232-SEED",
            L"Microsoft Enhanced RSA and AES Cryptographic Provider",
            24, 0x20 | (create ? 0x8 : 0x10));
        gle = GetLastError();
        EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-MACHINEKEY %s %s ok=%d gle=%lu",
                 tag, create ? "create" : "delete",
                 ok ? 1 : 0, (unsigned long)gle);
        if (ok && create && pGen != NULL) {
            /* AT_KEYEXCHANGE=1: materialize the keyset
             * file in MachineKeys (run 412 create+delete
             * without genkey left count=0). */
            BOOL gok = pGen(prov, 1, 0, &key);
            EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-MACHINEKEY %s genkey ok=%d gle=%lu",
                     tag, gok ? 1 : 0,
                     (unsigned long)GetLastError());
            if (key && pDes != NULL) pDes(key);
        }
        if (ok && create && pRel != NULL) pRel(prov, 0);
    }
    if (hAdv != NULL) FreeLibrary(hAdv);
}

static void RunSpp232(FILE *f)
{
    WCHAR base[MAX_PATH], p[MAX_PATH];
    int i;
    static const WCHAR *chain232[7] = {
        L"AppData",
        L"AppData\\Roaming",
        L"AppData\\Roaming\\Microsoft",
        L"AppData\\Roaming\\Microsoft\\Crypto",
        L"AppData\\Roaming\\Microsoft\\Crypto\\RSA",
        L"AppData\\Roaming\\Microsoft\\Protect",
        L"AppData\\Local" };
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    Census232(f, "232-base");
    Rpc229(f, "232-base");
    Slopen223(f, "232-base");
    /* Arm A: NetworkService profile RSA+Protect chain. */
    ExpandEnvironmentStringsW(
        L"%SystemRoot%\\ServiceProfiles\\NetworkService",
        base, MAX_PATH);
    for (i = 0; i < 7; i++) {
        _snwprintf(p, MAX_PATH - 1, L"%s\\%s", base,
                   chain232[i]);
        p[MAX_PATH - 1] = 0;
        MkDir232(f, "232-armA-netprofile", p);
    }
    RestartSpp232(f, "232-armA-netdirs");
    Census232(f, "232-armA");
    OsppPoll232(f, "232-armA");
    /* Arm B: + SystemKeys. */
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft\\Crypto\\SystemKeys",
        p, MAX_PATH);
    MkDir232(f, "232-armB-systemkeys", p);
    RestartSpp232(f, "232-armB-systemkeys");
    Census232(f, "232-armB");
    OsppPoll232(f, "232-armB");
    /* Arm C: + materialized machine keyset. */
    MachineKey232(f, "232-armC", 1);
    Census232(f, "232-armC-pre");
    RestartSpp232(f, "232-armC-machinekey");
    Census232(f, "232-armC");
    OsppPoll232(f, "232-armC");
    /* Arm D: + empty WPA subkey (existence face only;
     * no fabricated WPA data). */
    {
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\WPA\\{6D696370-652D-3435-3233-320000000001}",
            0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
        EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-WPA 232-armD create-subkey rc=%ld",
                 rc);
        if (hk != NULL) RegCloseKey(hk);
    }
    RestartSpp232(f, "232-armD-wpa");
    Census232(f, "232-armD");
    OsppPoll232(f, "232-armD");
    /* Arm E: sppsvc account = NetworkService (install
     * shape), backend dirs from arms A-D still present. */
    SetAcct232(f, "232-armE", L"sppsvc",
               L"NT AUTHORITY\\NetworkService");
    RestartSpp232(f, "232-armE-sppnetacct");
    Census232(f, "232-armE");
    OsppPoll232(f, "232-armE");
    /* Arm F: sppsvc back to LocalSystem, osppsvc
     * account = NetworkService (dirs still present;
     * run 228 tested the account without the dirs). */
    SetAcct232(f, "232-armF-restore-spp", L"sppsvc",
               L"LocalSystem");
    SetAcct232(f, "232-armF", L"osppsvc",
               L"NT AUTHORITY\\NetworkService");
    RestartSpp232(f, "232-armF-osppnetacct");
    OsppPoll232(f, "232-armF");
    Census232(f, "232-armF");
    /* Restore everything, final pristine re-check. */
    SetAcct232(f, "232-restore", L"osppsvc",
               L"LocalSystem");
    SetAcct232(f, "232-restore", L"sppsvc",
               L"LocalSystem");
    MachineKey232(f, "232-restore", 0);
    {
        LONG rc = RegDeleteKeyW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\WPA\\{6D696370-652D-3435-3233-320000000001}");
        EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-WPA 232-restore delete-subkey rc=%ld",
                 rc);
    }
    ExpandEnvironmentStringsW(
        L"%SystemRoot%\\ServiceProfiles\\NetworkService\\AppData",
        p, MAX_PATH);
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-RESTORE netprofile-appdata removed=%d",
             RmTree232(p));
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft\\Crypto\\SystemKeys",
        p, MAX_PATH);
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-RESTORE systemkeys removed=%d",
             RmTree232(p));
    RestartSpp232(f, "232-restored");
    Census232(f, "232-restored");
    OsppPoll232(f, "232-restored");
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232-DONE");
}

static void RunSpp232x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    Census232(f, "232x");
    EmitLang(f, "COM-PROBE-TF-SPP232 SPP232X-DONE");
}

/* Repair-208ba SPP233: run 413 arm E healed SLOpen
 * (0xC0020036 -> hr=0, both firmwares) by switching
 * sppsvc to NT AUTHORITY\NetworkService with the A-D
 * backend dirs cumulatively present; restoring
 * LocalSystem re-broke it. This round bakes the account
 * alone at build time (Edit-MICPEHives repair-208ba,
 * hard readback; no profile/SystemKeys dirs baked).
 * SPP233 judges the minimal set in the guest:
 *  - baseline: census + SLOpen as-baked (account only).
 *    hr=0 => directory chain NOT required.
 *  - only if baseline fails: cumulative A-D arms exactly
 *    as SPP232 (netprofile dirs, SystemKeys, machine
 *    keyset, WPA subkey), restart+SLOpen each; the first
 *    healing arm names the extra required piece.
 *  - osppsvc discrimination under healed sppsvc: seed
 *    census (service config, Office SPP registry trees
 *    both views, store/cache/tokens dirs) + two account
 *    arms (LocalSystem as-baked, then NetworkService),
 *    poll each; osppsvc account restored to LocalSystem
 *    (its baked shape) afterwards.
 * The healed state is NEVER restored to the broken one:
 * sppsvc stays NetworkService, and any A-D pieces added
 * stay in place, so the Word/Office content stages
 * behind this probe run against the healed shape.
 * SPP232 is not run this round (its restore-to-
 * LocalSystem tail would re-break SLOpen). Office
 * pre-import still waits for user approval. */
static long Slopen233(FILE *f, const char *tag)
{
    typedef long (WINAPI *PFN_Open233)(void **);
    typedef long (WINAPI *PFN_Close233)(void *);
    HMODULE hSlc = LoadLibraryW(L"slc.dll");
    PFN_Open233 pOpen = hSlc ? (PFN_Open233)
        GetProcAddress(hSlc, "SLOpen") : NULL;
    PFN_Close233 pClose = hSlc ? (PFN_Close233)
        GetProcAddress(hSlc, "SLClose") : NULL;
    void *hSL = NULL;
    long hr = -1; DWORD seh = 0;
    DWORD pidBefore = 0, pidAfter = 0;
    ULONGLONG t0, t1;
    SvcState223(f, tag, L"sppsvc", &pidBefore);
    t0 = GetTickCount64();
    if (pOpen != NULL) {
        __try { hr = pOpen(&hSL); }
        __except (seh = GetExceptionCode(),
                  EXCEPTION_EXECUTE_HANDLER) {
            hr = (long)seh;
        }
    }
    t1 = GetTickCount64();
    SvcState223(f, tag, L"sppsvc", &pidAfter);
    EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-SLOPEN %s hr=0x%08lX h=%s seh=0x%08lX ms=%llu sppsvc-pid-before=%lu after=%lu",
             tag, (unsigned long)hr, hSL ? "ok" : "null",
             (unsigned long)seh,
             (unsigned long long)(t1 - t0),
             (unsigned long)pidBefore,
             (unsigned long)pidAfter);
    if (hSL != NULL && pClose != NULL) pClose(hSL);
    if (hSlc != NULL) FreeLibrary(hSlc);
    return hr;
}

static long RestartSpp233(FILE *f, const char *tag)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                                   SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, L"sppsvc",
        SERVICE_STOP | SERVICE_START |
        SERVICE_QUERY_STATUS) : NULL;
    SERVICE_STATUS ctl;
    BOOL ok;
    DWORD gle, state = 0, pid;
    int i;
    memset(&ctl, 0, sizeof(ctl));
    ok = s ? ControlService(s, SERVICE_CONTROL_STOP,
                            &ctl) : FALSE;
    gle = GetLastError();
    for (i = 0; i < 40 && s != NULL; i++) {
        unsigned char ss[256];
        DWORD need = 0;
        if (QueryServiceStatusEx(s,
                SC_STATUS_PROCESS_INFO, ss, sizeof(ss),
                &need))
            state = ((DWORD *)ss)[1];
        if (state == SERVICE_STOPPED) break;
        Sleep(500);
    }
    EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-ARM %s sppsvc-stop ok=%d gle=%lu state=%lu waits=%d",
             tag, ok ? 1 : 0, (unsigned long)gle,
             (unsigned long)state, i);
    ok = s ? StartServiceW(s, 0, NULL) : FALSE;
    gle = GetLastError();
    state = 0;
    for (i = 0; i < 60 && s != NULL; i++) {
        unsigned char ss[256];
        DWORD need = 0;
        if (QueryServiceStatusEx(s,
                SC_STATUS_PROCESS_INFO, ss, sizeof(ss),
                &need))
            state = ((DWORD *)ss)[1];
        if (state == SERVICE_RUNNING) break;
        Sleep(500);
    }
    if (s != NULL) CloseServiceHandle(s);
    if (scm != NULL) CloseServiceHandle(scm);
    Sleep(6000); /* init segment runs past plugin load */
    pid = SvcPid224(L"sppsvc", &state);
    EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-ARM %s sppsvc-start ok=%d gle=%lu state=%lu pid=%lu waits=%d",
             tag, ok ? 1 : 0, (unsigned long)gle,
             (unsigned long)state, (unsigned long)pid, i);
    Rpc229(f, tag);
    return Slopen233(f, tag);
}

static void OsppSeed233(FILE *f, const char *tag)
{
    char t233[64];
    SvcConfig225(f, L"sppsvc");
    SvcConfig225(f, L"osppsvc");
    _snprintf(t233, sizeof(t233) - 1, "%s-ospp-base", tag);
    t233[sizeof(t233) - 1] = 0;
    RegTree225(f, t233,
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform",
        0);
    _snprintf(t233, sizeof(t233) - 1, "%s-ospp-plugins", tag);
    t233[sizeof(t233) - 1] = 0;
    RegTree225(f, t233,
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins",
        2);
    _snprintf(t233, sizeof(t233) - 1, "%s-ospp-plugins-wow", tag);
    t233[sizeof(t233) - 1] = 0;
    RegTree225(f, t233,
        L"SOFTWARE\\WOW6432Node\\Microsoft\\OfficeSoftwareProtectionPlatform\\Plugins",
        2);
    {
        static const WCHAR *subs233[3] = {
            L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform",
            L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\cache",
            L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\tokens" };
        static const char *stags233[3] = {
            "osppstore", "osppcache", "ospptokens" };
        int i;
        for (i = 0; i < 3; i++) {
            WCHAR p[MAX_PATH];
            ExpandEnvironmentStringsW(subs233[i], p,
                                      MAX_PATH);
            _snprintf(t233, sizeof(t233) - 1, "%s-%s",
                      tag, stags233[i]);
            t233[sizeof(t233) - 1] = 0;
            DirCount232(f, t233, p);
        }
    }
}

static void RunSpp233(FILE *f)
{
    WCHAR base[MAX_PATH], p[MAX_PATH];
    int i;
    long hr;
    static const WCHAR *chain233[7] = {
        L"AppData",
        L"AppData\\Roaming",
        L"AppData\\Roaming\\Microsoft",
        L"AppData\\Roaming\\Microsoft\\Crypto",
        L"AppData\\Roaming\\Microsoft\\Crypto\\RSA",
        L"AppData\\Roaming\\Microsoft\\Protect",
        L"AppData\\Local" };
    EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Baseline: account-only bake, no dirs baked. */
    Census232(f, "233-base");
    Rpc229(f, "233-base");
    hr = Slopen233(f, "233-base");
    EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-VERDICT baseline hr=0x%08lX account-only-%s",
             (unsigned long)hr,
             hr == 0 ? "healed-dirs-not-required"
                     : "not-healed-dirs-ladder-next");
    if (hr != 0) {
        /* Arm A: NetworkService profile RSA+Protect. */
        ExpandEnvironmentStringsW(
            L"%SystemRoot%\\ServiceProfiles\\NetworkService",
            base, MAX_PATH);
        for (i = 0; i < 7; i++) {
            _snwprintf(p, MAX_PATH - 1, L"%s\\%s", base,
                       chain233[i]);
            p[MAX_PATH - 1] = 0;
            MkDir232(f, "233-armA-netprofile", p);
        }
        hr = RestartSpp233(f, "233-armA-netdirs");
        Census232(f, "233-armA");
        EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-VERDICT armA hr=0x%08lX",
                 (unsigned long)hr);
    }
    if (hr != 0) {
        /* Arm B: + SystemKeys. */
        ExpandEnvironmentStringsW(
            L"%ProgramData%\\Microsoft\\Crypto\\SystemKeys",
            p, MAX_PATH);
        MkDir232(f, "233-armB-systemkeys", p);
        hr = RestartSpp233(f, "233-armB-systemkeys");
        Census232(f, "233-armB");
        EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-VERDICT armB hr=0x%08lX",
                 (unsigned long)hr);
    }
    if (hr != 0) {
        /* Arm C: + materialized machine keyset. */
        MachineKey232(f, "233-armC", 1);
        Census232(f, "233-armC-pre");
        hr = RestartSpp233(f, "233-armC-machinekey");
        Census232(f, "233-armC");
        EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-VERDICT armC hr=0x%08lX",
                 (unsigned long)hr);
    }
    if (hr != 0) {
        /* Arm D: + empty WPA subkey (existence only). */
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\WPA\\{6D696370-652D-3435-3233-320000000001}",
            0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
        EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-WPA 233-armD create-subkey rc=%ld",
                 rc);
        if (hk != NULL) RegCloseKey(hk);
        hr = RestartSpp233(f, "233-armD-wpa");
        Census232(f, "233-armD");
        EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-VERDICT armD hr=0x%08lX",
                 (unsigned long)hr);
    }
    /* osppsvc under healed sppsvc (hr==0) or best-effort
     * state: seed census + LocalSystem / NetworkService
     * account arms. sppsvc account untouched here. */
    OsppSeed233(f, "233-seed");
    OsppPoll232(f, "233-ospp-localsystem");
    SetAcct232(f, "233-ospp-net", L"osppsvc",
               L"NT AUTHORITY\\NetworkService");
    OsppPoll232(f, "233-ospp-networkservice");
    SetAcct232(f, "233-ospp-restore", L"osppsvc",
               L"LocalSystem");
    OsppSeed233(f, "233-seed-after");
    /* Final state check: healed shape left in place for
     * the Word/Office stages; never restore broken. */
    Census232(f, "233-final");
    hr = Slopen233(f, "233-final");
    EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-VERDICT final hr=0x%08lX healed-state-left-in-place",
             (unsigned long)hr);
    EmitLang(f, "COM-PROBE-TF-SPP233 SPP233-DONE");
}

static void RunSpp233x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP233 SPP233X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    Census232(f, "233x");
    EmitLang(f, "COM-PROBE-TF-SPP233 SPP233X-DONE");
}

/* Repair-208bb SPP234: osppsvc independent line.
 * Run 414: under healed sppsvc (SLOpen hr=0) osppsvc
 * still self-exits poll1, everplugmods=0, both accounts;
 * seed census complete (ActivePlugins/ManifestFile/
 * PluginFile/Modules/Objects). Excluded already: account,
 * ActivePlugins shape/presence, SID type, required privs,
 * SAM alone, tokens dir alone, WinSCard32 (healed load).
 * Never combined / never censused contrasts vs the healed
 * sppsvc registration (copied from install) -- osppsvc was
 * hand-created minimal (repair-54: ImagePath/DisplayName/
 * Start/Type/ErrorControl/ObjectName/DependOnService, no
 * Parameters subkey):
 *  - census: both service key trees + OSPP Licenses dir
 *    (Office-side seed face) before any arm;
 *  - armA: tokens+SAM dirs together (each alone excluded);
 *  - armB: + empty Services\osppsvc\Parameters subkey;
 *  - armC: + NetworkService account (all combined).
 * Each arm polls plugin modules; first healing arm names
 * the missing piece. Restore: account LocalSystem,
 * Parameters deleted if we created it, empty dirs removed
 * (RemoveDirectory fails safe if the service wrote files).
 * Healing recorded only, baked next round. Office
 * pre-import still waits for user approval. */
static int OsppPoll234(FILE *f, const char *tag)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                                   SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, L"osppsvc",
        SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
    BOOL started = s ? StartServiceW(s, 0, NULL) : FALSE;
    DWORD gle = GetLastError();
    int i, everPlug = 0, maxMods = 0;
    if (s != NULL) CloseServiceHandle(s);
    if (scm != NULL) CloseServiceHandle(scm);
    EmitLang(f, "COM-PROBE-TF-SPP234 SPP234-ARM %s osppsvc-start started=%d gle=%lu",
             tag, started ? 1 : 0, (unsigned long)gle);
    for (i = 0; i < 8; i++) {
        DWORD st2 = 0;
        DWORD pid2 = SvcPid224(L"osppsvc", &st2);
        int plug = 0;
        int mods = pid2 ? ModCount225(pid2, &plug) : -1;
        if (plug > everPlug) everPlug = plug;
        if (mods > maxMods) maxMods = mods;
        EmitLang(f, "COM-PROBE-TF-SPP234 SPP234-ARM %s ospp-poll=%d state=%lu pid=%lu modules=%d plugmods=%d",
                 tag, i, (unsigned long)st2,
                 (unsigned long)pid2, mods, plug);
        if (st2 == 1 && i >= 3) break;
        Sleep(1000);
    }
    EmitLang(f, "COM-PROBE-TF-SPP234 SPP234-VERDICT %s maxmods=%d everplugmods=%d %s",
             tag, maxMods, everPlug,
             everPlug > 0 ? "PLUGIN-LOADED" : "still-no-plugin");
    {
        WCHAR p[MAX_PATH];
        char t234[64];
        ExpandEnvironmentStringsW(
            L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform",
            p, MAX_PATH);
        _snprintf(t234, sizeof(t234) - 1, "%s-osppstore",
                  tag);
        t234[sizeof(t234) - 1] = 0;
        DirCount232(f, t234, p);
    }
    return everPlug;
}

static void RunSpp234(FILE *f)
{
    WCHAR store[MAX_PATH], p[MAX_PATH];
    int plug = 0, madeParams = 0;
    HKEY hk = NULL;
    DWORD disp = 0;
    LONG rc;
    EmitLang(f, "COM-PROBE-TF-SPP234 SPP234-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Registration contrast census (healed sppsvc copied
     * from install vs hand-created osppsvc). */
    RegTree225(f, "234-svc-sppsvc",
        L"SYSTEM\\CurrentControlSet\\Services\\sppsvc", 1);
    RegTree225(f, "234-svc-osppsvc",
        L"SYSTEM\\CurrentControlSet\\Services\\osppsvc", 1);
    ExpandEnvironmentStringsW(
        L"%ProgramFiles(x86)%\\Common Files\\Microsoft Shared"
        L"\\OfficeSoftwareProtectionPlatform\\Licenses",
        p, MAX_PATH);
    DirCount232(f, "234-ospp-licenses", p);
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform",
        store, MAX_PATH);
    /* Arm A: tokens + SAM together. */
    _snwprintf(p, MAX_PATH - 1, L"%s\\tokens", store);
    p[MAX_PATH - 1] = 0;
    MkDir232(f, "234-armA-tokens", p);
    _snwprintf(p, MAX_PATH - 1, L"%s\\SAM", store);
    p[MAX_PATH - 1] = 0;
    MkDir232(f, "234-armA-sam", p);
    plug = OsppPoll234(f, "234-armA-dirs");
    /* Arm B: + Parameters subkey. */
    if (plug == 0) {
        rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Services\\osppsvc\\Parameters",
            0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk,
            &disp);
        EmitLang(f, "COM-PROBE-TF-SPP234 SPP234-PARAMS create rc=%ld disp=%lu",
                 rc, (unsigned long)disp);
        if (hk != NULL) RegCloseKey(hk);
        madeParams = (rc == 0 && disp == 1);
        plug = OsppPoll234(f, "234-armB-params");
    }
    /* Arm C: + NetworkService account, all combined. */
    if (plug == 0) {
        SetAcct232(f, "234-ospp-net", L"osppsvc",
                   L"NT AUTHORITY\\NetworkService");
        plug = OsppPoll234(f, "234-armC-combined");
        SetAcct232(f, "234-ospp-restore", L"osppsvc",
                   L"LocalSystem");
    }
    /* Restore: Parameters only if we created it; dirs only
     * if still empty (RemoveDirectoryW fails otherwise,
     * preserving any store files as evidence). */
    if (madeParams) {
        rc = RegDeleteKeyW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Services\\osppsvc\\Parameters");
        EmitLang(f, "COM-PROBE-TF-SPP234 SPP234-PARAMS delete rc=%ld",
                 rc);
    }
    _snwprintf(p, MAX_PATH - 1, L"%s\\tokens", store);
    p[MAX_PATH - 1] = 0;
    EmitLang(f, "COM-PROBE-TF-SPP234 SPP234-RESTORE tokens rmdir=%d gle=%lu",
             RemoveDirectoryW(p) ? 1 : 0,
             (unsigned long)GetLastError());
    _snwprintf(p, MAX_PATH - 1, L"%s\\SAM", store);
    p[MAX_PATH - 1] = 0;
    EmitLang(f, "COM-PROBE-TF-SPP234 SPP234-RESTORE sam rmdir=%d gle=%lu",
             RemoveDirectoryW(p) ? 1 : 0,
             (unsigned long)GetLastError());
    EmitLang(f, "COM-PROBE-TF-SPP234 SPP234-DONE");
}

static void RunSpp234x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP234 SPP234X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    EmitLang(f, "COM-PROBE-TF-SPP234 SPP234X-DONE");
}

/* Repair-208bc SPP235: Word next layer after SLOpen.
 * Run 415 UEFI: SLOpen healed in image (run 414
 * baseline hr=0) yet Word still "(6)"; SPP234 arms
 * got zero evidence because the content-first
 * preclose taskkill'ed the evtx-rescue cmd loop
 * before media221 launched (verifier now filtered-
 * kills + relaunches rescue). SPP235 censuses the
 * layers behind SLOpen without changing state,
 * except one ClipSVC start attempt + poll (prep-bg
 * already starts it; a stopped ClipSVC that will
 * not stay up is itself the discriminator):
 *  - sppsvc/osppsvc/ClipSVC/LicenseManager state;
 *  - ClipSVC start poll (state/pid/modules);
 *  - spp store 2.0 + OSPP store/tokens census
 *    (tokens.dat presence/size via DirCount232);
 *  - Office-side: OSPP registry both views,
 *    WINWORD.EXE presence/size both Office roots.
 * Self-copy: after SPP235 (and at MEDIA221-DONE)
 * the probe copies its own Temp output to C:/D:
 * MICPE-LOGS, so headline evidence no longer
 * depends solely on the rescue loop surviving. */
static void CopySelf235(FILE *f, const char *tag)
{
    WCHAR src[MAX_PATH], dst[MAX_PATH];
    const WCHAR *leaf = (sizeof(void *) == 8)
        ? L"com-probe-media221.txt"
        : L"com-probe-x86.txt";
    int i;
    fflush(stdout);
    ExpandEnvironmentStringsW(L"%WinDir%\\Temp", src,
                              MAX_PATH);
    _snwprintf(src + wcslen(src),
               MAX_PATH - 1 - wcslen(src), L"\\%s", leaf);
    src[MAX_PATH - 1] = 0;
    for (i = 0; i < 2; i++) {
        _snwprintf(dst, MAX_PATH - 1,
                   L"%c:\\MICPE-LOGS\\%s",
                   i == 0 ? L'C' : L'D', leaf);
        dst[MAX_PATH - 1] = 0;
        EmitLang(f, "COM-PROBE-TF-SPP235 SPP235-SELFCOPY %s dst=%ls ok=%d gle=%lu",
                 tag, dst,
                 CopyFileW(src, dst, FALSE) ? 1 : 0,
                 (unsigned long)GetLastError());
        fflush(stdout);
    }
}

static void SvcCensus235(FILE *f, const char *tag,
                         const WCHAR *name)
{
    DWORD state = 0;
    DWORD pid = SvcPid224(name, &state);
    int plug = 0;
    int mods = pid ? ModCount225(pid, &plug) : -1;
    EmitLang(f, "COM-PROBE-TF-SPP235 SPP235-SVC %s %ls state=%lu pid=%lu modules=%d plugmods=%d",
             tag, name, (unsigned long)state,
             (unsigned long)pid, mods, plug);
}

static void FileCensus235(FILE *f, const char *tag,
                          const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA fad;
    BOOL ok = GetFileAttributesExW(path,
        GetFileExInfoStandard, &fad);
    EmitLang(f, "COM-PROBE-TF-SPP235 SPP235-FILE %s ok=%d gle=%lu size=%llu path=%ls",
             tag, ok ? 1 : 0,
             (unsigned long)GetLastError(),
             ok ? (((unsigned long long)
                    fad.nFileSizeHigh << 32) |
                   fad.nFileSizeLow) : 0ULL,
             path);
}

static void RunSpp235(FILE *f)
{
    WCHAR p[MAX_PATH];
    SC_HANDLE scm, s;
    BOOL started;
    DWORD gle;
    int i;
    EmitLang(f, "COM-PROBE-TF-SPP235 SPP235-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    SvcCensus235(f, "235-pre", L"sppsvc");
    SvcCensus235(f, "235-pre", L"osppsvc");
    SvcCensus235(f, "235-pre", L"ClipSVC");
    SvcCensus235(f, "235-pre", L"LicenseManager");
    /* ClipSVC start attempt + poll. */
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    s = scm ? OpenServiceW(scm, L"ClipSVC",
        SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
    started = s ? StartServiceW(s, 0, NULL) : FALSE;
    gle = GetLastError();
    if (s != NULL) CloseServiceHandle(s);
    if (scm != NULL) CloseServiceHandle(scm);
    EmitLang(f, "COM-PROBE-TF-SPP235 SPP235-CLIPSVC start started=%d gle=%lu",
             started ? 1 : 0, (unsigned long)gle);
    for (i = 0; i < 6; i++) {
        SvcCensus235(f, "235-clip-poll", L"ClipSVC");
        Sleep(1000);
    }
    SvcCensus235(f, "235-post", L"LicenseManager");
    /* Store census. */
    ExpandEnvironmentStringsW(
        L"%WinDir%\\System32\\spp\\store\\2.0",
        p, MAX_PATH);
    DirCount232(f, "235-spp-store", p);
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform",
        p, MAX_PATH);
    DirCount232(f, "235-ospp-store", p);
    _snwprintf(p + wcslen(p), MAX_PATH - 1 - wcslen(p),
               L"\\tokens");
    p[MAX_PATH - 1] = 0;
    DirCount232(f, "235-ospp-tokens", p);
    /* Office-side census. */
    RegTree225(f, "235-ospp-reg",
        L"SOFTWARE\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform", 1);
    RegTree225(f, "235-ospp-reg-wow",
        L"SOFTWARE\\WOW6432Node\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform", 1);
    ExpandEnvironmentStringsW(
        L"%ProgramFiles(x86)%\\Microsoft Office"
        L"\\Office16\\WINWORD.EXE", p, MAX_PATH);
    FileCensus235(f, "235-winword-x86root", p);
    ExpandEnvironmentStringsW(
        L"%ProgramFiles(x86)%\\Microsoft Office"
        L"\\root\\Office16\\WINWORD.EXE", p, MAX_PATH);
    FileCensus235(f, "235-winword-root", p);
    EmitLang(f, "COM-PROBE-TF-SPP235 SPP235-DONE");
    CopySelf235(f, "235-after-spp235");
}

static void RunSpp235x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP235 SPP235X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    EmitLang(f, "COM-PROBE-TF-SPP235 SPP235X-DONE");
    CopySelf235(f, "235x-after-spp235x");
}

/* Repair-208be SPP236: osppsvc read-only census +
 * ClipSVC state at probe time. Run 416: SPP234 three
 * combined arms all still-no-plugin, Licenses dir 19
 * files present (DirCount232 lists only 8 entries),
 * OSPP store empty cache only, ClipSVC can start and
 * stay up (Word-moment state unjudged -- the verifier
 * CLIP236 sequence now judges that). SPP236 changes
 * NOTHING: no service starts, no registry/dir writes,
 * no service-key edits. It censuses the faces the
 * earlier probes truncated or never listed:
 *  - full Licenses listing (every entry+size, xrm-ms
 *    count, total bytes) + OSPP root dir listing;
 *  - OSPP registry both views at depth 2 (Plugins/
 *    Modules/Objects seed shape in-machine);
 *  - Office seed face: 16.0 Common\InstallRoot both
 *    views + ClickToRun Configuration;
 *  - store dirs (OSPP store/tokens, spp store 2.0);
 *  - WINWORD/OSPP.VBS/manifest at their real paths
 *    (SPP235 guessed Office16 roots, gle=3 both);
 *  - sppsvc/osppsvc/ClipSVC/LicenseManager state. */
static void DirList236(FILE *f, const char *tag,
                       const WCHAR *path)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0, xrm = 0;
    unsigned long long total = 0;
    _snwprintf(pat, MAX_PATH - 1, L"%s\\*", path);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP236 SPP236-DIR %s open=0 gle=%lu path=%ls",
                 tag, (unsigned long)GetLastError(), path);
        return;
    }
    do {
        if (wcscmp(fd.cFileName, L".") != 0 &&
            wcscmp(fd.cFileName, L"..") != 0) {
            unsigned long long sz =
                ((unsigned long long)fd.nFileSizeHigh << 32) |
                fd.nFileSizeLow;
            const WCHAR *dot = wcsrchr(fd.cFileName, L'.');
            if (dot != NULL &&
                _wcsicmp(dot, L".xrm-ms") == 0) xrm++;
            total += sz;
            if (n < 80)
                EmitLang(f, "COM-PROBE-TF-SPP236 SPP236-DIR %s entry=%ls size=%llu dir=%d",
                         tag, fd.cFileName, sz,
                         (fd.dwFileAttributes &
                          FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0);
            n++;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    EmitLang(f, "COM-PROBE-TF-SPP236 SPP236-DIR %s count=%d xrmms=%d totalbytes=%llu path=%ls",
             tag, n, xrm, total, path);
}

static void FileCensus236(FILE *f, const char *tag,
                          const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA fad;
    BOOL ok = GetFileAttributesExW(path,
        GetFileExInfoStandard, &fad);
    EmitLang(f, "COM-PROBE-TF-SPP236 SPP236-FILE %s ok=%d gle=%lu size=%llu path=%ls",
             tag, ok ? 1 : 0,
             (unsigned long)GetLastError(),
             ok ? (((unsigned long long)
                    fad.nFileSizeHigh << 32) |
                   fad.nFileSizeLow) : 0ULL,
             path);
}

static void SvcCensus236(FILE *f, const WCHAR *name)
{
    DWORD state = 0;
    DWORD pid = SvcPid224(name, &state);
    int plug = 0;
    int mods = pid ? ModCount225(pid, &plug) : -1;
    EmitLang(f, "COM-PROBE-TF-SPP236 SPP236-SVC %ls state=%lu pid=%lu modules=%d plugmods=%d",
             name, (unsigned long)state,
             (unsigned long)pid, mods, plug);
}

static void RunSpp236(FILE *f)
{
    WCHAR p[MAX_PATH];
    EmitLang(f, "COM-PROBE-TF-SPP236 SPP236-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    SvcCensus236(f, L"sppsvc");
    SvcCensus236(f, L"osppsvc");
    SvcCensus236(f, L"ClipSVC");
    SvcCensus236(f, L"LicenseManager");
    ExpandEnvironmentStringsW(
        L"%ProgramFiles(x86)%\\Common Files\\Microsoft Shared"
        L"\\OfficeSoftwareProtectionPlatform",
        p, MAX_PATH);
    DirList236(f, "236-ospp-root", p);
    _snwprintf(p + wcslen(p), MAX_PATH - 1 - wcslen(p),
               L"\\Licenses");
    p[MAX_PATH - 1] = 0;
    DirList236(f, "236-ospp-licenses", p);
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform",
        p, MAX_PATH);
    DirList236(f, "236-ospp-store", p);
    _snwprintf(p + wcslen(p), MAX_PATH - 1 - wcslen(p),
               L"\\tokens");
    p[MAX_PATH - 1] = 0;
    DirList236(f, "236-ospp-tokens", p);
    ExpandEnvironmentStringsW(
        L"%WinDir%\\System32\\spp\\store\\2.0",
        p, MAX_PATH);
    DirList236(f, "236-spp-store", p);
    RegTree225(f, "236-ospp-reg",
        L"SOFTWARE\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform", 2);
    RegTree225(f, "236-ospp-reg-wow",
        L"SOFTWARE\\WOW6432Node\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform", 2);
    RegTree225(f, "236-office-installroot",
        L"SOFTWARE\\Microsoft\\Office\\16.0\\Common"
        L"\\InstallRoot", 0);
    RegTree225(f, "236-office-installroot-wow",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Office\\16.0"
        L"\\Common\\InstallRoot", 0);
    RegTree225(f, "236-office-clicktorun",
        L"SOFTWARE\\Microsoft\\Office\\ClickToRun"
        L"\\Configuration", 0);
    ExpandEnvironmentStringsW(
        L"%ProgramFiles%\\Office2016\\Office16\\WINWORD.EXE",
        p, MAX_PATH);
    FileCensus236(f, "236-winword", p);
    ExpandEnvironmentStringsW(
        L"%ProgramFiles%\\Office2016\\Office16\\OSPP.VBS",
        p, MAX_PATH);
    FileCensus236(f, "236-osppvbs", p);
    ExpandEnvironmentStringsW(
        L"%ProgramFiles(x86)%\\Common Files\\Microsoft Shared"
        L"\\OfficeSoftwareProtectionPlatform"
        L"\\osppobjs-spp-plugin-manifest-signed.xrm-ms",
        p, MAX_PATH);
    FileCensus236(f, "236-manifest", p);
    EmitLang(f, "COM-PROBE-TF-SPP236 SPP236-DONE");
    CopySelf235(f, "236-after-spp236");
}

static void RunSpp236x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP236 SPP236X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    EmitLang(f, "COM-PROBE-TF-SPP236 SPP236X-DONE");
    CopySelf235(f, "236x-after-spp236x");
}

/* Repair-208bf SPP237: osppsvc exit-mechanism ETW
 * discrimination (read-only). Run 417 (both firmwares):
 * SLOpen ok, ClipSVC/LicenseManager running at Word
 * moment, Licenses/seed faces complete, yet osppsvc
 * plugin never loads, OSPP store empty, Word "(6)".
 * SPP231 traced ImageLoad only; the last file/registry
 * surface osppsvc touches before self-exit (pre-plugin)
 * is unjudged. SPP237 runs FIRST in the media221
 * sequence so osppsvc gets its pristine first start of
 * the boot under an NT Kernel Logger session with
 * PROCESS+IMAGE_LOAD+FILE_IO+FILE_IO_INIT+REGISTRY.
 * It changes no service key and no image config: the
 * only state change is one StartServiceW(osppsvc)
 * under trace (same precedent as SPP231/SPP234) plus
 * read-only self-control opens (existing osppsvc.exe
 * read, OSPP key read/query, one missing-file open
 * that must fail) proving the capture pipeline, so a
 * negative osppsvc result is evidence, not a dead
 * trace. Callback stores class/opcode/pid/tid, the
 * first four payload qwords (FileObject/KeyHandle
 * correlation + raw status fields) and the longest
 * printable UTF-16 (else ANSI) payload string, in a
 * general ring plus a dedicated osppsvc array once
 * the poll learns its pid; print is seq-ordered per
 * array with first/last caps. */
#define SPP237_CLS_OTHER 0
#define SPP237_CLS_PROC 1
#define SPP237_CLS_IMG 2
#define SPP237_CLS_FILE 3
#define SPP237_CLS_REG 4
struct Ent237 {
    long seq;
    DWORD pid, auxpid, tid, opcode, udlen;
    int cls;
    unsigned long long w[4];
    WCHAR text[176];
};
static struct Ent237 g237_ring[16384];
static struct Ent237 g237_ospp[4096];
static volatile long g237_seq, g237_nring, g237_nospp;
static volatile long g237_total, g237_cls[5];
static volatile long g237_selfFile, g237_selfReg;
static DWORD g237_selfPid, g237_osppPid;

static int Print237(WCHAR c)
{
    return (c >= 0x20 && c < 0x7f) || c >= 0xa0;
}

static void Extract237(const unsigned char *ud, DWORD udlen,
                       WCHAR *out, DWORD outc)
{
    DWORD i, bestStart = 0, bestLen = 0, curStart = 0,
          curLen = 0, nw = udlen / 2;
    out[0] = 0;
    for (i = 0; i <= nw; i++) {
        WCHAR c = 0;
        if (i < nw) memcpy(&c, ud + i * 2, 2);
        if (i < nw && Print237(c)) {
            if (curLen == 0) curStart = i;
            curLen++;
        } else {
            if (curLen > bestLen) {
                bestLen = curLen; bestStart = curStart;
            }
            curLen = 0;
        }
    }
    if (bestLen >= 4) {
        DWORD n = bestLen < outc - 1 ? bestLen : outc - 1;
        for (i = 0; i < n; i++)
            memcpy(out + i, ud + (bestStart + i) * 2, 2);
        out[n] = 0;
        return;
    }
    /* ANSI fallback (Process image name is ANSI). */
    bestStart = 0; bestLen = 0; curStart = 0; curLen = 0;
    for (i = 0; i <= udlen; i++) {
        unsigned char c = i < udlen ? ud[i] : 0;
        if (i < udlen && c >= 0x20 && c < 0x7f) {
            if (curLen == 0) curStart = i;
            curLen++;
        } else {
            if (curLen > bestLen) {
                bestLen = curLen; bestStart = curStart;
            }
            curLen = 0;
        }
    }
    if (bestLen >= 4) {
        DWORD n = bestLen < outc - 1 ? bestLen : outc - 1;
        for (i = 0; i < n; i++) out[i] = ud[bestStart + i];
        out[n] = 0;
    }
}

static void WINAPI EtwCb237(EVENT_RECORD *rec)
{
    static const GUID kProc = {
        0x3d6fa8d0, 0xfe05, 0x11d0,
        {0x9d,0xda,0x00,0xc0,0x4f,0xd7,0xba,0x7c} };
    static const GUID kImg = {
        0x2cb15d1d, 0x5fc1, 0x11d2,
        {0xab,0xe1,0x00,0xa0,0xc9,0x11,0xf5,0x18} };
    static const GUID kFile = {
        0x90cbdc39, 0x4a3e, 0x11d1,
        {0x84,0xf4,0x00,0x00,0xf8,0x04,0x64,0xe3} };
    static const GUID kReg = {
        0xae53722e, 0xc863, 0x11d2,
        {0x86,0x59,0x00,0xc0,0x4f,0xa3,0x21,0xa1} };
    int cls = SPP237_CLS_OTHER;
    DWORD pid, opcode, udlen;
    const unsigned char *ud;
    struct Ent237 *e;
    long idx;
    InterlockedIncrement(&g237_total);
    if (memcmp(&rec->EventHeader.ProviderId, &kProc,
               sizeof(GUID)) == 0) cls = SPP237_CLS_PROC;
    else if (memcmp(&rec->EventHeader.ProviderId, &kImg,
               sizeof(GUID)) == 0) cls = SPP237_CLS_IMG;
    else if (memcmp(&rec->EventHeader.ProviderId, &kFile,
               sizeof(GUID)) == 0) cls = SPP237_CLS_FILE;
    else if (memcmp(&rec->EventHeader.ProviderId, &kReg,
               sizeof(GUID)) == 0) cls = SPP237_CLS_REG;
    InterlockedIncrement(&g237_cls[cls]);
    pid = rec->EventHeader.ProcessId;
    opcode = rec->EventHeader.EventDescriptor.Opcode;
    if (pid == g237_selfPid && pid) {
        if (cls == SPP237_CLS_FILE)
            InterlockedIncrement(&g237_selfFile);
        if (cls == SPP237_CLS_REG)
            InterlockedIncrement(&g237_selfReg);
    }
    if (cls == SPP237_CLS_OTHER) return;
    if (pid == 0 || pid == 4) return; /* System noise */
    /* ImageLoad DC rundown (op 3/4) is counted, not
     * stored: it would evict the osppsvc window. */
    if (cls == SPP237_CLS_IMG &&
        (opcode == 3 || opcode == 4)) return;
    ud = (const unsigned char *)rec->UserData;
    udlen = rec->UserDataLength;
    if (g237_osppPid && pid == g237_osppPid) {
        idx = InterlockedIncrement(&g237_nospp) - 1;
        if (idx >= 4096) return;
        e = &g237_ospp[idx];
    } else {
        idx = InterlockedIncrement(&g237_nring) - 1;
        e = &g237_ring[idx % 16384];
    }
    e->seq = InterlockedIncrement(&g237_seq);
    e->pid = pid;
    e->tid = rec->EventHeader.ThreadId;
    e->opcode = opcode;
    e->udlen = udlen;
    e->cls = cls;
    e->auxpid = 0;
    memset(e->w, 0, sizeof(e->w));
    if (ud != NULL) {
        DWORD n = udlen < 32 ? udlen : 32;
        memcpy(e->w, ud, n);
        /* Process payload: PageDirBase8 ProcessId4 ...;
         * ImageLoad payload: base8 size8 ProcessId4. */
        if (cls == SPP237_CLS_PROC && udlen >= 12)
            memcpy(&e->auxpid, ud + 8, 4);
        if (cls == SPP237_CLS_IMG && udlen >= 20)
            memcpy(&e->auxpid, ud + 16, 4);
        Extract237(ud, udlen, e->text, 176);
    } else {
        e->text[0] = 0;
    }
}

static DWORD WINAPI EtwThread237(void *arg)
{
    typedef TRACEHANDLE (WINAPI *PFN_Open237)(
        EVENT_TRACE_LOGFILEW *);
    typedef ULONG (WINAPI *PFN_Proc237)(
        TRACEHANDLE *, ULONG, LPFILETIME, LPFILETIME);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_Open237 pOpen = hAdv ? (PFN_Open237)
        GetProcAddress(hAdv, "OpenTraceW") : NULL;
    PFN_Proc237 pProc = hAdv ? (PFN_Proc237)
        GetProcAddress(hAdv, "ProcessTrace") : NULL;
    EVENT_TRACE_LOGFILEW logfile;
    TRACEHANDLE hTrace;
    memset(&logfile, 0, sizeof(logfile));
    logfile.LoggerName = (WCHAR *)L"NT Kernel Logger";
    logfile.LogFileMode = PROCESS_TRACE_MODE_REAL_TIME |
                          PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = EtwCb237;
    if (pOpen == NULL || pProc == NULL) return 1;
    hTrace = pOpen(&logfile);
    *(TRACEHANDLE *)arg = hTrace;
    if (hTrace == (TRACEHANDLE)INVALID_HANDLE_VALUE)
        return 2;
    pProc(&hTrace, 1, NULL, NULL);
    return 0;
}

static const char *ClsName237(int cls)
{
    if (cls == SPP237_CLS_PROC) return "proc";
    if (cls == SPP237_CLS_IMG) return "img";
    if (cls == SPP237_CLS_FILE) return "file";
    if (cls == SPP237_CLS_REG) return "reg";
    return "other";
}

static int IsOspp237(const struct Ent237 *e, DWORD osppPid)
{
    return osppPid && (e->pid == osppPid ||
                       e->auxpid == osppPid);
}

static void PrintEnt237(FILE *f, const char *src,
                        const struct Ent237 *e)
{
    EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-EV %s seq=%ld cls=%s op=%lu pid=%lu auxpid=%lu tid=%lu udlen=%lu w=%016llx,%016llx,%016llx,%016llx text=%ls",
             src, e->seq, ClsName237(e->cls),
             (unsigned long)e->opcode,
             (unsigned long)e->pid,
             (unsigned long)e->auxpid,
             (unsigned long)e->tid,
             (unsigned long)e->udlen,
             e->w[0], e->w[1], e->w[2], e->w[3],
             e->text);
}

static void RunSpp237(FILE *f)
{
    typedef ULONG (WINAPI *PFN_Start237)(
        TRACEHANDLE *, const WCHAR *,
        EVENT_TRACE_PROPERTIES *);
    typedef ULONG (WINAPI *PFN_Ctrl237)(
        TRACEHANDLE, const WCHAR *,
        EVENT_TRACE_PROPERTIES *, ULONG);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_Start237 pStart = hAdv ? (PFN_Start237)
        GetProcAddress(hAdv, "StartTraceW") : NULL;
    PFN_Ctrl237 pCtrl = hAdv ? (PFN_Ctrl237)
        GetProcAddress(hAdv, "ControlTraceW") : NULL;
    static unsigned char propsBuf[
        sizeof(EVENT_TRACE_PROPERTIES) + 256];
    EVENT_TRACE_PROPERTIES *props =
        (EVENT_TRACE_PROPERTIES *)propsBuf;
    TRACEHANDLE hSession = 0, hTrace = 0;
    ULONG rc = 0xFFFFFFFFUL;
    HANDLE th = NULL;
    DWORD preState = 0, prePid, osppPid = 0;
    int started = 0;
    EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    g237_selfPid = GetCurrentProcessId();
    prePid = SvcPid224(L"osppsvc", &preState);
    EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-PRE osppsvc state=%lu pid=%lu selfpid=%lu",
             (unsigned long)preState,
             (unsigned long)prePid,
             (unsigned long)g237_selfPid);
    /* Repair-208bh baked guard: with the data key baked,
     * osppsvc is resident from prep; the pristine
     * first-start premise is void. Arrival state is
     * censused by SPP241/SPP238 instead. */
    if (preState == 4) {
        EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-BAKED-SKIP osppsvc-already-resident pid=%lu",
                 (unsigned long)prePid);
        EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-DONE");
        CopySelf235(f, "237-after-spp237");
        return;
    }
    memset(propsBuf, 0, sizeof(propsBuf));
    props->Wnode.BufferSize = sizeof(propsBuf);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->BufferSize = 256;
    props->MinimumBuffers = 16;
    props->MaximumBuffers = 64;
    props->FlushTimer = 1;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->EnableFlags = EVENT_TRACE_FLAG_PROCESS |
                         EVENT_TRACE_FLAG_IMAGE_LOAD |
                         EVENT_TRACE_FLAG_FILE_IO |
                         EVENT_TRACE_FLAG_FILE_IO_INIT |
                         EVENT_TRACE_FLAG_REGISTRY;
    props->LoggerNameOffset =
        sizeof(EVENT_TRACE_PROPERTIES);
    if (pStart != NULL)
        rc = pStart(&hSession, L"NT Kernel Logger", props);
    EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-ETW starttrace rc=%lu session=%llu flags=0x%lx",
             (unsigned long)rc,
             (unsigned long long)hSession,
             (unsigned long)props->EnableFlags);
    if (rc == 183 && pCtrl != NULL && pStart != NULL) {
        /* Stale kernel-logger session from an earlier
         * probe round: stop it and retry once. */
        ULONG rcStop = pCtrl(0, L"NT Kernel Logger", props,
                             EVENT_TRACE_CONTROL_STOP);
        memset(propsBuf, 0, sizeof(propsBuf));
        props->Wnode.BufferSize = sizeof(propsBuf);
        props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props->Wnode.ClientContext = 1;
        props->BufferSize = 256;
        props->MinimumBuffers = 16;
        props->MaximumBuffers = 64;
        props->FlushTimer = 1;
        props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props->EnableFlags = EVENT_TRACE_FLAG_PROCESS |
                             EVENT_TRACE_FLAG_IMAGE_LOAD |
                             EVENT_TRACE_FLAG_FILE_IO |
                             EVENT_TRACE_FLAG_FILE_IO_INIT |
                             EVENT_TRACE_FLAG_REGISTRY;
        props->LoggerNameOffset =
            sizeof(EVENT_TRACE_PROPERTIES);
        rc = pStart(&hSession, L"NT Kernel Logger", props);
        EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-ETW retry-after-stop stoprc=%lu rc=%lu session=%llu",
                 (unsigned long)rcStop,
                 (unsigned long)rc,
                 (unsigned long long)hSession);
    }
    if (rc == 0) {
        DWORD tid = 0;
        th = CreateThread(NULL, 0, EtwThread237,
                          &hTrace, 0, &tid);
        Sleep(2000); /* rundown settle */
        /* Read-only self-control: existing exe read,
         * missing license open (must fail), OSPP key
         * read+query. Proves file+reg capture. */
        {
            WCHAR p[MAX_PATH];
            HANDLE hf;
            DWORD rd = 0, gleExe, gleMiss;
            unsigned char buf[64];
            HKEY hk = NULL;
            LONG rcKey, rcVal;
            DWORD typ = 0, val = 0, vlen = sizeof(val);
            ExpandEnvironmentStringsW(
                L"%ProgramFiles(x86)%\\Common Files"
                L"\\Microsoft Shared"
                L"\\OfficeSoftwareProtectionPlatform"
                L"\\OSPPSVC.EXE", p, MAX_PATH);
            hf = CreateFileW(p, GENERIC_READ,
                             FILE_SHARE_READ, NULL,
                             OPEN_EXISTING, 0, NULL);
            gleExe = GetLastError();
            if (hf != INVALID_HANDLE_VALUE) {
                ReadFile(hf, buf, sizeof(buf), &rd, NULL);
                CloseHandle(hf);
            }
            ExpandEnvironmentStringsW(
                L"%ProgramFiles(x86)%\\Common Files"
                L"\\Microsoft Shared"
                L"\\OfficeSoftwareProtectionPlatform"
                L"\\Licenses\\micpe237-missing.xrm-ms",
                p, MAX_PATH);
            hf = CreateFileW(p, GENERIC_READ,
                             FILE_SHARE_READ, NULL,
                             OPEN_EXISTING, 0, NULL);
            gleMiss = GetLastError();
            if (hf != INVALID_HANDLE_VALUE)
                CloseHandle(hf);
            rcKey = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft"
                L"\\OfficeSoftwareProtectionPlatform",
                0, KEY_READ, &hk);
            rcVal = hk ? RegQueryValueExW(hk,
                L"InactivityShutdownDelay", NULL, &typ,
                (unsigned char *)&val, &vlen) : -1;
            if (hk) RegCloseKey(hk);
            Sleep(1500);
            EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-CONTROL exe-gle=%lu read=%lu missing-gle=%lu regopen=%ld regquery=%ld val=%lu self-file=%ld self-reg=%ld total=%ld proc=%ld img=%ld file=%ld reg=%ld",
                     (unsigned long)gleExe,
                     (unsigned long)rd,
                     (unsigned long)gleMiss,
                     (long)rcKey, (long)rcVal,
                     (unsigned long)val,
                     g237_selfFile, g237_selfReg,
                     g237_total, g237_cls[SPP237_CLS_PROC],
                     g237_cls[SPP237_CLS_IMG],
                     g237_cls[SPP237_CLS_FILE],
                     g237_cls[SPP237_CLS_REG]);
        }
        /* osppsvc start under trace (skip if already
         * running: never stop a service we did not
         * start; just observe its exit). */
        if (preState != 4 && preState != 2) {
            SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                SC_MANAGER_CONNECT);
            SC_HANDLE s = scm ? OpenServiceW(scm,
                L"osppsvc",
                SERVICE_START |
                SERVICE_QUERY_STATUS) : NULL;
            DWORD gle;
            started = s ? (StartServiceW(s, 0, NULL)
                           ? 1 : 0) : 0;
            gle = GetLastError();
            if (s != NULL) CloseServiceHandle(s);
            if (scm != NULL) CloseServiceHandle(scm);
            EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-START started=%d gle=%lu",
                     started, (unsigned long)gle);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-START skipped-already-running state=%lu",
                     (unsigned long)preState);
            osppPid = prePid;
            g237_osppPid = prePid;
        }
        {
            int i, stoppedAt = -1;
            for (i = 0; i < 250; i++) {
                DWORD st = 0;
                DWORD pid = SvcPid224(L"osppsvc", &st);
                if (pid && !osppPid) {
                    osppPid = pid;
                    g237_osppPid = pid;
                    EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-PID pid=%lu at-poll=%d state=%lu",
                             (unsigned long)pid, i,
                             (unsigned long)st);
                }
                if (i % 10 == 0)
                    EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-POLL i=%d state=%lu pid=%lu total=%ld file=%ld reg=%ld img=%ld nospp=%ld nring=%ld",
                             i, (unsigned long)st,
                             (unsigned long)pid,
                             g237_total,
                             g237_cls[SPP237_CLS_FILE],
                             g237_cls[SPP237_CLS_REG],
                             g237_cls[SPP237_CLS_IMG],
                             g237_nospp, g237_nring);
                if (st == 1 && i >= 60) {
                    stoppedAt = i;
                    break;
                }
                Sleep(100);
            }
            EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-EXIT stopped-at-poll=%d ospppid=%lu",
                     stoppedAt, (unsigned long)osppPid);
        }
        Sleep(3000); /* drain */
        if (pCtrl != NULL) {
            ULONG rc2 = pCtrl(hSession,
                L"NT Kernel Logger", props,
                EVENT_TRACE_CONTROL_STOP);
            EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-ETW stoptrace rc=%lu events-lost=%lu buffers-lost=%lu",
                     (unsigned long)rc2,
                     (unsigned long)props->EventsLost,
                     (unsigned long)props->RealTimeBuffersLost);
        }
        if (th != NULL) {
            DWORD wr = WaitForSingleObject(th, 15000);
            EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-ETW thread wait=%lu trace=%llu",
                     (unsigned long)wr,
                     (unsigned long long)hTrace);
            CloseHandle(th);
        }
    }
    /* Exit codes after the traced start. */
    {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
            SC_MANAGER_CONNECT);
        SC_HANDLE s = scm ? OpenServiceW(scm, L"osppsvc",
            SERVICE_QUERY_STATUS) : NULL;
        unsigned char ss[256];
        DWORD need = 0;
        BOOL ok = FALSE;
        if (s != NULL) {
            ok = QueryServiceStatusEx(s,
                SC_STATUS_PROCESS_INFO, ss, sizeof(ss),
                &need);
            CloseServiceHandle(s);
        }
        if (scm != NULL) CloseServiceHandle(scm);
        if (ok) {
            DWORD *dw = (DWORD *)ss;
            EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-SVCEXIT state=%lu win32exit=%lu svcexit=%lu pid=%lu",
                     (unsigned long)dw[1],
                     (unsigned long)dw[3],
                     (unsigned long)dw[4],
                     (unsigned long)dw[7]);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-SVCEXIT query=0 gle=%lu",
                     (unsigned long)GetLastError());
        }
    }
    /* If the poll never learned the pid, recover it
     * from the Process-start event naming OSPPSVC. */
    if (!osppPid) {
        long i, n = g237_nring < 16384 ? g237_nring : 16384;
        for (i = 0; i < n; i++) {
            const struct Ent237 *e = &g237_ring[i];
            if (e->cls == SPP237_CLS_PROC &&
                e->opcode == 1 && e->auxpid &&
                (wcsstr(e->text, L"OSPPSVC") ||
                 wcsstr(e->text, L"osppsvc"))) {
                osppPid = e->auxpid;
                break;
            }
        }
        EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-PID-RECOVERED pid=%lu",
                 (unsigned long)osppPid);
    }
    /* Print: osppsvc events from ring then dedicated
     * array (seq numbers reconstruct global order),
     * first 60 + last 240 of each; then any-pid events
     * naming the OSPP surface; per-class last events;
     * verdict counts. */
    {
        long i, n = g237_nring < 16384 ? g237_nring : 16384;
        long ringOspp = 0, shown = 0, idx = 0;
        long clsOspp[5] = {0, 0, 0, 0, 0};
        long plugImg = 0, anyShown = 0;
        const struct Ent237 *last[5] = {NULL, NULL, NULL,
                                        NULL, NULL};
        for (i = 0; i < n; i++)
            if (IsOspp237(&g237_ring[i], osppPid))
                ringOspp++;
        for (i = 0; i < n; i++) {
            const struct Ent237 *e = &g237_ring[i];
            if (!IsOspp237(e, osppPid)) continue;
            clsOspp[e->cls]++;
            if (!last[e->cls] ||
                e->seq > last[e->cls]->seq)
                last[e->cls] = e;
            if (e->cls == SPP237_CLS_IMG &&
                (wcsstr(e->text, L"osppobjs") ||
                 wcsstr(e->text, L"OSPPOBJS") ||
                 wcsstr(e->text, L"osppc") ||
                 wcsstr(e->text, L"OSPPC")))
                plugImg++;
            if (idx < 60 || idx >= ringOspp - 240) {
                PrintEnt237(f, "ring", e);
                shown++;
            }
            idx++;
        }
        idx = 0;
        {
            long dn = g237_nospp < 4096 ? g237_nospp : 4096;
            for (i = 0; i < dn; i++) {
                const struct Ent237 *e = &g237_ospp[i];
                clsOspp[e->cls]++;
                if (!last[e->cls] ||
                    e->seq > last[e->cls]->seq)
                    last[e->cls] = e;
                if (e->cls == SPP237_CLS_IMG &&
                    (wcsstr(e->text, L"osppobjs") ||
                     wcsstr(e->text, L"OSPPOBJS") ||
                     wcsstr(e->text, L"osppc") ||
                     wcsstr(e->text, L"OSPPC")))
                    plugImg++;
                if (idx < 60 || idx >= dn - 240) {
                    PrintEnt237(f, "ospp", e);
                    shown++;
                }
                idx++;
            }
        }
        for (i = 0; i < n && anyShown < 80; i++) {
            const struct Ent237 *e = &g237_ring[i];
            if (IsOspp237(e, osppPid)) continue;
            if (wcsstr(e->text, L"OSPP") ||
                wcsstr(e->text, L"ospp") ||
                wcsstr(e->text,
                       L"OfficeSoftwareProtection")) {
                PrintEnt237(f, "any", e);
                anyShown++;
            }
        }
        for (i = 1; i < 5; i++) {
            if (last[i] != NULL) {
                EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-LAST cls=%s seq=%ld op=%lu pid=%lu text=%ls",
                         ClsName237((int)i), last[i]->seq,
                         (unsigned long)last[i]->opcode,
                         (unsigned long)last[i]->pid,
                         last[i]->text);
            } else {
                EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-LAST cls=%s none=1",
                         ClsName237((int)i));
            }
        }
        EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-VERDICT ospppid=%lu started=%d total=%ld proc=%ld img=%ld file=%ld reg=%ld other=%ld nring=%ld nospp=%ld ring-ospp=%ld shown=%ld any-shown=%ld ospp-proc=%ld ospp-img=%ld ospp-file=%ld ospp-reg=%ld plugimg=%ld control-file=%ld control-reg=%ld",
                 (unsigned long)osppPid, started,
                 g237_total, g237_cls[SPP237_CLS_PROC],
                 g237_cls[SPP237_CLS_IMG],
                 g237_cls[SPP237_CLS_FILE],
                 g237_cls[SPP237_CLS_REG],
                 g237_cls[SPP237_CLS_OTHER],
                 g237_nring, g237_nospp, ringOspp, shown,
                 anyShown, clsOspp[SPP237_CLS_PROC],
                 clsOspp[SPP237_CLS_IMG],
                 clsOspp[SPP237_CLS_FILE],
                 clsOspp[SPP237_CLS_REG], plugImg,
                 g237_selfFile, g237_selfReg);
    }
    EmitLang(f, "COM-PROBE-TF-SPP237 SPP237-DONE");
    CopySelf235(f, "237-after-spp237");
    if (hAdv) FreeLibrary(hAdv);
}

static void RunSpp237x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP237 SPP237X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    EmitLang(f, "COM-PROBE-TF-SPP237 SPP237X-DONE");
    CopySelf235(f, "237x-after-spp237x");
}

/* Repair-208bf SPP238: Word next-layer read-only
 * census (Office-side generated-artifact layer).
 * Run 417: seed faces complete (Licenses, plugin
 * registration, InstallRoot WOW), ClipSVC excluded,
 * Word still "(6)" and the OSPP store stays empty.
 * What a real Office first-run / activation would
 * have generated -- Registration product keys,
 * Common\Licensing, HKCU Office/Word options,
 * per-user Office dirs (Templates/Normal.dotm,
 * AppData/LocalAppData Office), ProgramData Office,
 * OSPP cache contents, Modules/Objects leaf values
 * (depth 3, run 417 unjudged) -- is censused here
 * against that expectation. Changes NOTHING: no
 * starts, no writes, no service-key edits. */
static void DirList238(FILE *f, const char *tag,
                       const WCHAR *path)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0;
    unsigned long long total = 0;
    _snwprintf(pat, MAX_PATH - 1, L"%s\\*", path);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-DIR %s open=0 gle=%lu path=%ls",
                 tag, (unsigned long)GetLastError(), path);
        return;
    }
    do {
        if (wcscmp(fd.cFileName, L".") != 0 &&
            wcscmp(fd.cFileName, L"..") != 0) {
            unsigned long long sz =
                ((unsigned long long)fd.nFileSizeHigh << 32) |
                fd.nFileSizeLow;
            total += sz;
            if (n < 60)
                EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-DIR %s entry=%ls size=%llu dir=%d",
                         tag, fd.cFileName, sz,
                         (fd.dwFileAttributes &
                          FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0);
            n++;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-DIR %s count=%d totalbytes=%llu path=%ls",
             tag, n, total, path);
}

static void FileCensus238(FILE *f, const char *tag,
                          const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA fad;
    BOOL ok = GetFileAttributesExW(path,
        GetFileExInfoStandard, &fad);
    EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-FILE %s ok=%d gle=%lu size=%llu path=%ls",
             tag, ok ? 1 : 0,
             (unsigned long)GetLastError(),
             ok ? (((unsigned long long)
                    fad.nFileSizeHigh << 32) |
                   fad.nFileSizeLow) : 0ULL,
             path);
}

static void RegTree238(FILE *f, const char *tag, HKEY root,
                       const WCHAR *path, int depth)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(root, path, 0, KEY_READ, &hk);
    DWORD i;
    EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-REG %s open=%ld depth=%d path=%ls",
             tag, (long)rc, depth, path);
    if (hk == NULL) return;
    for (i = 0; i < 24; i++) {
        wchar_t name[160]; DWORD nlen = 160;
        unsigned char data[1024]; DWORD dlen = sizeof(data);
        DWORD typ = 0;
        if (RegEnumValueW(hk, i, name, &nlen, NULL, &typ,
                          data, &dlen) != 0) break;
        if (typ == 1 || typ == 2 || typ == 7) {
            ((wchar_t *)data)[(dlen / 2 < 511) ?
                dlen / 2 : 511] = 0;
            EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-REG %s val %ls type=%lu data=%.200ls",
                     tag, name[0] ? name : L"(default)",
                     (unsigned long)typ, (wchar_t *)data);
        } else if (typ == 4 && dlen >= 4) {
            DWORD v = 0; memcpy(&v, data, 4);
            EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-REG %s val %ls type=%lu dword=%lu",
                     tag, name[0] ? name : L"(default)",
                     (unsigned long)typ, (unsigned long)v);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-REG %s val %ls type=%lu len=%lu",
                     tag, name[0] ? name : L"(default)",
                     (unsigned long)typ, (unsigned long)dlen);
        }
    }
    if (depth > 0) {
        for (i = 0; i < 24; i++) {
            wchar_t name[200]; DWORD nlen = 200;
            wchar_t sub[640];
            if (RegEnumKeyExW(hk, i, name, &nlen, NULL,
                              NULL, NULL, NULL) != 0) break;
            _snwprintf(sub, 639, L"%s\\%s", path, name);
            sub[639] = 0;
            RegTree238(f, tag, root, sub, depth - 1);
        }
    }
    RegCloseKey(hk);
}

static void RunSpp238(FILE *f)
{
    WCHAR p[MAX_PATH];
    EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Modules/Objects leaf values (depth 3). */
    RegTree238(f, "238-ospp-reg3", HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform", 3);
    RegTree238(f, "238-ospp-reg3-wow", HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform", 3);
    /* Office registration / licensing seed vs
     * generated product keys, both views. */
    RegTree238(f, "238-office-registration",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Office\\16.0"
        L"\\Registration", 1);
    RegTree238(f, "238-office-registration-wow",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Office\\16.0"
        L"\\Registration", 1);
    RegTree238(f, "238-office-licensing",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Office\\16.0\\Common"
        L"\\Licensing", 1);
    RegTree238(f, "238-office-licensing-wow",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Office\\16.0"
        L"\\Common\\Licensing", 1);
    RegTree238(f, "238-office-common", HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Office\\16.0"
        L"\\Common", 0);
    /* Per-user generated layer (SYSTEM profile in PE,
     * same context Word ran in). */
    RegTree238(f, "238-hkcu-office16", HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Office\\16.0", 1);
    RegTree238(f, "238-hkcu-word-options",
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Office\\16.0\\Word"
        L"\\Options", 0);
    RegTree238(f, "238-hkcu-common-general",
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Office\\16.0\\Common"
        L"\\General", 0);
    /* Generated dirs/files. */
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft\\Office", p, MAX_PATH);
    DirList238(f, "238-programdata-office", p);
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform\\cache",
        p, MAX_PATH);
    DirList238(f, "238-ospp-cache", p);
    ExpandEnvironmentStringsW(
        L"%AppData%\\Microsoft\\Office", p, MAX_PATH);
    DirList238(f, "238-appdata-office", p);
    ExpandEnvironmentStringsW(
        L"%AppData%\\Microsoft\\Templates", p, MAX_PATH);
    DirList238(f, "238-appdata-templates", p);
    ExpandEnvironmentStringsW(
        L"%AppData%\\Microsoft\\Templates\\Normal.dotm",
        p, MAX_PATH);
    FileCensus238(f, "238-normal-dotm", p);
    ExpandEnvironmentStringsW(
        L"%LocalAppData%\\Microsoft\\Office", p, MAX_PATH);
    DirList238(f, "238-localappdata-office", p);
    ExpandEnvironmentStringsW(
        L"%LocalAppData%\\Microsoft\\Office\\16.0",
        p, MAX_PATH);
    DirList238(f, "238-localappdata-office16", p);
    ExpandEnvironmentStringsW(
        L"%ProgramFiles%\\Office2016\\Office16"
        L"\\FIRSTRUN.EXE", p, MAX_PATH);
    FileCensus238(f, "238-firstrun", p);
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform\\tokens.dat",
        p, MAX_PATH);
    FileCensus238(f, "238-ospp-tokens-dat", p);
    EmitLang(f, "COM-PROBE-TF-SPP238 SPP238-DONE");
    CopySelf235(f, "238-after-spp238");
}

static void RunSpp238x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP238 SPP238X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    EmitLang(f, "COM-PROBE-TF-SPP238 SPP238X-DONE");
    CopySelf235(f, "238x-after-spp238x");
}

/* Repair-208bg SPP239: store-face variant ETW rerun.
 * Run 418 (both firmwares): osppsvc pristine first
 * start self-exits <1s win32exit=2; tail FileCreate
 * ProgramData\Microsoft\OfficeSoftwareProtectionPlatform
 * -> PATH_NOT_FOUND (store dir absent in raw image),
 * then open WOW OSPP\data -> NAME_NOT_FOUND, then exit
 * before any plugin/manifest/Licenses touch. SPP234
 * armA (tokens+SAM dirs, store residue present) still
 * showed no plugin, so dir presence alone is unproven.
 * SPP239 runs right after SPP237 (pristine state known)
 * with in-guest variants, each restored after census,
 * healing recorded only for next-round baking:
 *  - armA: pre-build store dir chain
 *    (store + cache + tokens + SAM, MkDir232 SDDL);
 *  - armB: chain + WOW OSPP\data registry key
 *    (the exact view run 418 saw NAME_NOT_FOUND).
 * Each arm starts osppsvc under the SPP237 ETW rig
 * (counters reset per arm) and prints verdict counts,
 * plugimg, last-per-class and the seq-merged osppsvc
 * event head/tail, so the NEXT failure face after the
 * store face is named. No service-key edits, no
 * account changes (the previously rejected service-key
 * combo arm is NOT implemented here). */
static int Exists239(const WCHAR *path)
{
    DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES;
}

static int DirTree239(FILE *f, const char *tag,
                      const WCHAR *path, int depth)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int n = 0;
    _snwprintf(pat, MAX_PATH - 1, L"%s\\*", path);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-DIR %s open=0 gle=%lu depth=%d path=%ls",
                 tag, (unsigned long)GetLastError(),
                 depth, path);
        return -1;
    }
    do {
        if (wcscmp(fd.cFileName, L".") != 0 &&
            wcscmp(fd.cFileName, L"..") != 0) {
            WCHAR child[MAX_PATH];
            int isDir = (fd.dwFileAttributes &
                FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
            _snwprintf(child, MAX_PATH - 1, L"%s\\%s",
                       path, fd.cFileName);
            child[MAX_PATH - 1] = 0;
            if (n < 60)
                EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-DIR %s entry=%ls size=%llu dir=%d depth=%d",
                         tag, fd.cFileName,
                         ((unsigned long long)
                          fd.nFileSizeHigh << 32) |
                         fd.nFileSizeLow, isDir, depth);
            n++;
            if (isDir && depth > 0)
                DirTree239(f, tag, child, depth - 1);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-DIR %s count=%d depth=%d path=%ls",
             tag, n, depth, path);
    return n;
}

static void DataKey239(FILE *f, const char *tag, int wow)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform\\data",
        0, KEY_READ | (wow ? KEY_WOW64_32KEY : 0), &hk);
    DWORD sub = 0, vals = 0;
    if (hk != NULL) {
        RegQueryInfoKeyW(hk, NULL, NULL, NULL, &sub,
                         NULL, NULL, &vals, NULL, NULL,
                         NULL, NULL);
        RegCloseKey(hk);
    }
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-DATAKEY %s view=%s open=%ld subkeys=%lu values=%lu",
             tag, wow ? "wow" : "native", (long)rc,
             (unsigned long)sub, (unsigned long)vals);
}

static int CmpEnt239(const void *a, const void *b)
{
    const struct Ent237 *ea =
        *(const struct Ent237 *const *)a;
    const struct Ent237 *eb =
        *(const struct Ent237 *const *)b;
    if (ea->seq < eb->seq) return -1;
    if (ea->seq > eb->seq) return 1;
    return 0;
}

/* One ETW-traced osppsvc start. Returns plugimg count;
 * everPlug/win32exit/stoppedPoll via out params. If the
 * service stays up past the window (healed shape) and
 * we started it, stop it to restore the arm. */
static int EtwArm239(FILE *f, const char *arm,
                     int *everPlugOut,
                     DWORD *win32exitOut,
                     int *stoppedPollOut)
{
    typedef ULONG (WINAPI *PFN_Start239)(
        TRACEHANDLE *, const WCHAR *,
        EVENT_TRACE_PROPERTIES *);
    typedef ULONG (WINAPI *PFN_Ctrl239)(
        TRACEHANDLE, const WCHAR *,
        EVENT_TRACE_PROPERTIES *, ULONG);
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    PFN_Start239 pStart = hAdv ? (PFN_Start239)
        GetProcAddress(hAdv, "StartTraceW") : NULL;
    PFN_Ctrl239 pCtrl = hAdv ? (PFN_Ctrl239)
        GetProcAddress(hAdv, "ControlTraceW") : NULL;
    static unsigned char propsBuf[
        sizeof(EVENT_TRACE_PROPERTIES) + 256];
    EVENT_TRACE_PROPERTIES *props =
        (EVENT_TRACE_PROPERTIES *)propsBuf;
    TRACEHANDLE hSession = 0, hTrace = 0;
    ULONG rc = 0xFFFFFFFFUL;
    HANDLE th = NULL;
    DWORD preState = 0, prePid, osppPid = 0;
    int started = 0, everPlug = 0, stoppedAt = -1;
    int plugImg = 0;
    *everPlugOut = 0;
    *win32exitOut = 0xFFFFFFFFUL;
    *stoppedPollOut = -1;
    /* Reset the SPP237 rig for this arm. */
    g237_seq = 0; g237_nring = 0; g237_nospp = 0;
    g237_total = 0; g237_selfFile = 0; g237_selfReg = 0;
    g237_cls[0] = g237_cls[1] = g237_cls[2] = 0;
    g237_cls[3] = g237_cls[4] = 0;
    g237_selfPid = GetCurrentProcessId();
    g237_osppPid = 0;
    prePid = SvcPid224(L"osppsvc", &preState);
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s pre state=%lu pid=%lu selfpid=%lu",
             arm, (unsigned long)preState,
             (unsigned long)prePid,
             (unsigned long)g237_selfPid);
    memset(propsBuf, 0, sizeof(propsBuf));
    props->Wnode.BufferSize = sizeof(propsBuf);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->BufferSize = 256;
    props->MinimumBuffers = 16;
    props->MaximumBuffers = 64;
    props->FlushTimer = 1;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->EnableFlags = EVENT_TRACE_FLAG_PROCESS |
                         EVENT_TRACE_FLAG_IMAGE_LOAD |
                         EVENT_TRACE_FLAG_FILE_IO |
                         EVENT_TRACE_FLAG_FILE_IO_INIT |
                         EVENT_TRACE_FLAG_REGISTRY;
    props->LoggerNameOffset =
        sizeof(EVENT_TRACE_PROPERTIES);
    if (pStart != NULL)
        rc = pStart(&hSession, L"NT Kernel Logger", props);
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s starttrace rc=%lu session=%llu",
             arm, (unsigned long)rc,
             (unsigned long long)hSession);
    if (rc == 183 && pCtrl != NULL && pStart != NULL) {
        ULONG rcStop = pCtrl(0, L"NT Kernel Logger", props,
                             EVENT_TRACE_CONTROL_STOP);
        memset(propsBuf, 0, sizeof(propsBuf));
        props->Wnode.BufferSize = sizeof(propsBuf);
        props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props->Wnode.ClientContext = 1;
        props->BufferSize = 256;
        props->MinimumBuffers = 16;
        props->MaximumBuffers = 64;
        props->FlushTimer = 1;
        props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props->EnableFlags = EVENT_TRACE_FLAG_PROCESS |
                             EVENT_TRACE_FLAG_IMAGE_LOAD |
                             EVENT_TRACE_FLAG_FILE_IO |
                             EVENT_TRACE_FLAG_FILE_IO_INIT |
                             EVENT_TRACE_FLAG_REGISTRY;
        props->LoggerNameOffset =
            sizeof(EVENT_TRACE_PROPERTIES);
        rc = pStart(&hSession, L"NT Kernel Logger", props);
        EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s retry-after-stop stoprc=%lu rc=%lu",
                 arm, (unsigned long)rcStop,
                 (unsigned long)rc);
    }
    if (rc == 0) {
        DWORD tid = 0;
        th = CreateThread(NULL, 0, EtwThread237,
                          &hTrace, 0, &tid);
        Sleep(1500); /* rundown settle */
        /* Read-only self-control (registry capture). */
        {
            HKEY hk = NULL;
            LONG rcKey = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft"
                L"\\OfficeSoftwareProtectionPlatform",
                0, KEY_READ, &hk);
            if (hk) RegCloseKey(hk);
            Sleep(500);
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s control regopen=%ld self-reg=%ld total=%ld",
                     arm, (long)rcKey, g237_selfReg,
                     g237_total);
        }
        if (preState != 4 && preState != 2) {
            SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                SC_MANAGER_CONNECT);
            SC_HANDLE s = scm ? OpenServiceW(scm,
                L"osppsvc",
                SERVICE_START |
                SERVICE_QUERY_STATUS) : NULL;
            DWORD gle;
            started = s ? (StartServiceW(s, 0, NULL)
                           ? 1 : 0) : 0;
            gle = GetLastError();
            if (s != NULL) CloseServiceHandle(s);
            if (scm != NULL) CloseServiceHandle(scm);
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s osppsvc-start started=%d gle=%lu",
                     arm, started, (unsigned long)gle);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s start skipped-already-running state=%lu",
                     arm, (unsigned long)preState);
            osppPid = prePid;
            g237_osppPid = prePid;
        }
        {
            int i;
            for (i = 0; i < 200; i++) {
                DWORD st = 0;
                DWORD pid = SvcPid224(L"osppsvc", &st);
                if (pid && !osppPid) {
                    osppPid = pid;
                    g237_osppPid = pid;
                    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s pid=%lu at-poll=%d state=%lu",
                             arm, (unsigned long)pid, i,
                             (unsigned long)st);
                }
                if (pid && i % 10 == 0) {
                    int plug = 0;
                    int mods = ModCount225(pid, &plug);
                    if (plug > everPlug) everPlug = plug;
                    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s poll=%d state=%lu pid=%lu modules=%d plugmods=%d nospp=%ld",
                             arm, i, (unsigned long)st,
                             (unsigned long)pid, mods,
                             plug, g237_nospp);
                }
                if (st == 1 && i >= 30) {
                    stoppedAt = i;
                    break;
                }
                Sleep(100);
            }
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s exit stopped-at-poll=%d ospppid=%lu everplugmods=%d",
                     arm, stoppedAt,
                     (unsigned long)osppPid, everPlug);
            if (stoppedAt < 0 && started) {
                /* Stayed up: healed shape. Record, then
                 * stop to restore the arm. */
                SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                    SC_MANAGER_CONNECT);
                SC_HANDLE s = scm ? OpenServiceW(scm,
                    L"osppsvc",
                    SERVICE_STOP |
                    SERVICE_QUERY_STATUS) : NULL;
                SERVICE_STATUS ctl;
                BOOL ok;
                int i2;
                memset(&ctl, 0, sizeof(ctl));
                ok = s ? ControlService(s,
                    SERVICE_CONTROL_STOP, &ctl) : FALSE;
                EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s stayed-up stop ok=%d gle=%lu",
                         arm, ok ? 1 : 0,
                         (unsigned long)GetLastError());
                if (s != NULL) CloseServiceHandle(s);
                if (scm != NULL) CloseServiceHandle(scm);
                for (i2 = 0; i2 < 100; i2++) {
                    DWORD st2 = 0;
                    SvcPid224(L"osppsvc", &st2);
                    if (st2 == 1) {
                        stoppedAt = 200 + i2;
                        break;
                    }
                    Sleep(100);
                }
            }
        }
        Sleep(2000); /* drain */
        if (pCtrl != NULL) {
            ULONG rc2 = pCtrl(hSession,
                L"NT Kernel Logger", props,
                EVENT_TRACE_CONTROL_STOP);
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s stoptrace rc=%lu events-lost=%lu buffers-lost=%lu",
                     arm, (unsigned long)rc2,
                     (unsigned long)props->EventsLost,
                     (unsigned long)props->
                         RealTimeBuffersLost);
        }
        if (th != NULL) {
            DWORD wr = WaitForSingleObject(th, 15000);
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s thread wait=%lu trace=%llu",
                     arm, (unsigned long)wr,
                     (unsigned long long)hTrace);
            CloseHandle(th);
        }
    }
    /* Exit code after the traced start. */
    {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
            SC_MANAGER_CONNECT);
        SC_HANDLE s = scm ? OpenServiceW(scm, L"osppsvc",
            SERVICE_QUERY_STATUS) : NULL;
        unsigned char ss[256];
        DWORD need = 0;
        BOOL ok = FALSE;
        if (s != NULL) {
            ok = QueryServiceStatusEx(s,
                SC_STATUS_PROCESS_INFO, ss, sizeof(ss),
                &need);
            CloseServiceHandle(s);
        }
        if (scm != NULL) CloseServiceHandle(scm);
        if (ok) {
            DWORD *dw = (DWORD *)ss;
            *win32exitOut = dw[3];
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s svcexit state=%lu win32exit=%lu svcexit=%lu pid=%lu",
                     arm, (unsigned long)dw[1],
                     (unsigned long)dw[3],
                     (unsigned long)dw[4],
                     (unsigned long)dw[7]);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s svcexit query=0 gle=%lu",
                     arm, (unsigned long)GetLastError());
        }
    }
    if (!osppPid) {
        long i, n = g237_nring < 16384 ? g237_nring : 16384;
        for (i = 0; i < n; i++) {
            const struct Ent237 *e = &g237_ring[i];
            if (e->cls == SPP237_CLS_PROC &&
                e->opcode == 1 && e->auxpid &&
                (wcsstr(e->text, L"OSPPSVC") ||
                 wcsstr(e->text, L"osppsvc"))) {
                osppPid = e->auxpid;
                break;
            }
        }
        EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM %s pid-recovered=%lu",
                 arm, (unsigned long)osppPid);
    }
    /* Seq-merged osppsvc events: verdict counts, last
     * per class, head 30 + tail 170 printed. */
    {
        static const struct Ent237 *ptrs[8192];
        long i, n = g237_nring < 16384 ? g237_nring : 16384;
        long dn = g237_nospp < 4096 ? g237_nospp : 4096;
        long m = 0, shown = 0;
        long clsOspp[5] = {0, 0, 0, 0, 0};
        const struct Ent237 *last[5] =
            {NULL, NULL, NULL, NULL, NULL};
        for (i = 0; i < n && m < 8192; i++)
            if (IsOspp237(&g237_ring[i], osppPid))
                ptrs[m++] = &g237_ring[i];
        for (i = 0; i < dn && m < 8192; i++)
            ptrs[m++] = &g237_ospp[i];
        qsort(ptrs, (size_t)m, sizeof(ptrs[0]),
              CmpEnt239);
        for (i = 0; i < m; i++) {
            const struct Ent237 *e = ptrs[i];
            clsOspp[e->cls]++;
            last[e->cls] = e;
            if (e->cls == SPP237_CLS_IMG &&
                (wcsstr(e->text, L"osppobjs") ||
                 wcsstr(e->text, L"OSPPOBJS") ||
                 wcsstr(e->text, L"osppc") ||
                 wcsstr(e->text, L"OSPPC")))
                plugImg++;
            if (i < 30 || i >= m - 170) {
                EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-EV %s seq=%ld cls=%s op=%lu pid=%lu auxpid=%lu tid=%lu udlen=%lu w=%016llx,%016llx,%016llx,%016llx text=%ls",
                         arm, e->seq,
                         ClsName237(e->cls),
                         (unsigned long)e->opcode,
                         (unsigned long)e->pid,
                         (unsigned long)e->auxpid,
                         (unsigned long)e->tid,
                         (unsigned long)e->udlen,
                         e->w[0], e->w[1], e->w[2],
                         e->w[3], e->text);
                shown++;
            }
        }
        for (i = 1; i < 5; i++) {
            if (last[i] != NULL)
                EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-LAST %s cls=%s seq=%ld op=%lu text=%ls",
                         arm, ClsName237((int)i),
                         last[i]->seq,
                         (unsigned long)last[i]->opcode,
                         last[i]->text);
            else
                EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-LAST %s cls=%s none=1",
                         arm, ClsName237((int)i));
        }
        EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-VERDICT %s ospppid=%lu started=%d stopped-at-poll=%d win32exit=%lu everplugmods=%d plugimg=%d ospp-events=%ld shown=%ld ospp-proc=%ld ospp-img=%ld ospp-file=%ld ospp-reg=%ld total=%ld nring=%ld nospp=%ld control-reg=%ld %s",
                 arm, (unsigned long)osppPid, started,
                 stoppedAt,
                 (unsigned long)*win32exitOut, everPlug,
                 plugImg, m, shown,
                 clsOspp[SPP237_CLS_PROC],
                 clsOspp[SPP237_CLS_IMG],
                 clsOspp[SPP237_CLS_FILE],
                 clsOspp[SPP237_CLS_REG],
                 g237_total, g237_nring, g237_nospp,
                 g237_selfReg,
                 (plugImg > 0 || everPlug > 0) ?
                     "PLUGIN-LOADED" : "still-no-plugin");
    }
    *everPlugOut = everPlug;
    *stoppedPollOut = stoppedAt;
    if (hAdv) FreeLibrary(hAdv);
    return plugImg;
}

/* Pre-build store chain; existed[] records pre-state
 * per level (store, cache, tokens, SAM). */
static void Chain239(FILE *f, const char *arm,
                     const WCHAR *store, int existed[4])
{
    static const WCHAR *leaf[4] =
        {L"", L"\\cache", L"\\tokens", L"\\SAM"};
    static const char *ltag[4] =
        {"store", "cache", "tokens", "sam"};
    int i;
    for (i = 0; i < 4; i++) {
        WCHAR p[MAX_PATH];
        char t[64];
        _snwprintf(p, MAX_PATH - 1, L"%s%s", store,
                   leaf[i]);
        p[MAX_PATH - 1] = 0;
        existed[i] = Exists239(p);
        _snprintf(t, sizeof(t) - 1, "239-%s-%s", arm,
                  ltag[i]);
        t[sizeof(t) - 1] = 0;
        MkDir232(f, t, p);
        EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-CHAIN %s %s existed-before=%d exists-now=%d path=%ls",
                 arm, ltag[i], existed[i],
                 Exists239(p), p);
    }
}

/* Restore one arm's store: whole tree if we created
 * the store root; else only top-level entries that
 * were not in the pre-arm snapshot. */
static WCHAR g239_before[64][MAX_PATH];
static int g239_nbefore;

static void Snapshot239(const WCHAR *store)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    g239_nbefore = 0;
    _snwprintf(pat, MAX_PATH - 1, L"%s\\*", store);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") != 0 &&
            wcscmp(fd.cFileName, L"..") != 0 &&
            g239_nbefore < 64) {
            wcsncpy(g239_before[g239_nbefore],
                    fd.cFileName, MAX_PATH - 1);
            g239_before[g239_nbefore][MAX_PATH - 1] = 0;
            g239_nbefore++;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void RestoreStore239(FILE *f, const char *arm,
                            const WCHAR *store,
                            int storeExistedBefore)
{
    int removed = 0;
    if (!storeExistedBefore) {
        removed = RmTree232(store);
    } else {
        WCHAR pat[MAX_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE h;
        _snwprintf(pat, MAX_PATH - 1, L"%s\\*", store);
        pat[MAX_PATH - 1] = 0;
        h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                WCHAR child[MAX_PATH];
                int known = 0, i;
                if (wcscmp(fd.cFileName, L".") == 0 ||
                    wcscmp(fd.cFileName, L"..") == 0)
                    continue;
                for (i = 0; i < g239_nbefore; i++)
                    if (wcscmp(g239_before[i],
                               fd.cFileName) == 0)
                        known = 1;
                if (known) continue;
                _snwprintf(child, MAX_PATH - 1, L"%s\\%s",
                           store, fd.cFileName);
                child[MAX_PATH - 1] = 0;
                if (fd.dwFileAttributes &
                    FILE_ATTRIBUTE_DIRECTORY)
                    removed += RmTree232(child);
                else if (DeleteFileW(child))
                    removed++;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-RESTORE %s store-existed-before=%d removed=%d store-exists-now=%d",
             arm, storeExistedBefore, removed,
             Exists239(store));
}

/* Delete WOW OSPP\data recursively (only called when
 * this probe created it). */
static LONG DelData239(HKEY parent, const WCHAR *name)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(parent, name, 0,
        KEY_READ | KEY_WRITE | KEY_WOW64_32KEY, &hk);
    if (rc == 0 && hk != NULL) {
        for (;;) {
            WCHAR sub[200];
            DWORD nlen = 200;
            if (RegEnumKeyExW(hk, 0, sub, &nlen, NULL,
                              NULL, NULL, NULL) != 0)
                break;
            if (DelData239(hk, sub) != 0) break;
        }
        RegCloseKey(hk);
    }
    return RegDeleteKeyW(parent, name);
}

static void RunSpp239(FILE *f)
{
    WCHAR store[MAX_PATH], p[MAX_PATH];
    int existed[4];
    int everA = 0, everB = 0, plugA = 0, plugB = 0;
    int stopA = -1, stopB = -1, storeCountA, storeCountB;
    DWORD exitA = 0, exitB = 0;
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Repair-208bh baked guard: the WOW data key is now
     * baked at build time, so osppsvc is resident from
     * prep and may already have generated the store.
     * The arm A/B variant semantics are void and
     * RestoreStore239 would delete trigger-generated
     * store files. Skip, keeping the DONE marker. */
    {
        HKEY hkBaked = NULL;
        LONG rcBaked = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft"
            L"\\OfficeSoftwareProtectionPlatform\\data",
            0, KEY_READ | KEY_WOW64_32KEY, &hkBaked);
        if (hkBaked != NULL) RegCloseKey(hkBaked);
        if (rcBaked == 0) {
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-BAKED-SKIP wow-data-key-baked");
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-DONE");
            CopySelf235(f, "239-after-spp239");
            return;
        }
    }
    ExpandEnvironmentStringsW(
        L"%ProgramData%\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform",
        store, MAX_PATH);
    /* Baseline (post-SPP237 pristine shape). */
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-BASE store-exists=%d path=%ls",
             Exists239(store), store);
    DirTree239(f, "239-base-store", store, 2);
    DataKey239(f, "239-base", 1);
    DataKey239(f, "239-base", 0);
    /* Arm A: store dir chain only. */
    Snapshot239(store);
    Chain239(f, "armA", store, existed);
    plugA = EtwArm239(f, "armA", &everA, &exitA, &stopA);
    storeCountA = DirTree239(f, "239-armA-store",
                             store, 2);
    _snwprintf(p, MAX_PATH - 1, L"%s\\tokens.dat", store);
    p[MAX_PATH - 1] = 0;
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM armA tokens-dat-exists=%d",
             Exists239(p));
    DataKey239(f, "239-armA-after", 1);
    RestoreStore239(f, "armA", store, existed[0]);
    DirTree239(f, "239-armA-restored", store, 1);
    /* Arm B: chain + WOW OSPP\data key. */
    Snapshot239(store);
    Chain239(f, "armB", store, existed);
    {
        HKEY hk = NULL;
        DWORD disp = 0;
        LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft"
            L"\\OfficeSoftwareProtectionPlatform\\data",
            0, NULL, 0,
            KEY_READ | KEY_WRITE | KEY_WOW64_32KEY,
            NULL, &hk, &disp);
        EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-DATAKEY armB create-wow rc=%ld disp=%lu created=%d",
                 (long)rc, (unsigned long)disp,
                 (rc == 0 && disp == 1) ? 1 : 0);
        if (hk != NULL) RegCloseKey(hk);
        DataKey239(f, "239-armB-before", 1);
        DataKey239(f, "239-armB-before", 0);
        plugB = EtwArm239(f, "armB", &everB, &exitB,
                          &stopB);
        storeCountB = DirTree239(f, "239-armB-store",
                                 store, 2);
        _snwprintf(p, MAX_PATH - 1, L"%s\\tokens.dat",
                   store);
        p[MAX_PATH - 1] = 0;
        EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-ARM armB tokens-dat-exists=%d",
                 Exists239(p));
        DataKey239(f, "239-armB-after", 1);
        if (rc == 0 && disp == 1) {
            HKEY hp = NULL;
            LONG rcOpen = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft"
                L"\\OfficeSoftwareProtectionPlatform",
                0, KEY_READ | KEY_WRITE |
                KEY_WOW64_32KEY, &hp);
            LONG rcDel = hp ? DelData239(hp, L"data")
                            : -1;
            if (hp != NULL) RegCloseKey(hp);
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-RESTORE armB data-key open=%ld delete=%ld",
                     (long)rcOpen, (long)rcDel);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-RESTORE armB data-key kept-not-created-by-probe");
        }
        DataKey239(f, "239-armB-restored", 1);
    }
    RestoreStore239(f, "armB", store, existed[0]);
    DirTree239(f, "239-armB-restored", store, 1);
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-FINAL armA plugimg=%d everplugmods=%d win32exit=%lu stopped-at-poll=%d store-entries=%d armB plugimg=%d everplugmods=%d win32exit=%lu stopped-at-poll=%d store-entries=%d healing-recorded-only-next-round-bake",
             plugA, everA, (unsigned long)exitA, stopA,
             storeCountA, plugB, everB,
             (unsigned long)exitB, stopB, storeCountB);
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239-DONE");
    CopySelf235(f, "239-after-spp239");
}

static void RunSpp239x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    EmitLang(f, "COM-PROBE-TF-SPP239 SPP239X-DONE");
    CopySelf235(f, "239x-after-spp239x");
}

/* Repair-208bg SPP240: Objects leaf-value census.
 * Run 418 SPP238 depth3 stopped at OSPP\Objects\
 * msft:rm / msft:spp children; leaf values below them
 * unjudged. SPP240 walks Objects (both views) to
 * depth 4 with wider caps, plus OSPP root values and
 * the data key both views (post-SPP239 restore shape).
 * Read-only: no starts, no writes. */
static void RegTree240(FILE *f, const char *tag,
                       HKEY root, const WCHAR *path,
                       int depth)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(root, path, 0, KEY_READ, &hk);
    DWORD i;
    EmitLang(f, "COM-PROBE-TF-SPP240 SPP240-REG %s open=%ld depth=%d path=%ls",
             tag, (long)rc, depth, path);
    if (hk == NULL) return;
    for (i = 0; i < 48; i++) {
        wchar_t name[200]; DWORD nlen = 200;
        unsigned char data[2048];
        DWORD dlen = sizeof(data);
        DWORD typ = 0;
        LONG rcv = RegEnumValueW(hk, i, name, &nlen,
                                 NULL, &typ, data,
                                 &dlen);
        if (rcv != 0) {
            if (rcv == 234)
                EmitLang(f, "COM-PROBE-TF-SPP240 SPP240-REG %s val %ls type=%lu len=%lu truncated=1",
                         tag,
                         name[0] ? name : L"(default)",
                         (unsigned long)typ,
                         (unsigned long)dlen);
            break;
        }
        if (typ == 1 || typ == 2 || typ == 7) {
            ((wchar_t *)data)[(dlen / 2 < 1023) ?
                dlen / 2 : 1023] = 0;
            EmitLang(f, "COM-PROBE-TF-SPP240 SPP240-REG %s val %ls type=%lu data=%.300ls",
                     tag,
                     name[0] ? name : L"(default)",
                     (unsigned long)typ,
                     (wchar_t *)data);
        } else if (typ == 4 && dlen >= 4) {
            DWORD v = 0; memcpy(&v, data, 4);
            EmitLang(f, "COM-PROBE-TF-SPP240 SPP240-REG %s val %ls type=%lu dword=%lu",
                     tag,
                     name[0] ? name : L"(default)",
                     (unsigned long)typ,
                     (unsigned long)v);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP240 SPP240-REG %s val %ls type=%lu len=%lu",
                     tag,
                     name[0] ? name : L"(default)",
                     (unsigned long)typ,
                     (unsigned long)dlen);
        }
    }
    if (depth > 0) {
        for (i = 0; i < 48; i++) {
            wchar_t name[200]; DWORD nlen = 200;
            wchar_t sub[640];
            if (RegEnumKeyExW(hk, i, name, &nlen, NULL,
                              NULL, NULL, NULL) != 0)
                break;
            _snwprintf(sub, 639, L"%s\\%s", path, name);
            sub[639] = 0;
            RegTree240(f, tag, root, sub, depth - 1);
        }
    }
    RegCloseKey(hk);
}

static void RunSpp240(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP240 SPP240-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Repair-208bh: true path is Plugins\Objects (run 419
     * ETW); depth 5 reaches the deepest leaf
     * msft:spp/licenseacquisition/payloadhandler/spc/1.0. */
    RegTree240(f, "240-ospp-objects",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform"
        L"\\Plugins\\Objects",
        5);
    RegTree240(f, "240-ospp-objects-wow",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform"
        L"\\Plugins\\Objects",
        5);
    RegTree240(f, "240-ospp-root",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform", 0);
    RegTree240(f, "240-ospp-root-wow",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform", 0);
    RegTree240(f, "240-ospp-data-wow",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform\\data", 2);
    RegTree240(f, "240-ospp-data",
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft"
        L"\\OfficeSoftwareProtectionPlatform\\data", 2);
    EmitLang(f, "COM-PROBE-TF-SPP240 SPP240-DONE");
    CopySelf235(f, "240-after-spp240");
}

static void RunSpp240x86(FILE *f)
{
    EmitLang(f, "COM-PROBE-TF-SPP240 SPP240X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    EmitLang(f, "COM-PROBE-TF-SPP240 SPP240X-DONE");
    CopySelf235(f, "240x-after-spp240x");
}

static void RunSpp230(FILE *f)
{
    WCHAR p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH];
    DWORD sppPid, sppState = 0;
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Environment face. */
    {
        static const WCHAR *envNames[8] = {
            L"ALLUSERSPROFILE", L"ProgramData",
            L"USERPROFILE", L"SystemRoot", L"windir",
            L"ProgramFiles", L"ProgramFiles(x86)",
            L"CommonProgramFiles" };
        int i;
        HKEY hk = NULL;
        for (i = 0; i < 8; i++) {
            WCHAR val[MAX_PATH];
            DWORD n = GetEnvironmentVariableW(
                envNames[i], val, MAX_PATH);
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-ENV %ls len=%lu value=%ls",
                     envNames[i], (unsigned long)n,
                     n ? val : L"(unset)");
        }
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                0, KEY_READ, &hk) == 0) {
            RegVals230(f, "session-env", hk);
            RegCloseKey(hk);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-ENV session-env open-fail");
        }
    }
    SvcConfig230(f, L"sppsvc");
    SvcConfig230(f, L"osppsvc");
    SvcExit230(f, "230-pre", L"sppsvc");
    SvcExit230(f, "230-pre", L"osppsvc");
    SeedCensus230(f, "spp",
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform");
    SeedCensus230(f, "ospp64",
        L"SOFTWARE\\Microsoft\\OfficeSoftwareProtectionPlatform");
    SeedCensus230(f, "ospp32",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\OfficeSoftwareProtectionPlatform");
    /* Store / profile paths. */
    Expand230(L"%SystemRoot%\\System32\\spp\\store\\2.0",
              p1, MAX_PATH);
    DirList230(f, "spp-store", p1);
    _snwprintf(p2, MAX_PATH - 1, L"%s\\cache", p1);
    p2[MAX_PATH - 1] = 0;
    DirList230(f, "spp-store-cache", p2);
    Expand230(L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform",
              p1, MAX_PATH);
    DirList230(f, "ospp-store", p1);
    Acl230(f, "ospp-store", p1);
    _snwprintf(p2, MAX_PATH - 1, L"%s\\cache", p1);
    p2[MAX_PATH - 1] = 0;
    Acl230(f, "ospp-store-cache", p2);
    Expand230(L"%SystemRoot%\\System32\\spp\\store\\2.0",
              p2, MAX_PATH);
    Acl230(f, "spp-store", p2);
    Expand230(L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform",
              p1, MAX_PATH);
    DirList230(f, "ospp32-dir", p1);
    Acl230(f, "ospp32-dir", p1);
    _snwprintf(p2, MAX_PATH - 1,
               L"%s\\osppobjs-spp-plugin-manifest-signed.xrm-ms",
               p1);
    p2[MAX_PATH - 1] = 0;
    Acl230(f, "ospp-manifest", p2);
    _snwprintf(p2, MAX_PATH - 1, L"%s\\OSPPOBJS.DLL", p1);
    p2[MAX_PATH - 1] = 0;
    Acl230(f, "osppobjs-dll", p2);
    Expand230(L"%SystemRoot%\\System32\\config\\systemprofile\\AppData\\Roaming\\Microsoft\\SoftwareProtectionPlatform",
              p1, MAX_PATH);
    FileInfo230(f, "sysprofile-spp", p1);
    Expand230(L"%SystemRoot%\\ServiceProfiles\\NetworkService\\AppData\\Roaming\\Microsoft\\SoftwareProtectionPlatform",
              p1, MAX_PATH);
    FileInfo230(f, "netservice-profile-spp", p1);
    Expand230(L"%SystemRoot%\\ServiceProfiles\\NetworkService",
              p1, MAX_PATH);
    FileInfo230(f, "netservice-profile", p1);
    /* Loaded-image share test + controls. */
    Expand230(L"%SystemRoot%\\System32\\sppobjs.dll",
              p1, MAX_PATH);
    ShareTest230(f, "sppobjs", p1);
    Expand230(L"%SystemRoot%\\System32\\sppwinob.dll",
              p1, MAX_PATH);
    ShareTest230(f, "sppwinob", p1);
    Expand230(L"%SystemRoot%\\System32\\Clipc.dll",
              p1, MAX_PATH);
    ShareTest230(f, "clipc", p1);
    Expand230(L"%SystemRoot%\\System32\\shell32.dll",
              p1, MAX_PATH);
    ShareTest230(f, "shell32-control-loaded", p1);
    Expand230(L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL",
              p1, MAX_PATH);
    ShareTest230(f, "osppobjs32", p1);
    {
        HANDLE hold;
        Expand230(L"%SystemRoot%\\Temp\\spp230-hold.bin",
                  p1, MAX_PATH);
        hold = CreateFileW(p1, GENERIC_READ |
            GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0,
            NULL);
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SHARE self-hold create-ok=%d gle=%lu",
                 hold != INVALID_HANDLE_VALUE ? 1 : 0,
                 (unsigned long)GetLastError());
        ShareTest230(f, "self-held-control", p1);
        if (hold != INVALID_HANDLE_VALUE)
            CloseHandle(hold);
        DeleteFileW(p1);
    }
    /* sppsvc process face. */
    sppPid = SvcPid224(L"sppsvc", &sppState);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SPPSVC state=%lu pid=%lu",
             (unsigned long)sppState,
             (unsigned long)sppPid);
    ProcSys230(f, "self", GetCurrentProcessId());
    if (sppPid != 0) {
        ProcSys230(f, "sppsvc", sppPid);
        ModList230(f, "sppsvc", sppPid);
        Token230(f, "sppsvc", sppPid);
    }
    /* Import census + load tests. */
    Expand230(L"%SystemRoot%\\System32\\sppsvc.exe",
              p1, MAX_PATH);
    ImportCensus230(f, "sppsvc-exe", p1);
    Expand230(L"%SystemRoot%\\System32\\sppobjs.dll",
              p1, MAX_PATH);
    ImportCensus230(f, "sppobjs", p1);
    LoadTest230(f, "sppobjs", p1);
    Expand230(L"%SystemRoot%\\System32\\sppwinob.dll",
              p1, MAX_PATH);
    ImportCensus230(f, "sppwinob", p1);
    LoadTest230(f, "sppwinob", p1);
    Expand230(L"%SystemRoot%\\System32\\Clipc.dll",
              p1, MAX_PATH);
    LoadTest230(f, "clipc", p1);
    Expand230(L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPSVC.EXE",
              p1, MAX_PATH);
    ImportCensus230(f, "osppsvc32-exe", p1);
    Expand230(L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL",
              p1, MAX_PATH);
    ImportCensus230(f, "osppobjs32", p1);
    Expand230(L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPC.DLL",
              p1, MAX_PATH);
    ImportCensus230(f, "osppc32", p1);
    Rpc229(f, "230-pre");
    /* osppsvc baseline + SAM variant. */
    OsppRun230(f, "230-base");
    Expand230(L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\SAM",
              p3, MAX_PATH);
    {
        BOOL made = CreateDirectoryW(p3, NULL);
        DWORD gle = GetLastError();
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SAM create ok=%d gle=%lu path=%ls",
                 made ? 1 : 0, (unsigned long)gle, p3);
        OsppRun230(f, "230-sam");
        if (made) {
            BOOL removed = RemoveDirectoryW(p3);
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-SAM remove-if-empty ok=%d gle=%lu",
                     removed ? 1 : 0,
                     (unsigned long)GetLastError());
        }
    }
    /* Direct console launch. */
    {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        BOOL ok;
        Expand230(L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPSVC.EXE",
                  p1, MAX_PATH);
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        ok = CreateProcessW(p1, NULL, NULL, NULL, FALSE,
                            0, NULL, NULL, &si, &pi);
        EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-DIRECT create ok=%d gle=%lu",
                 ok ? 1 : 0,
                 (unsigned long)GetLastError());
        if (ok) {
            DWORD waitRc = WaitForSingleObject(pi.hProcess,
                                               4000);
            DWORD exitCode = 0xFFFFFFFFUL;
            if (waitRc == WAIT_TIMEOUT) {
                TerminateProcess(pi.hProcess, 0x230);
                WaitForSingleObject(pi.hProcess, 2000);
            }
            GetExitCodeProcess(pi.hProcess, &exitCode);
            EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-DIRECT wait=%lu exit=0x%08lX (%lu)",
                     (unsigned long)waitRc,
                     (unsigned long)exitCode,
                     (unsigned long)exitCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    SvcExit230(f, "230-final", L"sppsvc");
    SvcExit230(f, "230-final", L"osppsvc");
    Slopen223(f, "230-final");
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230-DONE");
}

static void RunSpp230x86(FILE *f)
{
    WCHAR p1[MAX_PATH];
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230X-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    Expand230(L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPOBJS.DLL",
              p1, MAX_PATH);
    LoadTest230(f, "osppobjs32", p1);
    Expand230(L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPC.DLL",
              p1, MAX_PATH);
    LoadTest230(f, "osppc32", p1);
    Expand230(L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPCEXT.DLL",
              p1, MAX_PATH);
    LoadTest230(f, "osppcext32", p1);
    EmitLang(f, "COM-PROBE-TF-SPP230 SPP230X-DONE");
}

static void RunSpp224(FILE *f)
{
    static const GUID kLoc224 = {
        0x4590F811, 0x1D3A, 0x11D0,
        {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
    static const GUID kIidLoc224 = {
        0xDC12A687, 0x737F, 0x11CF,
        {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
    static const GUID kOsppProv224 = {
        0x9E390D9E, 0x7641, 0x4819,
        {0xBF, 0x38, 0x8E, 0xEE, 0x08, 0x96, 0x46, 0x81}};
    static const GUID kIidUnk224 = {
        0x00000000, 0x0000, 0x0000,
        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
    typedef HRESULT (WINAPI *PFN_Conn224)(void *,
        const WCHAR *, const WCHAR *, const WCHAR *,
        const WCHAR *, long, const WCHAR *, void *,
        void **);
    void *loc = NULL;
    HRESULT hr;
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    SvcState223(f, "winmgmt", L"Winmgmt", NULL);
    ProcTok224(f, "wmiprvse", L"WmiPrvSE.exe");
    ProcTok224(f, "self", L"com-probe.exe");
    hr = CoCreateInstance(&kLoc224, NULL,
        CLSCTX_INPROC_SERVER, &kIidLoc224, &loc);
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-WMI locator hr=0x%08X obj=%s",
             (unsigned int)hr, loc ? "nonnull" : "null");
    if (loc != NULL) {
        static const WCHAR *nss[2] = { L"ROOT",
                                       L"ROOT\\CIMV2" };
        static const char *nstag[2] = { "root", "cimv2" };
        int i;
        for (i = 0; i < 2; i++) {
            void *ns = NULL;
            hr = ((PFN_Conn224)(*(void ***)loc)[3])(loc,
                nss[i], NULL, NULL, NULL, 0, NULL, NULL,
                &ns);
            EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-WMI connect-%s hr=0x%08X ns=%s",
                     nstag[i], (unsigned int)hr,
                     ns ? "nonnull" : "null");
            if (ns == NULL) continue;
            WmiSecDesc224(f, ns, nstag[i]);
            if (i == 0) {
                WmiQuery224(f, ns, "root-namespace",
                    L"SELECT Name FROM __Namespace",
                    L"Name");
            } else {
                WmiQuery224(f, ns, "cimv2-prov-spp",
                    L"SELECT Name FROM __Win32Provider WHERE Name='SppProvider'",
                    L"Name");
                WmiQuery224(f, ns, "cimv2-os",
                    L"SELECT Caption FROM Win32_OperatingSystem",
                    L"Caption");
                WmiQuery224(f, ns, "cimv2-cs",
                    L"SELECT Name FROM Win32_ComputerSystem",
                    L"Name");
                WmiQuery224(f, ns, "cimv2-svc-winmgmt",
                    L"SELECT Name,State FROM Win32_Service WHERE Name='Winmgmt'",
                    L"State");
                WmiQuery224(f, ns, "cimv2-svc-spp",
                    L"SELECT * FROM SoftwareLicensingService",
                    L"Version");
                WmiQuery224(f, ns, "cimv2-svc-ospp",
                    L"SELECT * FROM OfficeSoftwareProtectionService",
                    L"Version");
            }
            ((IUnknown *)ns)->lpVtbl->Release(
                (IUnknown *)ns);
        }
        ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc);
    }
    /* ospp64 staging discrimination (208ar) */
    RegCensus223(f, "osppprov64-inproc",
        L"SOFTWARE\\Classes\\CLSID\\{9E390D9E-7641-4819-BF38-8EEE08964681}\\InprocServer32");
    {
        HMODULE h1 = LoadLibraryW(
            L"X:\\Program Files\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\OSPPWMI.DLL");
        DWORD gle1 = GetLastError();
        EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-DLL osppwmi64 load=%s gle=%lu",
                 h1 ? "ok" : "null", (unsigned long)gle1);
        if (h1 != NULL) FreeLibrary(h1);
    }
    {
        void *obj = NULL;
        hr = CoCreateInstance(&kOsppProv224, NULL,
            CLSCTX_INPROC_SERVER, &kIidUnk224, &obj);
        EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-COCREATE osppprov64 inproc hr=0x%08X obj=%s",
                 (unsigned int)hr, obj ? "nonnull" : "null");
        if (obj != NULL)
            ((IUnknown *)obj)->lpVtbl->Release(
                (IUnknown *)obj);
    }
    /* osppsvc: as-is, then tokens-dir pre-create contrast
     * (PE session only, image unchanged) */
    OsppRun224(f, "ospp-asis");
    {
        wchar_t dir[MAX_PATH];
        BOOL ok = FALSE; DWORD gle = 0;
        if (ExpandEnvironmentStringsW(
                L"%ProgramData%\\Microsoft\\OfficeSoftwareProtectionPlatform\\tokens",
                dir, MAX_PATH) > 0) {
            ok = CreateDirectoryW(dir, NULL);
            gle = GetLastError();
        }
        EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-OSPP tokens-mkdir ok=%d gle=%lu",
                 ok ? 1 : 0, (unsigned long)gle);
    }
    OsppRun224(f, "ospp-tokensdir");
    SppHandles224(f);
    Slopen223(f, "224-after");
    EmitLang(f, "COM-PROBE-TF-SPP224 SPP224-DONE");
}

/*208BJ-C-BEGIN*/
/* Repair-208bj SPP242: module census via Toolhelp (PE
 * tasklist /m and /fi are broken: filter unrecognized,
 * run 422), MSO99 version/SHA256, Licensing-key causal
 * arms for the Word AV at MSO99LWIN32CLIENT+0xD9A1, and
 * ClipSVC STOPPED/1077 discrimination (config, deps,
 * bounded start attempt, restored). Standalone mode
 * `com-probe.exe spp242`, stdout only; input-probe.cmd
 * appends it to mso99-probe.txt at the probe head.
 * Word arms are bounded (12s each) and the Word we
 * launch is always terminated + verified; a pre-existing
 * WINWORD is censused only, never touched. The
 * Licensing experiment creates EMPTY keys only when
 * absent, records creation, and deletes exactly what it
 * created (restore census after). */
static DWORD Pid242(const char *exeName)
{
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    DWORD pid = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    pe.dwSize = sizeof(pe);
    if (Process32First(h, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, exeName) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32Next(h, &pe));
    }
    CloseHandle(h);
    return pid;
}

static int Interesting242(const char *mod)
{
    char low[260];
    size_t i;
    for (i = 0; i < sizeof(low) - 1 && mod[i] != 0; i++) {
        char c = mod[i];
        low[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    low[i] = 0;
    return strstr(low, "mso99") != NULL
        || strstr(low, "ospp") != NULL
        || strstr(low, "sppc") != NULL
        || strcmp(low, "mso.dll") == 0
        || strcmp(low, "winword.exe") == 0
        || strcmp(low, "osppsvc.exe") == 0;
}

static void Mods242(FILE *f, const char *tag, DWORD pid)
{
    HANDLE h;
    MODULEENTRY32 me;
    int total = 0, mso99 = 0, osppobjs = 0;
    DWORD gle;
    if (pid == 0) {
        EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-MODS %s pid=0 absent",
                 tag);
        return;
    }
    h = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    gle = GetLastError();
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-MODS %s pid=%lu snapfail gle=%lu",
                 tag, (unsigned long)pid, (unsigned long)gle);
        return;
    }
    me.dwSize = sizeof(me);
    if (Module32First(h, &me)) {
        do {
            total++;
            if (_stricmp(me.szModule,
                         "MSO99LWIN32CLIENT.DLL") == 0)
                mso99 = 1;
            if (_stricmp(me.szModule, "osppobjs.dll") == 0)
                osppobjs = 1;
            if (Interesting242(me.szModule))
                EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-MOD %s %s size=%lu path=%s",
                         tag, me.szModule,
                         (unsigned long)me.modBaseSize,
                         me.szExePath);
        } while (Module32Next(h, &me));
    }
    CloseHandle(h);
    EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-MODS %s pid=%lu total=%d mso99=%d osppobjs=%d",
             tag, (unsigned long)pid, total, mso99, osppobjs);
}

static void FileVerHash242(FILE *f, const char *path)
{
    typedef DWORD (WINAPI *PFN_VerSize242)(LPCSTR, LPDWORD);
    typedef BOOL (WINAPI *PFN_VerInfo242)(LPCSTR, DWORD, DWORD,
                                          LPVOID);
    typedef BOOL (WINAPI *PFN_VerQuery242)(LPCVOID, LPCSTR,
                                           LPVOID *, PUINT);
    typedef BOOL (WINAPI *PFN_CryptAcq242)(ULONG_PTR *,
                                           LPCSTR, LPCSTR,
                                           DWORD, DWORD);
    typedef BOOL (WINAPI *PFN_CryptHash242)(ULONG_PTR, DWORD,
                                            DWORD, DWORD,
                                            ULONG_PTR *);
    typedef BOOL (WINAPI *PFN_CryptData242)(ULONG_PTR,
                                            const BYTE *,
                                            DWORD, DWORD);
    typedef BOOL (WINAPI *PFN_CryptParam242)(ULONG_PTR, DWORD,
                                             BYTE *, DWORD *,
                                             DWORD);
    typedef BOOL (WINAPI *PFN_CryptFree242)(ULONG_PTR);
    typedef BOOL (WINAPI *PFN_CryptRel242)(ULONG_PTR, DWORD);
    HMODULE hVer = LoadLibraryA("version.dll");
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    DWORD dummy = 0, vsz;
    PFN_VerSize242 pSize = hVer != NULL
        ? (PFN_VerSize242)(void *)GetProcAddress(
              hVer, "GetFileVersionInfoSizeA") : NULL;
    PFN_VerInfo242 pInfo = hVer != NULL
        ? (PFN_VerInfo242)(void *)GetProcAddress(
              hVer, "GetFileVersionInfoA") : NULL;
    PFN_VerQuery242 pQuery = hVer != NULL
        ? (PFN_VerQuery242)(void *)GetProcAddress(
              hVer, "VerQueryValueA") : NULL;
    vsz = pSize != NULL ? pSize(path, &dummy) : 0;
    if (vsz > 0 && pInfo != NULL && pQuery != NULL) {
        void *buf = malloc(vsz);
        if (buf != NULL && pInfo(path, 0, vsz, buf)) {
            DWORD *ffi = NULL;
            UINT flen = 0;
            if (pQuery(buf, "\\", (LPVOID *)&ffi, &flen)
                && ffi != NULL && flen >= 24) {
                /* VS_FIXEDFILEINFO: dwFileVersionMS at
                 * dword 2, dwFileVersionLS at dword 3. */
                EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-MSO99VER %lu.%lu.%lu.%lu path=%s",
                         (unsigned long)(ffi[2] >> 16),
                         (unsigned long)(ffi[2] & 0xFFFF),
                         (unsigned long)(ffi[3] >> 16),
                         (unsigned long)(ffi[3] & 0xFFFF),
                         path);
            } else {
                EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-MSO99VER queryfail path=%s",
                         path);
            }
        }
        free(buf);
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-MSO99VER unavailable vsz=%lu path=%s",
                 (unsigned long)vsz, path);
    }
    /* SHA256 via CryptoAPI (advapi32, dynamic like the
     * rest of this file; certutil is absent in PE). */
    {
        PFN_CryptAcq242 pAcq = hAdv != NULL
            ? (PFN_CryptAcq242)(void *)GetProcAddress(
                  hAdv, "CryptAcquireContextA") : NULL;
        PFN_CryptHash242 pHash = hAdv != NULL
            ? (PFN_CryptHash242)(void *)GetProcAddress(
                  hAdv, "CryptCreateHash") : NULL;
        PFN_CryptData242 pData = hAdv != NULL
            ? (PFN_CryptData242)(void *)GetProcAddress(
                  hAdv, "CryptHashData") : NULL;
        PFN_CryptParam242 pParam = hAdv != NULL
            ? (PFN_CryptParam242)(void *)GetProcAddress(
                  hAdv, "CryptGetHashParam") : NULL;
        PFN_CryptFree242 pFree = hAdv != NULL
            ? (PFN_CryptFree242)(void *)GetProcAddress(
                  hAdv, "CryptDestroyHash") : NULL;
        PFN_CryptRel242 pRel = hAdv != NULL
            ? (PFN_CryptRel242)(void *)GetProcAddress(
                  hAdv, "CryptReleaseContext") : NULL;
        ULONG_PTR prov = 0, hash = 0;
        HANDLE hf = CreateFileA(path, GENERIC_READ,
                                FILE_SHARE_READ, NULL,
                                OPEN_EXISTING, 0, NULL);
        int ok = 0;
        if (hf != INVALID_HANDLE_VALUE && pAcq != NULL
            && pHash != NULL && pData != NULL
            && pParam != NULL
            && pAcq(&prov, NULL, NULL, 24 /*PROV_RSA_AES*/,
                    0xF0000000UL /*CRYPT_VERIFYCONTEXT*/)
            && pHash(prov, 0x800C /*CALG_SHA_256*/, 0, 0,
                     &hash)) {
            BYTE chunk[65536];
            DWORD got = 0;
            ok = 1;
            while (ReadFile(hf, chunk, sizeof(chunk),
                            &got, NULL) && got > 0) {
                if (!pData(hash, chunk, got, 0)) {
                    ok = 0;
                    break;
                }
            }
            if (ok) {
                BYTE dig[32];
                DWORD dlen = sizeof(dig);
                char hex[65];
                int i;
                if (pParam(hash, 2 /*HP_HASHVAL*/, dig,
                           &dlen, 0) && dlen == 32) {
                    for (i = 0; i < 32; i++)
                        sprintf(hex + i * 2, "%02x", dig[i]);
                    hex[64] = 0;
                    EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-MSO99SHA256 %s",
                             hex);
                } else {
                    ok = 0;
                }
            }
        }
        if (!ok)
            EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-MSO99SHA256 unavailable gle=%lu",
                     (unsigned long)GetLastError());
        if (hash != 0 && pFree != NULL) pFree(hash);
        if (prov != 0 && pRel != NULL) pRel(prov, 0);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }
    if (hVer != NULL) FreeLibrary(hVer);
    if (hAdv != NULL) FreeLibrary(hAdv);
}

static LONG RegOpen242(FILE *f, const char *tag,
                       const char *path)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0,
                            KEY_READ, &hk);
    DWORD nvals = 0, nsub = 0;
    if (rc == 0 && hk != NULL) {
        RegQueryInfoKeyA(hk, NULL, NULL, NULL, &nsub,
                         NULL, NULL, &nvals, NULL, NULL,
                         NULL, NULL);
        RegCloseKey(hk);
    }
    EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-REG %s open=%ld subkeys=%lu values=%lu path=%s",
             tag, (long)rc, (unsigned long)nsub,
             (unsigned long)nvals, path);
    return rc;
}

static void Svc242(FILE *f, const char *name, int tryStart)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL,
                                   SC_MANAGER_CONNECT);
    SC_HANDLE svc = NULL;
    DWORD gle = 0;
    if (scm != NULL)
        svc = OpenServiceA(scm, name,
                           SERVICE_QUERY_CONFIG
                           | SERVICE_QUERY_STATUS
                           | SERVICE_START | SERVICE_STOP);
    gle = GetLastError();
    EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s open=%d gle=%lu",
             name, svc != NULL ? 1 : 0,
             (unsigned long)gle);
    if (svc == NULL) {
        if (scm != NULL) CloseServiceHandle(scm);
        return;
    }
    {
        static BYTE qcbuf[8192];
        DWORD need = 0;
        if (QueryServiceConfigA(
                svc, (LPQUERY_SERVICE_CONFIGA)qcbuf,
                sizeof(qcbuf), &need)) {
            LPQUERY_SERVICE_CONFIGA qc =
                (LPQUERY_SERVICE_CONFIGA)qcbuf;
            const char *dep = qc->lpDependencies;
            EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s starttype=%lu binpath=%s account=%s",
                     name,
                     (unsigned long)qc->dwStartType,
                     qc->lpBinaryPathName != NULL
                         ? qc->lpBinaryPathName : "(null)",
                     qc->lpServiceStartName != NULL
                         ? qc->lpServiceStartName : "(null)");
            while (dep != NULL && dep[0] != 0) {
                SC_HANDLE ds = OpenServiceA(
                    scm, dep, SERVICE_QUERY_STATUS);
                DWORD dst = 0;
                if (ds != NULL) {
                    SERVICE_STATUS_PROCESS dsp;
                    DWORD dn = 0;
                    memset(&dsp, 0, sizeof(dsp));
                    if (QueryServiceStatusEx(
                            ds, SC_STATUS_PROCESS_INFO,
                            (LPBYTE)&dsp, sizeof(dsp), &dn))
                        dst = dsp.dwCurrentState;
                    CloseServiceHandle(ds);
                }
                EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s dep=%s depopen=%d depstate=%lu",
                         name, dep, ds != NULL ? 1 : 0,
                         (unsigned long)dst);
                dep += strlen(dep) + 1;
            }
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s qc-fail gle=%lu need=%lu",
                     name, (unsigned long)GetLastError(),
                     (unsigned long)need);
        }
    }
    {
        char key[320];
        HKEY hk = NULL;
        snprintf(key, sizeof(key),
                 "SYSTEM\\CurrentControlSet\\Services\\%s"
                 "\\Parameters", name);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0,
                          KEY_READ, &hk) == 0 && hk != NULL) {
            char dll[MAX_PATH];
            DWORD dlen = sizeof(dll), typ = 0;
            LONG rc = RegQueryValueExA(hk, "ServiceDll",
                                       NULL, &typ,
                                       (LPBYTE)dll, &dlen);
            if (rc == 0) {
                char exp[MAX_PATH];
                DWORD attr;
                ExpandEnvironmentStringsA(dll, exp,
                                          sizeof(exp));
                attr = GetFileAttributesA(exp);
                EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s servicedll=%s exists=%d",
                         name, exp,
                         attr != INVALID_FILE_ATTRIBUTES
                             ? 1 : 0);
            } else {
                EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s servicedll-query=%ld",
                         name, (long)rc);
            }
            RegCloseKey(hk);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s parameters-key absent",
                     name);
        }
    }
    {
        SERVICE_STATUS_PROCESS sp;
        DWORD need = 0;
        int started = 0;
        memset(&sp, 0, sizeof(sp));
        QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                             (LPBYTE)&sp, sizeof(sp),
                             &need);
        EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s state=%lu exit=%lu pid=%lu",
                 name, (unsigned long)sp.dwCurrentState,
                 (unsigned long)sp.dwWin32ExitCode,
                 (unsigned long)sp.dwProcessId);
        if (tryStart && sp.dwCurrentState == 1) {
            BOOL ok = StartServiceA(svc, 0, NULL);
            int t;
            gle = GetLastError();
            EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s start-attempt ok=%d gle=%lu",
                     name, ok ? 1 : 0,
                     (unsigned long)gle);
            for (t = 0; t < 5; t++) {
                Sleep(1000);
                memset(&sp, 0, sizeof(sp));
                QueryServiceStatusEx(
                    svc, SC_STATUS_PROCESS_INFO,
                    (LPBYTE)&sp, sizeof(sp), &need);
                if (sp.dwCurrentState == 4) break;
            }
            EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s after-start state=%lu exit=%lu pid=%lu",
                     name,
                     (unsigned long)sp.dwCurrentState,
                     (unsigned long)sp.dwWin32ExitCode,
                     (unsigned long)sp.dwProcessId);
            started = sp.dwCurrentState == 4;
            if (started) {
                SERVICE_STATUS ss;
                BOOL sok = ControlService(
                    svc, SERVICE_CONTROL_STOP, &ss);
                gle = GetLastError();
                EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-SVC %s restore-stop ok=%d gle=%lu",
                         name, sok ? 1 : 0,
                         (unsigned long)gle);
            }
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
}

static DWORD gTitlePid242 = 0;
static int gTitleCount242 = 0;
static FILE *gTitleFile242 = NULL;
static BOOL CALLBACK Title242(HWND hwnd, LPARAM lp)
{
    DWORD pid = 0;
    char title[256];
    (void)lp;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == gTitlePid242
        && GetWindowTextA(hwnd, title, sizeof(title)) > 0) {
        gTitleCount242++;
        if (gTitleCount242 <= 4)
            EmitLang(gTitleFile242,
                     "COM-PROBE-TF-SPP242 SPP242-WINDOW pid=%lu title=%s",
                     (unsigned long)pid, title);
    }
    return TRUE;
}

static void WordArm242(FILE *f, const char *arm,
                       const char *wordPath)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    BOOL ok;
    DWORD gle, code = 259;
    int t, alive = 1;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    ok = CreateProcessA(wordPath, NULL, NULL, NULL, FALSE,
                        0, NULL, NULL, &si, &pi);
    gle = GetLastError();
    EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-WORD %s create ok=%d gle=%lu pid=%lu path=%s",
             arm, ok ? 1 : 0, (unsigned long)gle,
             (unsigned long)pi.dwProcessId, wordPath);
    if (!ok) return;
    for (t = 0; t < 12; t++) {
        Sleep(1000);
        if (!GetExitCodeProcess(pi.hProcess, &code)
            || code != 259) {
            alive = 0;
            break;
        }
        if (t == 4) {
            char tag[64];
            snprintf(tag, sizeof(tag), "word-%s-mid", arm);
            Mods242(f, tag, pi.dwProcessId);
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-WORD %s alive=%d exitcode=0x%08lX waited=%ds",
             arm, alive, (unsigned long)code, t + 1);
    if (alive) {
        char tag[64];
        snprintf(tag, sizeof(tag), "word-%s-final", arm);
        Mods242(f, tag, pi.dwProcessId);
        gTitlePid242 = pi.dwProcessId;
        gTitleCount242 = 0;
        gTitleFile242 = f;
        EnumWindows(Title242, 0);
        EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-WORD %s windows=%d",
                 arm, gTitleCount242);
        ok = TerminateProcess(pi.hProcess, 0x242);
        gle = GetLastError();
        WaitForSingleObject(pi.hProcess, 3000);
        GetExitCodeProcess(pi.hProcess, &code);
        EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-WORD %s terminate ok=%d gle=%lu exitcode=0x%08lX",
                 arm, ok ? 1 : 0, (unsigned long)gle,
                 (unsigned long)code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void RunSpp242(FILE *f)
{
    char wordPath[MAX_PATH];
    char mso99Path[MAX_PATH];
    DWORD osppPid, wordPid;
    LONG licWow, lic64;
    EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Word path from the WOW InstallRoot, else default. */
    wordPath[0] = 0;
    {
        HKEY hk = NULL;
        if (RegOpenKeyExA(
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\WOW6432Node\\Microsoft\\Office"
                "\\16.0\\Common\\InstallRoot",
                0, KEY_READ, &hk) == 0 && hk != NULL) {
            char root[MAX_PATH];
            DWORD rlen = sizeof(root), typ = 0;
            if (RegQueryValueExA(hk, "Path", NULL, &typ,
                                 (LPBYTE)root, &rlen) == 0)
                snprintf(wordPath, sizeof(wordPath),
                         "%sWINWORD.EXE", root);
            RegCloseKey(hk);
        }
    }
    if (wordPath[0] == 0)
        ExpandEnvironmentStringsA(
            "%ProgramFiles%\\Office2016\\Office16"
            "\\WINWORD.EXE", wordPath, sizeof(wordPath));
    ExpandEnvironmentStringsA(
        "%ProgramFiles(x86)%\\Common Files\\Microsoft "
        "Shared\\Office16\\MSO99LWIN32CLIENT.DLL",
        mso99Path, sizeof(mso99Path));
    EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-PATHS word=%s wordexists=%d mso99=%s mso99exists=%d",
             wordPath,
             GetFileAttributesA(wordPath)
                     != INVALID_FILE_ATTRIBUTES ? 1 : 0,
             mso99Path,
             GetFileAttributesA(mso99Path)
                     != INVALID_FILE_ATTRIBUTES ? 1 : 0);
    if (GetFileAttributesA(mso99Path)
        != INVALID_FILE_ATTRIBUTES)
        FileVerHash242(f, mso99Path);
    licWow = RegOpen242(f, "licensing-wow",
        "SOFTWARE\\WOW6432Node\\Microsoft\\Office\\16.0"
        "\\Common\\Licensing");
    lic64 = RegOpen242(f, "licensing-64",
        "SOFTWARE\\Microsoft\\Office\\16.0\\Common"
        "\\Licensing");
    RegOpen242(f, "installroot-wow",
        "SOFTWARE\\WOW6432Node\\Microsoft\\Office\\16.0"
        "\\Common\\InstallRoot");
    RegOpen242(f, "ospp-data-wow",
        "SOFTWARE\\WOW6432Node\\Microsoft"
        "\\OfficeSoftwareProtectionPlatform\\data");
    osppPid = Pid242("osppsvc.exe");
    Mods242(f, "osppsvc", osppPid);
    Svc242(f, "osppsvc", 0);
    Svc242(f, "sppsvc", 0);
    Svc242(f, "ClipSVC", 1);
    wordPid = Pid242("WINWORD.EXE");
    if (wordPid != 0) {
        EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-WORD preexisting pid=%lu arms-skipped",
                 (unsigned long)wordPid);
        Mods242(f, "word-preexisting", wordPid);
    } else {
        WordArm242(f, "asis", wordPath);
        if (licWow != 0 || lic64 != 0) {
            HKEY hk = NULL;
            DWORD dispWow = 0, disp64 = 0;
            LONG rcWow = 1, rc64 = 1;
            if (licWow != 0) {
                rcWow = RegCreateKeyExA(
                    HKEY_LOCAL_MACHINE,
                    "SOFTWARE\\WOW6432Node\\Microsoft"
                    "\\Office\\16.0\\Common\\Licensing",
                    0, NULL, 0, KEY_READ | KEY_WRITE,
                    NULL, &hk, &dispWow);
                if (hk != NULL) RegCloseKey(hk);
                hk = NULL;
            }
            if (lic64 != 0) {
                rc64 = RegCreateKeyExA(
                    HKEY_LOCAL_MACHINE,
                    "SOFTWARE\\Microsoft\\Office\\16.0"
                    "\\Common\\Licensing",
                    0, NULL, 0, KEY_READ | KEY_WRITE,
                    NULL, &hk, &disp64);
                if (hk != NULL) RegCloseKey(hk);
            }
            EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-LICEXP created wow-rc=%ld wow-disp=%lu 64-rc=%ld 64-disp=%lu",
                     (long)rcWow, (unsigned long)dispWow,
                     (long)rc64, (unsigned long)disp64);
            Sleep(2000);
            WordArm242(f, "licensing-empty-key", wordPath);
            if (licWow != 0 && rcWow == 0)
                EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-LICEXP delete-wow rc=%ld",
                         (long)RegDeleteKeyA(
                             HKEY_LOCAL_MACHINE,
                             "SOFTWARE\\WOW6432Node"
                             "\\Microsoft\\Office\\16.0"
                             "\\Common\\Licensing"));
            if (lic64 != 0 && rc64 == 0)
                EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-LICEXP delete-64 rc=%ld",
                         (long)RegDeleteKeyA(
                             HKEY_LOCAL_MACHINE,
                             "SOFTWARE\\Microsoft\\Office"
                             "\\16.0\\Common\\Licensing"));
            RegOpen242(f, "licensing-wow-restored",
                "SOFTWARE\\WOW6432Node\\Microsoft\\Office"
                "\\16.0\\Common\\Licensing");
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-LICEXP skipped licensing-present");
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP242 SPP242-DONE");
}

/* Repair-208bj: theme reload broadcast for theme208.cmd.
 * Run 422 settings/explorer went dark from the themes
 * file but Start/taskbar (core) stayed light: no reload
 * signal reached the core. Send the standard Windows
 * theme-change broadcasts; theme208.cmd calls this after
 * writing the file, producer reopens Start after. */
static void RunThemeBcast242(FILE *f)
{
    DWORD_PTR res = 0;
    LRESULT r1 = SendMessageTimeoutA(
        (HWND)0xFFFF, 0x001A /*WM_SETTINGCHANGE*/, 0,
        (LPARAM)"ImmersiveColorSet", 0x0002, 2000, &res);
    DWORD gle1 = GetLastError();
    LRESULT r2 = SendMessageTimeoutA(
        (HWND)0xFFFF, 0x031A /*WM_THEMECHANGED*/, 0, 0,
        0x0002, 2000, &res);
    DWORD gle2 = GetLastError();
    EmitLang(f, "COM-PROBE-TF-THEME242 THEME242-BCAST settingchange=%ld gle=%lu themechanged=%ld gle=%lu",
             (long)r1, (unsigned long)gle1, (long)r2,
             (unsigned long)gle2);
}
/*208BJ-C-END*/

/*245-C-BEGIN*/
/* Parallel line B SPP245: osppsvc plugin on-demand
 * trigger discrimination. Proven so far: WOW OSPP\data
 * key baked -> osppsvc resident; SPP239 ETW sequence
 * after data-key open: data\Directory value
 * NAME_NOT_FOUND -> Plugins\Modules\<guid>
 * ManifestFile/PluginFile read OK ->
 * Plugins\Objects\msft:rm ModuleId NAME_NOT_FOUND ->
 * InactivityShutdownDelay -> idle wait. SPP242 Toolhelp:
 * 28 modules, osppobjs=0, store empty, no tokens.dat,
 * dstatus "unknown error". Objects leaf values ARE
 * baked (repair-208at) at nested URI leaves; the
 * intermediate nodes (msft:rm etc.) carry no ModuleId.
 * Arms (in-machine, heal recorded only, full restore):
 * baseline census (data\Directory both views, Objects
 * tree leaf values, module table, store listing);
 * armA1 Directory=REG_SZ absolute store path (WOW
 * view, the ETW-proven view), restart osppsvc,
 * trigger ospp.vbs /inslic per staged .xrm-ms
 * (bounded each) then /dstatus, poll
 * modules/store; armB armA1 + ModuleId on
 * every WOW Objects intermediate node lacking it,
 * same. Restore deletes every self-created value,
 * restarts, re-censuses; tokens/cache created during
 * arms (absent at baseline) are recorded then removed.
 * Standalone mode `com-probe.exe spp245`, stdout only;
 * input-probe.cmd appends it to mso99-probe.txt. */
static const char *kOsppWow245 =
    "SOFTWARE\\WOW6432Node\\Microsoft"
    "\\OfficeSoftwareProtectionPlatform";
static const char *kOsppNat245 =
    "SOFTWARE\\Microsoft"
    "\\OfficeSoftwareProtectionPlatform";
static const char *kModuleId245 =
    "ba38975c-7786-44bc-b924-147c77920328";
static char gMissing245[32][512];
static int gMissing245N = 0;

static void RegVal245(FILE *f, const char *tag,
                      const char *path, const char *name)
{
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0,
                            KEY_READ, &hk);
    if (rc != 0 || hk == NULL) {
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-REG %s open=%ld path=%s value=%s",
                 tag, (long)rc, path, name);
        return;
    }
    {
        char buf[512];
        DWORD typ = 0, len = sizeof(buf) - 1;
        LONG q = RegQueryValueExA(hk, name, NULL, &typ,
                                  (LPBYTE)buf, &len);
        if (q == 0) {
            buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = 0;
            if (typ == REG_DWORD && len >= 4)
                EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-REG %s type=%lu dword=%lu path=%s value=%s",
                         tag, (unsigned long)typ,
                         (unsigned long)*(DWORD *)buf,
                         path, name);
            else
                EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-REG %s type=%lu data=%s path=%s value=%s",
                         tag, (unsigned long)typ, buf,
                         path, name);
        } else {
            EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-REG %s query=%ld path=%s value=%s",
                     tag, (long)q, path, name);
        }
    }
    RegCloseKey(hk);
}

static void ObjectsWalk245(FILE *f, const char *view,
                           const char *path, int depth,
                           int collect)
{
    HKEY hk = NULL;
    LONG rc;
    DWORD i;
    char modId[128];
    DWORD typ = 0, len = sizeof(modId) - 1;
    LONG qMod, qSvc;
    DWORD isSvc = 0xFFFFFFFFUL, svcLen = sizeof(isSvc);
    if (depth > 6) return;
    rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0,
                       KEY_READ, &hk);
    if (rc != 0 || hk == NULL) {
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-OBJ %s open=%ld path=%s",
                 view, (long)rc, path);
        return;
    }
    qMod = RegQueryValueExA(hk, "ModuleId", NULL, &typ,
                            (LPBYTE)modId, &len);
    if (qMod == 0)
        modId[len < sizeof(modId) ? len
                                  : sizeof(modId) - 1] = 0;
    qSvc = RegQueryValueExA(hk, "IsService", NULL, NULL,
                            (LPBYTE)&isSvc, &svcLen);
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-OBJ %s depth=%d moduleid=%s isservice=%s%lu path=%s",
             view, depth,
             qMod == 0 ? modId : "ABSENT",
             qSvc == 0 ? "" : "ABSENT-",
             (unsigned long)(qSvc == 0 ? isSvc : 0), path);
    if (collect && qMod != 0 && depth > 0
        && gMissing245N < 32) {
        snprintf(gMissing245[gMissing245N],
                 sizeof(gMissing245[0]), "%s", path);
        gMissing245N++;
    }
    for (i = 0; ; i++) {
        char sub[256], child[768];
        DWORD subLen = sizeof(sub);
        LONG e = RegEnumKeyExA(hk, i, sub, &subLen, NULL,
                               NULL, NULL, NULL);
        if (e != 0) break;
        snprintf(child, sizeof(child), "%s\\%s", path, sub);
        ObjectsWalk245(f, view, child, depth + 1, collect);
    }
    RegCloseKey(hk);
}

static int StoreCensus245(FILE *f, const char *tag)
{
    char dir[MAX_PATH], pat[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int count = 0, tokens = 0;
    ExpandEnvironmentStringsA(
        "%ProgramData%\\Microsoft"
        "\\OfficeSoftwareProtectionPlatform",
        dir, sizeof(dir));
    snprintf(pat, sizeof(pat), "%s\\*", dir);
    h = FindFirstFileA(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(fd.cFileName, ".") == 0
                || strcmp(fd.cFileName, "..") == 0)
                continue;
            count++;
            if (_stricmp(fd.cFileName, "tokens.dat") == 0)
                tokens = 1;
            if (count <= 20)
                EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-STORE %s entry=%s size=%lu dir=%d",
                         tag, fd.cFileName,
                         (unsigned long)fd.nFileSizeLow,
                         (fd.dwFileAttributes
                          & FILE_ATTRIBUTE_DIRECTORY)
                             ? 1 : 0);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    } else {
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-STORE %s findfail gle=%lu dir=%s",
                 tag, (unsigned long)GetLastError(), dir);
    }
    {
        char cache[MAX_PATH];
        snprintf(cache, sizeof(cache),
                 "%s\\cache\\cache.dat", dir);
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-STORE %s count=%d tokens=%d cache=%d",
                 tag, count, tokens,
                 GetFileAttributesA(cache)
                         != INVALID_FILE_ATTRIBUTES
                     ? 1 : 0);
    }
    return tokens;
}

static int Mods245(FILE *f, const char *tag)
{
    DWORD pid = Pid242("osppsvc.exe");
    HANDLE h;
    MODULEENTRY32 me;
    int total = 0, osppobjs = 0;
    if (pid == 0) {
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-MODS %s pid=0 absent osppobjs=0",
                 tag);
        return 0;
    }
    h = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-MODS %s pid=%lu snapfail gle=%lu osppobjs=0",
                 tag, (unsigned long)pid,
                 (unsigned long)GetLastError());
        return 0;
    }
    me.dwSize = sizeof(me);
    if (Module32First(h, &me)) {
        do {
            total++;
            if (_stricmp(me.szModule, "osppobjs.dll") == 0)
                osppobjs = 1;
            if (Interesting242(me.szModule))
                EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-MOD %s %s size=%lu path=%s",
                         tag, me.szModule,
                         (unsigned long)me.modBaseSize,
                         me.szExePath);
        } while (Module32Next(h, &me));
    }
    CloseHandle(h);
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-MODS %s pid=%lu total=%d osppobjs=%d",
             tag, (unsigned long)pid, total, osppobjs);
    return osppobjs;
}

static DWORD SvcState245(SC_HANDLE svc, DWORD *pidOut)
{
    BYTE buf[256];
    DWORD need = 0;
    if (pidOut != NULL) *pidOut = 0;
    if (svc == NULL) return 0;
    memset(buf, 0, sizeof(buf));
    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                              buf, sizeof(buf), &need))
        return 0;
    if (pidOut != NULL)
        *pidOut = ((DWORD *)buf)[7];
    return ((DWORD *)buf)[1];
}

static void Restart245(FILE *f, const char *tag)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL,
                                   SC_MANAGER_CONNECT);
    SC_HANDLE svc = scm ? OpenServiceA(
        scm, "osppsvc",
        SERVICE_STOP | SERVICE_START
            | SERVICE_QUERY_STATUS) : NULL;
    DWORD state, pid = 0;
    int i;
    if (svc == NULL) {
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-RESTART %s openfail gle=%lu",
                 tag, (unsigned long)GetLastError());
        if (scm != NULL) CloseServiceHandle(scm);
        return;
    }
    state = SvcState245(svc, &pid);
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-RESTART %s pre state=%lu pid=%lu",
             tag, (unsigned long)state,
             (unsigned long)pid);
    if (state != SERVICE_STOPPED && state != 0) {
        SERVICE_STATUS ss;
        BOOL ok = ControlService(svc, SERVICE_CONTROL_STOP,
                                 &ss);
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-RESTART %s stop ok=%d gle=%lu",
                 tag, ok ? 1 : 0,
                 (unsigned long)GetLastError());
        for (i = 0; i < 40; i++) {
            state = SvcState245(svc, &pid);
            if (state == SERVICE_STOPPED) break;
            Sleep(500);
        }
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-RESTART %s stopped state=%lu polls=%d",
                 tag, (unsigned long)state, i);
    }
    {
        BOOL ok = StartServiceA(svc, 0, NULL);
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-RESTART %s start ok=%d gle=%lu",
                 tag, ok ? 1 : 0,
                 (unsigned long)GetLastError());
    }
    for (i = 0; i < 40; i++) {
        state = SvcState245(svc, &pid);
        if (state == SERVICE_RUNNING) break;
        Sleep(500);
    }
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-RESTART %s post state=%lu pid=%lu polls=%d",
             tag, (unsigned long)state,
             (unsigned long)pid, i);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
}

static void Dstatus245(FILE *f, const char *tag)
{
    char cmd[1024], outPath[MAX_PATH], vbs[MAX_PATH];
    char cscript[MAX_PATH];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    SECURITY_ATTRIBUTES sa;
    HANDLE hOut;
    DWORD waitRc, exitCode = 0xFFFFFFFFUL;
    ExpandEnvironmentStringsA(
        "%WinDir%\\Temp\\spp245-dstatus.txt",
        outPath, sizeof(outPath));
    ExpandEnvironmentStringsA(
        "%ProgramFiles%\\Office2016\\Office16\\OSPP.VBS",
        vbs, sizeof(vbs));
    ExpandEnvironmentStringsA(
        "%WinDir%\\System32\\cscript.exe",
        cscript, sizeof(cscript));
    snprintf(cmd, sizeof(cmd),
             "\"%s\" //nologo \"%s\" /dstatus",
             cscript, vbs);
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    hOut = CreateFileA(outPath, GENERIC_WRITE,
                       FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hOut;
    si.hStdError = hOut;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE,
                        CREATE_NO_WINDOW, NULL, NULL,
                        &si, &pi)) {
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-DSTATUS %s createfail gle=%lu cmd=%s",
                 tag, (unsigned long)GetLastError(), cmd);
        if (hOut != INVALID_HANDLE_VALUE) CloseHandle(hOut);
        return;
    }
    waitRc = WaitForSingleObject(pi.hProcess, 30000);
    if (waitRc == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 0x245);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (hOut != INVALID_HANDLE_VALUE) CloseHandle(hOut);
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-DSTATUS %s wait=%lu exit=%lu timeout=%d",
             tag, (unsigned long)waitRc,
             (unsigned long)exitCode,
             waitRc == WAIT_TIMEOUT ? 1 : 0);
    {
        FILE *in = fopen(outPath, "rb");
        char line[512];
        int n = 0;
        if (in != NULL) {
            while (n < 40
                   && fgets(line, sizeof(line), in)
                          != NULL) {
                size_t L = strlen(line);
                while (L > 0 && (line[L - 1] == '\n'
                                 || line[L - 1] == '\r'))
                    line[--L] = 0;
                if (L == 0) continue;
                EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-DSTATUS-TEXT %s %.220s",
                         tag, line);
                n++;
            }
            fclose(in);
        }
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-DSTATUS %s lines=%d",
                 tag, n);
    }
}

static void SetDirectory245(FILE *f, const char *tag,
                            DWORD typ, const char *data)
{
    char path[512];
    HKEY hk = NULL;
    LONG rc;
    snprintf(path, sizeof(path), "%s\\data", kOsppWow245);
    rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0,
                       KEY_READ | KEY_WRITE, &hk);
    if (rc != 0 || hk == NULL) {
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-SETDIR %s open=%ld",
                 tag, (long)rc);
        return;
    }
    rc = RegSetValueExA(hk, "Directory", 0, typ,
                        (const BYTE *)data,
                        (DWORD)strlen(data) + 1);
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-SETDIR %s rc=%ld type=%lu data=%s",
             tag, (long)rc, (unsigned long)typ, data);
    RegCloseKey(hk);
    RegVal245(f, tag, path, "Directory");
}



static void Evt245(FILE *f, const char *tag)
{
    char cmd[1024], outPath[MAX_PATH];
    STARTUPINFOA si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa; HANDLE hOut;
    ExpandEnvironmentStringsA("%WinDir%\\Temp\\spp245-evt.txt", outPath, sizeof(outPath));
    snprintf(cmd,sizeof(cmd),"cmd.exe /c wevtutil qe Application /c:20 /rd:true /f:text 2>&1 & wevtutil qe System /c:20 /rd:true /f:text 2>&1");
    memset(&sa,0,sizeof(sa)); sa.nLength=sizeof(sa); sa.bInheritHandle=TRUE;
    hOut=CreateFileA(outPath,GENERIC_WRITE,FILE_SHARE_READ,&sa,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    memset(&si,0,sizeof(si)); si.cb=sizeof(si); si.dwFlags=STARTF_USESTDHANDLES; si.hStdOutput=hOut; si.hStdError=hOut; si.hStdInput=GetStdHandle(STD_INPUT_HANDLE);
    memset(&pi,0,sizeof(pi));
    if(!CreateProcessA(NULL,cmd,NULL,NULL,TRUE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi)){
        EmitLang(f,"COM-PROBE-TF-SPP245 SPP245-EVT %s createfail gle=%lu",tag,(unsigned long)GetLastError());
        if(hOut!=INVALID_HANDLE_VALUE)CloseHandle(hOut); return; }
    if(WaitForSingleObject(pi.hProcess,30000)==WAIT_TIMEOUT)TerminateProcess(pi.hProcess,0x245);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    if(hOut!=INVALID_HANDLE_VALUE)CloseHandle(hOut);
    { FILE *in=fopen(outPath,"rb"); char buf[16384]; size_t r=0; char *p2,*e2; int ln=0,hit=0;
      if(in){r=fread(buf,1,sizeof(buf)-1,in);buf[r]=0;fclose(in);}
      p2=buf; while(p2<buf+r && ln<200){ e2=strchr(p2,'\n'); if(e2)*e2=0;
        if(strstr(p2,"SPP")||strstr(p2,"osppsvc")||strstr(p2,"Office")||strstr(p2,"Source:")||strstr(p2,"Event ID")){
          EmitLang(f,"COM-PROBE-TF-SPP245 SPP245-EVT %s %s",tag,p2); hit++; }
        if(!e2)break; p2=e2+1; ln++; }
      EmitLang(f,"COM-PROBE-TF-SPP245 SPP245-EVT-TOTAL %s bytes=%lu hits=%d",tag,(unsigned long)r,hit); }
}

static void Inslic245(FILE *f, const char *tag)
{
    char licDir[MAX_PATH], pat[MAX_PATH], vbs[MAX_PATH];
    char cscript[MAX_PATH], outPath[MAX_PATH];
    WIN32_FIND_DATAA fd; HANDLE h; int n=0, ok=0, err=0, to=0;
    ExpandEnvironmentStringsA("%ProgramFiles(x86)%\\Common Files\\Microsoft Shared\\OfficeSoftwareProtectionPlatform\\Licenses", licDir, sizeof(licDir));
    ExpandEnvironmentStringsA("%ProgramFiles%\\Office2016\\Office16\\OSPP.VBS", vbs, sizeof(vbs));
    ExpandEnvironmentStringsA("%WinDir%\\System32\\cscript.exe", cscript, sizeof(cscript));
    ExpandEnvironmentStringsA("%WinDir%\\Temp\\spp245-inslic.txt", outPath, sizeof(outPath));
    snprintf(pat, sizeof(pat), "%s\\*.xrm-ms", licDir);
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-INSLIC %s findfail gle=%lu dir=%s", tag, (unsigned long)GetLastError(), licDir);
        return;
    }
    do {
        char cmd[1536]; STARTUPINFOA si; PROCESS_INFORMATION pi;
        SECURITY_ATTRIBUTES sa; HANDLE hOut; DWORD waitRc, exitCode=0xFFFFFFFFUL;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        n++;
        snprintf(cmd, sizeof(cmd), "\"%s\" //nologo \"%s\" /inslic:\"%s\\%s\"", cscript, vbs, licDir, fd.cFileName);
        memset(&sa,0,sizeof(sa)); sa.nLength=sizeof(sa); sa.bInheritHandle=TRUE;
        hOut = CreateFileA(outPath, GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        memset(&si,0,sizeof(si)); si.cb=sizeof(si); si.dwFlags=STARTF_USESTDHANDLES;
        si.hStdOutput=hOut; si.hStdError=hOut; si.hStdInput=GetStdHandle(STD_INPUT_HANDLE);
        memset(&pi,0,sizeof(pi));
        if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
            EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-INSLIC %s file=%s createfail gle=%lu", tag, fd.cFileName, (unsigned long)GetLastError());
            err++; if (hOut!=INVALID_HANDLE_VALUE) CloseHandle(hOut); continue;
        }
        waitRc = WaitForSingleObject(pi.hProcess, 30000);
        if (waitRc == WAIT_TIMEOUT) { TerminateProcess(pi.hProcess, 0x245); WaitForSingleObject(pi.hProcess, 5000); to++; }
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        if (hOut!=INVALID_HANDLE_VALUE) CloseHandle(hOut);
        /* scan output for success/error markers */
        {
            FILE *in=fopen(outPath,"rb"); char buf[8192]; size_t r=0; int succ=0, erro=0;
            if (in) { r=fread(buf,1,sizeof(buf)-1,in); buf[r]=0; fclose(in);
                if (strstr(buf,"successfully")||strstr(buf,"Successfully")) succ=1;
                if (strstr(buf,"ERROR")) erro=1; }
            if (succ && !erro) ok++; else err++;
            EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-INSLIC %s file=%s wait=%lu exit=%lu timeout=%d succ=%d err=%d bytes=%lu", tag, fd.cFileName, (unsigned long)waitRc, (unsigned long)exitCode, waitRc==WAIT_TIMEOUT?1:0, succ, erro, (unsigned long)r);
            /* SPP245: full inslic text, line by line, to pin the error code */
            { char *p2=buf,*e2; int ln=0;
              while(p2<buf+r && ln<40){ e2=strchr(p2,'\n'); if(e2)*e2=0;
                if(*p2) EmitLang(f,"COM-PROBE-TF-SPP245 SPP245-INSLIC-TEXT %s file=%s line=%d %s",tag,fd.cFileName,ln,p2);
                if(!e2)break; p2=e2+1; ln++; } }
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-INSLIC-TOTAL %s total=%d ok=%d err=%d timeout=%d", tag, n, ok, err, to);
}

static void Arm245(FILE *f, const char *tag, DWORD dirTyp,
                   const char *dirData, int addModuleIds,
                   int *pluginOut, int *tokensOut)
{
    int i, plugin = 0, tokens = 0;
    char pollTag[64];
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-ARM %s begin dirtype=%lu moduleids=%d",
             tag, (unsigned long)dirTyp,
             addModuleIds ? gMissing245N : 0);
    SetDirectory245(f, tag, dirTyp, dirData);
    if (addModuleIds) {
        for (i = 0; i < gMissing245N; i++) {
            HKEY hk = NULL;
            LONG rc = RegOpenKeyExA(
                HKEY_LOCAL_MACHINE, gMissing245[i], 0,
                KEY_READ | KEY_WRITE, &hk);
            if (rc == 0 && hk != NULL) {
                rc = RegSetValueExA(
                    hk, "ModuleId", 0, REG_SZ,
                    (const BYTE *)kModuleId245,
                    (DWORD)strlen(kModuleId245) + 1);
                RegCloseKey(hk);
            }
            EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-ADDMOD %s rc=%ld path=%s",
                     tag, (long)rc, gMissing245[i]);
        }
    }
    Restart245(f, tag);
    snprintf(pollTag, sizeof(pollTag), "%s-pretrigger",
             tag);
    if (Mods245(f, pollTag)) plugin = 1;
    Evt245(f, tag);
    Inslic245(f, tag);
    Evt245(f, tag);
    Dstatus245(f, tag);
    for (i = 0; i < 3; i++) {
        Sleep(4000);
        snprintf(pollTag, sizeof(pollTag), "%s-poll%d",
                 tag, i);
        if (Mods245(f, pollTag)) plugin = 1;
        if (StoreCensus245(f, pollTag)) tokens = 1;
        if (plugin && tokens) break;
    }
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-ARM-VERDICT %s plugin=%d tokens=%d",
             tag, plugin, tokens);
    *pluginOut = plugin;
    *tokensOut = tokens;
}

static void RunSpp245(FILE *f)
{
    char path[768];
    int baseTokens, i;
    int plugA1 = 0, tokA1 = 0;
    int plugB = 0, tokB = 0, plugBase, plugRest;
    int tokRest;
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-ENTRY ptrsize=%u",
             (unsigned)sizeof(void *));
    /* Baseline census. */
    snprintf(path, sizeof(path), "%s\\data", kOsppWow245);
    RegVal245(f, "base-wow", path, "Directory");
    snprintf(path, sizeof(path), "%s\\data", kOsppNat245);
    RegVal245(f, "base-native", path, "Directory");
    snprintf(path, sizeof(path), "%s\\Plugins\\Modules\\%s",
             kOsppWow245, kModuleId245);
    RegVal245(f, "base-wow", path, "ManifestFile");
    RegVal245(f, "base-wow", path, "PluginFile");
    snprintf(path, sizeof(path), "%s\\Plugins",
             kOsppWow245);
    RegVal245(f, "base-wow", path, "ActivePlugins");
    gMissing245N = 0;
    snprintf(path, sizeof(path), "%s\\Plugins\\Objects",
             kOsppWow245);
    ObjectsWalk245(f, "wow", path, 0, 1);
    snprintf(path, sizeof(path), "%s\\Plugins\\Objects",
             kOsppNat245);
    ObjectsWalk245(f, "native", path, 0, 0);
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-BASE missing-moduleid-nodes=%d",
             gMissing245N);
    plugBase = Mods245(f, "base");
    baseTokens = StoreCensus245(f, "base");
    /* Arms. */
    Arm245(f, "armA1", REG_SZ,
           "X:\\ProgramData\\Microsoft"
           "\\OfficeSoftwareProtectionPlatform",
           0, &plugA1, &tokA1);
    Arm245(f, "armB", REG_SZ,
           "X:\\ProgramData\\Microsoft"
           "\\OfficeSoftwareProtectionPlatform",
           1, &plugB, &tokB);
    /* Restore: delete self-created values only. Directory
     * was ABSENT at baseline per SPP239; if it existed
     * the base census above records it and this delete
     * is still the recorded restore (heal not baked). */
    snprintf(path, sizeof(path), "%s\\data", kOsppWow245);
    {
        HKEY hk = NULL;
        LONG rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, path,
                                0, KEY_READ | KEY_WRITE,
                                &hk);
        if (rc == 0 && hk != NULL) {
            rc = RegDeleteValueA(hk, "Directory");
            RegCloseKey(hk);
        }
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-RESTORE directory-delete rc=%ld",
                 (long)rc);
    }
    for (i = 0; i < gMissing245N; i++) {
        HKEY hk = NULL;
        LONG rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                                gMissing245[i], 0,
                                KEY_READ | KEY_WRITE, &hk);
        if (rc == 0 && hk != NULL) {
            rc = RegDeleteValueA(hk, "ModuleId");
            RegCloseKey(hk);
        }
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-RESTORE moduleid-delete rc=%ld path=%s",
                 (long)rc, gMissing245[i]);
    }
    Restart245(f, "restore");
    snprintf(path, sizeof(path), "%s\\data", kOsppWow245);
    RegVal245(f, "restore-wow", path, "Directory");
    snprintf(path, sizeof(path),
             "%s\\Plugins\\Objects\\msft:rm", kOsppWow245);
    RegVal245(f, "restore-wow", path, "ModuleId");
    plugRest = Mods245(f, "restore");
    tokRest = StoreCensus245(f, "restore");
    if (!baseTokens && tokRest) {
        char tok[MAX_PATH], cache[MAX_PATH];
        ExpandEnvironmentStringsA(
            "%ProgramData%\\Microsoft"
            "\\OfficeSoftwareProtectionPlatform"
            "\\tokens.dat", tok, sizeof(tok));
        ExpandEnvironmentStringsA(
            "%ProgramData%\\Microsoft"
            "\\OfficeSoftwareProtectionPlatform"
            "\\cache\\cache.dat", cache, sizeof(cache));
        EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-RESTORE tokens-created-during-arms delete=%d cache-delete=%d heal-recorded-only",
                 DeleteFileA(tok) ? 1 : 0,
                 DeleteFileA(cache) ? 1 : 0);
        tokRest = StoreCensus245(f, "restore-final");
    }
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-FINAL base-plugin=%d base-tokens=%d armA1-plugin=%d armA1-tokens=%d armB-plugin=%d armB-tokens=%d restore-plugin=%d restore-tokens=%d heal-recorded-only-next-round-bake",
             plugBase, baseTokens, plugA1, tokA1, plugB, tokB, plugRest, tokRest);
    EmitLang(f, "COM-PROBE-TF-SPP245 SPP245-DONE");
}
/*245-C-END*/

/*249-C-BEGIN*/
/* Parallel line B SPP249: non-license first-launch (6)
 * census. Run 472 SPP248 proved clean first launch is
 * the (6) dialog itself, no OpusApp. SPP249 runs inside
 * that same single launch (t30): FULL WINWORD module
 * list (SPP242 only counted 55 + interesting names),
 * plus PE import/delay-import closure of WINWORD.EXE,
 * WWLIB.DLL, MSO.DLL, MSO99LWIN32CLIENT.DLL with
 * per-import on-disk presence in the real search dirs
 * and loaded/not-loaded in the live Word. Read-only:
 * no license-install surface, no key writes. */
static char g249Loaded[256][64];
static int g249LoadedN = 0;
static int Loaded249(const char *name)
{
    int i;
    for (i = 0; i < g249LoadedN; i++)
        if (_stricmp(g249Loaded[i], name) == 0) return 1;
    return 0;
}
static int Exists249(const char *dir, const char *name)
{
    char p[MAX_PATH];
    if (dir == NULL || dir[0] == 0) return 0;
    snprintf(p, sizeof(p), "%s\\%s", dir, name);
    return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES;
}
static unsigned Rd32249(const unsigned char *b, size_t n, size_t o)
{
    if (o + 4 > n) return 0;
    return (unsigned)b[o] | ((unsigned)b[o+1] << 8) |
           ((unsigned)b[o+2] << 16) | ((unsigned)b[o+3] << 24);
}
static unsigned Rd16249(const unsigned char *b, size_t n, size_t o)
{
    if (o + 2 > n) return 0;
    return (unsigned)b[o] | ((unsigned)b[o+1] << 8);
}
static size_t RvaOff249(const unsigned char *b, size_t n,
                        size_t secOff, int nSec, unsigned rva)
{
    int i;
    for (i = 0; i < nSec; i++) {
        size_t s = secOff + (size_t)i * 40;
        unsigned vsize = Rd32249(b, n, s + 8);
        unsigned vaddr = Rd32249(b, n, s + 12);
        unsigned rawSize = Rd32249(b, n, s + 16);
        unsigned rawPtr = Rd32249(b, n, s + 20);
        unsigned span = vsize > rawSize ? vsize : rawSize;
        if (rva >= vaddr && rva < vaddr + span) {
            size_t o = (size_t)rawPtr + (rva - vaddr);
            return o < n ? o : 0;
        }
    }
    return rva < n ? (size_t)rva : 0;
}
static void ImportOne249(FILE *f, const char *owner,
                         const char *kind, const char *dll,
                         const char *off16, const char *cf16,
                         const char *winDir)
{
    char syswow[MAX_PATH], sys32[MAX_PATH];
    const char *where = "absent";
    int apiset = (_strnicmp(dll, "api-ms-", 7) == 0 ||
                  _strnicmp(dll, "ext-ms-", 7) == 0);
    snprintf(syswow, sizeof(syswow), "%s\\SysWOW64", winDir);
    snprintf(sys32, sizeof(sys32), "%s\\System32", winDir);
    if (apiset) where = "apiset";
    else if (Exists249(off16, dll)) where = "office16";
    else if (Exists249(cf16, dll)) where = "commonfiles";
    else if (Exists249(syswow, dll)) where = "syswow64";
    else if (Exists249(sys32, dll)) where = "system32";
    else if (Exists249(winDir, dll)) where = "windows";
    EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-IMPORT owner=%s kind=%s dll=%s present=%s loaded=%d",
             owner, kind, dll, where, Loaded249(dll));
}
static void Imports249(FILE *f, const char *path,
                       const char *off16, const char *cf16,
                       const char *winDir)
{
    HANDLE hf = CreateFileA(path, GENERIC_READ,
                            FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, 0, NULL);
    DWORD fsz, got = 0;
    unsigned char *b;
    size_t n, pe, opt, secOff;
    int nSec, is64, count = 0;
    unsigned impRva, delRva;
    const char *base = strrchr(path, '\\');
    base = base != NULL ? base + 1 : path;
    if (hf == INVALID_HANDLE_VALUE) {
        EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-IMPORTS owner=%s openfail gle=%lu",
                 base, (unsigned long)GetLastError());
        return;
    }
    fsz = GetFileSize(hf, NULL);
    if (fsz == INVALID_FILE_SIZE || fsz == 0 || fsz > 67108864UL) {
        EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-IMPORTS owner=%s badsize=%lu",
                 base, (unsigned long)fsz);
        CloseHandle(hf);
        return;
    }
    b = (unsigned char *)malloc(fsz);
    if (b == NULL || !ReadFile(hf, b, fsz, &got, NULL) ||
        got != fsz) {
        EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-IMPORTS owner=%s readfail gle=%lu",
                 base, (unsigned long)GetLastError());
        free(b);
        CloseHandle(hf);
        return;
    }
    CloseHandle(hf);
    n = fsz;
    pe = Rd32249(b, n, 0x3C);
    if (pe + 24 > n || memcmp(b + pe, "PE\0\0", 4) != 0) {
        EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-IMPORTS owner=%s notpe", base);
        free(b);
        return;
    }
    nSec = (int)Rd16249(b, n, pe + 6);
    opt = pe + 24;
    is64 = Rd16249(b, n, opt) == 0x20B;
    secOff = opt + Rd16249(b, n, pe + 20);
    impRva = Rd32249(b, n, opt + (is64 ? 112 : 96) + 8);
    delRva = Rd32249(b, n, opt + (is64 ? 112 : 96) + 13 * 8);
    if (impRva != 0) {
        size_t o = RvaOff249(b, n, secOff, nSec, impRva);
        int guard;
        for (guard = 0; o != 0 && guard < 256; guard++) {
            unsigned nameRva = Rd32249(b, n, o + 12);
            size_t no;
            if (nameRva == 0) break;
            no = RvaOff249(b, n, secOff, nSec, nameRva);
            if (no != 0 && no < n) {
                ImportOne249(f, base, "import",
                             (const char *)(b + no),
                             off16, cf16, winDir);
                count++;
            }
            o += 20;
            if (o + 20 > n) break;
        }
    }
    if (delRva != 0) {
        size_t o = RvaOff249(b, n, secOff, nSec, delRva);
        int guard;
        for (guard = 0; o != 0 && guard < 256; guard++) {
            unsigned nameRva = Rd32249(b, n, o + 4);
            size_t no;
            if (nameRva == 0) break;
            no = RvaOff249(b, n, secOff, nSec, nameRva);
            if (no != 0 && no < n) {
                ImportOne249(f, base, "delay",
                             (const char *)(b + no),
                             off16, cf16, winDir);
                count++;
            }
            o += 32;
            if (o + 32 > n) break;
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-IMPORTS owner=%s total=%d path=%s",
             base, count, path);
    free(b);
}
static void RunSpp249(FILE *f)
{
    DWORD pid = Pid242("WINWORD.EXE");
    char pf[MAX_PATH], pfx86[MAX_PATH], winDir[MAX_PATH];
    char off16[MAX_PATH], cf16[MAX_PATH], p[MAX_PATH];
    HANDLE h;
    MODULEENTRY32 me;
    int total = 0, nOffice = 0, nCommon = 0, nSyswow = 0, nOther = 0;
    GetEnvironmentVariableA("ProgramFiles", pf, sizeof(pf));
    GetEnvironmentVariableA("ProgramFiles(x86)", pfx86, sizeof(pfx86));
    GetEnvironmentVariableA("WinDir", winDir, sizeof(winDir));
    snprintf(off16, sizeof(off16), "%s\\Office2016\\Office16", pf);
    snprintf(cf16, sizeof(cf16),
             "%s\\Common Files\\Microsoft Shared\\Office16", pfx86);
    EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-BEGIN pid=%lu off16=%s cf16=%s",
             (unsigned long)pid, off16, cf16);
    g249LoadedN = 0;
    if (pid != 0) {
        h = CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (h == INVALID_HANDLE_VALUE) {
            EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-MODS snapfail gle=%lu",
                     (unsigned long)GetLastError());
        } else {
            me.dwSize = sizeof(me);
            if (Module32First(h, &me)) {
                do {
                    total++;
                    if (g249LoadedN < 256) {
                        snprintf(g249Loaded[g249LoadedN],
                                 sizeof(g249Loaded[0]), "%s",
                                 me.szModule);
                        g249LoadedN++;
                    }
                    if (strstr(me.szExePath, "Office2016") != NULL)
                        nOffice++;
                    else if (strstr(me.szExePath, "Common Files") != NULL)
                        nCommon++;
                    else if (strstr(me.szExePath, "SysWOW64") != NULL ||
                             strstr(me.szExePath, "syswow64") != NULL)
                        nSyswow++;
                    else
                        nOther++;
                    EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-MOD %s size=%lu path=%s",
                             me.szModule,
                             (unsigned long)me.modBaseSize,
                             me.szExePath);
                } while (Module32Next(h, &me));
            }
            CloseHandle(h);
        }
    }
    EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-MODS pid=%lu total=%d office=%d common=%d syswow64=%d other=%d",
             (unsigned long)pid, total, nOffice, nCommon,
             nSyswow, nOther);
    snprintf(p, sizeof(p), "%s\\WINWORD.EXE", off16);
    Imports249(f, p, off16, cf16, winDir);
    snprintf(p, sizeof(p), "%s\\WWLIB.DLL", off16);
    Imports249(f, p, off16, cf16, winDir);
    snprintf(p, sizeof(p), "%s\\MSO.DLL", cf16);
    Imports249(f, p, off16, cf16, winDir);
    snprintf(p, sizeof(p), "%s\\MSO99LWIN32CLIENT.DLL", cf16);
    Imports249(f, p, off16, cf16, winDir);
    EmitLang(f, "COM-PROBE-TF-SPP249 SPP249-DONE");
}
/*249-C-END*/

int main(int argc, char **argv)
{
    /* Repair-208ag: unbuffered stdout from the first byte.
     * Run 393 com-probe-x86.txt was an empty file -- with
     * stdout redirected to a file it is fully buffered, so a
     * crash/hang-kill before a flush loses everything already
     * printed. EmitLang flushes per line, but the plain
     * printf arms (and any pre-EmitLang death) do not. */
    setvbuf(stdout, NULL, _IONBF, 0);
    /* Repair-208am: UTF-8 CRT locale so %ls conversions of
     * Chinese window titles/text emit UTF-8 instead of
     * failing the whole vsnprintf (run 399 WMP220 TOP/
     * CHILD lines vanished). UCRT ".UTF-8" needs Win10
     * 1803+; the PE is 22621. Failure is non-fatal:
     * EmitLang has a format-string fallback and the
     * convicted lines convert via Utf8W. */
    setlocale(LC_ALL, ".UTF-8");
    /* Repair-208ah: first line out of main, before any arch
     * branch. Run 394 x86 probe exited 0xC0000005 with only
     * [BEGIN] + COINIT in com-probe-x86.txt, so the crash is
     * after CoInitialize and before MEDIA213E's first emit;
     * this stamp (stdout is the redirected x86 file, and
     * EmitLang flushes) plus the step stamps below bracket
     * it. ptrsize distinguishes the builds without an
     * #ifdef, so the line is identical in both probes. */
    EmitLang(NULL, "COM-PROBE-TF-X86EARLY X86EARLY main-enter argc=%d ptrsize=%u", argc, (unsigned)sizeof(void *));
    char winDir[MAX_PATH];
    char outPath[MAX_PATH];
    FILE *f = NULL;
    HRESULT hrInit;
    int ok = 0, err = 0;
    int okDisp = 0, errDisp = 0;
    size_t i;

    /* Repair-208r production mode: `com-probe.exe evt-grant209`
     * grants LocalService SeRestorePrivilege +
     * SeTakeOwnershipPrivilege via LSA and exits. prep-bg.cmd
     * calls this before its bounded EventLog restart so the
     * rebuilt service token (filtered to the RequiredPrivileges
     * extended at build time) can create .evtx files with the
     * ChannelAccess owner. The 208q offline SECURITY-hive edit
     * black-screened run 378 (partial Policy tree in the stub
     * SECURITY hive hangs LSA/logon), so the grant is runtime
     * LSA only. Verdict goes to stdout for prep-verdict. */
    if (argc > 1 && argv[1] != NULL && strcmp(argv[1], "evt-grant209") == 0) {
        typedef long (WINAPI *PFN_LsaOpenPolicy209g)(void *, void *, unsigned long, void **);
        typedef long (WINAPI *PFN_LsaAddRights209g)(void *, void *, void *, unsigned long);
        typedef unsigned long (WINAPI *PFN_LsaNtErr209g)(long);
        typedef long (WINAPI *PFN_LsaClose209g)(void *);
        typedef int (WINAPI *PFN_ConvSid209g)(const wchar_t *, void **);
        HMODULE hAdv209g = LoadLibraryW(L"advapi32.dll");
        PFN_LsaOpenPolicy209g pOpen209g = hAdv209g ? (PFN_LsaOpenPolicy209g)GetProcAddress(hAdv209g, "LsaOpenPolicy") : NULL;
        PFN_LsaAddRights209g pAdd209g = hAdv209g ? (PFN_LsaAddRights209g)GetProcAddress(hAdv209g, "LsaAddAccountRights") : NULL;
        PFN_LsaNtErr209g pNtErr209g = hAdv209g ? (PFN_LsaNtErr209g)GetProcAddress(hAdv209g, "LsaNtStatusToWinError") : NULL;
        PFN_LsaClose209g pClose209g = hAdv209g ? (PFN_LsaClose209g)GetProcAddress(hAdv209g, "LsaClose") : NULL;
        PFN_ConvSid209g pSid209g = hAdv209g ? (PFN_ConvSid209g)GetProcAddress(hAdv209g, "ConvertStringSidToSidW") : NULL;
        void *hPol209g = NULL;
        void *sid209g = NULL;
        unsigned long grant209g = 0xFFFFFFFFUL;
        if (pOpen209g && pAdd209g && pSid209g && pSid209g(L"S-1-5-19", &sid209g)) {
            unsigned char attrs209g[48];
            memset(attrs209g, 0, sizeof(attrs209g));
            long st209g = pOpen209g(NULL, attrs209g, 0x00000010UL | 0x00000800UL, &hPol209g);
            if (st209g == 0 && hPol209g != NULL) {
                struct { unsigned short Length; unsigned short MaximumLength; wchar_t *Buffer; } rights209g[2];
                rights209g[0].Buffer = L"SeRestorePrivilege";
                rights209g[0].Length = (unsigned short)(wcslen(rights209g[0].Buffer) * sizeof(wchar_t));
                rights209g[0].MaximumLength = (unsigned short)(rights209g[0].Length + sizeof(wchar_t));
                rights209g[1].Buffer = L"SeTakeOwnershipPrivilege";
                rights209g[1].Length = (unsigned short)(wcslen(rights209g[1].Buffer) * sizeof(wchar_t));
                rights209g[1].MaximumLength = (unsigned short)(rights209g[1].Length + sizeof(wchar_t));
                long stAdd209g = pAdd209g(hPol209g, sid209g, rights209g, 2);
                grant209g = pNtErr209g ? pNtErr209g(stAdd209g) : (unsigned long)stAdd209g;
            } else {
                grant209g = pNtErr209g ? pNtErr209g(st209g) : (unsigned long)st209g;
            }
        }
        printf("EVT209-GRANT rc=%lu\n", grant209g);
        if (hPol209g != NULL && pClose209g) pClose209g(hPol209g);
        if (sid209g != NULL) LocalFree(sid209g);
        if (hAdv209g != NULL) FreeLibrary(hAdv209g);
        return grant209g == 0 ? 0 : 1;
    }

    /* Repair-208bj standalone modes: `spp242` (module
     * census + MSO99/Licensing/ClipSVC discrimination,
     * stdout only) and `theme208bcast` (theme reload
     * broadcast for theme208.cmd). */
    if (argc > 1 && argv[1] != NULL &&
        strcmp(argv[1], "spp242") == 0) {
        RunSpp242(NULL);
        return 0;
    }
    if (argc > 1 && argv[1] != NULL &&
        strcmp(argv[1], "spp245") == 0) {
        RunSpp245(NULL);
        return 0;
    }
    if (argc > 1 && argv[1] != NULL &&
        strcmp(argv[1], "spp249") == 0) {
        RunSpp249(NULL);
        return 0;
    }
    if (argc > 1 && argv[1] != NULL &&
        strcmp(argv[1], "theme208bcast") == 0) {
        RunThemeBcast242(NULL);
        return 0;
    }

    /* Repair-208aj standalone modes: `media218` (registry
     * views + import closure + DOM30/60 parseError + WMP
     * census) and `wmp218` (WMP census only), stdout only.
     * Run 396: the x86 probe only ran in the late dwm stage,
     * which was truncated, so no x86 output reached rescue;
     * the verifier now runs media218 early in shell-actions.
     * No com-probe.txt open here: the x86 build must not
     * truncate the x64 probe's file. */
    if (argc > 1 && argv[1] != NULL &&
        (strcmp(argv[1], "media218") == 0 ||
         strcmp(argv[1], "media219") == 0 ||
         strcmp(argv[1], "media220") == 0 ||
         strcmp(argv[1], "media221") == 0 ||
         strcmp(argv[1], "wmp218") == 0 ||
         strcmp(argv[1], "wmp219") == 0 ||
         strcmp(argv[1], "wmp220") == 0 ||
         strcmp(argv[1], "wmp221") == 0)) {
        HRESULT hr218 = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        EmitLang(NULL, "COM-PROBE-TF-MEDIA218 MEDIA218-MODE %s coinit=0x%08X ptrsize=%u",
                 argv[1], (unsigned int)hr218,
                 (unsigned)sizeof(void *));
        /* Repair-208au: detach from the launching console.
         * Run 407 the media221 console was taskkill'ed by
         * the txt stage (_close_consoles222) after a 50s
         * wait; the console close event killed the probe
         * mid-SPP223/224 and SPP225/226 x64 produced zero
         * lines on both firmwares. stdout is already
         * redirected to the Temp file (unbuffered, flushed
         * per line) and evtx-rescue copies that file to
         * the rescue volume every ~60s, so FreeConsole
         * makes the probe survive console teardown and
         * finish in the background; MEDIA221-DONE below
         * is the completion marker that makes any future
         * truncation decidable. */
        {
            BOOL fc227 = FreeConsole();
            EmitLang(NULL, "COM-PROBE-TF-SPP227 SPP227-DETACH freeconsole=%d gle=%lu ptrsize=%u",
                     fc227 ? 1 : 0,
                     (unsigned long)GetLastError(),
                     (unsigned)sizeof(void *));
        }
        if (strcmp(argv[1], "media218") == 0 ||
            strcmp(argv[1], "media219") == 0 ||
            strcmp(argv[1], "media220") == 0 ||
            strcmp(argv[1], "media221") == 0) {
            /* Repair-208au: SPP226 discrimination runs
             * FIRST (blanket matrix, OSPP class before/
             * after osppsvc start, osppsvc plugin/store
             * poll -- the three run-407 unjudged items),
             * before Media218 and the SPP218-225 tail, so
             * even a truncated probe yields the headline
             * evidence. osppsvc pre-state is then pristine
             * (no earlier probe round started it). */
            if (sizeof(void *) == 8) {
                RunSpp237(NULL); /* 208bf: osppsvc ETW file/reg trace, pristine first start */
                RunSpp239(NULL); /* 208bg: store-face variant ETW arms, restored */
                RunSpp233(NULL); /* 208ba: minimal-set + osppsvc arms, healed state kept */
                RunSpp234(NULL); /* 208bb: osppsvc dirs/Parameters/account combined */
                RunSpp235(NULL); /* 208bc: Word next layer + self-copy */
                RunSpp236(NULL); /* 208be: osppsvc read-only census */
                RunSpp238(NULL); /* 208bf: Office generated-artifact census */
                RunSpp240(NULL); /* 208bg: Objects leaf-value census */
                RunSpp231(NULL); /* 208ay: common-init */
                RunSpp230(NULL); /* 208ax: internal-init */
                RunSpp228(NULL); /* 208av: before 226 */
                RunSpp229(NULL); /* 208aw: SID/priv arms */
                RunSpp226(NULL); /* 208au: was last, 208at */
            } else {
                RunSpp237x86(NULL); /* 208bf */
                RunSpp239x86(NULL); /* 208bg */
                RunSpp233x86(NULL); /* 208ba */
                RunSpp234x86(NULL); /* 208bb */
                RunSpp235x86(NULL); /* 208bc */
                RunSpp236x86(NULL); /* 208be */
                RunSpp238x86(NULL); /* 208bf */
                RunSpp240x86(NULL); /* 208bg */
                RunSpp231x86(NULL); /* 208ay */
                RunSpp230x86(NULL); /* 208ax */
                RunSpp228x86(NULL); /* 208av */
                RunSpp226x86(NULL); /* 208au + SPP227 */
            }
            RunMedia218(NULL);
            /* Repair-208am: SPP faces only on x64. Run 399
             * x86 SPP220 was all gle=3/open=2 (WOW64
             * redirection to a nonexistent SysWOW64\spp +
             * WOW registry view) -- noise, not evidence. */
            if (sizeof(void *) == 8) {
                RunSpp218(NULL);
                RunSpp219(NULL);
                RunSpp220(NULL);
                RunSpp222(NULL); /* 208ap */
                RunSpp223(NULL); /* 208aq */
                RunSpp224(NULL); /* 208ar */
                RunSpp225(NULL); /* 208as */
            } else {
                EmitLang(NULL, "COM-PROBE-TF-SPP221 SPP221-SKIP ptrsize=%u x86-spp-face-meaningless",
                         (unsigned)sizeof(void *));
                RunSpp225x86(NULL); /* 208as */
            }
        } else if (strcmp(argv[1], "wmp220") == 0 ||
                   strcmp(argv[1], "wmp221") == 0) {
            RunWmp220(NULL);
            if (strcmp(argv[1], "wmp221") == 0)
                RunWmp221(NULL);
        } else {
            RunWmp219(NULL);
        }
        /* Repair-208au completion marker: absence in the
         * rescued file = probe truncated/killed, and the
         * last SPP line present names where it stopped. */
        EmitLang(NULL, "COM-PROBE-TF-SPP227 MEDIA221-DONE mode=%s ptrsize=%u",
                 argv[1], (unsigned)sizeof(void *));
        CopySelf235(NULL, "235-media221-done"); /* 208bc */
        if (SUCCEEDED(hr218)) CoUninitialize();
        return 0;
    }

    /* Output file: %WinDir%\Temp\com-probe.txt. WinDir comes from the
     * system, not a hard-coded drive letter: in PE it is X:\Windows,
     * on a dev box it is C:\Windows. If even that fails, stdout alone
     * still carries the verdict (input-probe.cmd types stdout too). */
    if (GetWindowsDirectoryA(winDir, MAX_PATH) != 0) {
        snprintf(outPath, sizeof(outPath),
                 "%s\\Temp\\com-probe.txt", winDir);
        f = fopen(outPath, "w");
        if (f != NULL) setvbuf(f, NULL, _IONBF, 0);
    }
    if (f == NULL) {
        printf("COM-PROBE-FILE-ERR cannot open %%WinDir%%\\Temp\\com-probe.txt -- stdout only\n");
    }

    printf("[BEGIN com-probe]\n");
    if (f != NULL) { fprintf(f, "[BEGIN com-probe]\n"); }
    EmitLang(f, "COM-PROBE-TF-X86EARLY X86EARLY file-open ok=%d", f != NULL);

    /* STA matches the Apartment in-proc servers (ClassicLangBar /
     * Language bar) and the way ctfmon itself initializes COM. */
    EmitLang(f, "COM-PROBE-TF-X86EARLY X86EARLY coinit-before");
    hrInit = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    EmitLang(f, "COM-PROBE-TF-X86EARLY X86EARLY coinit-after hr=0x%08X", (unsigned int)hrInit);
    printf("COM-PROBE COINIT %s hr=0x%08X (%d) %s\n",
           SUCCEEDED(hrInit) ? "OK" : "ERR",
           (unsigned int)hrInit, (int)hrInit, HrName(hrInit));
    if (f != NULL) {
        fprintf(f, "COM-PROBE COINIT %s hr=0x%08X (%d) %s\n",
                SUCCEEDED(hrInit) ? "OK" : "ERR",
                (unsigned int)hrInit, (int)hrInit, HrName(hrInit));
    }

    if (SUCCEEDED(hrInit)) {
        /* Repair-208af (MEDIA213E): run the 32-bit WMP/MSXML
         * activation discrimination FIRST in the x86 probe.
         * Run 387: the x86 probe died at ASSOC210-ENUM0 before
         * reaching MEDIA213, so the 32-bit activation surface
         * was never discriminated. Emit early, keep the late
         * MEDIA213 block as a second sample. */
        {
            EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-STEP entry ptrsize=%u", (unsigned)sizeof(void *));
#ifdef _M_IX86
            typedef long (WINAPI *PFN_Cci213e)(const void *, void *, unsigned long, const void *, void **);
            typedef long (WINAPI *PFN_Iid213e)(const wchar_t *, void *);
            typedef unsigned long (WINAPI *PFN_Rel213e)(void *);
            EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-STEP load-ole32-before");
            HMODULE hOle213e = LoadLibraryW(L"ole32.dll");
            EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-STEP load-ole32-after h=%s gle=%lu", hOle213e != NULL ? "ok" : "null", (unsigned long)GetLastError());
            PFN_Cci213e pCci213e = hOle213e ? (PFN_Cci213e)GetProcAddress(hOle213e, "CoCreateInstance") : NULL;
            PFN_Iid213e pIid213e = hOle213e ? (PFN_Iid213e)GetProcAddress(hOle213e, "IIDFromString") : NULL;
            if (pCci213e && pIid213e) {
                unsigned char clsid213e[16], iid213e[16];
                pIid213e(L"{2933BF81-7B36-11D2-B20E-00C04F983E60}", iid213e); /* 208ak */
                pIid213e(L"{88d96a05-f192-11d4-a65f-0040963251e5}", clsid213e);
                void *dom213e = NULL;
                EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-STEP cci-dom60-before");
                long hrDom213e = pCci213e(clsid213e, NULL, 0x1, iid213e, &dom213e);
                EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-STEP cci-dom60-after hr=0x%08lX obj=%s", (unsigned long)hrDom213e, dom213e != NULL ? "nonnull" : "null");
                long hrXml213e = -1; short ok213e = 0;
                if (hrDom213e == 0 && dom213e != NULL) {
                    typedef long (WINAPI *PFN_LoadXml213e)(void *, const wchar_t *, short *);
                    typedef wchar_t *(WINAPI *PFN_SysAlloc213e)(const wchar_t *);
                    HMODULE hOa213e = LoadLibraryW(L"oleaut32.dll");
                    PFN_SysAlloc213e pAlloc213e = hOa213e ? (PFN_SysAlloc213e)GetProcAddress(hOa213e, "SysAllocString") : NULL;
                    if (pAlloc213e) {
                        PFN_LoadXml213e pLoad213e = *(PFN_LoadXml213e *)((*(void ***)dom213e) + 65);
                        wchar_t *xml213e = pAlloc213e(L"<a/>");
                        EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-STEP loadxml-before");
                        /* Repair-208ai: run 395 -- loadXML AV'd
                         * (0xC0000005) and killed the x86 probe.
                         * SEH-guard it so the exception code is
                         * data and MEDIA217 below still runs. */
                        {
                            DWORD seh213e = 0;
                            __try {
                                hrXml213e = pLoad213e(dom213e, xml213e, &ok213e);
                            } __except (seh213e = GetExceptionCode(),
                                        EXCEPTION_EXECUTE_HANDLER) {
                                hrXml213e = (long)seh213e;
                            }
                            EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-STEP loadxml-after hr=0x%08lX ok=%d seh=0x%08lX", (unsigned long)hrXml213e, (int)ok213e, (unsigned long)seh213e);
                        }
                    }
                    if (hOa213e) FreeLibrary(hOa213e);
                    PFN_Rel213e rel213e = *(PFN_Rel213e *)((*(void ***)dom213e) + 2); rel213e(dom213e);
                }
                EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-X86MSXML60 dom=0x%08lX loadxml=0x%08lX ok=%d", (unsigned long)hrDom213e, (unsigned long)hrXml213e, (int)ok213e);
                pIid213e(L"{00000000-0000-0000-C000-000000000046}", iid213e);
                pIid213e(L"{6BF52A52-394A-11D3-B153-00C04F79FAA6}", clsid213e);
                void *wmp213e = NULL;
                EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-STEP cci-wmpocx-before");
                long hrWmp213e = pCci213e(clsid213e, NULL, 0x1, iid213e, &wmp213e);
                EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-STEP cci-wmpocx-after hr=0x%08lX obj=%s", (unsigned long)hrWmp213e, wmp213e != NULL ? "nonnull" : "null");
                EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-X86WMPOCX hr=0x%08lX obj=%s", (unsigned long)hrWmp213e, wmp213e != NULL ? "nonnull" : "null");
                if (wmp213e != NULL) { PFN_Rel213e rel213e = *(PFN_Rel213e *)((*(void ***)wmp213e) + 2); rel213e(wmp213e); }
                HMODULE hMsxml213e = LoadLibraryW(L"msxml6.dll");
                EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-X86LOAD msxml6=%s gle=%lu", hMsxml213e != NULL ? "ok" : "null", (unsigned long)GetLastError());
                if (hMsxml213e != NULL) FreeLibrary(hMsxml213e);
            }
            if (hOle213e) FreeLibrary(hOle213e);
#else
            EmitLang(f, "COM-PROBE-TF-MEDIA213E MEDIA213E-X86SKIP arch=x64");
#endif
        }
        /* Repair-208ai (MEDIA217): run 395 -- x86 DOMDocument60
         * created hr=0, loadXML AV'd 0xC0000005; 64-bit WMP
         * still shows the unspecified XML parse error even
         * though MEDIA210 (run 386) loadXML hr=0 on x64.
         * Both arches, early: SEH-guarded create+loadXML for
         * DOMDocument 3.0 and 6.0, plus a file census of the
         * msxml3/6 + resource-satellite (msxml3r/msxml6r) +
         * zh-CN MUI set in System32 and SysWOW64, so a
         * missing satellite is data, not a guess. DOM30
         * CLSID {F5078F32-C551-11D3-89B9-0000F81FE221},
         * DOM60 {88d96a05-f192-11d4-a65f-0040963251e5};
         * loadXML is vtbl 65 (run 386 x64 hr=0). */
        {
            typedef long (WINAPI *PFN_Cci217m)(const void *, void *, unsigned long, const void *, void **);
            typedef long (WINAPI *PFN_Iid217m)(const wchar_t *, void *);
            typedef unsigned long (WINAPI *PFN_Rel217m)(void *);
            typedef long (WINAPI *PFN_LoadXml217m)(void *, const wchar_t *, short *);
            typedef wchar_t *(WINAPI *PFN_SysAlloc217m)(const wchar_t *);
            const WCHAR *cls217m[2] = {
                L"{F5078F32-C551-11D3-89B9-0000F81FE221}",
                L"{88d96a05-f192-11d4-a65f-0040963251e5}" };
            const char *tag217m[2] = { "DOM30", "DOM60" };
            const WCHAR *files217m[12] = {
                L"X:\\Windows\\System32\\msxml3.dll",
                L"X:\\Windows\\System32\\msxml6.dll",
                L"X:\\Windows\\System32\\msxml3r.dll",
                L"X:\\Windows\\System32\\msxml6r.dll",
                L"X:\\Windows\\System32\\zh-CN\\msxml3r.dll.mui",
                L"X:\\Windows\\System32\\zh-CN\\msxml6r.dll.mui",
                L"X:\\Windows\\SysWOW64\\msxml3.dll",
                L"X:\\Windows\\SysWOW64\\msxml6.dll",
                L"X:\\Windows\\SysWOW64\\msxml3r.dll",
                L"X:\\Windows\\SysWOW64\\msxml6r.dll",
                L"X:\\Windows\\SysWOW64\\zh-CN\\msxml3r.dll.mui",
                L"X:\\Windows\\SysWOW64\\zh-CN\\msxml6r.dll.mui" };
            int fi217m, ci217m;
            HMODULE hOle217m = LoadLibraryW(L"ole32.dll");
            HMODULE hOa217m = LoadLibraryW(L"oleaut32.dll");
            PFN_Cci217m pCci217m = hOle217m ? (PFN_Cci217m)GetProcAddress(hOle217m, "CoCreateInstance") : NULL;
            PFN_Iid217m pIid217m = hOle217m ? (PFN_Iid217m)GetProcAddress(hOle217m, "IIDFromString") : NULL;
            PFN_SysAlloc217m pAlloc217m = hOa217m ? (PFN_SysAlloc217m)GetProcAddress(hOa217m, "SysAllocString") : NULL;
            EmitLang(f, "COM-PROBE-TF-MEDIA217 MEDIA217-ENTRY ptrsize=%u cci=%s alloc=%s",
                     (unsigned)sizeof(void *),
                     pCci217m ? "ok" : "null", pAlloc217m ? "ok" : "null");
            for (fi217m = 0; fi217m < 12; fi217m++) {
                WIN32_FILE_ATTRIBUTE_DATA fda217m;
                BOOL ok217m = GetFileAttributesExW(files217m[fi217m],
                                                   GetFileExInfoStandard,
                                                   &fda217m);
                EmitLang(f, "COM-PROBE-TF-MEDIA217 MEDIA217-FILE %ls ok=%d size=%lu gle=%lu",
                         files217m[fi217m], (int)ok217m,
                         ok217m ? (unsigned long)fda217m.nFileSizeLow : 0UL,
                         (unsigned long)GetLastError());
            }
            if (pCci217m && pIid217m && pAlloc217m) {
                for (ci217m = 0; ci217m < 2; ci217m++) {
                    unsigned char clsid217m[16], iid217m[16];
                    void *dom217m = NULL;
                    long hrDom217m, hrXml217m = -1;
                    short okXml217m = 0;
                    DWORD sehCci217m = 0, sehXml217m = 0;
                    pIid217m(L"{2933BF81-7B36-11D2-B20E-00C04F983E60}", iid217m); /* 208ak */
                    pIid217m(cls217m[ci217m], clsid217m);
                    __try {
                        hrDom217m = pCci217m(clsid217m, NULL, 0x1, iid217m, &dom217m);
                    } __except (sehCci217m = GetExceptionCode(),
                                EXCEPTION_EXECUTE_HANDLER) {
                        hrDom217m = (long)sehCci217m;
                    }
                    if (hrDom217m == 0 && dom217m != NULL) {
                        PFN_LoadXml217m pLoad217m =
                            *(PFN_LoadXml217m *)((*(void ***)dom217m) + 65);
                        wchar_t *xml217m = pAlloc217m(L"<a/>");
                        __try {
                            hrXml217m = pLoad217m(dom217m, xml217m, &okXml217m);
                        } __except (sehXml217m = GetExceptionCode(),
                                    EXCEPTION_EXECUTE_HANDLER) {
                            hrXml217m = (long)sehXml217m;
                        }
                        {
                            PFN_Rel217m rel217m =
                                *(PFN_Rel217m *)((*(void ***)dom217m) + 2);
                            DWORD sehRel217m = 0;
                            __try {
                                rel217m(dom217m);
                            } __except (sehRel217m = GetExceptionCode(),
                                        EXCEPTION_EXECUTE_HANDLER) {
                            }
                            if (sehRel217m != 0) {
                                EmitLang(f, "COM-PROBE-TF-MEDIA217 MEDIA217-%s release-seh=0x%08lX",
                                         tag217m[ci217m],
                                         (unsigned long)sehRel217m);
                            }
                        }
                    }
                    EmitLang(f, "COM-PROBE-TF-MEDIA217 MEDIA217-%s dom=0x%08lX loadxml=0x%08lX ok=%d sehcci=0x%08lX sehxml=0x%08lX",
                             tag217m[ci217m], (unsigned long)hrDom217m,
                             (unsigned long)hrXml217m, (int)okXml217m,
                             (unsigned long)sehCci217m,
                             (unsigned long)sehXml217m);
                }
            }
            if (hOa217m) FreeLibrary(hOa217m);
            if (hOle217m) FreeLibrary(hOle217m);
        }
        /* Repair-208aj: MEDIA218/SPP218 in the main flow too
         * (second sample; the early media218 mode run is the
         * rescue-guaranteed one). */
        RunMedia218(f);
        RunSpp218(f);
        RunSpp219(f); /* 208ak */
        /* Repair-14 B, DWM arm (see header): LanguageBar is E_FAIL
         * while ClassicLangBar is S_OK, and msutb.dll delay-loads
         * dwmapi.dll -- report whether DWM composition is live at
         * probe time. Dynamically loaded (no dwmapi.lib link) so a
         * missing dwmapi.dll is data, not a link failure. */
        {
            typedef HRESULT (WINAPI *PFN_DwmIsCompositionEnabled)(BOOL *pfEnabled);
            HMODULE hDwm = LoadLibraryA("dwmapi.dll");
            if (hDwm != NULL) {
                PFN_DwmIsCompositionEnabled pfn = (PFN_DwmIsCompositionEnabled)
                    GetProcAddress(hDwm, "DwmIsCompositionEnabled");
                if (pfn != NULL) {
                    BOOL enabled = FALSE;
                    HRESULT hrDwm = pfn(&enabled);
                    printf("COM-PROBE-DWM composition=%d hr=0x%08X (%d) %s\n",
                           enabled ? 1 : 0,
                           (unsigned int)hrDwm, (int)hrDwm, HrName(hrDwm));
                    if (f != NULL) {
                        fprintf(f, "COM-PROBE-DWM composition=%d hr=0x%08X (%d) %s\n",
                                enabled ? 1 : 0,
                                (unsigned int)hrDwm, (int)hrDwm, HrName(hrDwm));
                    }
                } else {
                    DWORD gle = GetLastError();
                    printf("COM-PROBE-DWM ERR proc-missing gle=0x%08X (%u)\n",
                           (unsigned int)gle, (unsigned int)gle);
                    if (f != NULL) {
                        fprintf(f, "COM-PROBE-DWM ERR proc-missing gle=0x%08X (%u)\n",
                                (unsigned int)gle, (unsigned int)gle);
                    }
                }
                /* Repair-17 C: dwm.exe census + blur mechanism probe
                 * (see header) -- same loaded dwmapi.dll, freed below.
                 * Runs even when DwmIsCompositionEnabled itself was
                 * missing: the census and the blur call are independent
                 * evidence. */
                ReportDwmExtras(f, hDwm);
                FreeLibrary(hDwm);
            } else {
                DWORD gle = GetLastError();
                printf("COM-PROBE-DWM ERR dwmapi-load gle=0x%08X (%u)\n",
                       (unsigned int)gle, (unsigned int)gle);
                if (f != NULL) {
                    fprintf(f, "COM-PROBE-DWM ERR dwmapi-load gle=0x%08X (%u)\n",
                            (unsigned int)gle, (unsigned int)gle);
                }
            }
        }
        for (i = 0; i < sizeof(kEntries) / sizeof(kEntries[0]); ++i) {
            const ProbeEntry *e = &kEntries[i];
            IUnknown *unk = NULL;
            HRESULT hr;
            /* Repair-14 D: the audio-client path runs after the four
             * in-proc probes and BEFORE the TIP entry (the only
             * CLSCTX_LOCAL_SERVER one), so an out-of-proc stall on
             * the TIP can never delay the audio verdict. */
            if (e->ctx == CLSCTX_LOCAL_SERVER) {
                RunAudioClientProbe(f);
                /* Repair-43 C: LanguageBar forensics after the
                 * four in-proc probes (both twins' CoCreate
                 * results already on record), before the TIP. */
                RunLangBarForensics(f);
            }
            if (e->ctx == CLSCTX_INPROC_SERVER &&
                (strcmp(e->tag, "ClassicLangBar") == 0 ||
                 strcmp(e->tag, "LanguageBar") == 0)) {
                ReportMods(f, "BEFORE", e->tag);
            }
            hr = CoCreateInstance(&e->clsid, NULL, e->ctx,
                                          &kIID_IUnknown, (void **)&unk);
            if (SUCCEEDED(hr)) {
                ++ok;
                if (unk != NULL) { unk->lpVtbl->Release(unk); }
            } else {
                ++err;
            }
            ReportLine(stdout, "COM-PROBE", e, hr);
            if (f != NULL) { ReportLine(f, "COM-PROBE", e, hr); }
            if (e->ctx == CLSCTX_INPROC_SERVER &&
                (strcmp(e->tag, "ClassicLangBar") == 0 ||
                 strcmp(e->tag, "LanguageBar") == 0)) {
                ReportMods(f, "AFTER", e->tag);
            }
            /* Repair-14 B, IDispatch arm: same CLSID, same context,
             * but the interface the script engines actually request.
             * Released through the IUnknown pointer: IDispatch shares
             * IUnknown's first three vtbl slots (QueryInterface /
             * AddRef / Release), so no extra header or type is needed.
             * The TIP entry reuses its already-running local server. */
            {
                IUnknown *disp = NULL;
                HRESULT hrDisp = CoCreateInstance(&e->clsid, NULL, e->ctx,
                                                  &kIID_IDispatch, (void **)&disp);
                if (SUCCEEDED(hrDisp)) {
                    ++okDisp;
                    if (disp != NULL) { disp->lpVtbl->Release(disp); }
                } else {
                    ++errDisp;
                }
                ReportLine(stdout, "COM-PROBE-IDISPATCH", e, hrDisp);
                if (f != NULL) { ReportLine(f, "COM-PROBE-IDISPATCH", e, hrDisp); }
            }
        }
        /* Repair-145: run 280 blanket discrimination --
         * with IMPERSONATE set, CIMWin32 queries succeed
         * and the SPP class returns 0xC0020036 (store
         * uninitialized) instead of provider load failure.
         * The WMI path is open; drive the native
         * InstallLicense method with the issuance license
         * (script-engine /rilc dies at 429 in this PE). */
        {
            EmitLang(f, "COM-PROBE-WMI install145 begin");
            static const GUID kClsidWbemLoc145 = {
                0x4590F811, 0x1D3A, 0x11D0,
                {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
            static const GUID kIidWbemLoc145 = {
                0xDC12A687, 0x737F, 0x11CF,
                {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
            void *loc5 = NULL;
            HRESULT hr5 = CoCreateInstance(&kClsidWbemLoc145, NULL,
                CLSCTX_INPROC_SERVER, &kIidWbemLoc145, &loc5);
            EmitLang(f, "COM-PROBE-WMI install145 locator %s hr=0x%08X %s",
                     SUCCEEDED(hr5) ? "OK" : "ERR",
                     (unsigned int)hr5, HrName(hr5));
            if (SUCCEEDED(hr5) && loc5 != NULL) {
                void **lvtbl5 = *(void ***)loc5;
                void *ns5 = NULL;
                typedef HRESULT (WINAPI *PFN_Connect145)(
                    void *, const WCHAR *, const WCHAR *,
                    const WCHAR *, const WCHAR *, LONG,
                    const WCHAR *, void *, void **);
                typedef HRESULT (WINAPI *PFN_ExecQuery145)(
                    void *, const WCHAR *, const WCHAR *, LONG,
                    void *, void **);
                typedef HRESULT (WINAPI *PFN_Next145)(
                    void *, LONG, ULONG, void **, ULONG *);
                typedef HRESULT (WINAPI *PFN_Get145)(
                    void *, const WCHAR *, LONG, VARIANT *,
                    LONG *, LONG *);
                typedef HRESULT (WINAPI *PFN_GetMethod145)(
                    void *, const WCHAR *, LONG, void **, void **);
                typedef HRESULT (WINAPI *PFN_Spawn145)(
                    void *, LONG, void **);
                typedef HRESULT (WINAPI *PFN_Put145)(
                    void *, const WCHAR *, LONG, VARIANT *, LONG);
                typedef HRESULT (WINAPI *PFN_ExecMethod145)(
                    void *, const WCHAR *, const WCHAR *, LONG,
                    void *, void *, void **);
                hr5 = ((PFN_Connect145)lvtbl5[3])(loc5, L"ROOT\\CIMV2",
                    NULL, NULL, NULL, 0, NULL, NULL, &ns5);
                EmitLang(f, "COM-PROBE-WMI install145 connect %s hr=0x%08X %s",
                         SUCCEEDED(hr5) ? "OK" : "ERR",
                         (unsigned int)hr5, HrName(hr5));
                if (SUCCEEDED(hr5) && ns5 != NULL) {
                    void **svtbl5 = *(void ***)ns5;
                    void *en5 = NULL;
                    CoSetProxyBlanket((IUnknown *)ns5,
                        0xFFFFFFFF, 0xFFFFFFFF, NULL, 2, 3, NULL, 0);
                    hr5 = ((PFN_ExecQuery145)svtbl5[20])(ns5, L"WQL",
                        L"SELECT * FROM SoftwareLicensingService",
                        0x20, NULL, &en5);
                    EmitLang(f, "COM-PROBE-WMI install145 query %s hr=0x%08X %s",
                             SUCCEEDED(hr5) ? "OK" : "ERR",
                             (unsigned int)hr5, HrName(hr5));
                    /* Repair-154: run 290 query ERR
                     * 0xC0020036 -- instance enumeration
                     * itself is refused while the store is
                     * uninitialized, so InstallLicense was
                     * never reached. Bypass enumeration:
                     * GetObject the class, spawn the method
                     * input from the class definition, and
                     * ExecMethod on the class path. Also
                     * try CreateInstanceEnum as a second
                     * enumeration route. */
                    {
                        typedef HRESULT (WINAPI *PFN_GetObject154)(
                            void *, const WCHAR *, LONG, void *, void **, void **);
                        typedef HRESULT (WINAPI *PFN_CreateEnum154)(
                            void *, const WCHAR *, LONG, void *, void **);
                        void *cls154 = NULL;
                        HRESULT hr6 = ((PFN_GetObject154)svtbl5[6])(ns5,
                            L"SoftwareLicensingService", 0, NULL, &cls154, NULL);
                        EmitLang(f, "COM-PROBE-WMI install145 getclass %s hr=0x%08X %s",
                                 SUCCEEDED(hr6) ? "OK" : "ERR",
                                 (unsigned int)hr6, HrName(hr6));
                        if (SUCCEEDED(hr6) && cls154 != NULL) {
                            void **cvtbl154 = *(void ***)cls154;
                            void *incls154 = NULL;
                            void *inparams154 = NULL;
                            hr6 = ((PFN_GetMethod145)cvtbl154[19])(cls154,
                                L"InstallLicense", 0, &incls154, NULL);
                            EmitLang(f, "COM-PROBE-WMI install145 getmethod2 %s hr=0x%08X %s",
                                     SUCCEEDED(hr6) ? "OK" : "ERR",
                                     (unsigned int)hr6, HrName(hr6));
                            if (SUCCEEDED(hr6) && incls154 != NULL) {
                                void **ivtbl154 = *(void ***)incls154;
                                hr6 = ((PFN_Spawn145)ivtbl154[15])(incls154, 0, &inparams154);
                                if (SUCCEEDED(hr6) && inparams154 != NULL) {
                                    void **pvtbl154 = *(void ***)inparams154;
                                    HANDLE hf154 = CreateFileW(
                                        L"X:\\Windows\\System32\\spp\\tokens\\issuance\\client-issuance-stil.xrm-ms",
                                        GENERIC_READ, FILE_SHARE_READ, NULL,
                                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                                    if (hf154 != INVALID_HANDLE_VALUE) {
                                        DWORD fsz154 = GetFileSize(hf154, NULL);
                                        char *buf154 = (char *)HeapAlloc(GetProcessHeap(), 0, fsz154 + 2);
                                        DWORD rd154 = 0;
                                        if (buf154 != NULL && ReadFile(hf154, buf154, fsz154, &rd154, NULL)) {
                                            int wlen154 = MultiByteToWideChar(CP_UTF8, 0, buf154, (int)rd154, NULL, 0);
                                            WCHAR *wbuf154 = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (wlen154 + 1) * sizeof(WCHAR));
                                            if (wbuf154 != NULL) {
                                                VARIANT vlic154;
                                                void *out154 = NULL;
                                                MultiByteToWideChar(CP_UTF8, 0, buf154, (int)rd154, wbuf154, wlen154);
                                                wbuf154[wlen154] = 0;
                                                VariantInit(&vlic154);
                                                vlic154.vt = VT_BSTR;
                                                vlic154.bstrVal = SysAllocString(wbuf154);
                                                hr6 = ((PFN_Put145)pvtbl154[5])(inparams154, L"License", 0, &vlic154, 0);
                                                EmitLang(f, "COM-PROBE-WMI install145 put2 %s hr=0x%08X %s bytes=%lu",
                                                         SUCCEEDED(hr6) ? "OK" : "ERR",
                                                         (unsigned int)hr6, HrName(hr6), rd154);
                                                if (SUCCEEDED(hr6)) {
                                                    hr6 = ((PFN_ExecMethod145)svtbl5[24])(ns5,
                                                        L"SoftwareLicensingService", L"InstallLicense",
                                                        0, NULL, inparams154, &out154);
                                                    EmitLang(f, "COM-PROBE-WMI install145 exec2 %s hr=0x%08X %s out=%s",
                                                             SUCCEEDED(hr6) ? "OK" : "ERR",
                                                             (unsigned int)hr6, HrName(hr6),
                                                             out154 != NULL ? "nonnull" : "null");
                                                    if (out154 != NULL) {
                                                        void **ovtbl154 = *(void ***)out154;
                                                        VARIANT vret154;
                                                        VariantInit(&vret154);
                                                        if (SUCCEEDED(((PFN_Get145)ovtbl154[4])(out154, L"ReturnValue", 0, &vret154, NULL, NULL)) && vret154.vt == VT_I4) {
                                                            EmitLang(f, "COM-PROBE-WMI install145 retval2=%ld", vret154.lVal);
                                                        }
                                                        VariantClear(&vret154);
                                                        ((IUnknown *)out154)->lpVtbl->Release((IUnknown *)out154);
                                                    }
                                                }
                                                VariantClear(&vlic154);
                                                HeapFree(GetProcessHeap(), 0, wbuf154);
                                            }
                                        }
                                        if (buf154 != NULL) HeapFree(GetProcessHeap(), 0, buf154);
                                        CloseHandle(hf154);
                                    } else {
                                        EmitLang(f, "COM-PROBE-WMI install145 licensefile2 ERR gle=%lu", GetLastError());
                                    }
                                    ((IUnknown *)inparams154)->lpVtbl->Release((IUnknown *)inparams154);
                                }
                                ((IUnknown *)incls154)->lpVtbl->Release((IUnknown *)incls154);
                            }
                            ((IUnknown *)cls154)->lpVtbl->Release((IUnknown *)cls154);
                        }
                        {
                            void *en154 = NULL;
                            HRESULT hr7 = ((PFN_CreateEnum154)svtbl5[18])(ns5,
                                L"SoftwareLicensingService", 0x20, NULL, &en154);
                            EmitLang(f, "COM-PROBE-WMI install145 enum145 %s hr=0x%08X %s",
                                     SUCCEEDED(hr7) ? "OK" : "ERR",
                                     (unsigned int)hr7, HrName(hr7));
                            if (SUCCEEDED(hr7) && en154 != NULL) {
                                void **evtbl154 = *(void ***)en154;
                                void *inst154 = NULL;
                                ULONG got154 = 0;
                                hr7 = ((PFN_Next145)evtbl154[4])(en154, 10000, 1, &inst154, &got154);
                                EmitLang(f, "COM-PROBE-WMI install145 enumnext145 %s hr=0x%08X %s got=%lu",
                                         SUCCEEDED(hr7) && got154 == 1 ? "OK" : "ERR",
                                         (unsigned int)hr7, HrName(hr7), got154);
                                if (inst154 != NULL) ((IUnknown *)inst154)->lpVtbl->Release((IUnknown *)inst154);
                                ((IUnknown *)en154)->lpVtbl->Release((IUnknown *)en154);
                            }
                        }
                    }
                    if (SUCCEEDED(hr5) && en5 != NULL) {
                        void **evtbl = *(void ***)en5;
                        void *inst = NULL;
                        ULONG got = 0;
                        hr5 = ((PFN_Next145)evtbl[4])(en5, 10000, 1,
                            &inst, &got);
                        EmitLang(f, "COM-PROBE-WMI install145 next %s hr=0x%08X %s got=%lu",
                                 SUCCEEDED(hr5) && got == 1 ? "OK" : "ERR",
                                 (unsigned int)hr5, HrName(hr5), got);
                        if (SUCCEEDED(hr5) && got == 1 && inst != NULL) {
                            void **ivtbl = *(void ***)inst;
                            VARIANT vpath;
                            VariantInit(&vpath);
                            hr5 = ((PFN_Get145)ivtbl[4])(inst, L"__PATH",
                                0, &vpath, NULL, NULL);
                            if (SUCCEEDED(hr5) && vpath.vt == VT_BSTR) {
                                void *incls = NULL;
                                void *inparams = NULL;
                                hr5 = ((PFN_GetMethod145)ivtbl[19])(inst,
                                    L"InstallLicense", 0, &incls, NULL);
                                EmitLang(f, "COM-PROBE-WMI install145 getmethod %s hr=0x%08X %s",
                                         SUCCEEDED(hr5) ? "OK" : "ERR",
                                         (unsigned int)hr5, HrName(hr5));
                                if (SUCCEEDED(hr5) && incls != NULL) {
                                    void **cvtbl = *(void ***)incls;
                                    hr5 = ((PFN_Spawn145)cvtbl[15])(incls,
                                        0, &inparams);
                                    if (SUCCEEDED(hr5) && inparams != NULL) {
                                        void **pvtbl = *(void ***)inparams;
                                        /* Read the issuance license
                                         * and put it as the License
                                         * in-parameter. */
                                        HANDLE hf = CreateFileW(
                                            L"X:\\Windows\\System32\\spp\\tokens\\issuance\\client-issuance-stil.xrm-ms",
                                            GENERIC_READ, FILE_SHARE_READ,
                                            NULL, OPEN_EXISTING,
                                            FILE_ATTRIBUTE_NORMAL, NULL);
                                        if (hf != INVALID_HANDLE_VALUE) {
                                            DWORD fsz = GetFileSize(hf, NULL);
                                            char *buf = (char *)HeapAlloc(
                                                GetProcessHeap(), 0, fsz + 2);
                                            DWORD rd = 0;
                                            if (buf != NULL && ReadFile(hf, buf, fsz, &rd, NULL)) {
                                                int wlen = MultiByteToWideChar(
                                                    CP_UTF8, 0, buf, (int)rd, NULL, 0);
                                                WCHAR *wbuf = (WCHAR *)HeapAlloc(
                                                    GetProcessHeap(), 0,
                                                    (wlen + 1) * sizeof(WCHAR));
                                                if (wbuf != NULL) {
                                                    VARIANT vlic;
                                                    void *outp = NULL;
                                                    MultiByteToWideChar(CP_UTF8, 0,
                                                        buf, (int)rd, wbuf, wlen);
                                                    wbuf[wlen] = 0;
                                                    VariantInit(&vlic);
                                                    vlic.vt = VT_BSTR;
                                                    vlic.bstrVal = SysAllocString(wbuf);
                                                    hr5 = ((PFN_Put145)pvtbl[5])(inparams,
                                                        L"License", 0, &vlic, 0);
                                                    EmitLang(f, "COM-PROBE-WMI install145 put %s hr=0x%08X %s bytes=%lu",
                                                             SUCCEEDED(hr5) ? "OK" : "ERR",
                                                             (unsigned int)hr5, HrName(hr5), rd);
                                                    if (SUCCEEDED(hr5)) {
                                                        hr5 = ((PFN_ExecMethod145)svtbl5[24])(ns5,
                                                            vpath.bstrVal, L"InstallLicense",
                                                            0, NULL, inparams, &outp);
                                                        EmitLang(f, "COM-PROBE-WMI install145 exec %s hr=0x%08X %s out=%s",
                                                                 SUCCEEDED(hr5) ? "OK" : "ERR",
                                                                 (unsigned int)hr5, HrName(hr5),
                                                                 outp != NULL ? "nonnull" : "null");
                                                        if (outp != NULL) {
                                                            void **ovtbl = *(void ***)outp;
                                                            VARIANT vret;
                                                            VariantInit(&vret);
                                                            if (SUCCEEDED(((PFN_Get145)ovtbl[4])(outp,
                                                                    L"ReturnValue", 0, &vret, NULL, NULL))
                                                                && vret.vt == VT_I4) {
                                                                EmitLang(f, "COM-PROBE-WMI install145 retval=%ld",
                                                                         vret.lVal);
                                                            }
                                                            VariantClear(&vret);
                                                            ((IUnknown *)outp)->lpVtbl->Release((IUnknown *)outp);
                                                        }
                                                    }
                                                    VariantClear(&vlic);
                                                    HeapFree(GetProcessHeap(), 0, wbuf);
                                                }
                                            }
                                            if (buf != NULL)
                                                HeapFree(GetProcessHeap(), 0, buf);
                                            CloseHandle(hf);
                                        } else {
                                            EmitLang(f, "COM-PROBE-WMI install145 licensefile ERR gle=%lu",
                                                     GetLastError());
                                        }
                                        ((IUnknown *)inparams)->lpVtbl->Release((IUnknown *)inparams);
                                    }
                                    ((IUnknown *)incls)->lpVtbl->Release((IUnknown *)incls);
                                }
                            }
                            VariantClear(&vpath);
                            ((IUnknown *)inst)->lpVtbl->Release((IUnknown *)inst);
                        }
                        ((IUnknown *)en5)->lpVtbl->Release((IUnknown *)en5);
                    }
                    /* Repair-154: direct SLC route. SLOpen
                     * + SLInstallLicense (path-based) skips
                     * the WMI provider entirely; if SLOpen
                     * itself returns 0xC0020036 the refusal
                     * sits inside sppsvc's service init,
                     * not in the provider. Then re-query
                     * to see whether any route initialized
                     * the store. */
                    {
                        HMODULE hSlc = LoadLibraryW(L"slc.dll");
                        EmitLang(f, "COM-PROBE-WMI slc145 load %s gle=%lu",
                                 hSlc != NULL ? "OK" : "ERR", GetLastError());
                        if (hSlc != NULL) {
                            typedef HRESULT (WINAPI *PFN_SLOpen154)(void **);
                            typedef HRESULT (WINAPI *PFN_SLInstall154)(void *, const WCHAR *);
                            typedef HRESULT (WINAPI *PFN_SLClose154)(void *);
                            PFN_SLOpen154 pOpen = (PFN_SLOpen154)GetProcAddress(hSlc, "SLOpen");
                            PFN_SLInstall154 pInst = (PFN_SLInstall154)GetProcAddress(hSlc, "SLInstallLicense");
                            PFN_SLClose154 pClose = (PFN_SLClose154)GetProcAddress(hSlc, "SLClose");
                            EmitLang(f, "COM-PROBE-WMI slc145 procs open=%s install=%s close=%s",
                                     pOpen != NULL ? "OK" : "ERR",
                                     pInst != NULL ? "OK" : "ERR",
                                     pClose != NULL ? "OK" : "ERR");
                            if (pOpen != NULL) {
                                void *hslc = NULL;
                                HRESULT hr8 = pOpen(&hslc);
                                EmitLang(f, "COM-PROBE-WMI slc145 slopen145 %s hr=0x%08X %s",
                                         SUCCEEDED(hr8) ? "OK" : "ERR",
                                         (unsigned int)hr8, HrName(hr8));
                                if (SUCCEEDED(hr8) && hslc != NULL && pInst != NULL) {
                                    hr8 = pInst(hslc, L"X:\\Windows\\System32\\spp\\tokens\\issuance\\client-issuance-stil.xrm-ms");
                                    EmitLang(f, "COM-PROBE-WMI slc145 slinstall145 %s hr=0x%08X %s",
                                             SUCCEEDED(hr8) ? "OK" : "ERR",
                                             (unsigned int)hr8, HrName(hr8));
                                    {
                                        WIN32_FIND_DATAW fd154;
                                        HANDLE hFind = FindFirstFileW(L"X:\\Windows\\System32\\spp\\tokens\\skus\\Professional\\*.xrm-ms", &fd154);
                                        if (hFind != INVALID_HANDLE_VALUE) {
                                            WCHAR skuPath[512];
                                            wsprintfW(skuPath, L"X:\\Windows\\System32\\spp\\tokens\\skus\\Professional\\%s", fd154.cFileName);
                                            hr8 = pInst(hslc, skuPath);
                                            EmitLang(f, "COM-PROBE-WMI slc145 slsku145 %s hr=0x%08X %s",
                                                     SUCCEEDED(hr8) ? "OK" : "ERR",
                                                     (unsigned int)hr8, HrName(hr8));
                                            FindClose(hFind);
                                        } else {
                                            EmitLang(f, "COM-PROBE-WMI slc145 slsku145 ERR gle=%lu", GetLastError());
                                        }
                                    }
                                }
                                if (hslc != NULL && pClose != NULL) pClose(hslc);
                            }
                            FreeLibrary(hSlc);
                        }
                    }
                    {
                        void *en9 = NULL;
                        HRESULT hr9 = ((PFN_ExecQuery145)svtbl5[20])(ns5, L"WQL",
                            L"SELECT * FROM SoftwareLicensingService", 0x20, NULL, &en9);
                        EmitLang(f, "COM-PROBE-WMI install145 query2 %s hr=0x%08X %s",
                                 SUCCEEDED(hr9) ? "OK" : "ERR",
                                 (unsigned int)hr9, HrName(hr9));
                        if (en9 != NULL) ((IUnknown *)en9)->lpVtbl->Release((IUnknown *)en9);
                    }
                    ((IUnknown *)ns5)->lpVtbl->Release((IUnknown *)ns5);
                }
                ((IUnknown *)loc5)->lpVtbl->Release((IUnknown *)loc5);
            }
        }
        /* Repair-143: repeat the WMI verdict lines at the
         * end of the probe output. The first emission sits
         * mid-output where the Word error dialog overlays
         * the pager console in the captured pages (run
         * 278); the repeat lands on later pages. */
        {
            static const GUID kClsidWbemLoc143 = {
                0x4590F811, 0x1D3A, 0x11D0,
                {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
            static const GUID kIidWbemLoc143 = {
                0xDC12A687, 0x737F, 0x11CF,
                {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
            void *loc3 = NULL;
            HRESULT hr3 = CoCreateInstance(&kClsidWbemLoc143, NULL,
                CLSCTX_INPROC_SERVER, &kIidWbemLoc143, &loc3);
            if (SUCCEEDED(hr3) && loc3 != NULL) {
                void **lvtbl = *(void ***)loc3;
                void *ns3 = NULL;
                typedef HRESULT (WINAPI *PFN_Connect143)(
                    void *, const WCHAR *, const WCHAR *,
                    const WCHAR *, const WCHAR *, LONG,
                    const WCHAR *, void *, void **);
                typedef HRESULT (WINAPI *PFN_ExecQuery143)(
                    void *, const WCHAR *, const WCHAR *, LONG,
                    void *, void **);
                hr3 = ((PFN_Connect143)lvtbl[3])(loc3, L"ROOT\\CIMV2",
                    NULL, NULL, NULL, 0, NULL, NULL, &ns3);
                if (SUCCEEDED(hr3) && ns3 != NULL) {
                    void **svtbl3 = *(void ***)ns3;
                    static const WCHAR *kRep143[3] = {
                        L"SELECT * FROM SoftwareLicensingService",
                        L"SELECT UUID FROM Win32_ComputerSystemProduct",
                        L"SELECT Caption FROM Win32_OperatingSystem"};
                    int ri;
                    for (ri = 0; ri < 3; ri++) {
                        void *ren = NULL;
                        hr3 = ((PFN_ExecQuery143)svtbl3[20])(ns3, L"WQL",
                            kRep143[ri],
                            0x20 /*WBEM_FLAG_FORWARD_ONLY*/, NULL, &ren);
                        EmitLang(f, "COM-PROBE-WMI-REPEAT143 idx=%d %s hr=0x%08X %s enum=%s",
                                 ri, SUCCEEDED(hr3) ? "OK" : "ERR",
                                 (unsigned int)hr3, HrName(hr3),
                                 ren != NULL ? "nonnull" : "null");
                        if (ren != NULL)
                            ((IUnknown *)ren)->lpVtbl->Release((IUnknown *)ren);
                    }
                    ((IUnknown *)ns3)->lpVtbl->Release((IUnknown *)ns3);
                }
                /* Repair-151: run 287 -- execution stops
                 * between REPEAT143's releases and the next
                 * block's first emit. Leak loc3 instead of
                 * releasing it and mark the spot. */
                EmitLang(f, "COM-PROBE-WMI repeatdone151");
            }
        }
        /* Repair-144: run 279 frame evidence -- the namespace
         * DACL grants Authenticated Users (S-1-5-11) and the
         * widen succeeded, yet provider ExecQuery still
         * returns ACCESS_DENIED while GetObject works. That
         * split matches a missing proxy-blanket impersonation
         * level: intrinsic classes answer at IDENTIFY,
         * provider-backed queries require IMPERSONATE. Set
         * the blanket and re-query. */
        {
            static const GUID kClsidWbemLoc144 = {
                0x4590F811, 0x1D3A, 0x11D0,
                {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
            static const GUID kIidWbemLoc144 = {
                0xDC12A687, 0x737F, 0x11CF,
                {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
            void *loc4 = NULL;
            HRESULT hr4 = CoCreateInstance(&kClsidWbemLoc144, NULL,
                CLSCTX_INPROC_SERVER, &kIidWbemLoc144, &loc4);
            if (SUCCEEDED(hr4) && loc4 != NULL) {
                void **lvtbl4 = *(void ***)loc4;
                void *ns4 = NULL;
                typedef HRESULT (WINAPI *PFN_Connect144)(
                    void *, const WCHAR *, const WCHAR *,
                    const WCHAR *, const WCHAR *, LONG,
                    const WCHAR *, void *, void **);
                typedef HRESULT (WINAPI *PFN_ExecQuery144)(
                    void *, const WCHAR *, const WCHAR *, LONG,
                    void *, void **);
                hr4 = ((PFN_Connect144)lvtbl4[3])(loc4, L"ROOT\\CIMV2",
                    NULL, NULL, NULL, 0, NULL, NULL, &ns4);
                if (SUCCEEDED(hr4) && ns4 != NULL) {
                    void **svtbl4 = *(void ***)ns4;
                    hr4 = CoSetProxyBlanket((IUnknown *)ns4,
                        0xFFFFFFFF /*RPC_C_AUTHN_DEFAULT*/,
                        0xFFFFFFFF /*RPC_C_AUTHZ_DEFAULT*/, NULL,
                        2 /*RPC_C_AUTHN_LEVEL_CALL*/,
                        3 /*RPC_C_IMP_LEVEL_IMPERSONATE*/, NULL,
                        0 /*EOAC_NONE*/);
                    EmitLang(f, "COM-PROBE-WMI blanket144 %s hr=0x%08X %s",
                             SUCCEEDED(hr4) ? "OK" : "ERR",
                             (unsigned int)hr4, HrName(hr4));
                    {
                        static const WCHAR *kRep144[3] = {
                            L"SELECT * FROM SoftwareLicensingService",
                            L"SELECT UUID FROM Win32_ComputerSystemProduct",
                            L"SELECT Caption FROM Win32_OperatingSystem"};
                        int ri;
                        for (ri = 0; ri < 3; ri++) {
                            void *ren = NULL;
                            hr4 = ((PFN_ExecQuery144)svtbl4[20])(ns4, L"WQL",
                                kRep144[ri],
                                0x20 /*WBEM_FLAG_FORWARD_ONLY*/, NULL, &ren);
                            EmitLang(f, "COM-PROBE-WMI blanketq144 idx=%d %s hr=0x%08X %s enum=%s",
                                     ri, SUCCEEDED(hr4) ? "OK" : "ERR",
                                     (unsigned int)hr4, HrName(hr4),
                                     ren != NULL ? "nonnull" : "null");
                            if (ren != NULL)
                                ((IUnknown *)ren)->lpVtbl->Release((IUnknown *)ren);
                        }
                    }
                    ((IUnknown *)ns4)->lpVtbl->Release((IUnknown *)ns4);
                }
                ((IUnknown *)loc4)->lpVtbl->Release((IUnknown *)loc4);
            }
            EmitLang(f, "COM-PROBE-WMI blanketdone149");
        }
        /* Repair-162: HWID input census. sppsvc token-store
         * creation binds the store to a hardware ID built from
         * SMBIOS/disk/MAC/CPU values read through WMI. SLOpen
         * still returns 0xC0020036 after the sppsvc restart
         * (run 292), so read back every HWID component the
         * way sppsvc would (blanket + ExecQuery + property
         * Get) and name any empty/error component. */
        {
            static const GUID kClsidWbemLoc162 = {
                0x4590F811, 0x1D3A, 0x11D0,
                {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
            static const GUID kIidWbemLoc162 = {
                0xDC12A687, 0x737F, 0x11CF,
                {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}};
            static const WCHAR *kHwid162[6][3] = {
                {L"uuid", L"SELECT UUID FROM Win32_ComputerSystemProduct", L"UUID"},
                {L"board", L"SELECT SerialNumber FROM Win32_BaseBoard", L"SerialNumber"},
                {L"bios", L"SELECT SerialNumber FROM Win32_BIOS", L"SerialNumber"},
                {L"disk", L"SELECT SerialNumber FROM Win32_DiskDrive", L"SerialNumber"},
                {L"mac", L"SELECT MACAddress FROM Win32_NetworkAdapter WHERE MACAddress IS NOT NULL", L"MACAddress"},
                {L"cpu", L"SELECT ProcessorId FROM Win32_Processor", L"ProcessorId"}};
            void *loc5 = NULL;
            HRESULT hr5 = CoCreateInstance(&kClsidWbemLoc162, NULL,
                CLSCTX_INPROC_SERVER, &kIidWbemLoc162, &loc5);
            EmitLang(f, "COM-PROBE-WMI hwid162 begin");
            if (SUCCEEDED(hr5) && loc5 != NULL) {
                void **lvtbl5 = *(void ***)loc5;
                void *ns5 = NULL;
                typedef HRESULT (WINAPI *PFN_Connect162)(
                    void *, const WCHAR *, const WCHAR *,
                    const WCHAR *, const WCHAR *, LONG,
                    const WCHAR *, void *, void **);
                typedef HRESULT (WINAPI *PFN_ExecQuery162)(
                    void *, const WCHAR *, const WCHAR *, LONG,
                    void *, void **);
                typedef HRESULT (WINAPI *PFN_Next162)(
                    void *, LONG, ULONG, void **, ULONG *);
                typedef HRESULT (WINAPI *PFN_Get162)(
                    void *, const WCHAR *, LONG, VARIANT *,
                    LONG *, LONG *);
                hr5 = ((PFN_Connect162)lvtbl5[3])(loc5, L"ROOT\\CIMV2",
                    NULL, NULL, NULL, 0, NULL, NULL, &ns5);
                if (SUCCEEDED(hr5) && ns5 != NULL) {
                    void **svtbl5 = *(void ***)ns5;
                    int hi;
                    CoSetProxyBlanket((IUnknown *)ns5,
                        0xFFFFFFFF, 0xFFFFFFFF, NULL, 2, 3, NULL, 0);
                    for (hi = 0; hi < 6; hi++) {
                        void *en5 = NULL;
                        void *obj5 = NULL;
                        ULONG got5 = 0;
                        VARIANT var5;
                        char val5[64];
                        hr5 = ((PFN_ExecQuery162)svtbl5[20])(ns5, L"WQL",
                            kHwid162[hi][1], 0x20, NULL, &en5);
                        EmitLang(f, "COM-PROBE-WMI hwid162 %ls step=query hr=0x%08X enum=%s",
                                 kHwid162[hi][0], (unsigned int)hr5,
                                 en5 != NULL ? "nonnull" : "null");
                        val5[0] = '\0';
                        if (SUCCEEDED(hr5) && en5 != NULL) {
                            void **evtbl5 = *(void ***)en5;
                            /* Repair-175: IEnumWbemClassObject::Next is vtbl[4]
                             * (Reset is [3]); run 318 step=next
                             * 0x80041016 was Reset called as Next.
                             * Repair-168: run 299 all six hwid162
                             * ERR 0x80041016 (WBEM_E_INVALID_OPERATION)
                             * while blanketq144 ExecQuery on the same
                             * query was OK. The enumerator/object are
                             * separate proxies: the blanket set on ns5
                             * does not cover Next/Get. Blanket each. */
                            CoSetProxyBlanket((IUnknown *)en5,
                                0xFFFFFFFF, 0xFFFFFFFF, NULL, 2, 3, NULL, 0);
                            hr5 = ((PFN_Next162)evtbl5[4])(en5, 5000, 1,
                                &obj5, &got5);
                            EmitLang(f, "COM-PROBE-WMI hwid162 %ls step=next hr=0x%08X got=%lu obj=%s",
                                     kHwid162[hi][0], (unsigned int)hr5, got5,
                                     obj5 != NULL ? "nonnull" : "null");
                            if (SUCCEEDED(hr5) && obj5 != NULL && got5 > 0) {
                                void **ovtbl5 = *(void ***)obj5;
                                CoSetProxyBlanket((IUnknown *)obj5,
                                    0xFFFFFFFF, 0xFFFFFFFF, NULL, 2, 3, NULL, 0);
                                VariantInit(&var5);
                                hr5 = ((PFN_Get162)ovtbl5[4])(obj5,
                                    kHwid162[hi][2], 0, &var5, NULL, NULL);
                                if (SUCCEEDED(hr5) && var5.vt == VT_BSTR &&
                                    var5.bstrVal != NULL) {
                                    WideCharToMultiByte(CP_UTF8, 0,
                                        var5.bstrVal, 24, val5,
                                        (int)sizeof(val5) - 1, NULL, NULL);
                                    val5[sizeof(val5) - 1] = '\0';
                                }
                                VariantClear(&var5);
                                ((IUnknown *)obj5)->lpVtbl->Release(
                                    (IUnknown *)obj5);
                            }
                            ((IUnknown *)en5)->lpVtbl->Release(
                                (IUnknown *)en5);
                        }
                        EmitLang(f, "COM-PROBE-WMI hwid162 %ls %s hr=0x%08X %s val=%s",
                                 kHwid162[hi][0],
                                 SUCCEEDED(hr5) ? "OK" : "ERR",
                                 (unsigned int)hr5, HrName(hr5),
                                 val5[0] != '\0' ? val5 : "EMPTY");
                    }
                    ((IUnknown *)ns5)->lpVtbl->Release((IUnknown *)ns5);
                }
                ((IUnknown *)loc5)->lpVtbl->Release((IUnknown *)loc5);
            }
            EmitLang(f, "COM-PROBE-WMI hwid162done");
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
        printf("COM-PROBE-IDISPATCH-SUMMARY ok=%d err=%d total=5\n", okDisp, errDisp);
        if (f != NULL) { fprintf(f, "COM-PROBE-IDISPATCH-SUMMARY ok=%d err=%d total=5\n", okDisp, errDisp); }
    }

    RunShellDiscrim(f);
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
