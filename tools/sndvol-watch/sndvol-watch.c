/* sndvol-watch.exe -- content-gates-repair-17 C: native sndvol
 * early-death watch.
 *
 * Why this exists (run 136, head b9defd3, CI 48423309987): the volume
 * gate is still red, but the evidence underneath it split in two.
 * The §18 native audio-client path in the SAME run is fully green:
 * AUD-CLIENT ENUMERATOR / DEFAULT-ENDPOINT / ACTIVATE / MIX-FORMAT /
 * INITIALIZE / START are all S_OK (mix format tag=0xFFFE, 2ch,
 * 48000 Hz, 32 bits), AUDIODG-AFTER-START is present pid=1284, and
 * AUDIODG-AFTER-STOP is still present pid=1284 -- twice over, in
 * both the stdout and the file type-back. So the blanket claim
 * "audiodg never spawns" (repair-14 D's reading of run 132, repeated
 * in the run-136 NOTES) is REFUTED for a real WASAPI client:
 * AudioSrv DOES spawn audiodg when a stream starts. What is still
 * failing, narrowly, is sndvol.exe itself: the qemu_verify sndvol
 * stage types "sndvol" in a fresh cmd, waits 8s, screenshots, and
 * finds no window and no sndvol in tasklist. That stage can never
 * say WHY: cmd does not wait for a GUI program, so no exit code was
 * ever recorded for sndvol (run 111 already proved `sndvol & call
 * echo %errorlevel%` prints 0 while no window appears). This watch
 * is the missing instrument: it launches sndvol.exe itself
 * (CREATE_SUSPENDED, then ResumeThread -- the loader runs after the
 * resume exactly as in a normal launch), polls its module list every
 * 50ms, and reports lifetime + exit code + first-seen modules +
 * an audiodg census before launch and after exit. The exit code is
 * the discriminator this round needs:
 *   - 0xC0000135 STATUS_DLL_NOT_FOUND: the loader died on a static
 *     import (see the offline import table below for the candidates);
 *   - 0xC0000142 STATUS_DLL_INIT_FAILED: a static DLL loaded but
 *     its DllMain failed;
 *   - 0xC000007B STATUS_INVALID_IMAGE_FORMAT: bitness mismatch on a
 *     static import;
 *   - exit 0 in well under a second with a full module list: sndvol
 *     started, then quit by its own logic (no window = a decision,
 *     not a crash -- the next question is WHAT it checked);
 *   - STILL-ALIVE at the cap: sndvol actually runs, and the
 *     "exits at once" reading was a stage artifact (wrong console,
 *     screenshot timing, or a window on another desktop).
 *
 * Offline import-table facts (verified 2026-12-10 with objdump -p
 * against the round-4 offline copy in
 * content-gates-repair-4/offline/SndVol.exe -- PE32+ x64 GUI,
 * same bytes as the file Build-MICPE.ps1 stages from install.wim
 * via config/audio-files.txt):
 *   - Static imports: GDI32.dll, USER32.dll, msvcrt.dll,
 *     COMCTL32.dll, ole32.dll (CoCreateInstance), OLEAUT32.dll,
 *     SHELL32.dll, gdiplus.dll (19 funcs: GdiplusStartup et al),
 *     ntdll.dll, UxTheme.dll, dwmapi.dll (6 funcs incl.
 *     DwmIsCompositionEnabled, DwmRegisterThumbnail),
 *     SHLWAPI.dll, IMM32.dll, plus api-ms-win-core-* forwarders
 *     (incl. api-ms-win-core-winrt-l1-1-0 RoGetActivationFactory).
 *     Every named DLL is staged in this image (gdiplus.dll via
 *     config/shell-deps.txt, dwmapi.dll via config/dwm-files.txt,
 *     the rest are base-PE System32), so a 0xC0000135 would point
 *     at a forwarder target or a load-time failure, not at a
 *     plain-missing static DLL -- the watch list below is what
 *     proves which one never appeared.
 *   - Delay imports: WINMM.dll (PlaySoundW, waveOutGetNumDevs),
 *     api-ms-win-service-management-* (OpenSCManagerW et al),
 *     ext-ms-win-uxtheme-themes-*.
 *   - Strings in the binary name Shell_TrayWnd and
 *     TRAYNOTIFYFLYOUT, and a restart command line
 *     "SndVol.exe -r %d 0 %s": sndvol talks to the tray window.
 *     MICPE-Shell owns the taskbar in this PE (explorer.exe is
 *     not the shell), so a missing Shell_TrayWnd -- or a tray
 *     window that does not answer the messages sndvol sends --
 *     is the live hypothesis if the watch shows a clean exit 0
 *     with MMDevAPI/AudioSes already loaded. That hypothesis is
 *     NOT asserted here: it needs the watch's exit code first,
 *     and then a check of what window class MICPE-Shell's
 *     taskbar actually registers.
 *   - No SndVolSSO.dll / MMDevAPI.dll / AudioSes.dll in the
 *     static or delay tables: those come in dynamically (COM
 *     activation / LoadLibrary), so their FIRST-SEEN lines mark
 *     how far sndvol's own startup got, exactly like msctf.dll
 *     does for ctfmon in ctfmon-watch.
 *
 * How it runs (input-probe.cmd section 21, AFTER the §19 ctfmon
 * watch): the watch replays sndvol startup under observation and
 * writes one SNDVOLWATCH line per watched DLL plus lifetime/exit
 * code plus audiodg census to stdout AND to
 * %WinDir%\\Temp\\sndvol-watch.txt. Exit code is always 0 by
 * design (a dead sndvol is data, not a probe failure); the verdict
 * lives in the SNDVOLWATCH lines.
 *
 * Guards (same proven shapes as ctfmon-watch, repair-14 C):
 *   - If a sndvol.exe is ALREADY listed when the watch starts,
 *     the watch prints SNDVOLWATCH-SKIPPED-ALREADY-ALIVE and exits
 *     without launching a second instance: a second sndvol next
 *     to a live one would be ambiguous (singleton behaviour
 *     unproven), and the live instance is already the success
 *     case the later qemu_verify sndvol stage screenshots.
 *   - If sndvol is STILL ALIVE at the 10s cap, the watch reports
 *     SNDVOLWATCH-EXIT STILL-ALIVE and TERMINATES it: unlike
 *     ctfmon (which the IME gate needs left running), a leftover
 *     sndvol window would contaminate the qemu_verify sndvol
 *     stage that runs after the probe, so the watched instance
 *     is cleaned up and the termination is on the record.
 *   - KERNEL32.dll is on the watch list as the enumeration
 *     control: it is in every live process from loader time, so
 *     "KERNEL32 NEVER" means the module enumeration itself is
 *     broken and every other NEVER on that run is void.
 *   - The cap is 10s, not ctfmon-watch's 30s: sndvol either shows
 *     its window or dies in well under that (run 136: 8s wait
 *     already showed nothing), and §20 must stay inside the
 *     input-probe sub-30s budget alongside §18/§19.
 *
 * Build (CI, windows-latest runner with MSVC; see .github/workflows/
 * build.yml "Compile sndvol watch"): cl.exe /nologo /O2 /W4 /EHsc
 * sndvol-watch.c -- user32.lib comes from the #pragma comment(lib)
 * below (EnumWindows / GetWindowThreadProcessId / GetClassNameA /
 * IsWindowVisible; ctfmon-watch.c precedent), no other extra libs,
 * no SDK headers beyond windows.h / tlhelp32.h. No switch/case on
 * computed values
 * anywhere in this file (repair-13 C2051 lesson:
 * HRESULT_FROM_WIN32 is not a constant expression -- not used here
 * at all; the loader NTSTATUS decode below is plain if/else).
 * No A-suffix identifiers anywhere (repair-15/16 lesson:
 * tlhelp32.h declares only the plain PROCESSENTRY32 /
 * MODULEENTRY32 names -- the plain names are used, exactly
 * as in ctfmon-watch.c).
 *
 * Repair-20 C (run 141, head a0873cb): the watch already proved
 * the shape of the death -- exit 0 in 281ms, full static module
 * list, MMDevAPI / AudioSes / SndVolSSO / WINMM / AudioEng / AVRT /
 * propsys all NEVER -- but not whether sndvol died before or after
 * creating a window, nor which module was last to load. Two
 * additions, both read off the same 50ms poll loop: a window scan
 * (EnumWindows + GetWindowThreadProcessId, one SNDVOLWATCH-WINDOW
 * line per distinct class, first-seen time; SNDVOLWATCH-WINDOW-NONE
 * when no top-level window of the watched pid was ever enumerated)
 * and SNDVOLWATCH-LAST-MODULE (the watched DLL with the latest
 * first-seen time -- what the loader did last before the exit).
 * A window that lives under one 50ms poll can still be missed, so
 * WINDOW-NONE means "no window seen", not "no window existed".
 * The loader trace itself is the new section 22 ldr-snaps run on
 * SndVol.exe (input-probe.cmd, IFEO GlobalFlag=2 for SNDVOL.EXE);
 * this watch stays the module/window/lifetime instrument and the
 * two are read together: LAST-MODULE + the loader FAIL-LINE name
 * the step, WINDOW-NONE vs a FIRST-SEEN line names the death.
 *
 * Repair-21 C (run 142, head 93b1e24): the offline audit went one
 * level deeper -- disassembly of the round-4 offline SndVol.exe
 * (objdump -p + objdump -d, IAT rebuilt by hand: 374 slots incl.
 * 8 ordinal-only thunks, which the first pass had skipped and
 * which shift every USER32 slot after them by one). The death is
 * NOT in the tray/DWM/COM path. WinMain (0x140008b50) parses the
 * command line first (0x140007b9c: argv[0] "-s"=8, "-f"=1,
 * "-r"=6, "-p"=0x10, "-a"=0x22; bare launch returns 0), then
 * builds a 0x58-byte app object whose ctor (0x140007418) stores
 * CreateMutexW(NULL, TRUE, L"Windows Volume App Window") at
 * +0x48 -- NULL when the named mutex already exists (last error
 * 0xB7 ERROR_ALREADY_EXISTS, handle closed) or when creation
 * fails. Bare launch has parse bit 2 clear, so the mutex alone
 * decides: +0x48 != 0 takes the fresh branch (InitCommonControlsEx,
 * GdiplusStartup, CoInitialize, ...), +0x48 == 0 takes the
 * singleton branch -- FindWindowW(L"Windows Volume App Window",
 * same title, 0x140008c66), foreground it + PostMessageW(0x423)
 * when one exists, and plain return 0 (WinMain 0x140008fc7)
 * when none does. That branch produces EXACTLY the run-142
 * shape: exit 0, no window, no CoCreateInstance (no MMDevAPI),
 * no delay-load WINMM/SCM call -- before any of it. The tray,
 * DWM and Shell_NotifyIconGetRect checks all sit DOWNSTREAM of
 * that gate, in the fresh-branch init (0x14000f2b0 cluster:
 * FindWindowW(Shell_TrayWnd) helper 0x14000eff4, IsThemeActive /
 * DwmIsCompositionEnabled 0x14000f3bd) and the flyout-position
 * function (0x14000f984: NOTIFYICONIDENTIFIER with the volume
 * icon GUID {7820AE73-...} from 0x140029f60, Shell_NotifyIconGetRect
 * 0x14000f9d3, DwmIsCompositionEnabled 0x14000fa04, second
 * GetRect 0x14000fa2d -- a failed GetRect branches to fallback
 * at 0x14000facc, it does not kill the process there). They are
 * still the second gate: MICPE-Shell v0.3.5 topbar DOES register
 * a hidden Shell_TrayWnd (plugins/topbar/src/lib.rs:3951), so
 * "missing tray window" is REFUTED by source -- but it drops
 * explorer's own volume icon at NIM_ADD (tray.rs own_icon,
 * GUID 7820AE73...) and icon_rect answers GetRect queries only
 * for icons in its TAPPS table, so Shell_NotifyIconGetRect for
 * the volume icon has nothing to return. The 26 loaded modules
 * (UEFI) / 25 (BIOS) are the static closure and nothing else:
 * 13 named statics + ntdll/KERNEL32/KERNELBASE/msvcrt/ucrtbase/
 * gdi32full/win32u/combase/sechost/RPCRT4/kernel.appcore etc.
 * from the api-ms forwarders -- no dynamic load happened.
 * This round the watch therefore takes a pre-launch census of
 * the mutex gate's exact preconditions (OpenMutexW existence --
 * handle closed at once, BEFORE CreateProcess, so the watch can
 * never keep the object alive into sndvol's own CreateMutexW --
 * plus the literal FindWindowW singleton check sndvol makes),
 * the tray (Shell_TrayWnd present/visible + TrayNotifyWnd
 * children, foreground window class), DWM composition, and the
 * HKCU SndVol registry values (read-only RegGetValueW), and it
 * records the last live module list (SNDVOLWATCH-FINAL-MODULES,
 * ctfmon-watch shape) so the 25/26 names are on the record
 * instead of inferred from a count. The "-r" restart path
 * (parse 6, bit 2 set) bypasses the mutex gate by construction
 * and is the control experiment for a later round -- it is NOT
 * run here: its %d packs x/y and its %s is an endpoint-ID
 * string, and a guessed endpoint would exit for a different
 * reason than the one being measured.
 * LanguageBar E_FAIL (0x80004005, §18 com-probe, still the only
 * failing CLSID in run 142) is NOT linked to this death by any
 * evidence found this round: sndvol dies before its first
 * CoCreateInstance, so a failing COM class cannot be upstream
 * of the exit; the two are separate symptoms until a run shows
 * otherwise. Recorded here as unlinked, not as a cause.
 *
 * NOTE (repair-13 C2051 lesson, repeated): this file has NEVER been
 * compiled. gcc -fsyntax-only on Linux cannot even parse windows.h,
 * so it is reference-only noise; MSVC in CI is the first real
 * compile. If cl.exe fails, build.yml throws and the build stops --
 * the image must never ship a §20 that can only report ABSENT.
 */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <dwmapi.h>

/* user32.lib: EnumWindows / GetWindowThreadProcessId /
 * GetClassNameA / IsWindowVisible (repair-20 C window scan).
 * ctfmon-watch.c precedent: explicit #pragma, no build.yml
 * change -- the default cl.exe link would pull user32 in anyway,
 * but the pragma names the dependency instead of relying on it.
 * dwmapi.lib (repair-21 C): DwmIsCompositionEnabled for the
 * pre-launch census -- same pragma shape, no build.yml change
 * (build.yml runs plain cl.exe with no extra libs). */
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "advapi32.lib") /* RegGetValueW (repair-21 C registry census) */

/* Watched modules, in the order they are expected to appear:
 * loader-time statics first (KERNEL32 sanity control, then the
 * sndvol static chain incl. gdiplus/dwmapi/UxTheme), then the
 * dynamic ones whose first appearance marks how far sndvol's own
 * startup got (MMDevAPI via COM, AudioSes, SndVolSSO, WINMM via
 * delay-load). */
static const char *kWatch[] = {
    "KERNEL32.dll",       /* enumeration control: always present */
    "GDI32.dll",          /* sndvol static import (loader time) */
    "USER32.dll",         /* sndvol static import (loader time) */
    "COMCTL32.dll",       /* sndvol static import (loader time) */
    "ole32.dll",          /* sndvol static import (loader time) */
    "SHELL32.dll",        /* sndvol static import (loader time) */
    "gdiplus.dll",        /* sndvol static import, 19 funcs */
    "UxTheme.dll",        /* sndvol static import (loader time) */
    "dwmapi.dll",         /* sndvol static import, 6 funcs */
    "SHLWAPI.dll",        /* sndvol static import (loader time) */
    "IMM32.dll",          /* sndvol static import (loader time) */
    "OLEAUT32.dll",       /* sndvol static import (loader time) */
    "msvcrt.dll",         /* sndvol static import (loader time) */
    "MMDevAPI.dll",       /* dynamic: COM enumerator activation */
    "AudioSes.dll",       /* dynamic: session / endpoint volume */
    "SndVolSSO.dll",      /* dynamic: volume UI sidecar */
    "WINMM.dll",          /* delay import: PlaySoundW */
    "AudioEng.dll",       /* dynamic: audio engine client side */
    "AVRT.dll",           /* dynamic: MMCSS thread characteristics */
    "propsys.dll"         /* dynamic: property-system helpers */
};
#define kWatchCount (sizeof(kWatch) / sizeof(kWatch[0]))
#define kPollMs 50
#define kCapMs 10000

static FILE *g_outFile = NULL;

/* One line to stdout AND to the verdict file (when open). A single
 * Emit call is one verdict line -- never print half a line. */
static void Emit(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    printf("%s\n", buf);
    if (g_outFile != NULL) {
        fprintf(g_outFile, "%s\n", buf);
    }
}

/* Repair-21 C pre-launch census: the exact preconditions of
 * sndvol's WinMain singleton gate (mutex + singleton window)
 * and of its downstream flyout path (tray, DWM, registry).
 * All of it runs BEFORE CreateProcess and reads only: the
 * mutex handle is opened and closed at once (holding it would
 * keep the named object alive into sndvol's own CreateMutexW
 * and manufacture the already-exists case being measured);
 * the registry is read with RegGetValueW, never written. */
static void EmitMutexCheck(const char *when)
{
    HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE,
                          L"Windows Volume App Window");
    if (h != NULL) {
        CloseHandle(h);
        Emit("SNDVOLWATCH-MUTEX-%s EXISTS -- the named singleton mutex could be opened, so sndvol's ctor sees ERROR_ALREADY_EXISTS and takes the singleton branch",
             when);
    } else {
        Emit("SNDVOLWATCH-MUTEX-%s ABSENT err=%lu -- no handle to the named singleton mutex could be opened",
             when, (unsigned long)GetLastError());
    }
}

static void EmitSingletonWindow(void)
{
    HWND hwnd = FindWindowW(L"Windows Volume App Window",
                            L"Windows Volume App Window");
    if (hwnd != NULL) {
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        Emit("SNDVOLWATCH-SINGLETON-WINDOW PRESENT hwnd=0x%p pid=%lu -- sndvol's WinMain foregrounds this window and exits 0",
             (void *)hwnd, (unsigned long)pid);
    } else {
        Emit("SNDVOLWATCH-SINGLETON-WINDOW ABSENT -- no live sndvol window for the singleton branch to foreground");
    }
}

static int g_trayNotifyChildren = 0;

static BOOL CALLBACK EnumTrayChildProc(HWND hwnd, LPARAM lParam)
{
    char cls[64];
    (void)lParam;
    if (GetClassNameA(hwnd, cls, (int)sizeof(cls)) != 0 &&
        strcmp(cls, "TrayNotifyWnd") == 0) {
        ++g_trayNotifyChildren;
    }
    return TRUE;
}

static void EmitTray(void)
{
    HWND hwnd = FindWindowW(L"Shell_TrayWnd", NULL);
    if (hwnd == NULL) {
        Emit("SNDVOLWATCH-TRAY Shell_TrayWnd ABSENT -- FindWindowW returned NULL (MICPE-Shell v0.3.5 registers one, so ABSENT means the bar is not up)");
    } else {
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        g_trayNotifyChildren = 0;
        EnumChildWindows(hwnd, EnumTrayChildProc, 0);
        Emit("SNDVOLWATCH-TRAY Shell_TrayWnd PRESENT hwnd=0x%p pid=%lu %s TrayNotifyWnd-children=%d",
             (void *)hwnd, (unsigned long)pid,
             IsWindowVisible(hwnd) ? "VISIBLE" : "HIDDEN",
             g_trayNotifyChildren);
    }
}

static void EmitForeground(void)
{
    HWND hwnd = GetForegroundWindow();
    if (hwnd == NULL) {
        Emit("SNDVOLWATCH-FOREGROUND NONE");
    } else {
        char cls[64];
        if (GetClassNameA(hwnd, cls, (int)sizeof(cls)) == 0) {
            snprintf(cls, sizeof(cls), "(unnamed)");
        }
        Emit("SNDVOLWATCH-FOREGROUND %s hwnd=0x%p",
             cls, (void *)hwnd);
    }
}

static void EmitDwm(void)
{
    BOOL enabled = FALSE;
    HRESULT hr = DwmIsCompositionEnabled(&enabled);
    if (SUCCEEDED(hr)) {
        Emit("SNDVOLWATCH-DWM COMPOSITION=%d", enabled ? 1 : 0);
    } else {
        Emit("SNDVOLWATCH-DWM ERR hr=0x%08X",
             (unsigned int)hr);
    }
}

static void EmitRegValue(const char *name, const WCHAR *valueName)
{
    DWORD type = 0;
    DWORD size = 0;
    LONG err = RegGetValueW(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Multimedia\\Audio\\SndVol",
        valueName, RRF_RT_ANY, &type, NULL, &size);
    if (err != ERROR_SUCCESS) {
        Emit("SNDVOLWATCH-REG %s ABSENT err=%ld", name, (long)err);
    } else if (type == REG_DWORD && size == sizeof(DWORD)) {
        DWORD val = 0;
        DWORD readSize = sizeof(val);
        DWORD readType = 0;
        err = RegGetValueW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Multimedia\\Audio\\SndVol",
            valueName, RRF_RT_DWORD, &readType, &val, &readSize);
        if (err == ERROR_SUCCESS) {
            Emit("SNDVOLWATCH-REG %s PRESENT DWORD 0x%08X",
                 name, (unsigned int)val);
        } else {
            Emit("SNDVOLWATCH-REG %s PRESENT DWORD unreadable err=%ld",
                 name, (long)err);
        }
    } else if (type == REG_SZ && size > 0 && size <= 512) {
        WCHAR wbuf[256];
        DWORD readSize = sizeof(wbuf);
        DWORD readType = 0;
        char abuf[256];
        err = RegGetValueW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Multimedia\\Audio\\SndVol",
            valueName, RRF_RT_REG_SZ, &readType, wbuf, &readSize);
        if (err == ERROR_SUCCESS &&
            WideCharToMultiByte(CP_ACP, 0, wbuf, -1,
                                abuf, (int)sizeof(abuf),
                                NULL, NULL) > 0) {
            Emit("SNDVOLWATCH-REG %s PRESENT SZ %s", name, abuf);
        } else {
            Emit("SNDVOLWATCH-REG %s PRESENT SZ unreadable err=%ld",
                 name, (long)err);
        }
    } else {
        Emit("SNDVOLWATCH-REG %s PRESENT type=%lu size=%lu",
             name, (unsigned long)type, (unsigned long)size);
    }
}

static void EmitReg(void)
{
    EmitRegValue("SndVolPreferencesMask",
                 L"SndVolPreferencesMask");
    EmitRegValue("SndVolSelectedDevices",
                 L"SndVolSelectedDevices");
}

/* Repair-21 C: the census in one call, before the already-alive
 * guard -- even a SKIPPED replay records the mutex/tray state
 * it skipped over. */
static void EmitCensus(void)
{
    EmitMutexCheck("BEFORE");
    EmitSingletonWindow();
    EmitTray();
    EmitForeground();
    EmitDwm();
    EmitReg();
}

/* audiodg census via a Toolhelp process snapshot. Returns 1 if an
 * audiodg.exe process is resident (its PID in *pidOut when given),
 * 0 if not, -1 if the snapshot itself failed. Same shape as
 * com-probe.c's AudiodgPresent (repair-14 D). */
static int AudiodgPresent(DWORD *pidOut)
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
            if (lstrcmpiA(pe.szExeFile, "audiodg.exe") == 0) {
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

static void EmitAudiodg(const char *when)
{
    DWORD pid = 0;
    int present = AudiodgPresent(&pid);
    if (present > 0) {
        Emit("SNDVOLWATCH-AUDIODG-%s present pid=%lu",
             when, (unsigned long)pid);
    } else if (present == 0) {
        Emit("SNDVOLWATCH-AUDIODG-%s absent", when);
    } else {
        Emit("SNDVOLWATCH-AUDIODG-%s snapshot-failed", when);
    }
}

/* Repair-20 C window scan: file-scope because EnumWindows
 * takes only one LPARAM and the callback runs inside the scan.
 * g_winNow is set by the poll loop before each scan so the
 * first-seen time is the scan time, not callback time. Class
 * names are truncated to 63 chars (window class names are short;
 * a hostile one must not overflow the record). g_winTotal counts
 * window sightings across polls (the same HWND on two polls counts
 * twice); g_winCount counts distinct classes, capped at 8.
 * Only windows whose owning pid is the watched sndvol count --
 * EnumWindows walks every top-level window on the desktop. */
#define kMaxWinClasses 8
static char g_winClasses[kMaxWinClasses][64];
static int g_winCount = 0;
static int g_winTotal = 0;
static ULONGLONG g_winNow = 0;
static DWORD g_winPid = 0;

static BOOL CALLBACK EnumWndProc(HWND hwnd, LPARAM lParam)
{
    char cls[64];
    int vis;
    int i;
    DWORD pid = 0;
    (void)lParam;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != g_winPid) {
        return TRUE;
    }
    if (GetClassNameA(hwnd, cls, (int)sizeof(cls)) == 0) {
        snprintf(cls, sizeof(cls), "(unnamed)");
    }
    vis = IsWindowVisible(hwnd) ? 1 : 0;
    ++g_winTotal;
    for (i = 0; i < g_winCount; ++i) {
        if (strcmp(g_winClasses[i], cls) == 0) {
            return TRUE;
        }
    }
    if (g_winCount < kMaxWinClasses) {
        strncpy(g_winClasses[g_winCount], cls,
                sizeof(g_winClasses[0]) - 1);
        g_winClasses[g_winCount][sizeof(g_winClasses[0]) - 1] = '\0';
        ++g_winCount;
        Emit("SNDVOLWATCH-WINDOW %s hwnd=0x%p FIRST-SEEN +%llums %s",
             cls, (void *)hwnd, (unsigned long long)g_winNow,
             vis ? "VISIBLE" : "HIDDEN");
    }
    return TRUE;
}

/* Loader-style NTSTATUS exit codes, decoded by plain if/else --
 * never switch/case (repair-13 C2051). Anything else prints as its
 * bare hex: the hex IS the verdict, the name is only a reading aid.
 * 0xC0000135 / 0xC0000142 / 0xC000007B are the loader deaths; a
 * small positive code (0, 1, ...) is sndvol's own exit. */
static const char *NtExitName(DWORD code)
{
    if (code == 0xC0000135) return "STATUS_DLL_NOT_FOUND";
    if (code == 0xC0000142) return "STATUS_DLL_INIT_FAILED";
    if (code == 0xC000007B) return "STATUS_INVALID_IMAGE_FORMAT";
    if (code == 0xC0000022) return "STATUS_ACCESS_DENIED";
    if (code == 0xC0000005) return "STATUS_ACCESS_VIOLATION";
    if (code == 0xC0000409) return "STATUS_STACK_BUFFER_OVERRUN";
    if (code == 0)          return "EXIT-0";
    return "UNKNOWN";
}

int main(void)
{
    char winDir[MAX_PATH];
    char sndvolPath[MAX_PATH];
    char cmdLine[MAX_PATH + 2];
    char outPath[MAX_PATH];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ULONGLONG t0;
    ULONGLONG exitTick = 0;
    DWORD exitCode = 0;
    int seen[kWatchCount];
    ULONGLONG firstMs[kWatchCount];
    size_t i;
    int snapshotErrs = 0;
    int stillAlive = 0;
    int launched = 0;
    int terminated = 0;
    /* Repair-21 C: last live module list (ctfmon-watch shape --
     * rebuilt on every successful poll so the verdict names the
     * 25/26 loaded modules instead of inferring them from a
     * count) and the poll count (how many 50ms ticks the
     * first-seen times span). */
    char lastMods[2048];
    size_t mpos = 0;
    int modsTrunc = 0;
    int polls = 0;

    memset(seen, 0, sizeof(seen));
    memset(firstMs, 0, sizeof(firstMs));
    lastMods[0] = '\0';

    /* Verdict file: %WinDir%\\Temp\\sndvol-watch.txt. Stdout alone
     * still carries the verdict (input-probe.cmd appends it to the
     * probe log); the file is typed back as well, like com-probe. */
    if (GetWindowsDirectoryA(winDir, MAX_PATH) != 0) {
        snprintf(outPath, sizeof(outPath),
                 "%s\\Temp\\sndvol-watch.txt", winDir);
        g_outFile = fopen(outPath, "w");
        snprintf(sndvolPath, sizeof(sndvolPath),
                 "%s\\System32\\SndVol.exe", winDir);
    } else {
        snprintf(outPath, sizeof(outPath), "(GetWindowsDirectory failed)");
        snprintf(sndvolPath, sizeof(sndvolPath), "SndVol.exe");
    }
    if (g_outFile == NULL) {
        printf("SNDVOLWATCH-FILE-ERR cannot open %%WinDir%%\\Temp\\sndvol-watch.txt -- stdout only\n");
    }

    printf("[BEGIN sndvol-watch]\n");
    if (g_outFile != NULL) { fprintf(g_outFile, "[BEGIN sndvol-watch]\n"); }

    /* Baseline: audiodg is demand-started, so absent here is normal
     * and is NOT read as a fault -- it only matters as the "before"
     * half of the after-exit comparison (did sndvol's startup open
     * a stream at all, like com-probe's AUD-CLIENT path did). */
    EmitAudiodg("BEFORE");

    /* Repair-21 C census: the mutex gate's preconditions, the
     * tray, DWM and the SndVol registry values -- all read-only,
     * all before the launch (the mutex handle is opened and
     * closed inside EmitMutexCheck, so it cannot keep the named
     * object alive into sndvol's own CreateMutexW). */
    EmitCensus();

    /* Guard 1: a sndvol already listed means the shell (or an
     * earlier launch) already has one up. Do not launch a second
     * one next to it. */
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe;
            pe.dwSize = sizeof(pe);
            if (Process32First(snap, &pe)) {
                do {
                    if (_stricmp(pe.szExeFile, "SndVol.exe") == 0) {
                        Emit("SNDVOLWATCH-SKIPPED-ALREADY-ALIVE pid=%lu -- a sndvol is already listed, replay would be ambiguous",
                             (unsigned long)pe.th32ProcessID);
                        CloseHandle(snap);
                        goto done;
                    }
                } while (Process32Next(snap, &pe));
            }
            CloseHandle(snap);
        } else {
            Emit("SNDVOLWATCH-PROCESS-SNAPSHOT-ERR err=%lu -- already-alive guard untestable, proceeding with launch",
                 (unsigned long)GetLastError());
        }
    }

    /* Guard 2: SndVol.exe itself must be in the image. */
    {
        DWORD attrs = GetFileAttributesA(sndvolPath);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            Emit("SNDVOLWATCH-SNDVOL-ABSENT %s err=%lu",
                 sndvolPath, (unsigned long)GetLastError());
            goto done;
        }
    }

    /* Suspended launch: the loader runs only after ResumeThread,
     * exactly as in a normal launch -- the watch just gets to start
     * its clock first. Same invocation as the qemu_verify sndvol
     * stage: bare path, no arguments. */
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    snprintf(cmdLine, sizeof(cmdLine), "\"%s\"", sndvolPath);
    if (!CreateProcessA(NULL, cmdLine, NULL, NULL, FALSE,
                        CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        Emit("SNDVOLWATCH-CREATEPROCESS-FAIL err=%lu",
             (unsigned long)GetLastError());
        goto done;
    }
    launched = 1;
    g_winPid = pi.dwProcessId;
    Emit("SNDVOLWATCH-CREATEPROCESS-OK pid=%lu",
         (unsigned long)pi.dwProcessId);
    t0 = GetTickCount64();
    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        Emit("SNDVOLWATCH-RESUME-FAIL err=%lu",
             (unsigned long)GetLastError());
    }

    /* Poll loop: liveness first (a dead process has no modules to
     * enumerate), then one module snapshot per poll. 50ms is finer
     * than any plausible sndvol lifetime (history: no window after
     * an 8s wait); the 10s cap bounds §20. */
    for (;;) {
        ULONGLONG now = GetTickCount64();
        ULONGLONG elapsed = now - t0;
        HANDLE modSnap;
        MODULEENTRY32 me;

        if (elapsed >= kCapMs) {
            stillAlive = 1;
            exitTick = now;
            break;
        }
        if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) {
            exitTick = GetTickCount64();
            if (!GetExitCodeProcess(pi.hProcess, &exitCode)) {
                exitCode = (DWORD)-1;
            }
            break;
        }
        modSnap = CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pi.dwProcessId);
        if (modSnap == INVALID_HANDLE_VALUE) {
            ++snapshotErrs;
        } else {
            ++polls;
            me.dwSize = sizeof(me);
            if (Module32First(modSnap, &me)) {
                /* Repair-21 C: rebuild the last live module
                 * list on every successful poll (ctfmon-watch
                 * shape). A module loaded and then unloaded
                 * before exit still shows here, where first-seen
                 * alone would hide it. */
                mpos = 0;
                modsTrunc = 0;
                lastMods[0] = '\0';
                do {
                    {
                        size_t len = strlen(me.szModule);
                        if (mpos > 0 && mpos + 1 < sizeof(lastMods)) {
                            lastMods[mpos++] = ',';
                            lastMods[mpos] = '\0';
                        }
                        if (mpos + len < sizeof(lastMods)) {
                            memcpy(lastMods + mpos, me.szModule, len);
                            mpos += len;
                            lastMods[mpos] = '\0';
                        } else {
                            modsTrunc = 1;
                        }
                    }
                    for (i = 0; i < kWatchCount; ++i) {
                        if (!seen[i] &&
                            _stricmp(me.szModule, kWatch[i]) == 0) {
                            seen[i] = 1;
                            firstMs[i] = GetTickCount64() - t0;
                        }
                    }
                } while (Module32Next(modSnap, &me));
                if (modsTrunc && mpos + 4 < sizeof(lastMods)) {
                    memcpy(lastMods + mpos, ",...", 4);
                    mpos += 4;
                    lastMods[mpos] = '\0';
                }
            }
            CloseHandle(modSnap);
        }
        /* Repair-20 C: window scan every poll (50ms -- sndvol
         * lived 281ms in run 141, so a 200ms cadence could miss
         * its whole window lifetime). g_winNow is poll time. */
        g_winNow = GetTickCount64() - t0;
        EnumWindows(EnumWndProc, 0);
        Sleep(kPollMs);
    }

    /* Verdict lines. KERNEL32 NEVER voids the run (enumeration
     * broken); snapshotErrs > 0 with KERNEL32 seen means transient
     * snapshot failures only. firstMs is relative to ResumeThread. */
    for (i = 0; i < kWatchCount; ++i) {
        if (seen[i]) {
            Emit("SNDVOLWATCH-MODULE %s FIRST-SEEN +%llums",
                 kWatch[i], (unsigned long long)firstMs[i]);
        } else {
            Emit("SNDVOLWATCH-MODULE %s NEVER", kWatch[i]);
        }
    }
    {
        char order[512];
        size_t pos = 0;
        size_t j;
        int any = 0;
        order[0] = '\0';
        /* First-seen order: insertion order by firstMs, smallest
         * first. kWatchCount is 20, so a plain selection pass is
         * enough and keeps this file free of sorting helpers. */
        for (;;) {
            ULONGLONG best = (ULONGLONG)-1;
            size_t bestIdx = kWatchCount;
            for (j = 0; j < kWatchCount; ++j) {
                if (seen[j] && firstMs[j] < best) {
                    /* Skip entries already printed: mark by
                     * checking whether the name is already in the
                     * order buffer. */
                    if (strstr(order, kWatch[j]) == NULL) {
                        best = firstMs[j];
                        bestIdx = j;
                    }
                }
            }
            if (bestIdx == kWatchCount) {
                break;
            }
            any = 1;
            if (pos > 0 && pos + 1 < sizeof(order)) {
                order[pos++] = ',';
                order[pos] = '\0';
            }
            {
                size_t len = strlen(kWatch[bestIdx]);
                if (pos + len < sizeof(order)) {
                    memcpy(order + pos, kWatch[bestIdx], len);
                    pos += len;
                    order[pos] = '\0';
                }
            }
        }
        if (any) {
            Emit("SNDVOLWATCH-ORDER %s", order);
        } else {
            Emit("SNDVOLWATCH-ORDER (none)");
        }
    }
    {
        /* Repair-20 C: the watched DLL with the latest first-seen
         * time -- what the loader did last before the exit. Ties
         * (same ms) resolve to the later entry in kWatch order;
         * the ORDER line above is the tie-break record. */
        ULONGLONG best = 0;
        size_t bestIdx = kWatchCount;
        size_t j;
        for (j = 0; j < kWatchCount; ++j) {
            if (seen[j] && firstMs[j] >= best) {
                best = firstMs[j];
                bestIdx = j;
            }
        }
        if (bestIdx == kWatchCount) {
            Emit("SNDVOLWATCH-LAST-MODULE (none)");
        } else {
            Emit("SNDVOLWATCH-LAST-MODULE %s +%llums",
                 kWatch[bestIdx], (unsigned long long)best);
        }
    }
    if (g_winTotal == 0) {
        /* No top-level window of the watched pid was ever
         * enumerated: it exited before creating a window -- or
         * created one that lived under a single 50ms poll. The
         * distinction is on the record as "no window seen", never
         * as "no window existed". */
        Emit("SNDVOLWATCH-WINDOW-NONE -- no top-level window of the watched sndvol was ever enumerated");
    } else {
        Emit("SNDVOLWATCH-WINDOWS sightings=%d classes=%d",
             g_winTotal, g_winCount);
    }
    /* Repair-21 C: the module list from the last live tick --
     * the 25/26 names behind the ldr-snaps LOADED-COUNT, and the
     * poll count the first-seen times span. */
    if (lastMods[0] != '\0') {
        Emit("SNDVOLWATCH-FINAL-MODULES %s", lastMods);
    } else {
        Emit("SNDVOLWATCH-FINAL-MODULES (none)");
    }
    Emit("SNDVOLWATCH-POLLS %d", polls);
    EmitAudiodg("AFTER");
    /* Repair-21 C: the mutex again after exit -- a fresh-branch
     * sndvol owned it until it died, so AFTER should read ABSENT
     * unless something else holds the name. */
    EmitMutexCheck("AFTER");
    if (stillAlive) {
        /* Unlike ctfmon (which the IME gate needs left running),
         * a leftover sndvol window would contaminate the
         * qemu_verify sndvol stage that runs after the probe, so
         * the watched instance is terminated and the termination
         * is on the record. STILL-ALIVE is the success case --
         * sndvol runs -- the kill only restores a clean stage. */
        if (TerminateProcess(pi.hProcess, 0)) {
            terminated = 1;
        }
        Emit("SNDVOLWATCH-EXIT STILL-ALIVE LIFETIME %llums TERMINATED=%d -- sndvol runs; watched instance killed so the later sndvol stage starts clean",
             (unsigned long long)(exitTick - t0), terminated);
    } else {
        Emit("SNDVOLWATCH-EXIT 0x%08X (%lu) %s LIFETIME %llums",
             (unsigned int)exitCode, (unsigned long)exitCode,
             NtExitName(exitCode),
             (unsigned long long)(exitTick - t0));
    }
    if (snapshotErrs > 0) {
        Emit("SNDVOLWATCH-SNAPSHOT-ERR polls-failed=%d", snapshotErrs);
    }
    if (!seen[0]) {
        Emit("SNDVOLWATCH-ENUM-FAIL KERNEL32.dll never seen -- module enumeration broken, all NEVER lines on this run are void");
    }

done:
    if (launched) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    printf("[END sndvol-watch]\n");
    if (g_outFile != NULL) {
        fprintf(g_outFile, "[END sndvol-watch]\n");
        fclose(g_outFile);
        printf("SNDVOLWATCH-FILE %s\n", outPath);
    }
    fflush(stdout);

    /* Deliberate: a dead sndvol is data, not a process failure.
     * The verdict lives in the SNDVOLWATCH lines; the exit code is
     * always 0 so the watch can never abort the probe chain
     * (input-probe.cmd must keep running to [END input-probe]). */
    return 0;
}
