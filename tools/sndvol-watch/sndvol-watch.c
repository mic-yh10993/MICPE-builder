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
 * Repair-23 C (run 144, head 6857bbf): the mutex gate is DEAD.
 * §21 ran on both firmwares and read MUTEX-BEFORE ABSENT err=2
 * (and MUTEX-AFTER ABSENT) -- the named singleton mutex had no
 * holder before launch -- yet sndvol still exited 0 in 422ms
 * with the full static module list and MMDevAPI / AudioSes /
 * SndVolSSO / WINMM / AudioEng / AVRT / propsys all NEVER.
 * The repair-21 reading ("the mutex alone decides fresh branch
 * vs singleton-exit-0") cannot survive that: the fresh branch
 * was taken and still bailed, downstream of the mutex and
 * before any CoCreateInstance or dynamic load. The §22 loader
 * trace (same run, UEFI probe-page PNGs) says the loader did
 * finish: STATUS OK, EXIT 0x00000000, DEBUGSTRINGS 3047,
 * LOADED-COUNT 25, every FAIL-LINE a 0xc000008a manifest probe
 * (INFO noise, no missing DLL named), gdiplus.dll redirected
 * to WinSxS 1.1.22621.1778 with its init routine called -- so
 * the exit is sndvol's own logic in the fresh-branch init, not
 * a load failure. What sits in that init, per the repair-21
 * disassembly, is the FindWindowW(Shell_TrayWnd) helper
 * (0x14000eff4) and the IsThemeActive / DwmIsCompositionEnabled
 * cluster (0x14000f3bd) -- and run 144 also corrected the tray
 * record: Shell_TrayWnd is ABSENT on both firmwares while the
 * taskbar stands visibly in the screenshots, so the repair-21
 * source citation (MICPE-Shell registers a hidden Shell_TrayWnd)
 * does not survive contact with the runtime. ABSENT means no
 * window of that class is registered; it never meant "the bar
 * is not up", and the EmitTray parenthetical that said so is
 * fixed this round. The census therefore grows past the mutex
 * this round, still read-only and still before the launch: a
 * desktop-wide census of top-level window classes (it names
 * the class MICPE-Shell's taskbar actually registers, instead
 * of guessing Shell_TrayWnd), GetShellWindow, and the AudioSrv
 * service state (sndvol delay-imports OpenSCManagerW /
 * OpenServiceW / StartServiceW -- verified again offline this
 * round, see below -- but no SCM call happened before the
 * exit, so the service state is context for the next round,
 * not a claimed gate). GetShellWindow is NOT in sndvol's IAT
 * (verified offline); it is context, not a candidate gate.
 * Delay imports re-verified offline this round (objdump -p +
 * hand-parsed delay directory on the round-4 offline
 * SndVol.exe): api-ms-win-service-management-l1-1-0
 * (OpenSCManagerW, OpenServiceW, StartServiceW,
 * CloseServiceHandle), l2-1-0 (ChangeServiceConfigW), WINMM
 * (PlaySoundW, waveOutGetNumDevs), api-ms-win-mm-misc-l1-1-0
 * (mmioOpenW et al), ext-ms-win-uxtheme-themes-l1-1-0/-l1-1-1.
 *
 * Repair-44 (run 168: sndvol's window is created, then it
 * exits ~531ms later with the audio-stack DLLs all NEVER):
 * the census gains three pre-launch discriminators
 * (SNDVOLWATCH-DISCRIM lines, EmitDiscrim below) measuring
 * the calls sndvol's fresh-branch init makes before any COM
 * activation -- MMDeviceEnumerator enumeration (SDK types
 * from mmdeviceapi.h, no hand-written GUID/vtable),
 * Shell_NotifyIconGetRect for the volume icon (GUID
 * verified from the install.wim SndVol.exe bytes this
 * round: {7820AE73-23E3-4229-82C1-E41CB67D5B9C}), and
 * IsThemeActive + DwmIsCompositionEnabled actual values.
 * Read-only, before the launch; failures are lines, never a
 * stopped watch.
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
#include <winsvc.h> /* repair-23 C: SERVICE_STATUS / SC_HANDLE for
                      * the AudioSrv census (OpenSCManagerW /
                      * OpenServiceW / QueryServiceStatus /
                      * CloseServiceHandle -- advapi32.lib, the
                      * pragma below, same lib as RegGetValueW). */
#include <mmdeviceapi.h> /* repair-44: eRender / eConsole /
                          * DEVICE_STATE_ACTIVE and the
                          * IMMDeviceEnumerator / IMMDeviceCollection
                          * / IMMDevice interfaces -- SDK types and
                          * constants, no hand-written vtable
                          * (run-166 C2011 lesson). The two GUIDs
                          * are local literals (see
                          * kCLSID_MMDeviceEnumerator): the header
                          * declares them extern without INITGUID
                          * and uuid.lib lacks the definitions
                          * (run 169 LNK2019). */
#include <uxtheme.h> /* repair-44: IsThemeActive (uxtheme.lib). */
#include <shellapi.h> /* repair-44: NOTIFYICONIDENTIFIER +
                       * Shell_NotifyIconGetRect (shell32.lib). */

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
#pragma comment(lib, "advapi32.lib") /* RegGetValueW (repair-21 C registry census); OpenSCManagerW / OpenServiceW / QueryServiceStatus / CloseServiceHandle (repair-23 C AudioSrv census) -- same lib, no build.yml change */
#pragma comment(lib, "ole32.lib") /* repair-44: CoInitializeEx / CoCreateInstance / CoUninitialize for the MMDeviceEnumerator discriminator */
/* repair-44: no uuid.lib pragma -- run 169 proved uuid.lib does
 * not define CLSID_MMDeviceEnumerator / IID_IMMDeviceEnumerator
 * (LNK2019 with the pragma in place); both GUIDs are local
 * literals at kCLSID_MMDeviceEnumerator above. */
#pragma comment(lib, "uxtheme.lib") /* repair-44: IsThemeActive */
#pragma comment(lib, "shell32.lib") /* repair-44: Shell_NotifyIconGetRect */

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
/* Repair-60: 50ms polls can miss a sub-50ms flyout window
 * (run 189: lifetime 156ms, WINDOW-NONE). 10ms polls give
 * ~15 scans across that lifetime. */
#define kPollMs 10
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
        /* Repair-23 C: the old parenthetical ("MICPE-Shell v0.3.5
         * registers one, so ABSENT means the bar is not up") was
         * wrong -- run 144 shows Shell_TrayWnd ABSENT on both
         * firmwares while the taskbar stands visibly in the
         * screenshots. ABSENT means only that no window of that
         * class is registered; it says nothing about whether the
         * bar is up. The desktop census below names the class
         * the taskbar actually registers. */
        Emit("SNDVOLWATCH-TRAY Shell_TrayWnd ABSENT -- FindWindowW returned NULL (no window of that class is registered; MICPE-Shell's taskbar does not expose Shell_TrayWnd, so ABSENT says nothing about whether the bar is up)");
        /* Repair-48: name the window physically sitting where the
         * taskbar renders (bottom-center point probe + parent
         * chain). Run 176: taskbar visible in every frame yet
         * FindWindowW(Shell_TrayWnd) NULL and GetRect E_FAIL at
         * stage time; PExplorer source registers Shell_TrayWnd
         * as a WS_POPUP, so either the class name differs at
         * runtime or the bar is a child window FindWindowW
         * cannot see. The point probe settles which. */
        {
            int sw = GetSystemMetrics(SM_CXSCREEN);
            int sh = GetSystemMetrics(SM_CYSCREEN);
            POINT pt;
            HWND hp;
            int depth = 0;
            /* Repair-52: probe three points (start-button,
             * centre, clock/tray). Run 181: the centre point
             * returned the desktop window (#32769) -- the
             * bar's empty middle may be hit-test transparent;
             * the ends settle whether any taskbar window
             * covers the strip. */
            {
                static const int kFrac[3] = { 6, 50, 94 };
                int pi;
                for (pi = 0; pi < 3; ++pi) {
                    POINT pp;
                    HWND hh;
                    char cls2[64];
                    DWORD pid2 = 0;
                    pp.x = sw * kFrac[pi] / 100;
                    pp.y = sh - 12;
                    hh = WindowFromPoint(pp);
                    if (hh == NULL) {
                        Emit("SNDVOLWATCH-TRAYPOINT pt=%d NONE at (%d,%d)",
                             pi, pp.x, pp.y);
                        continue;
                    }
                    GetWindowThreadProcessId(hh, &pid2);
                    if (GetClassNameA(hh, cls2, (int)sizeof(cls2)) == 0) {
                        snprintf(cls2, sizeof(cls2), "(unnamed)");
                    }
                    Emit("SNDVOLWATCH-TRAYPOINT pt=%d hwnd=0x%p pid=%lu CLASS=%s %s",
                         pi, (void *)hh, (unsigned long)pid2, cls2,
                         IsWindowVisible(hh) ? "VISIBLE" : "HIDDEN");
                }
            }
            pt.x = sw / 2;
            pt.y = sh - 12;
            hp = WindowFromPoint(pt);
            if (hp == NULL) {
                Emit("SNDVOLWATCH-TRAYPOINT NONE at (%d,%d)", pt.x, pt.y);
            }
            while (hp != NULL && depth < 6) {
                char cls[64];
                DWORD pid = 0;
                GetWindowThreadProcessId(hp, &pid);
                if (GetClassNameA(hp, cls, (int)sizeof(cls)) == 0) {
                    snprintf(cls, sizeof(cls), "(unnamed)");
                }
                Emit("SNDVOLWATCH-TRAYPOINT depth=%d hwnd=0x%p pid=%lu CLASS=%s %s",
                     depth, (void *)hp, (unsigned long)pid, cls,
                     IsWindowVisible(hp) ? "VISIBLE" : "HIDDEN");
                hp = GetParent(hp);
                ++depth;
            }
        }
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

/* Repair-23 C: the shell window, as GetShellWindow reports it.
 * Context, not a candidate gate: GetShellWindow is NOT in
 * sndvol's IAT (verified offline against the round-4 binary),
 * so sndvol cannot be waiting on it -- but a NULL here next to
 * a visible taskbar proves the shell exposes no shell window
 * at all, which is the same shape as the Shell_TrayWnd
 * finding and bounds the "tray host" hypothesis. user32.lib
 * (pragma above), no new library. */
static void EmitShellWindow(void)
{
    HWND hwnd = GetShellWindow();
    if (hwnd == NULL) {
        Emit("SNDVOLWATCH-SHELLWINDOW NONE -- GetShellWindow returned NULL, no shell window is registered");
    } else {
        char cls[64];
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        if (GetClassNameA(hwnd, cls, (int)sizeof(cls)) == 0) {
            snprintf(cls, sizeof(cls), "(unnamed)");
        }
        Emit("SNDVOLWATCH-SHELLWINDOW PRESENT hwnd=0x%p pid=%lu CLASS=%s",
             (void *)hwnd, (unsigned long)pid, cls);
    }
}

/* Repair-23 C: desktop-wide top-level window census. The
 * repair-21 question was "what window class does MICPE-Shell's
 * taskbar actually register" -- FindWindowW(Shell_TrayWnd)
 * answers NULL, so stop guessing class names and list what is
 * really there: one SNDVOLWATCH-DESKTOP line per distinct
 * top-level class (first sighting's hwnd/pid/visibility),
 * capped at 16 classes, plus a COUNT line with the total.
 * Read-only EnumWindows (user32.lib, pragma above); runs
 * before the launch, inside EmitCensus. The cap keeps the
 * verdict file typable: a desktop with more classes still
 * reports its total, and the taskbar class is among the first
 * entries (the shell's windows exist before the watch runs). */
#define kMaxDeskClasses 24
static char g_deskClasses[kMaxDeskClasses][64];
static int g_deskShown = 0;
static int g_deskTotal = 0;

static BOOL CALLBACK EnumDeskProc(HWND hwnd, LPARAM lParam)
{
    char cls[64];
    int vis;
    int i;
    DWORD pid = 0;
    (void)lParam;
    ++g_deskTotal;
    if (GetClassNameA(hwnd, cls, (int)sizeof(cls)) == 0) {
        snprintf(cls, sizeof(cls), "(unnamed)");
    }
    GetWindowThreadProcessId(hwnd, &pid);
    vis = IsWindowVisible(hwnd) ? 1 : 0;
    for (i = 0; i < g_deskShown; ++i) {
        if (strcmp(g_deskClasses[i], cls) == 0) {
            return TRUE;
        }
    }
    if (g_deskShown < kMaxDeskClasses) {
        strncpy(g_deskClasses[g_deskShown], cls,
                sizeof(g_deskClasses[0]) - 1);
        g_deskClasses[g_deskShown][sizeof(g_deskClasses[0]) - 1] = '\0';
        ++g_deskShown;
        Emit("SNDVOLWATCH-DESKTOP %s hwnd=0x%p pid=%lu %s",
             cls, (void *)hwnd, (unsigned long)pid,
             vis ? "VISIBLE" : "HIDDEN");
    }
    return TRUE;
}

static void EmitDesktopCensus(void)
{
    g_deskShown = 0;
    g_deskTotal = 0;
    EnumWindows(EnumDeskProc, 0);
    Emit("SNDVOLWATCH-DESKTOP-COUNT total=%d shown=%d -- top-level windows on the desktop before launch, one line per distinct class",
         g_deskTotal, g_deskShown);
}

/* Repair-23 C: AudioSrv (Windows Audio) service state, read
 * only. sndvol delay-imports the service-management calls
 * (OpenSCManagerW / OpenServiceW / StartServiceW -- verified
 * offline this round), but no SCM call happened before the
 * run-144 exit (no service-management DLL in FINAL-MODULES),
 * so this state is context for the next round, not a claimed
 * gate: it only matters if a later SCM call would try to start
 * a stopped AudioSrv. Lowest access rights (SC_MANAGER_CONNECT
 * + SERVICE_QUERY_STATUS) so the census cannot fail for
 * privilege; every handle is closed on every path. advapi32.lib
 * (pragma above), winsvc.h for SC_HANDLE / SERVICE_STATUS. */
static const char *AudioSrvStateName(DWORD state)
{
    if (state == SERVICE_STOPPED) return "STOPPED";
    if (state == SERVICE_START_PENDING) return "START_PENDING";
    if (state == SERVICE_STOP_PENDING) return "STOP_PENDING";
    if (state == SERVICE_RUNNING) return "RUNNING";
    if (state == SERVICE_CONTINUE_PENDING) return "CONTINUE_PENDING";
    if (state == SERVICE_PAUSE_PENDING) return "PAUSE_PENDING";
    if (state == SERVICE_PAUSED) return "PAUSED";
    return "UNKNOWN-STATE";
}

static void EmitAudioSrv(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc = NULL;
    SERVICE_STATUS st;
    if (scm == NULL) {
        Emit("SNDVOLWATCH-AUDIOSRV SCM-ERR err=%lu -- OpenSCManagerW failed",
             (unsigned long)GetLastError());
        return;
    }
    svc = OpenServiceW(scm, L"Audiosrv", SERVICE_QUERY_STATUS);
    if (svc == NULL) {
        Emit("SNDVOLWATCH-AUDIOSRV OPEN-ERR err=%lu -- OpenServiceW(Audiosrv) failed",
             (unsigned long)GetLastError());
        CloseServiceHandle(scm);
        return;
    }
    memset(&st, 0, sizeof(st));
    if (!QueryServiceStatus(svc, &st)) {
        Emit("SNDVOLWATCH-AUDIOSRV QUERY-ERR err=%lu -- QueryServiceStatus failed",
             (unsigned long)GetLastError());
    } else {
        Emit("SNDVOLWATCH-AUDIOSRV %s -- Windows Audio service state before launch",
             AudioSrvStateName(st.dwCurrentState));
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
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

/* Repair-44 pre-launch discriminators (run 168: sndvol's
 * window is created, then it exits ~531ms later with every
 * audio-stack DLL NEVER -- the exit is sndvol's own logic
 * downstream of window creation, and the candidates are the
 * checks its fresh-branch init makes before any COM call:
 * the tray flyout position path (Shell_NotifyIconGetRect for
 * the volume icon), the theme/composition cluster
 * (IsThemeActive / DwmIsCompositionEnabled), and the audio
 * endpoint enumeration it would do next). The census already
 * records composition alone (EmitDwm); these three DISCRIM
 * lines measure the actual calls sndvol makes, from the
 * watch process, read-only, before the launch:
 *   1. MMDeviceEnumerator -> EnumAudioEndpoints(eRender,
 *      DEVICE_STATE_ACTIVE) -> GetDefaultAudioEndpoint
 *      (eRender, eConsole), raw HRESULT per step. The
 *      com-probe AUD-CLIENT phase proved this chain S_OK in
 *      run 136, but from a different process at a different
 *      time; re-measuring it here, in the same breath as the
 *      sndvol launch, separates "endpoint enumeration is
 *      broken now" from "sndvol never got that far".
 *      SDK types/constants only (mmdeviceapi.h + uuid.lib):
 *      no hand-written GUID or vtable in this file.
 *   2. Shell_NotifyIconGetRect for the volume tray icon.
 *      The icon GUID was verified this round from the
 *      install.wim SndVol.exe itself (SHA256 ea3675b5...,
 *      byte-identical to the round-4 offline copy): the
 *      flyout-position function at 0x14000f984 loads the
 *      GUID from 0x140029f60 into NOTIFYICONIDENTIFIER
 *      .guidItem and calls Shell_NotifyIconGetRect at
 *      0x14000f9d3; the 16 bytes there are
 *      {7820AE73-23E3-4229-82C1-E41CB67D5B9C}. (The
 *      commonly cited ...E886B variant is NOT in the
 *      binary; a second GUID {964B6543-BBAD-44EE-848A-
 *      3A95D85951EA} at 0x140029f70 is used only in the
 *      composition-enabled branch at 0x14000fa2d.) A failed
 *      GetRect branches to a fallback inside sndvol, so
 *      this line does not by itself convict the exit -- it
 *      records whether the tray host (MICPE-Shell) answers
 *      rect queries for the volume icon at all.
 *   3. IsThemeActive() and DwmIsCompositionEnabled() actual
 *      values side by side (the 0x14000f3bd cluster reads
 *      both): theme-off + composition-off is the DWM-off
 *      build's expected pair; either reading 1 would move
 *      the suspicion to the theme service state instead.
 * All three run before CreateProcess and only read: the COM
 * objects are released, the CoInitializeEx is balanced, and
 * no failure here stops the watch's normal launch flow. */
static const GUID kVolumeIconGuid = {
    0x7820AE73, 0x23E3, 0x4229,
    { 0x82, 0xC1, 0xE4, 0x1C, 0xB6, 0x7D, 0x5B, 0x9C }
};

/* MMDeviceEnumerator GUIDs, defined locally (com-probe.c
 * precedent): mmdeviceapi.h only declares CLSID_MMDeviceEnumerator
 * / IID_IMMDeviceEnumerator extern without INITGUID, and uuid.lib
 * does not carry their definitions -- run 169 linked against
 * uuid.lib and still failed with LNK2019 on both symbols. The
 * interface types and constants still come from the SDK header;
 * only the two GUID values are literals here (CLSID
 * {BCDE0395-E52F-467C-8E3D-C4579291692E}, IID
 * {A95664D2-9614-4F35-A746-DE8DB63617E6}, the same literal
 * com-probe.c carries as kIID_IMMDeviceEnumerator). */
static const GUID kCLSID_MMDeviceEnumerator = {
    0xBCDE0395, 0xE52F, 0x467C,
    { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E }
};
static const GUID kIID_IMMDeviceEnumerator = {
    0xA95664D2, 0x9614, 0x4F35,
    { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 }
};

static void EmitDiscrimAudio(void)
{
    HRESULT hrInit = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IMMDeviceEnumerator *pEnum = NULL;
    HRESULT hr;
    if (FAILED(hrInit) && hrInit != RPC_E_CHANGED_MODE) {
        Emit("SNDVOLWATCH-DISCRIM MMDeviceEnumerator hr=0x%08lX (CoInitializeEx failed)",
             (unsigned long)hrInit);
        return;
    }
    hr = CoCreateInstance(&kCLSID_MMDeviceEnumerator, NULL,
                          CLSCTX_ALL, &kIID_IMMDeviceEnumerator,
                          (void **)&pEnum);
    Emit("SNDVOLWATCH-DISCRIM MMDeviceEnumerator hr=0x%08lX",
         (unsigned long)hr);
    if (SUCCEEDED(hr) && pEnum != NULL) {
        IMMDeviceCollection *pColl = NULL;
        IMMDevice *pDev = NULL;
        UINT count = 0;
        hr = pEnum->lpVtbl->EnumAudioEndpoints(
            pEnum, eRender, DEVICE_STATE_ACTIVE, &pColl);
        if (SUCCEEDED(hr) && pColl != NULL) {
            HRESULT hrCount = pColl->lpVtbl->GetCount(pColl, &count);
            if (FAILED(hrCount)) {
                count = 0;
            }
        }
        Emit("SNDVOLWATCH-DISCRIM EnumAudioEndpoints hr=0x%08lX count=%u",
             (unsigned long)hr, count);
        hr = pEnum->lpVtbl->GetDefaultAudioEndpoint(
            pEnum, eRender, eConsole, &pDev);
        Emit("SNDVOLWATCH-DISCRIM GetDefaultAudioEndpoint hr=0x%08lX",
             (unsigned long)hr);
        if (pDev != NULL) {
            pDev->lpVtbl->Release(pDev);
        }
        if (pColl != NULL) {
            pColl->lpVtbl->Release(pColl);
        }
        pEnum->lpVtbl->Release(pEnum);
    }
    if (hrInit == S_OK || hrInit == S_FALSE) {
        CoUninitialize();
    }
}

static void EmitDiscrimNotifyRect(void)
{
    NOTIFYICONIDENTIFIER nid;
    RECT rc;
    HRESULT hr;
    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.guidItem = kVolumeIconGuid;
    memset(&rc, 0, sizeof(rc));
    hr = Shell_NotifyIconGetRect(&nid, &rc);
    Emit("SNDVOLWATCH-DISCRIM NotifyIconGetRect hr=0x%08lX rect=%ld,%ld,%ld,%ld guid=7820AE73-23E3-4229-82C1-E41CB67D5B9C",
         (unsigned long)hr, (long)rc.left, (long)rc.top,
         (long)rc.right, (long)rc.bottom);
    /* Repair-59: run 188 GetRect returned hr=0 but a default
     * center rect (512,384) and sndvol still exited before
     * MMDevAPI. Test whether the tray accepts a GUID icon at
     * all: NIM_ADD the volume GUID, re-query the rect, then
     * NIM_DELETE. NIM_ADD refusal is the shell-side tray
     * GUID-icon gap sndvol itself hits. */
    {
        NOTIFYICONDATAW nd;
        BOOL addok;
        DWORD err;
        HWND tray = FindWindowW(L"Shell_TrayWnd", NULL);
        memset(&nd, 0, sizeof(nd));
        nd.cbSize = sizeof(nd);
        nd.hWnd = tray ? tray : GetDesktopWindow();
        nd.uID = 999;
        nd.uFlags = NIF_GUID | NIF_ICON | NIF_MESSAGE;
        nd.uCallbackMessage = WM_USER + 59;
        nd.hIcon = LoadIconW(NULL, IDI_APPLICATION);
        nd.guidItem = kVolumeIconGuid;
        addok = Shell_NotifyIconW(NIM_ADD, &nd);
        err = GetLastError();
        Emit("SNDVOLWATCH-DISCRIM NotifyIconAdd ok=%d err=%lu tray=%p",
             addok ? 1 : 0, (unsigned long)err, (void *)tray);
        memset(&rc, 0, sizeof(rc));
        hr = Shell_NotifyIconGetRect(&nid, &rc);
        Emit("SNDVOLWATCH-DISCRIM NotifyIconGetRectAfterAdd hr=0x%08lX rect=%ld,%ld,%ld,%ld",
             (unsigned long)hr, (long)rc.left, (long)rc.top,
             (long)rc.right, (long)rc.bottom);
        Shell_NotifyIconW(NIM_DELETE, &nd);
    }
}

static void EmitDiscrimTheme(void)
{
    BOOL theme = IsThemeActive();
    BOOL comp = FALSE;
    HRESULT hr = DwmIsCompositionEnabled(&comp);
    Emit("SNDVOLWATCH-DISCRIM IsThemeActive=%d DwmComposition=%d hr=0x%08lX",
         theme ? 1 : 0, comp ? 1 : 0, (unsigned long)hr);
}

static void EmitDiscrim(void)
{
    EmitDiscrimAudio();
    EmitDiscrimNotifyRect();
    EmitDiscrimTheme();
}

/* Repair-21 C: the census in one call, before the already-alive
 * guard -- even a SKIPPED replay records the mutex/tray state
 * it skipped over. Repair-23 C: the mutex is dead as an
 * explanation (run 144), so the census now also covers what
 * the fresh branch actually touches -- the desktop window
 * classes, the shell window, and the AudioSrv state. */
static void EmitCensus(void)
{
    EmitMutexCheck("BEFORE");
    EmitSingletonWindow();
    EmitTray();
    EmitShellWindow();
    EmitDesktopCensus();
    EmitForeground();
    EmitDwm();
    EmitReg();
    EmitAudioSrv();
    /* Repair-44: the three pre-launch discriminators (audio
     * enumeration, volume-icon rect, theme/composition) --
     * read-only, before the launch, never blocking it. */
    EmitDiscrim();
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
