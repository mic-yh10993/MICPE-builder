/* dlg-watch.exe -- content-gates-repair-23 A: blank-Office-dialog
 * identity census.
 *
 * Why this exists (run 144, head 6857bbf, CI 48477859916): Word and
 * Excel both changed their death shape after msvcp_win.dll landed
 * (Extracting 276, LdrpInitializeNode called its init routine, the
 * charmap "missing msvcp_win.dll" dialog is gone). Both now run
 * 30s to STATUS TIMEOUT, EXIT UNKNOWN, LOADED-COUNT 36 (Word) /
 * 31 (Excel), no FAIL-LINE -- and while they run, a blank modal
 * dialog sits in the middle of the screen: white, no title, no
 * visible text, one button (office-settled.png; office-closed.png
 * proves Enter dismisses it, but no Word window ever appears).
 * Nothing on the record says WHAT that dialog is: an Office
 * dialog whose text failed to paint (font / GDI+ rendering), a
 * first-run / activation dialog, a loader error dialog, or a
 * dialog from some other process entirely. OCR cannot answer it
 * (there is no text to OCR) and the loader trace cannot either
 * (the dialog is a window, not a load). This tool is the missing
 * instrument: while Word runs, it enumerates every top-level
 * window (EnumWindows + SendMessageTimeoutW(WM_GETTEXT) +
 * GetClassNameW + GetWindowThreadProcessId) and prints, per
 * owning PID, visibility, enabled state, rect, owner window and
 * extended style, marks the windows owned by WINWORD.EXE, lists
 * the children of every visible top-level window (the button's
 * class and label, and any static text -- a label that EXISTS in
 * the window but does not paint is the rendering-failure
 * signature), and reports which control has keyboard focus
 * (GetGUIThreadInfo on the window's thread -- the office.png
 * button shows a focus rectangle, so the focused control names
 * the default button). One DLGWATCH-CANDIDATE line names the
 * best-matching dialog by a mechanical rule (visible,
 * WINWORD-owned, class #32770 -- the standard dialog class);
 * the raw census underneath it is the evidence, the candidate
 * line is only a pointer into it. Repair-31: the rule used to
 * require an empty title and a Button child, which run 152
 * proved wrong -- the dialog carries the title "错误" (its
 * title text does not paint, which is why it looks blank),
 * so a titled #32770 dialog is a candidate and the empty
 * title is no longer any part of the rule.
 *
 * What the census discriminates (read the lines, do not guess):
 *   - class "#32770" + owner WINWORD.EXE + one Button child +
 *     no Static child: a standard message dialog Word put up
 *     with no message -- the message text itself is missing.
 *   - class "bosa_sdm_Mso96" (Office SDM dialog) or another
 *     Mso* / NUI* class: an Office dialog -- then its children
 *     (button labels, static text) say which one.
 *   - owner NOT WINWORD.EXE (WerFault, a broker, the shell):
 *     the dialog is not Word's at all -- the owner PID names
 *     whose it is.
 *   - a Static child whose text EXISTS while the screenshot
 *     shows no painted text: the text is there, the painting
 *     failed -- a rendering failure, not a missing-message
 *     failure. A Static child with empty text, or no Static
 *     child at all: the dialog genuinely has no message.
 *   - no visible WINWORD-owned window at all: the dialog does
 *     not appear in this launch (or appears on another desktop)
 *     -- the launch, not the dialog, is what differs.
 *
 * How it runs (input-probe.cmd section 23, AFTER section 22):
 * the section launches WINWORD.EXE plain (the office gate's own
 * launch shape -- section 20's ldr-snaps run uses
 * --kill-on-timeout, so its Word is dead by the time section 20
 * ends and cannot be censused), waits ~25s for the dialog (the
 * office.png timing), runs this tool, types the verdict file
 * back into the probe log, and terminates the Word it launched
 * (wmic terminate + tasklist verify -- a Word left running would
 * contaminate the office stage that follows the probe). The
 * verifier stage types the same verdict file back for its own
 * frame (dlg-watch.png, office stage) -- no re-launch, the
 * sndvol-watch.png precedent (repair-21 C). Exit code is always
 * 0 by design (a missing dialog is data, not a probe failure);
 * the verdict lives in the DLGWATCH lines.
 *
 * parallel/easyghost-tools (run 490 follow-up): optional argv
 * modes for the per-tool smoke. No argument = the original
 * census emission (first 32 top-level windows printed).
 * "dlg-watch.exe <exe-substring>" records up to 256 windows
 * but prints only the matching exe's windows (run 490: the
 * 32-window cap truncated CPU-Z/WinosInfo out of the census --
 * their FOREGROUND lines named windows the WINDOW list never
 * reached) with a wider child cap, so a dialog's static text
 * (KeyBoard AV) is on the record. "--ok <exe>" clicks the
 * first Button child (BM_CLICK, bounded SendMessageTimeoutW)
 * of the matching visible #32770 dialog (fallback PostMessage
 * WM_COMMAND/IDOK), then censuses filtered -- Dism++ warning /
 * KeyBoard AV dismiss discrimination. "--front <exe>" /
 * "--show <exe>" foreground (and for --show, SW_RESTORE) the
 * matching windows, then census -- WinosInfo strip-vs-hidden
 * discrimination. These modes DO touch windows, unlike the
 * census; only compat-smoke's bounded tool arms invoke them.
 *
 * Repair-30: run 151 proved the §23 census alone cannot name
 * the dialog -- its verdict file says "no WINWORD.EXE process
 * was listed" (the probe's Word had already died) while the
 * blank dialog was still on screen at desktop-clean, and the
 * office stage only typed that stale file back. The census is
 * therefore ALSO run live in the office stage (qemu_verify.py,
 * after office-settled.png, before the Enter dismiss) while the
 * dialog is visibly up and Word was launched 40s ago; that live
 * run writes the same %WinDir%\Temp\dlg-watch.txt (the probe
 * copy is preserved as dlg-watch-probe.txt first). Every
 * WINDOW / FOREGROUND / CANDIDATE line now also carries exe=
 * (the owning process's module name from the Toolhelp snapshot
 * in main, not a pid alone -- a pid does not say whose dialog
 * it is, and the run-151 dialog's owner is precisely what is
 * unknown). A pid the snapshot never saw prints exe=(unknown).
 *
 * Guards (same proven shapes as ctfmon-watch / sndvol-watch):
 *   - This tool launches NOTHING and touches NO window: no
 *     SetForegroundWindow, no input, no close. The only messages
 *     it causes are the WM_GETTEXT reads, which are read-only.
 *     Every read is BOUNDED (repair-26): SendMessageTimeoutW
 *     with SMTO_ABORTIFHUNG and a per-window timeout, so a
 *     window whose thread is not pumping messages costs at most
 *     one timeout and prints "(unreadable-timeout)" instead of
 *     stalling the census forever.
 *     CORRECTION (repair-26): the previous revision called an
 *     unbounded GetWindowTextW "accepted" on the grounds that
 *     the dialog's own thread IS pumping (Enter dismisses it in
 *     run 144). That inference does not hold: the Enter test
 *     happened in the office stage, after the desktop was up;
 *     in the probe stage (no shell, Word just launched and
 *     stuck) the same dialog's thread does NOT answer, and run
 *     146 + run 147 froze the probe on exactly that read -- the
 *     tool hung on the very dialog it was censusing, with not
 *     one DLGWATCH line printed. An office-stage observation
 *     must never be extrapolated to the probe stage.
 *   - Output is bounded: at most 32 top-level windows are
 *     recorded (more are counted, not printed), children only
 *     for visible windows, at most 4 children per window and 64
 *     child lines total, each text capped (title 127 chars,
 *     class 63, child text 127). A runaway window count cannot
 *     flood the probe log or the pager.
 *   - Titles and labels are read with SendMessageTimeoutW
 *     (WM_GETTEXT, wide) and converted with
 *     WideCharToMultiByte(CP_ACP) -- the sndvol-watch precedent
 *     -- so a Chinese label ("确定") survives as console text
 *     instead of "?" bytes. Empty text prints as "(empty)", never as a bare blank (it is only a
 *     print marker now: repair-31 dropped the empty title from
 *     the candidate rule, run 152 proved the dialog is titled
 *     "错误").
 *   - No A-suffix identifiers anywhere (repair-15/16 lesson:
 *     tlhelp32.h declares only the plain PROCESSENTRY32 name --
 *     the plain name is used, exactly as in ctfmon-watch.c /
 *     sndvol-watch.c). No switch/case on computed values
 *     anywhere in this file (repair-13 C2051 lesson).
 *
 * Build (CI, windows-latest runner with MSVC; see .github/workflows/
 * build.yml "Compile dlg-watch"): cl.exe /nologo /O2 /W4 /EHsc
 * dlg-watch.c -- x64 (it censuses the 32-bit Word's windows from
 * outside; EnumWindows / SendMessageTimeoutW work cross-bitness, no
 * injection). user32.lib comes from the #pragma comment(lib)
 * below (EnumWindows / EnumChildWindows / SendMessageTimeoutW /
 * GetClassNameW / GetWindowThreadProcessId / IsWindowVisible /
 * IsWindowEnabled / GetWindowRect / GetWindow / GetWindowLongW /
 * GetForegroundWindow / GetGUIThreadInfo; sndvol-watch.c
 * precedent), no other extra libs, no SDK headers beyond
 * windows.h / tlhelp32.h.
 *
 * NOTE (repair-13 C2051 lesson, repeated): this file has NEVER been
 * compiled. gcc -fsyntax-only on Linux cannot even parse windows.h,
 * so it is reference-only noise; MSVC in CI is the first real
 * compile. If cl.exe fails, build.yml throws and the build stops --
 * the image must never ship a §23 that can only report ABSENT.
 * Every Win32 identifier below was checked against the real SDK
 * header names before writing: EnumWindows / EnumChildWindows /
 * GetWindowTextW / GetClassNameW / GetWindowThreadProcessId /
 * IsWindowVisible / IsWindowEnabled / GetWindowRect / GetWindow
 * (GW_OWNER) / GetWindowLongW (GWL_STYLE, GWL_EXSTYLE) /
 * GetForegroundWindow / GetGUIThreadInfo (GUITHREADINFO) are all
 * winuser.h, user32.lib -- EXCEPT GetWindowTextW, which no
 * longer appears as a call anywhere in this file (repair-26:
 * replaced by SendMessageTimeoutW -- WM_GETTEXT,
 * SMTO_ABORTIFHUNG, same header and library); the name
 * survives only in the CORRECTION paragraph above, which quotes
 * what was replaced. CreateToolhelp32Snapshot /
 * Process32First / Process32Next / PROCESSENTRY32 are tlhelp32.h,
 * kernel32.lib (default-linked, no pragma -- sndvol-watch.c
 * precedent); WideCharToMultiByte / GetWindowsDirectoryA /
 * GetTickCount64 are kernel32.lib.
 */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* user32.lib: EnumWindows / EnumChildWindows / SendMessageTimeoutW /
 * GetClassNameW / GetWindowThreadProcessId / IsWindowVisible /
 * IsWindowEnabled / GetWindowRect / GetWindow / GetWindowLongW /
 * GetForegroundWindow / GetGUIThreadInfo. Explicit #pragma, no
 * build.yml change -- the default cl.exe link would pull user32
 * in anyway, but the pragma names the dependency instead of
 * relying on it (sndvol-watch.c precedent). */
#pragma comment(lib, "user32.lib")

/* Bounds: the census is a diagnostic, not a dump. A PE desktop
 * holds a handful of top-level windows; 32 recorded + counted
 * overflow is far past any real case, and the caps keep a
 * pathological window storm from flooding the probe log. */
#define kMaxWindows 256
#define kDefaultPrintWindows 32
#define kMaxChildrenPerWindow 4
#define kMaxChildLines 64
#define kFilterChildrenPerWindow 24
#define kFilterChildLines 256

/* parallel/easyghost-tools argv modes (see header). g_filter is
 * the exe substring to print (NULL = original census, first
 * kDefaultPrintWindows windows printed exactly as before);
 * g_childCapPerWindow/g_childCapTotal widen only in filter
 * mode; g_emitChildren gates child lines for the window being
 * scanned. */
static const char *g_filter = NULL;
static int g_childCapPerWindow = kMaxChildrenPerWindow;
static int g_childCapTotal = kMaxChildLines;
static int g_emitChildren = 1;

static FILE *g_outFile = NULL;

/* One line to stdout AND to the verdict file (when open). A single
 * Emit call is one verdict line -- never print half a line. */
static void Emit(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    printf("%s\n", buf);
    if (g_outFile != NULL) {
        fprintf(g_outFile, "%s\n", buf);
    }
}

/* Wide window text to console text. Returns 1 and fills `out`
 * (always NUL-terminated) when there is text to report; returns 0
 * when the wide string is empty (caller prints "(empty)") or the
 * conversion fails (caller prints "(unreadable)"). CP_ACP is the
 * sndvol-watch precedent: the probe console's own codepage, so a
 * Chinese label survives instead of turning into "?" bytes. */
static int WideToAnsi(const WCHAR *w, char *out, size_t outSize)
{
    int n;
    if (w == NULL || w[0] == L'\0') {
        return 0;
    }
    n = WideCharToMultiByte(CP_ACP, 0, w, -1, out, (int)outSize,
                            NULL, NULL);
    if (n <= 0) {
        return 0;
    }
    out[outSize - 1] = '\0';
    return 1;
}

/* Per-window title-read timeout (repair-26): GetWindowTextW
 * sends WM_GETTEXT across processes and waits for the owning
 * thread to answer -- a thread that is not pumping messages
 * stalls the caller forever, which is exactly how run 146 and
 * run 147 froze the probe (this tool hung on the very dialog it
 * was censusing, not one DLGWATCH line printed, probe_pages=[]
 * and a dead serial log). SendMessageTimeoutW with
 * SMTO_ABORTIFHUNG bounds every read to kTitleTimeoutMs; a
 * timeout prints "(unreadable-timeout)" and the census moves on
 * to the next window. Worst case is 32 top-level windows x 2s
 * plus at most 64 child reads x 2s -- bounded, never unbounded.
 * The same WindowText() serves top-level windows (EnumWndProc),
 * children (EnumChildProc) and the foreground window in main,
 * so the one change bounds all three call sites. */
#define kTitleTimeoutMs 2000

static void WindowText(HWND hwnd, char *out, size_t outSize)
{
    WCHAR wbuf[128];
    DWORD_PTR result = 0;
    LRESULT rc;
    rc = SendMessageTimeoutW(hwnd, WM_GETTEXT,
                             (WPARAM)(sizeof(wbuf) / sizeof(wbuf[0])),
                             (LPARAM)wbuf,
                             SMTO_ABORTIFHUNG, kTitleTimeoutMs,
                             &result);
    if (rc == 0) {
        /* Zero means the read failed or timed out. A timeout is
         * itself the signal (the owning thread is not pumping):
         * record it and move on -- never stall the census.
         * Any other zero is the old behaviour: empty title OR a
         * read failure, and the window shows no title either way. */
        if (GetLastError() == ERROR_TIMEOUT) {
            snprintf(out, outSize, "(unreadable-timeout)");
        } else {
            snprintf(out, outSize, "(empty)");
        }
        return;
    }
    if (!WideToAnsi(wbuf, out, outSize)) {
        snprintf(out, outSize, "(empty)");
    }
}

static void WindowClass(HWND hwnd, char *out, size_t outSize)
{
    WCHAR wbuf[64];
    if (GetClassNameW(hwnd, wbuf, (int)(sizeof(wbuf) / sizeof(wbuf[0]))) == 0) {
        snprintf(out, outSize, "(unnamed)");
        return;
    }
    if (!WideToAnsi(wbuf, out, outSize)) {
        snprintf(out, outSize, "(unreadable)");
    }
}

/* One recorded top-level window. File-scope (not stack): 32
 * records at ~400 bytes each is ~13KB -- fine on the heap of
 * statics, needlessly large for a stack frame. */
typedef struct {
    HWND hwnd;
    DWORD pid;
    DWORD tid;
    char cls[64];
    char title[128];
    char exe[64];
    int visible;
    int enabled;
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
    int hasRect;
    HWND owner;
    int ownerEnabled;
    DWORD style;
    DWORD exstyle;
    int wordOwned;
    int children;
    int buttons;
    char firstButton[128];
} WinRec;

static WinRec g_wins[kMaxWindows];
static int g_winCount = 0;
static int g_winTotal = 0;
static int g_winTrunc = 0;
static int g_winPrinted = 0;

/* WINWORD.EXE pids from the Toolhelp process snapshot, taken
 * before the enumeration so every window can be marked
 * WORD-OWNED at record time. */
#define kMaxWordPids 8
static DWORD g_wordPids[kMaxWordPids];
static int g_wordPidCount = 0;

/* pid -> exe-name map (repair-30): the snapshot in main already
 * lists every process; record each pid's szExeFile so every
 * WINDOW / FOREGROUND / CANDIDATE line can name the owning
 * module -- a pid alone does not say whose dialog it is (run 151's
 * §23 census found no WINWORD process at all while the dialog
 * was still on screen at desktop-clean, so the owner can only be
 * named by exe). Cap 256 processes; overflow is counted, not
 * stored (a PE desktop holds far fewer). Names are the snapshot's
 * szExeFile (ANSI build, no /DUNICODE -- the same char type as
 * the WINWORD compare in main, no psapi needed). */
#define kMaxExeMap 256
static DWORD g_exePids[kMaxExeMap];
static char g_exeNames[kMaxExeMap][64];
static int g_exeMapCount = 0;
static int g_exeMapTrunc = 0;

static const char *ExeNameForPid(DWORD pid)
{
    int i;
    for (i = 0; i < g_exeMapCount; ++i) {
        if (g_exePids[i] == pid) {
            return g_exeNames[i];
        }
    }
    return "(unknown)";
}

static int ContainsCI(const char *hay, const char *needle)
{
    size_t hn, nn, i, j;
    if (hay == NULL || needle == NULL || needle[0] == '\0') {
        return 0;
    }
    hn = strlen(hay);
    nn = strlen(needle);
    if (nn > hn) {
        return 0;
    }
    for (i = 0; i + nn <= hn; ++i) {
        for (j = 0; j < nn; ++j) {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') { a = (char)(a - 'A' + 'a'); }
            if (b >= 'A' && b <= 'Z') { b = (char)(b - 'A' + 'a'); }
            if (a != b) { break; }
        }
        if (j == nn) {
            return 1;
        }
    }
    return 0;
}

static int IsWordPid(DWORD pid)
{
    int i;
    for (i = 0; i < g_wordPidCount; ++i) {
        if (g_wordPids[i] == pid) {
            return 1;
        }
    }
    return 0;
}

/* Child scan state -- file-scope because EnumChildWindows takes
 * only one LPARAM and the callback runs inside the scan
 * (sndvol-watch.c EnumWndProc precedent). g_childLinesTotal
 * bounds the whole run; g_childTrunc records the overflow. */
static HWND g_childParent = NULL;
static int g_childCount = 0;
static int g_childButtons = 0;
static char g_childFirstButton[128];
static int g_childLinesTotal = 0;
static int g_childTrunc = 0;

static BOOL CALLBACK EnumChildProc(HWND hwnd, LPARAM lParam)
{
    char cls[64];
    char text[128];
    RECT rc;
    int hasRect;
    (void)lParam;
    if (!g_emitChildren) {
        return TRUE;
    }
    if (g_childCount >= g_childCapPerWindow) {
        /* Per-window cap reached: stop this window's scan (return
         * FALSE ends EnumChildWindows for this parent only). */
        g_childTrunc = 1;
        return FALSE;
    }
    if (g_childLinesTotal >= g_childCapTotal) {
        g_childTrunc = 1;
        return FALSE;
    }
    WindowClass(hwnd, cls, sizeof(cls));
    WindowText(hwnd, text, sizeof(text));
    hasRect = GetWindowRect(hwnd, &rc) ? 1 : 0;
    ++g_childCount;
    ++g_childLinesTotal;
    if (strcmp(cls, "Button") == 0) {
        ++g_childButtons;
        if (g_childButtons == 1) {
            strncpy(g_childFirstButton, text, sizeof(g_childFirstButton) - 1);
            g_childFirstButton[sizeof(g_childFirstButton) - 1] = '\0';
        }
    }
    if (hasRect) {
        Emit("DLGWATCH-CHILD parent=0x%p class=%s text=%s rect=%ld,%ld,%ld,%ld",
             (void *)g_childParent, cls, text,
             (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom);
    } else {
        Emit("DLGWATCH-CHILD parent=0x%p class=%s text=%s rect=(?)",
             (void *)g_childParent, cls, text);
    }
    return TRUE;
}

static BOOL CALLBACK EnumWndProc(HWND hwnd, LPARAM lParam)
{
    WinRec *rec;
    DWORD pid = 0;
    DWORD tid;
    RECT rc;
    HWND owner;
    (void)lParam;
    ++g_winTotal;
    if (g_winCount >= kMaxWindows) {
        g_winTrunc = 1;
        return TRUE;
    }
    rec = &g_wins[g_winCount];
    memset(rec, 0, sizeof(*rec));
    rec->hwnd = hwnd;
    tid = GetWindowThreadProcessId(hwnd, &pid);
    rec->pid = pid;
    rec->tid = tid;
    strncpy(rec->exe, ExeNameForPid(pid), sizeof(rec->exe) - 1);
    rec->exe[sizeof(rec->exe) - 1] = '\0';
    WindowClass(hwnd, rec->cls, sizeof(rec->cls));
    WindowText(hwnd, rec->title, sizeof(rec->title));
    rec->visible = IsWindowVisible(hwnd) ? 1 : 0;
    rec->enabled = IsWindowEnabled(hwnd) ? 1 : 0;
    rec->hasRect = GetWindowRect(hwnd, &rc) ? 1 : 0;
    if (rec->hasRect) {
        rec->left = rc.left;
        rec->top = rc.top;
        rec->right = rc.right;
        rec->bottom = rc.bottom;
    }
    owner = GetWindow(hwnd, GW_OWNER);
    rec->owner = owner;
    if (owner != NULL) {
        /* A modal dialog disables its owner: owner-disabled is
         * the modality signal, read here while the dialog is up. */
        rec->ownerEnabled = IsWindowEnabled(owner) ? 1 : 0;
    }
    rec->style = (DWORD)GetWindowLongW(hwnd, GWL_STYLE);
    rec->exstyle = (DWORD)GetWindowLongW(hwnd, GWL_EXSTYLE);
    rec->wordOwned = IsWordPid(pid);
    {
        int emitThis = g_filter != NULL
            ? ContainsCI(rec->exe, g_filter)
            : (g_winCount < kDefaultPrintWindows);
        if (emitThis) {
            ++g_winPrinted;
        }
        g_emitChildren = emitThis;
    }
    /* Children only for visible windows: a hidden window's
     * children cannot be the dialog on screen, and skipping
     * them keeps the census short. The child lines are emitted
     * during the scan (order: window line first, then its
     * children -- the parent hwnd ties them together). */
    if (rec->visible) {
        g_childParent = hwnd;
        g_childCount = 0;
        g_childButtons = 0;
        g_childFirstButton[0] = '\0';
        /* The WINDOW line goes first so a reader (and the
         * parser) sees the parent before its children. */
        if (g_emitChildren && rec->hasRect) {
            Emit("DLGWATCH-WINDOW hwnd=0x%p class=%s title=%s pid=%lu %s %s %s rect=%ld,%ld,%ld,%ld size=%ldx%ld owner=0x%p %s exstyle=0x%08X DLGMODALFRAME=%d exe=%s",
                 (void *)hwnd, rec->cls, rec->title,
                 (unsigned long)pid,
                 rec->wordOwned ? "WORD-OWNED" : "other-process",
                 rec->visible ? "VISIBLE" : "HIDDEN",
                 rec->enabled ? "ENABLED" : "DISABLED",
                 (long)rec->left, (long)rec->top,
                 (long)rec->right, (long)rec->bottom,
                 (long)(rec->right - rec->left),
                 (long)(rec->bottom - rec->top),
                 (void *)rec->owner,
                 rec->owner == NULL ? "OWNER-NONE" :
                     (rec->ownerEnabled ? "OWNER-ENABLED" : "OWNER-DISABLED"),
                 (unsigned int)rec->exstyle,
                 (rec->exstyle & WS_EX_DLGMODALFRAME) != 0 ? 1 : 0,
                 rec->exe);
        } else if (g_emitChildren) {
            Emit("DLGWATCH-WINDOW hwnd=0x%p class=%s title=%s pid=%lu %s %s %s rect=(?) owner=0x%p %s exstyle=0x%08X DLGMODALFRAME=%d exe=%s",
                 (void *)hwnd, rec->cls, rec->title,
                 (unsigned long)pid,
                 rec->wordOwned ? "WORD-OWNED" : "other-process",
                 rec->visible ? "VISIBLE" : "HIDDEN",
                 rec->enabled ? "ENABLED" : "DISABLED",
                 (void *)rec->owner,
                 rec->owner == NULL ? "OWNER-NONE" :
                     (rec->ownerEnabled ? "OWNER-ENABLED" : "OWNER-DISABLED"),
                 (unsigned int)rec->exstyle,
                 (rec->exstyle & WS_EX_DLGMODALFRAME) != 0 ? 1 : 0,
                 rec->exe);
        }
        EnumChildWindows(hwnd, EnumChildProc, 0);
        rec->children = g_childCount;
        rec->buttons = g_childButtons;
        strncpy(rec->firstButton, g_childFirstButton,
                sizeof(rec->firstButton) - 1);
        rec->firstButton[sizeof(rec->firstButton) - 1] = '\0';
    } else {
        /* Hidden window: one line, no child scan. */
        if (g_emitChildren && rec->hasRect) {
            Emit("DLGWATCH-WINDOW hwnd=0x%p class=%s title=%s pid=%lu %s %s %s rect=%ld,%ld,%ld,%ld size=%ldx%ld owner=0x%p %s exstyle=0x%08X DLGMODALFRAME=%d exe=%s",
                 (void *)hwnd, rec->cls, rec->title,
                 (unsigned long)pid,
                 rec->wordOwned ? "WORD-OWNED" : "other-process",
                 rec->visible ? "VISIBLE" : "HIDDEN",
                 rec->enabled ? "ENABLED" : "DISABLED",
                 (long)rec->left, (long)rec->top,
                 (long)rec->right, (long)rec->bottom,
                 (long)(rec->right - rec->left),
                 (long)(rec->bottom - rec->top),
                 (void *)rec->owner,
                 rec->owner == NULL ? "OWNER-NONE" :
                     (rec->ownerEnabled ? "OWNER-ENABLED" : "OWNER-DISABLED"),
                 (unsigned int)rec->exstyle,
                 (rec->exstyle & WS_EX_DLGMODALFRAME) != 0 ? 1 : 0,
                 rec->exe);
        } else if (g_emitChildren) {
            Emit("DLGWATCH-WINDOW hwnd=0x%p class=%s title=%s pid=%lu %s %s %s rect=(?) owner=0x%p %s exstyle=0x%08X DLGMODALFRAME=%d exe=%s",
                 (void *)hwnd, rec->cls, rec->title,
                 (unsigned long)pid,
                 rec->wordOwned ? "WORD-OWNED" : "other-process",
                 rec->visible ? "VISIBLE" : "HIDDEN",
                 rec->enabled ? "ENABLED" : "DISABLED",
                 (void *)rec->owner,
                 rec->owner == NULL ? "OWNER-NONE" :
                     (rec->ownerEnabled ? "OWNER-ENABLED" : "OWNER-DISABLED"),
                 (unsigned int)rec->exstyle,
                 (rec->exstyle & WS_EX_DLGMODALFRAME) != 0 ? 1 : 0,
                 rec->exe);
        }
        rec->children = 0;
        rec->buttons = 0;
        rec->firstButton[0] = '\0';
    }
    ++g_winCount;
    return TRUE;
}

/* parallel/easyghost-tools action modes (--ok/--front/--show).
 * g_action: 0 none, 1 ok, 2 front, 3 show. The search proc
 * records the first visible #32770 dialog and the first visible
 * window owned by a matching exe; --front/--show act during the
 * scan (foreground / restore+foreground each matching window),
 * --ok acts after it (BM_CLICK the dialog's first Button child,
 * bounded; fallback PostMessage WM_COMMAND/IDOK). Every action
 * emits one DLGWATCH-ACTION line naming hwnd/class/title/exe so
 * the log proves WHAT was touched. */
static int g_action = 0;
static HWND g_actDialog = NULL;
static HWND g_actVisible = NULL;
static int g_actMatched = 0;
static HWND g_actButton = NULL;
static char g_actButtonText[128];

static BOOL CALLBACK ActChildProc(HWND hwnd, LPARAM lParam)
{
    char cls[64];
    (void)lParam;
    WindowClass(hwnd, cls, sizeof(cls));
    if (strcmp(cls, "Button") == 0 && g_actButton == NULL) {
        g_actButton = hwnd;
        WindowText(hwnd, g_actButtonText, sizeof(g_actButtonText));
        return FALSE;
    }
    return TRUE;
}

static BOOL CALLBACK ActWndProc(HWND hwnd, LPARAM lParam)
{
    DWORD pid = 0;
    char cls[64];
    char title[128];
    const char *exe;
    RECT rc;
    int visible;
    (void)lParam;
    GetWindowThreadProcessId(hwnd, &pid);
    exe = ExeNameForPid(pid);
    if (!ContainsCI(exe, g_filter)) {
        return TRUE;
    }
    ++g_actMatched;
    WindowClass(hwnd, cls, sizeof(cls));
    WindowText(hwnd, title, sizeof(title));
    visible = IsWindowVisible(hwnd) ? 1 : 0;
    if (visible && g_actVisible == NULL) {
        g_actVisible = hwnd;
    }
    if (visible && strcmp(cls, "#32770") == 0 && g_actDialog == NULL) {
        g_actDialog = hwnd;
    }
    if (g_action == 2 && visible) {
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);
        Emit("DLGWATCH-ACTION front hwnd=0x%p class=%s title=%s exe=%s",
             (void *)hwnd, cls, title, exe);
    }
    if (g_action == 3) {
        if (!visible && GetWindowRect(hwnd, &rc) &&
            rc.right > rc.left && rc.bottom > rc.top) {
            ShowWindow(hwnd, SW_RESTORE);
            Emit("DLGWATCH-ACTION show-restore hwnd=0x%p class=%s title=%s exe=%s rect=%ld,%ld,%ld,%ld",
                 (void *)hwnd, cls, title, exe,
                 (long)rc.left, (long)rc.top,
                 (long)rc.right, (long)rc.bottom);
        }
        if (visible) {
            BringWindowToTop(hwnd);
            SetForegroundWindow(hwnd);
            Emit("DLGWATCH-ACTION show-front hwnd=0x%p class=%s title=%s exe=%s",
                 (void *)hwnd, cls, title, exe);
        }
    }
    return TRUE;
}

static void RunAction(void)
{
    HWND target;
    DWORD_PTR result = 0;
    LRESULT rc;
    EnumWindows(ActWndProc, 0);
    Emit("DLGWATCH-ACTION matched=%d dialog=0x%p visible=0x%p filter=%s",
         g_actMatched, (void *)g_actDialog, (void *)g_actVisible,
         g_filter != NULL ? g_filter : "(none)");
    if (g_action != 1) {
        Sleep(600);
        return;
    }
    target = g_actDialog != NULL ? g_actDialog : g_actVisible;
    if (target == NULL) {
        Emit("DLGWATCH-ACTION ok NONE -- no visible matching window to dismiss");
        return;
    }
    g_actButton = NULL;
    g_actButtonText[0] = '\0';
    EnumChildWindows(target, ActChildProc, 0);
    if (g_actButton != NULL) {
        rc = SendMessageTimeoutW(g_actButton, BM_CLICK, 0, 0,
                                 SMTO_ABORTIFHUNG, kTitleTimeoutMs,
                                 &result);
        Emit("DLGWATCH-ACTION ok BM_CLICK hwnd=0x%p button=0x%p button-text=%s rc=%ld err=%lu",
             (void *)target, (void *)g_actButton, g_actButtonText,
             (long)rc, (unsigned long)GetLastError());
    } else {
        PostMessageW(target, WM_COMMAND, (WPARAM)IDOK, 0);
        Emit("DLGWATCH-ACTION ok WM_COMMAND-IDOK hwnd=0x%p (no Button child)",
             (void *)target);
    }
    Sleep(600);
}

int main(int argc, char **argv)
{
    char winDir[MAX_PATH];
    char outPath[MAX_PATH];
    int i;
    int wordOwned = 0;
    int visibleWordOwned = 0;
    int candidateIdx = -1;

    if (argc >= 3 && strcmp(argv[1], "--ok") == 0) {
        g_action = 1;
        g_filter = argv[2];
    } else if (argc >= 3 && strcmp(argv[1], "--front") == 0) {
        g_action = 2;
        g_filter = argv[2];
    } else if (argc >= 3 && strcmp(argv[1], "--show") == 0) {
        g_action = 3;
        g_filter = argv[2];
    } else if (argc >= 2) {
        g_filter = argv[1];
    }
    if (g_filter != NULL) {
        g_childCapPerWindow = kFilterChildrenPerWindow;
        g_childCapTotal = kFilterChildLines;
    }
    memset(g_wins, 0, sizeof(g_wins));
    memset(g_wordPids, 0, sizeof(g_wordPids));

    /* Verdict file: %WinDir%\\Temp\\dlg-watch.txt. Stdout alone
     * still carries the verdict (input-probe.cmd appends it to the
     * probe log); the file is typed back as well, like com-probe
     * and sndvol-watch. */
    if (GetWindowsDirectoryA(winDir, MAX_PATH) != 0) {
        snprintf(outPath, sizeof(outPath),
                 "%s\\Temp\\dlg-watch.txt", winDir);
        g_outFile = fopen(outPath, "w");
    } else {
        snprintf(outPath, sizeof(outPath), "(GetWindowsDirectory failed)");
    }
    if (g_outFile == NULL) {
        printf("DLGWATCH-FILE-ERR cannot open %%WinDir%%\\Temp\\dlg-watch.txt -- stdout only\n");
    }

    printf("[BEGIN dlg-watch]\n");
    if (g_outFile != NULL) { fprintf(g_outFile, "[BEGIN dlg-watch]\n"); }

    /* WINWORD.EXE census first: the pid set every window below
     * is marked against. A Word that is not listed at all is
     * itself the verdict (the §23 launch never produced a
     * process, or it already died). */
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            Emit("DLGWATCH-WINWORD SNAPSHOT-FAIL err=%lu -- process list unreadable, WORD-OWNED marks below are void",
                 (unsigned long)GetLastError());
        } else {
            PROCESSENTRY32 pe;
            pe.dwSize = sizeof(pe);
            if (Process32First(snap, &pe)) {
                do {
                    /* Repair-30: record every process's module
                     * name for the exe= token on the WINDOW /
                     * FOREGROUND / CANDIDATE lines (the WINWORD
                     * mark below is a subset of this map). */
                    if (g_exeMapCount < kMaxExeMap) {
                        g_exePids[g_exeMapCount] = pe.th32ProcessID;
                        strncpy(g_exeNames[g_exeMapCount], pe.szExeFile,
                                sizeof(g_exeNames[0]) - 1);
                        g_exeNames[g_exeMapCount][sizeof(g_exeNames[0]) - 1] = '\0';
                        ++g_exeMapCount;
                    } else {
                        g_exeMapTrunc = 1;
                    }
                    if (_stricmp(pe.szExeFile, "WINWORD.EXE") == 0) {
                        if (g_wordPidCount < kMaxWordPids) {
                            g_wordPids[g_wordPidCount] = pe.th32ProcessID;
                        }
                        ++g_wordPidCount;
                        Emit("DLGWATCH-WINWORD pid=%lu",
                             (unsigned long)pe.th32ProcessID);
                    }
                } while (Process32Next(snap, &pe));
            }
            CloseHandle(snap);
            if (g_wordPidCount == 0) {
                Emit("DLGWATCH-WINWORD NONE -- no WINWORD.EXE process listed (launch failed, or Word already died before this census)");
            }
        }
    }

    if (g_action != 0 && g_filter != NULL) {
        RunAction();
    }

    /* Foreground window: the blank dialog is foreground while it
     * is up (it has the focus rectangle in office.png), so this
     * line alone often names it before the full census is read. */
    {
        HWND fg = GetForegroundWindow();
        if (fg == NULL) {
            Emit("DLGWATCH-FOREGROUND NONE");
        } else {
            char cls[64];
            char title[128];
            DWORD pid = 0;
            WindowClass(fg, cls, sizeof(cls));
            WindowText(fg, title, sizeof(title));
            GetWindowThreadProcessId(fg, &pid);
            Emit("DLGWATCH-FOREGROUND hwnd=0x%p class=%s title=%s pid=%lu exe=%s %s",
                 (void *)fg, cls, title, (unsigned long)pid,
                 ExeNameForPid(pid),
                 IsWordPid(pid) ? "WORD-OWNED" : "other-process");
        }
    }

    /* The census itself: one DLGWATCH-WINDOW line per top-level
     * window (recorded order is EnumWindows order, topmost first)
     * plus DLGWATCH-CHILD lines for visible windows. */
    EnumWindows(EnumWndProc, 0);

    /* Focus: for each visible WORD-OWNED window, which control
     * has keyboard focus on its thread (GetGUIThreadInfo -- the
     * focused button is the one Enter dismisses). A focus hwnd
     * of NULL means no control on that thread has focus. */
    for (i = 0; i < g_winCount; ++i) {
        GUITHREADINFO info;
        if (!g_wins[i].wordOwned || !g_wins[i].visible) {
            continue;
        }
        memset(&info, 0, sizeof(info));
        info.cbSize = sizeof(info);
        if (!GetGUIThreadInfo(g_wins[i].tid, &info)) {
            Emit("DLGWATCH-FOCUS window=0x%p ERR err=%lu",
                 (void *)g_wins[i].hwnd,
                 (unsigned long)GetLastError());
            continue;
        }
        if (info.hwndFocus == NULL) {
            Emit("DLGWATCH-FOCUS window=0x%p focus=NONE active=0x%p",
                 (void *)g_wins[i].hwnd, (void *)info.hwndActive);
        } else {
            char cls[64];
            char text[128];
            WindowClass(info.hwndFocus, cls, sizeof(cls));
            WindowText(info.hwndFocus, text, sizeof(text));
            Emit("DLGWATCH-FOCUS window=0x%p focus=0x%p focus-class=%s focus-text=%s active=0x%p",
                 (void *)g_wins[i].hwnd, (void *)info.hwndFocus,
                 cls, text, (void *)info.hwndActive);
        }
    }

    /* Counts and the candidate. The candidate rule is mechanical
     * -- first visible WORD-OWNED window of dialog class #32770
     * (repair-31: the old rule demanded an empty title and a
     * Button child, but run 152 proved the dialog carries the
     * title "错误" -- its text does not paint, which is why it
     * looks blank -- so the title is no longer any part of the
     * rule and the class is the discriminator) -- and the raw
     * census above is the evidence; the candidate line is only
     * a pointer into it, never a verdict on its own. */
    for (i = 0; i < g_winCount; ++i) {
        if (g_wins[i].wordOwned) {
            ++wordOwned;
            if (g_wins[i].visible) {
                ++visibleWordOwned;
            }
        }
        if (candidateIdx < 0 && g_wins[i].wordOwned &&
            g_wins[i].visible &&
            strcmp(g_wins[i].cls, "#32770") == 0) {
            candidateIdx = i;
        }
    }
    Emit("DLGWATCH-COUNT top-level=%d printed=%d word-owned=%d visible-word-owned=%d",
         g_winTotal, g_winPrinted, wordOwned, visibleWordOwned);
    if (g_winTrunc) {
        Emit("DLGWATCH-TRUNCATED top-level windows beyond %d recorded, counted only -- the census is partial",
             kMaxWindows);
    }
    if (g_childTrunc) {
        Emit("DLGWATCH-TRUNCATED child scan hit its cap (%d per window / %d total) -- some children unlisted",
             g_childCapPerWindow, g_childCapTotal);
    }
    if (g_exeMapTrunc) {
        Emit("DLGWATCH-TRUNCATED exe map beyond %d processes, counted only -- some window owners print as exe=(unknown)",
             kMaxExeMap);
    }
    if (candidateIdx >= 0) {
        WinRec *c = &g_wins[candidateIdx];
        if (c->hasRect) {
            Emit("DLGWATCH-CANDIDATE hwnd=0x%p class=%s title=%s pid=%lu rect=%ld,%ld,%ld,%ld size=%ldx%ld children=%d buttons=%d first-button-text=%s exe=%s",
                 (void *)c->hwnd, c->cls, c->title,
                 (unsigned long)c->pid,
                 (long)c->left, (long)c->top,
                 (long)c->right, (long)c->bottom,
                 (long)(c->right - c->left),
                 (long)(c->bottom - c->top),
                 c->children, c->buttons, c->firstButton, c->exe);
        } else {
            Emit("DLGWATCH-CANDIDATE hwnd=0x%p class=%s title=%s pid=%lu rect=(?) children=%d buttons=%d first-button-text=%s exe=%s",
                 (void *)c->hwnd, c->cls, c->title,
                 (unsigned long)c->pid,
                 c->children, c->buttons, c->firstButton, c->exe);
        }
    } else if (g_wordPidCount == 0) {
        Emit("DLGWATCH-CANDIDATE NONE -- no WINWORD.EXE process was listed, so no Word-owned dialog could exist");
    } else if (wordOwned == 0) {
        Emit("DLGWATCH-CANDIDATE NONE -- WINWORD.EXE is listed but owns no top-level window (its windows are on another desktop, or it has created none yet)");
    } else if (visibleWordOwned == 0) {
        Emit("DLGWATCH-CANDIDATE NONE -- WINWORD.EXE owns top-level windows but none is visible");
    } else {
        Emit("DLGWATCH-CANDIDATE NONE -- visible WINWORD-owned windows exist but none is a #32770 dialog-class window (read the DLGWATCH-WINDOW lines: the dialog may be another class, e.g. bosa_sdm_Mso96)");
    }

    printf("[END dlg-watch]\n");
    if (g_outFile != NULL) {
        fprintf(g_outFile, "[END dlg-watch]\n");
        fclose(g_outFile);
        printf("DLGWATCH-FILE %s\n", outPath);
    }
    fflush(stdout);

    /* Deliberate: a missing dialog is data, not a process failure.
     * The verdict lives in the DLGWATCH lines; the exit code is
     * always 0 so the watch can never abort the probe chain
     * (input-probe.cmd must keep running to [END input-probe]). */
    return 0;
}
