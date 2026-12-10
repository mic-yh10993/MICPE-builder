/* ctfmon-watch.exe -- content-gates-repair-14 C: native ctfmon
 * early-death watch.
 *
 * Why this exists (run 132, head 922620f): ctfmon is DEAD at all four
 * §10 snapshots (+0s/+5s/+10s/+20s, MSCTF-RESHOOT-FIND=0) with
 * msctf.dll / msutb.dll / MsCtfMonitor.dll / InputService.dll all
 * NOTLOADED, and its exit code 255 is its OWN self-exit (the R4/R7
 * wmic watchdog never actually fired -- qemu_verify.py, ctfmon
 * exit-code probe comment). Death itself is nailed down 15 times;
 * what is missing is WHERE ctfmon got to BEFORE it died. The §10
 * snapshots start ~8s after prep.cmd starts ctfmon, so the first
 * 8 seconds are invisible -- and 8 seconds is an eternity for a
 * process that may die in under one.
 *
 * Offline import-table facts (verified 2026-12-09 with objdump -p
 * against the round-4 offline copies in
 * content-gates-repair-4/offline/, md5 ctfmon.exe
 * 4d6add8b85f8e33937b8483bf5d040c1 -- same bytes as the file
 * Build-MICPE.ps1 stages from install.wim via config/ime-files.txt):
 *   - ctfmon.exe statically imports ONLY KERNEL32.dll, msvcrt.dll,
 *     ntdll.dll and MsCtfMonitor.dll (one function: DoMsCtfMonitor).
 *     It does NOT import msctf.dll, and it has NO delay-import
 *     directory at all.
 *   - MsCtfMonitor.dll statically imports MSUTB.dll (only
 *     GetPopupTipbar / ClosePopupTipbar) and DELAY-loads MSCTF.dll,
 *     USER32.dll, IMM32.dll, WINSTA.dll, WTSAPI32.dll.
 *   - msutb.dll statically imports USER32.dll / GDI32.dll (+ apisets)
 *     and DELAY-loads MSCTF.dll, dwmapi.dll, WINSTA.dll.
 *   - ChsIME.exe statically imports MSCTF.dll (so a live ChsIME
 *     would show msctf.dll from loader time -- a control).
 * Consequence: msctf.dll can only enter ctfmon's address space when
 * DoMsCtfMonitor (or msutb code it reaches) first touches a
 * delay-loaded msctf function. "NOTLOADED at +0s" therefore does NOT
 * mean "the loader failed" -- the loader only needs the four static
 * DLLs, and exit 255 proves ctfmon's own code ran. It means ctfmon
 * died before -- or without ever -- reaching that first delay-load
 * touch. This watch catches even a TRANSIENT load: it polls the
 * module list every 50ms from the moment the process resumes, so a
 * msctf.dll that appears for 200ms and then vanishes with the
 * process is still recorded with its first-seen timestamp.
 *
 * How it runs (input-probe.cmd section 19, AFTER the §18 COM probe):
 * the watch replays ctfmon startup under observation. It launches
 * ctfmon.exe itself (CREATE_SUSPENDED, then ResumeThread -- the
 * loader runs after the resume exactly as in a normal launch),
 * polls the module list + liveness every 50ms for up to 30s, and
 * writes one CTFWATCH line per watched DLL plus lifetime/exit code
 * to stdout AND to %WinDir%\Temp\ctfmon-watch.txt. Exit code is
 * always 0 by design (a dead ctfmon is data, not a probe failure);
 * the verdict lives in the CTFWATCH lines.
 *
 * Repair-17 B: run 136 (head b9defd3) moved the death point. The
 * replay ran clean: CTFWATCH-CREATEPROCESS-OK pid=2056, msctf.dll
 * FIRST-SEEN +79ms, ole32/InputService +172ms, dwmapi.dll NEVER,
 * CTFWATCH-EXIT 255 LIFETIME 4204ms. The framework LOADS -- the
 * round-13 "died before loading msctf" verdict is dead, and the
 * death is AFTER load, ~4.2s in. So this round the watch also takes the
 * exit-path forensics inside that 0-4.2s window, all from outside
 * the process (no injection, no debugger -- what it cannot see is
 * reported as unlocated, never guessed):
 *   - thread timeline: a thread snapshot every 2nd poll (100ms),
 *     CTFWATCH-THREADS on every count change, plus
 *     CTFWATCH-THREAD-EXIT MAIN if the main thread signals while
 *     the process is still alive (main returned first -- decisive
 *     when it fires; when it never fires, main-return and
 *     ExitProcess-from-another-thread stay indistinguishable).
 *   - window establishment: EnumThreadWindows per ctfmon thread
 *     every 4th poll (200ms), one CTFWATCH-WINDOW line per class
 *     first seen, with VISIBLE/HIDDEN. EnumThreadWindows covers
 *     message-only windows, so a hidden CTF window counts -- a
 *     process that dies with zero windows never got its message
 *     loop / language-bar window up.
 *   - TIP spawn: a process snapshot every 4th poll, one
 *     CTFWATCH-CHILD line for any child of the replayed ctfmon
 *     plus ChsIME.exe under any parent, ppid printed -- a ChsIME
 *     line whose ppid is NOT the replay pid is a leftover from
 *     prep's instance, not a fresh spawn.
 *   - in-proc TIP DLLs: any module outside the watch list is a
 *     CTFWATCH-MODULE-EXTRA first-seen line (cap 16).
 *   - the last module list before death: CTFWATCH-FINAL-MODULES
 *     (a module that was loaded and then unloaded before exit
 *     still shows here, where first-seen alone would hide it).
 *   - exit path: the CTFWATCH-EXIT line now carries
 *     MAIN-THREAD-CODE (GetExitCodeThread on the main thread:
 *     255, STILL-ACTIVE, or ERR), THREADS-FINAL (-1 when no
 *     thread snapshot ever succeeded), WINDOWS (classes seen),
 *     CHILDREN. Exit code 255's source is still only half
 *     observable: a main-thread code of 255 with no
 *     THREAD-EXIT-MAIN line is consistent with both "WinMain
 *     returned 255" and "another thread called ExitProcess(255)".
 *     The step record is a module/window/thread timeline, not a
 *     call trace.
 *
 * Repair-20 B: run 141 (head a0873cb) moved the question again.
 * The replay ran clean to the framework (every watched module
 * FIRST-SEEN +110ms except dwmapi.dll NEVER, final module list
 * complete) and died exit 255 at 4360ms -- but at +891ms TWO
 * children of the replay appeared in the same 200ms child scan:
 * a second ctfmon.exe pid=1804 and WerFault.exe pid=1660, both
 * ppid=2020. A WerFault whose parent is the replayed ctfmon is
 * the shape of a crash being reported, not of a clean self-exit:
 * the faulting process is what launches WerFault. This round
 * the watch therefore follows the WerFault lead, still from
 * outside the process:
 *   - WerFault lifetime: WerFault.exe is now watched under ANY
 *     parent (same precedent as ChsIME.exe -- the faulting
 *     process might be the second ctfmon, not the replay), with
 *     first-seen / last-seen ticks and a PRESENT-AT-DEATH flag
 *     from one final process snapshot after the replay dies
 *     (CTFWATCH-WERFAULT; NOT-SEEN when no WerFault ever
 *     appeared). First WerFault seen wins; further ones still
 *     appear as CTFWATCH-CHILD lines.
 *   - WER report queue/archive: after the replay dies the watch
 *     lists %ProgramData%\Microsoft\Windows\WER\ReportQueue and
 *     ReportArchive and, for each entry (cap 4 per directory),
 *     reads Report.wer for Fault / Exception Code lines
 *     (CTFWATCH-WER-QUEUE-FAULT / -ARCHIVE-FAULT). A missing
 *     directory is a CTFWATCH-WER-QUEUE ABSENT line with the
 *     GetLastError code -- WER never ran, or no queue exists in
 *     this PE, is evidence, never a silent skip. Report.wer was
 *     read as ANSI text (its assumed on-disk form); a NOFAULT
 *     line meant no Fault / Exception Code substring in the
 *     first 200 lines, not "no crash". Repair-21 B below shows
 *     that ANSI assumption was wrong -- run 142's NOFAULT was
 *     a UTF-16 file misread as ANSI.
 *   - NOT done (deliberate): reading WerFault's command line
 *     out of its PEB. Its -p pid would only repeat the ppid the
 *     CHILD line already prints, and it needs
 *     NtQueryInformationProcess + PEB reads (winternl.h layout,
 *     PROCESS_VM_READ, racing a short-lived WerFault) -- high
 *     first-compile risk in CI for a datum that still would not
 *     name the faulting module. Only the WER report names it.
 *     Also not done: a module-unload diff -- the final module
 *     list already proves nothing was permanently unloaded by
 *     death (run 141: complete), and a failed snapshot poll
 *     (run 141 had polls-failed=1) would print false GONE
 *     lines. The fault window is already bracketed by the
 *     +891ms WerFault first-seen and the final module list.
 *
 * Repair-21 B: run 142 (head 93b1e24) kept the WerFault lead
 * alive -- CTFWATCH-WERFAULT pid=1620 FIRST-SEEN +515ms
 * LAST-SEEN +515ms PRESENT-AT-DEATH=0, WER-QUEUE PRESENT
 * ENTRIES=2 (two AppCrash_ctfmon.exe entries), WER-ARCHIVE
 * ENTRIES=0 -- but both queue entries read WER-QUEUE-NOFAULT:
 * no Fault / Exception Code line found. That NOFAULT was a
 * misread, not evidence: Report.wer is written UTF-16 LE on
 * most systems, and the repair-20 ANSI fgets read interleaves
 * every ASCII byte with a NUL, so strstr("Fault") can never
 * match. This round the Report.wer read is by bytes with a
 * BOM decision (FF FE = UTF-16LE, FE FF = UTF-16BE,
 * EF BB BF = UTF-8, no BOM = ANSI), the decided encoding is
 * printed per entry (CTFWATCH-WER-%s-ENCODING), and NOFAULT
 * is emitted only after a full correct-encoding scan still
 * finds no Fault line -- so a run-142-shaped NOFAULT can no
 * longer masquerade as "no crash". A "Fault Module Name="
 * line is also extracted on its own
 * (CTFWATCH-WER-%s-FAULT-MODULE): that is the fault-module
 * identification, straight from the report. NOT done
 * (deliberate): snapshotting WerFault's own loaded modules
 * when it appears -- WerFault's modules (faultrep.dll and
 * friends) never include the faulting module, so the snapshot
 * would add noise and a snapshot-failure surface for a datum
 * that cannot name anything. Only the report names it, and
 * the report is now read in the right encoding.
 *   - The WER check uses only kernel32 file APIs
 *     (GetEnvironmentVariableA / GetFileAttributesA /
 *     FindFirstFileA / FindNextFileA / FindClose) and stdio
 *     (fopen / fread / memcpy / strchr) -- no new library pragma: kernel32 is
 *     default-linked, unlike the user32.lib pragma below.
 *     Guard paths (SKIPPED / ABSENT / CREATEPROCESS-FAIL, goto
 *     done) never reach the WER check: with no replay there is
 *     no fault to attribute, and a stale queue from prep's
 *     ctfmon would misattribute.
 *
 * Guards:
 *   - If a ctfmon.exe is ALREADY listed when the watch starts (the
 *     prep.cmd instance survived), the watch prints
 *     CTFWATCH-SKIPPED-ALREADY-ALIVE and exits without launching a
 *     second instance: a second ctfmon next to a live one would be
 *     ambiguous (singleton behaviour unproven), and the live
 *     instance's modules are already covered by the §10 booleans.
 *   - If ctfmon is STILL ALIVE at the 30s cap, the watch reports
 *     CTFWATCH-EXIT STILL-ALIVE and leaves it running -- that is
 *     the success case, and killing it would break the IME gate
 *     that runs after the probe.
 *   - KERNEL32.dll is on the watch list as the enumeration control:
 *     it is in every live process from loader time, so "KERNEL32
 *     NEVER" means the module enumeration itself is broken and
 *     every other NEVER on that run is void.
 *
 * Build (CI, windows-latest runner with MSVC; see .github/workflows/
 * build.yml "Compile ctfmon watch"): cl.exe /nologo /O2 /W4 /EHsc
 * ctfmon-watch.c -- user32.lib comes from the #pragma comment(lib)
 * below (EnumThreadWindows / GetClassNameA / IsWindowVisible;
 * com-probe.c precedent), no other extra libs, no SDK headers
 * beyond windows.h / tlhelp32.h. No switch/case on computed values
 * anywhere in this file (repair-13 C2051 lesson: HRESULT_FROM_WIN32
 * is not a constant expression -- not used here at all).
 *
 * NOTE (repair-13 C2051 lesson, repeated): this file has NEVER been
 * compiled. gcc -fsyntax-only on Linux cannot even parse windows.h,
 * so it is reference-only noise; MSVC in CI is the first real
 * compile. If cl.exe fails, build.yml throws and the build stops --
 * the image must never ship a §19 that can only report ABSENT.
 */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* user32.lib: EnumThreadWindows / GetClassNameA / IsWindowVisible
 * (repair-17 B window scan). com-probe.c precedent: explicit
 * #pragma, no build.yml change -- the default cl.exe link would
 * pull user32 in anyway, but the pragma names the dependency
 * instead of relying on it. */
#pragma comment(lib, "user32.lib")

/* Watched modules, in the order they are expected to appear:
 * loader-time statics first (KERNEL32 sanity control, then the
 * ctfmon static chain), then the delay-load / dynamic ones whose
 * first appearance marks how far CTF init got. */
static const char *kWatch[] = {
    "KERNEL32.dll",       /* enumeration control: always present */
    "MsCtfMonitor.dll",   /* ctfmon static import (loader time) */
    "msutb.dll",          /* MsCtfMonitor static import (loader time) */
    "USER32.dll",         /* MsCtfMonitor delay-load; msutb static */
    "msctf.dll",          /* MsCtfMonitor + msutb delay-load: THE datum */
    "dwmapi.dll",         /* msutb delay-load */
    "imm32.dll",          /* MsCtfMonitor delay-load */
    "ole32.dll",          /* COM init reached (ctfmon CoInitializes) */
    "InputService.dll"    /* TextInputManagementService client side */
};
#define kWatchCount (sizeof(kWatch) / sizeof(kWatch[0]))
#define kPollMs 50
#define kCapMs 30000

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

/* Repair-17 B window scan: file-scope because EnumThreadWindows
 * takes only one LPARAM and the callback runs inside the scan.
 * g_winNow is set by the poll loop before each scan so the
 * first-seen time is the scan time, not callback time. Class
 * names are truncated to 63 chars (window class names are short;
 * a hostile one must not overflow the record). g_winTotal counts
 * distinct HWNDs ever enumerated, even past the class cap. */
#define kMaxWinClasses 8
static char g_winClasses[kMaxWinClasses][64];
static int g_winCount = 0;
static int g_winTotal = 0;
static ULONGLONG g_winNow = 0;

static BOOL CALLBACK EnumWndProc(HWND hwnd, LPARAM lParam)
{
    char cls[64];
    int vis;
    int i;
    (void)lParam;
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
        Emit("CTFWATCH-WINDOW %s hwnd=0x%p FIRST-SEEN +%llums %s",
             cls, (void *)hwnd, (unsigned long long)g_winNow,
             vis ? "VISIBLE" : "HIDDEN");
    }
    return TRUE;
}

/* Repair-21 B: Report.wer by bytes, decoded by BOM. WER writes
 * Report.wer as UTF-16 LE on most systems; run 142 had two queue
 * entries and the repair-20 ANSI fgets read found no Fault /
 * Exception Code line in either -- a UTF-16 file read as ANSI
 * interleaves every ASCII byte with a NUL, so strstr("Fault")
 * can never match and the NOFAULT was a misread, not evidence.
 * The encoding is decided from the first bytes only: FF FE =
 * UTF-16LE, FE FF = UTF-16BE, EF BB BF = UTF-8 (BOM skipped,
 * body copied as-is -- the searched substrings are ASCII, which
 * UTF-8 keeps byte-wise), no BOM = ANSI. The decided encoding
 * is returned through encOut ("UTF-16LE" / "UTF-16BE" /
 * "UTF-8" / "ANSI") so the caller can print it per entry.
 * UTF-16 is folded to narrow text lossily on purpose: every
 * searched token ("Fault", "Exception Code",
 * "Fault Module Name=") and every module name is ASCII, so a
 * non-ASCII character folded to '?' cannot hide a fault line.
 * Returns 1 when the file was read, 0 when it cannot be
 * opened. A file larger than the buffer is truncated to its
 * first 65535 bytes (Report.wer is a few KB; the fault lines
 * sit at the top). The raw buffer is a static local: this
 * tool is single-threaded, and 64KB of stack per call would
 * be wasteful. No new library: fopen / fread only. */
#define kWerMaxBytes 65536
static int DecodeWerReport(const char *werPath, char *text, size_t cap,
                           char *enc, size_t encCap)
{
    static unsigned char raw[kWerMaxBytes];
    FILE *f = fopen(werPath, "rb");
    size_t n;
    size_t i;
    size_t o = 0;
    if (f == NULL) {
        return 0;
    }
    n = fread(raw, 1, sizeof(raw) - 1, f);
    fclose(f);
    if (n >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        /* UTF-16LE: fold each 16-bit unit, low byte first. A
         * trailing odd byte (n odd) is ignored. */
        snprintf(enc, encCap, "UTF-16LE");
        i = 2;
        while (i + 1 < n && o + 1 < cap) {
            unsigned char lo = raw[i];
            unsigned char hi = raw[i + 1];
            text[o++] = (hi == 0) ? (char)lo : '?';
            i += 2;
        }
    } else if (n >= 2 && raw[0] == 0xFE && raw[1] == 0xFF) {
        /* UTF-16BE: same fold, high byte first. */
        snprintf(enc, encCap, "UTF-16BE");
        i = 2;
        while (i + 1 < n && o + 1 < cap) {
            unsigned char hi = raw[i];
            unsigned char lo = raw[i + 1];
            text[o++] = (hi == 0) ? (char)lo : '?';
            i += 2;
        }
    } else if (n >= 3 && raw[0] == 0xEF && raw[1] == 0xBB &&
               raw[2] == 0xBF) {
        /* UTF-8 with BOM: skip the BOM, copy the body as-is. */
        size_t body = n - 3;
        snprintf(enc, encCap, "UTF-8");
        if (body > cap - 1) {
            body = cap - 1;
        }
        memcpy(text, raw + 3, body);
        o = body;
    } else {
        /* No BOM: ANSI. A zero-length file lands here too
         * (encoding ANSI, zero lines scanned, NOFAULT). */
        size_t body = n;
        snprintf(enc, encCap, "ANSI");
        if (body > cap - 1) {
            body = cap - 1;
        }
        memcpy(text, raw, body);
        o = body;
    }
    text[o] = '\0';
    return 1;
}

/* Repair-20 B: one WER directory (ReportQueue or ReportArchive).
 * tag is "QUEUE" or "ARCHIVE" (a string literal from the caller).
 * Every outcome is a line -- a missing directory is evidence that
 * WER never ran or has no queue here, never a silent skip. At
 * most 4 entries are named per directory (the count line still
 * carries the true total); each entry's Report.wer is scanned
 * for Fault / Exception Code lines (cap 4 lines, first 200
 * lines of the file). Repair-21 B: the file is read by bytes
 * and decoded by BOM (DecodeWerReport above); the decided
 * encoding is printed per entry (CTFWATCH-WER-%s-ENCODING) and
 * a "Fault Module Name=" line is extracted on its own
 * (CTFWATCH-WER-%s-FAULT-MODULE) -- that is the fault-module
 * identification. An entry whose Report.wer is missing or
 * unreadable gets a NOREPORT line, never silence: "report not
 * written yet" and "no report at all" must read apart. A
 * Report.wer with no Fault substring gets NOFAULT, but only
 * after a full correct-encoding scan -- a NOFAULT line now
 * means "read in the printed encoding, still no Fault line",
 * not "the ANSI read saw nothing". */
static void EmitWerDir(const char *tag, const char *dirPath)
{
    DWORD attrs = GetFileAttributesA(dirPath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        Emit("CTFWATCH-WER-%s ABSENT err=%lu", tag,
             (unsigned long)GetLastError());
        return;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        Emit("CTFWATCH-WER-%s NOT-A-DIR", tag);
        return;
    }
    {
        char search[MAX_PATH];
        WIN32_FIND_DATAA fd;
        HANDLE h;
        int total = 0;
        char names[4][MAX_PATH];
        int nameCount = 0;
        int n;
        snprintf(search, sizeof(search), "%s\\*", dirPath);
        h = FindFirstFileA(search, &fd);
        if (h == INVALID_HANDLE_VALUE) {
            Emit("CTFWATCH-WER-%s LIST-FAIL err=%lu", tag,
                 (unsigned long)GetLastError());
            return;
        }
        do {
            if (strcmp(fd.cFileName, ".") == 0 ||
                strcmp(fd.cFileName, "..") == 0) {
                continue;
            }
            ++total;
            if (nameCount < 4) {
                strncpy(names[nameCount], fd.cFileName,
                        sizeof(names[0]) - 1);
                names[nameCount][sizeof(names[0]) - 1] = '\0';
                ++nameCount;
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
        Emit("CTFWATCH-WER-%s PRESENT ENTRIES=%d", tag, total);
        for (n = 0; n < nameCount; ++n) {
            char werPath[MAX_PATH];
            DWORD wattrs;
            Emit("CTFWATCH-WER-%s-ENTRY %s", tag, names[n]);
            snprintf(werPath, sizeof(werPath), "%s\\%s\\Report.wer",
                     dirPath, names[n]);
            wattrs = GetFileAttributesA(werPath);
            if (wattrs == INVALID_FILE_ATTRIBUTES) {
                Emit("CTFWATCH-WER-%s-NOREPORT %s", tag, names[n]);
            } else {
                /* Repair-21 B: binary read + BOM decode. The
                 * decoded text is a static local (64KB -- the
                 * same size as the decoder's raw buffer; this
                 * tool is single-threaded). */
                static char werText[kWerMaxBytes];
                char enc[16];
                if (!DecodeWerReport(werPath, werText,
                                     sizeof(werText), enc, sizeof(enc))) {
                    Emit("CTFWATCH-WER-%s-NOREPORT %s", tag, names[n]);
                } else {
                    int faultLines = 0;
                    int scanned = 0;
                    int faultModuleEmitted = 0;
                    char *cur = werText;
                    Emit("CTFWATCH-WER-%s-ENCODING %s %s",
                         tag, names[n], enc);
                    while (faultLines < 4 && scanned < 200 &&
                           *cur != '\0') {
                        char *eol = strchr(cur, '\n');
                        char line[512];
                        size_t ll;
                        if (eol != NULL) {
                            ll = (size_t)(eol - cur);
                        } else {
                            ll = strlen(cur);
                        }
                        if (ll >= sizeof(line)) {
                            ll = sizeof(line) - 1;
                        }
                        memcpy(line, cur, ll);
                        line[ll] = '\0';
                        while (ll > 0 && line[ll - 1] == '\r') {
                            line[--ll] = '\0';
                        }
                        ++scanned;
                        if (strstr(line, "Fault") != NULL ||
                            strstr(line, "Exception Code") != NULL) {
                            ++faultLines;
                            Emit("CTFWATCH-WER-%s-FAULT %s %.200s",
                                 tag, names[n], line);
                            /* Repair-21 B: the fault module,
                             * extracted on its own line so the
                             * verdict can name it without
                             * re-parsing the raw FAULT line.
                             * First "Fault Module Name=" line
                             * wins; the raw line above still
                             * carries the full text. */
                            if (!faultModuleEmitted) {
                                const char *fm = strstr(
                                    line, "Fault Module Name=");
                                if (fm != NULL) {
                                    fm += strlen("Fault Module Name=");
                                    while (*fm == ' ' || *fm == '\t') {
                                        ++fm;
                                    }
                                    if (*fm != '\0') {
                                        faultModuleEmitted = 1;
                                        Emit("CTFWATCH-WER-%s-FAULT-MODULE %s %.128s",
                                             tag, names[n], fm);
                                    }
                                }
                            }
                        }
                        if (eol != NULL) {
                            cur = eol + 1;
                        } else {
                            break;
                        }
                    }
                    if (faultLines == 0) {
                        Emit("CTFWATCH-WER-%s-NOFAULT %s", tag, names[n]);
                    }
                }
            }
        }
    }
}

int main(void)
{
    char winDir[MAX_PATH];
    char ctfmonPath[MAX_PATH];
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
    /* Repair-17 B exit-path state. lastThreadCount -1 = no thread
     * snapshot ever succeeded; threadIds holds every TID ever
     * seen (cap 32 -- ctfmon is a small process). lastMods is the
     * module list from the last successful snapshot, rebuilt each
     * poll, so the verdict can show what was loaded at death. */
    int pollIdx = 0;
    int mainThreadExited = 0;
    ULONGLONG mainThreadExitMs = 0;
    char mainThreadCodeStr[32];
    int lastThreadCount = -1;
    DWORD threadIds[32];
    int threadIdCount = 0;
    int childCount = 0;
    DWORD childPids[8];
    int extraCount = 0;
    char extraNames[16][64];
    char lastMods[1024];
    /* Repair-20 B: WerFault forensics. werPid 0 = none seen yet;
     * first WerFault seen wins (further ones still appear as
     * CTFWATCH-CHILD lines). werLastMs is refreshed on every
     * child scan that still lists the pid. */
    DWORD werPid = 0;
    ULONGLONG werFirstMs = 0;
    ULONGLONG werLastMs = 0;

    memset(winDir, 0, sizeof(winDir));
    memset(mainThreadCodeStr, 0, sizeof(mainThreadCodeStr));
    memset(threadIds, 0, sizeof(threadIds));
    memset(childPids, 0, sizeof(childPids));
    memset(extraNames, 0, sizeof(extraNames));
    memset(lastMods, 0, sizeof(lastMods));

    memset(seen, 0, sizeof(seen));
    memset(firstMs, 0, sizeof(firstMs));

    /* Verdict file: %WinDir%\Temp\ctfmon-watch.txt. Stdout alone
     * still carries the verdict (input-probe.cmd appends it to the
     * probe log); the file is typed back as well, like com-probe. */
    if (GetWindowsDirectoryA(winDir, MAX_PATH) != 0) {
        snprintf(outPath, sizeof(outPath),
                 "%s\\Temp\\ctfmon-watch.txt", winDir);
        g_outFile = fopen(outPath, "w");
        snprintf(ctfmonPath, sizeof(ctfmonPath),
                 "%s\\System32\\ctfmon.exe", winDir);
    } else {
        snprintf(outPath, sizeof(outPath), "(GetWindowsDirectory failed)");
        snprintf(ctfmonPath, sizeof(ctfmonPath), "ctfmon.exe");
    }
    if (g_outFile == NULL) {
        printf("CTFWATCH-FILE-ERR cannot open %%WinDir%%\\Temp\\ctfmon-watch.txt -- stdout only\n");
    }

    printf("[BEGIN ctfmon-watch]\n");
    if (g_outFile != NULL) { fprintf(g_outFile, "[BEGIN ctfmon-watch]\n"); }

    /* Guard 1: a ctfmon already listed means prep's instance lived.
     * Do not launch a second one next to it. */
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe;
            pe.dwSize = sizeof(pe);
            if (Process32First(snap, &pe)) {
                do {
                    if (_stricmp(pe.szExeFile, "ctfmon.exe") == 0) {
                        Emit("CTFWATCH-SKIPPED-ALREADY-ALIVE pid=%lu -- prep ctfmon still listed, replay would be ambiguous",
                             (unsigned long)pe.th32ProcessID);
                        CloseHandle(snap);
                        goto done;
                    }
                } while (Process32Next(snap, &pe));
            }
            CloseHandle(snap);
        } else {
            Emit("CTFWATCH-PROCESS-SNAPSHOT-ERR err=%lu -- already-alive guard untestable, proceeding with launch",
                 (unsigned long)GetLastError());
        }
    }

    /* Guard 2: ctfmon.exe itself must be in the image. */
    {
        DWORD attrs = GetFileAttributesA(ctfmonPath);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            Emit("CTFWATCH-CTFMON-ABSENT %s err=%lu",
                 ctfmonPath, (unsigned long)GetLastError());
            goto done;
        }
    }

    /* Suspended launch: the loader runs only after ResumeThread,
     * exactly as in a normal launch -- the watch just gets to start
     * its clock first. Same invocation as prep.cmd: bare path, no
     * arguments. */
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    snprintf(cmdLine, sizeof(cmdLine), "\"%s\"", ctfmonPath);
    if (!CreateProcessA(NULL, cmdLine, NULL, NULL, FALSE,
                        CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        Emit("CTFWATCH-CREATEPROCESS-FAIL err=%lu",
             (unsigned long)GetLastError());
        goto done;
    }
    launched = 1;
    Emit("CTFWATCH-CREATEPROCESS-OK pid=%lu",
         (unsigned long)pi.dwProcessId);
    t0 = GetTickCount64();
    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        Emit("CTFWATCH-RESUME-FAIL err=%lu",
             (unsigned long)GetLastError());
    }

    /* Poll loop: liveness first (a dead process has no modules to
     * enumerate), then one module snapshot per poll. 50ms is finer
     * than any plausible ctfmon lifetime (history: it dies within
     * ~5s of start, usually much faster); the 30s cap bounds §19.
     * Repair-17 B: the same tick also watches the main thread
     * (every poll), the thread list (every 2nd poll, 100ms) and
     * windows + children (every 4th poll, 200ms) -- the coarser
     * scans cost a snapshot each, and 200ms is still 20x finer
     * than the 4.2s window they have to cover. */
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
        /* Main-thread liveness: the process handle is still
         * unsignalled here, so a signalled main thread means the
         * main thread returned while the process lived on. */
        if (!mainThreadExited &&
            WaitForSingleObject(pi.hThread, 0) == WAIT_OBJECT_0) {
            mainThreadExited = 1;
            mainThreadExitMs = GetTickCount64() - t0;
            Emit("CTFWATCH-THREAD-EXIT MAIN +%llums -- main thread signalled while process still alive",
                 (unsigned long long)mainThreadExitMs);
        }
        /* Thread timeline, every 2nd poll. A snapshot failure is
         * a poll failure like a module-snapshot failure. */
        if ((pollIdx % 2) == 0) {
            HANDLE thSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (thSnap == INVALID_HANDLE_VALUE) {
                ++snapshotErrs;
            } else {
                THREADENTRY32 te;
                int count = 0;
                te.dwSize = sizeof(te);
                if (Thread32First(thSnap, &te)) {
                    do {
                        int k;
                        if (te.th32OwnerProcessID == pi.dwProcessId) {
                            ++count;
                            for (k = 0; k < threadIdCount; ++k) {
                                if (threadIds[k] == te.th32ThreadID) {
                                    break;
                                }
                            }
                            if (k == threadIdCount && threadIdCount < 32) {
                                threadIds[threadIdCount++] = te.th32ThreadID;
                            }
                        }
                    } while (Thread32Next(thSnap, &te));
                }
                CloseHandle(thSnap);
                if (count != lastThreadCount) {
                    if (lastThreadCount < 0) {
                        Emit("CTFWATCH-THREADS %d FIRST-SEEN +%llums",
                             count,
                             (unsigned long long)(GetTickCount64() - t0));
                    } else {
                        Emit("CTFWATCH-THREADS %d +%llums (was %d)",
                             count,
                             (unsigned long long)(GetTickCount64() - t0),
                             lastThreadCount);
                    }
                    lastThreadCount = count;
                }
            }
        }
        /* Windows + children, every 4th poll. */
        if ((pollIdx % 4) == 0) {
            int t;
            g_winNow = GetTickCount64() - t0;
            for (t = 0; t < threadIdCount; ++t) {
                EnumThreadWindows(threadIds[t], EnumWndProc, 0);
            }
            {
                HANDLE prSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (prSnap == INVALID_HANDLE_VALUE) {
                    ++snapshotErrs;
                } else {
                    PROCESSENTRY32 pe2;
                    pe2.dwSize = sizeof(pe2);
                    if (Process32First(prSnap, &pe2)) {
                        do {
                            /* Repair-20 B: refresh the WerFault
                             * last-seen tick whenever this scan
                             * still lists it, new or already known. */
                            if (werPid != 0 &&
                                pe2.th32ProcessID == werPid) {
                                werLastMs = GetTickCount64() - t0;
                            }
                            if (pe2.th32ProcessID != pi.dwProcessId &&
                                (pe2.th32ParentProcessID == pi.dwProcessId ||
                                 _stricmp(pe2.szExeFile, "ChsIME.exe") == 0 ||
                                 _stricmp(pe2.szExeFile, "WerFault.exe") == 0)) {
                                int c;
                                int known = 0;
                                for (c = 0; c < childCount; ++c) {
                                    if (childPids[c] == pe2.th32ProcessID) {
                                        known = 1;
                                        break;
                                    }
                                }
                                if (!known && childCount < 8) {
                                    ULONGLONG nowMs = GetTickCount64() - t0;
                                    childPids[childCount] = pe2.th32ProcessID;
                                    ++childCount;
                                    /* Repair-20 B: first WerFault
                                     * seen wins. */
                                    if (werPid == 0 &&
                                        _stricmp(pe2.szExeFile, "WerFault.exe") == 0) {
                                        werPid = pe2.th32ProcessID;
                                        werFirstMs = nowMs;
                                        werLastMs = nowMs;
                                    }
                                    Emit("CTFWATCH-CHILD %s pid=%lu ppid=%lu FIRST-SEEN +%llums",
                                         pe2.szExeFile,
                                         (unsigned long)pe2.th32ProcessID,
                                         (unsigned long)pe2.th32ParentProcessID,
                                         (unsigned long long)nowMs);
                                }
                            }
                        } while (Process32Next(prSnap, &pe2));
                    }
                    CloseHandle(prSnap);
                }
            }
        }
        modSnap = CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pi.dwProcessId);
        if (modSnap == INVALID_HANDLE_VALUE) {
            ++snapshotErrs;
        } else {
            me.dwSize = sizeof(me);
            if (Module32First(modSnap, &me)) {
                size_t mpos = 0;
                int modsTrunc = 0;
                do {
                    int inWatch = 0;
                    for (i = 0; i < kWatchCount; ++i) {
                        if (!seen[i] &&
                            _stricmp(me.szModule, kWatch[i]) == 0) {
                            seen[i] = 1;
                            firstMs[i] = GetTickCount64() - t0;
                        }
                        if (_stricmp(me.szModule, kWatch[i]) == 0) {
                            inWatch = 1;
                        }
                    }
                    /* Repair-17 B: a module outside the watch list
                     * is a first-seen line of its own -- an in-proc
                     * TIP DLL would show up here. */
                    if (!inWatch) {
                        int e;
                        int known = 0;
                        for (e = 0; e < extraCount; ++e) {
                            if (_stricmp(extraNames[e], me.szModule) == 0) {
                                known = 1;
                                break;
                            }
                        }
                        if (!known && extraCount < 16) {
                            strncpy(extraNames[extraCount], me.szModule,
                                    sizeof(extraNames[0]) - 1);
                            extraNames[extraCount][sizeof(extraNames[0]) - 1] = '\0';
                            ++extraCount;
                            Emit("CTFWATCH-MODULE-EXTRA %s FIRST-SEEN +%llums",
                                 me.szModule,
                                 (unsigned long long)(GetTickCount64() - t0));
                        }
                    }
                    /* Rebuild the last-seen module list for the
                     * CTFWATCH-FINAL-MODULES verdict line. */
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
                } while (Module32Next(modSnap, &me));
                if (modsTrunc && mpos + 4 < sizeof(lastMods)) {
                    memcpy(lastMods + mpos, ",...", 4);
                    mpos += 4;
                    lastMods[mpos] = '\0';
                }
            }
            CloseHandle(modSnap);
        }
        ++pollIdx;
        Sleep(kPollMs);
    }

    /* Verdict lines. KERNEL32 NEVER voids the run (enumeration
     * broken); snapshotErrs > 0 with KERNEL32 seen means transient
     * snapshot failures only. firstMs is relative to ResumeThread. */
    for (i = 0; i < kWatchCount; ++i) {
        if (seen[i]) {
            Emit("CTFWATCH-MODULE %s FIRST-SEEN +%llums",
                 kWatch[i], (unsigned long long)firstMs[i]);
        } else {
            Emit("CTFWATCH-MODULE %s NEVER", kWatch[i]);
        }
    }
    {
        char order[512];
        size_t pos = 0;
        size_t j;
        int any = 0;
        order[0] = '\0';
        /* First-seen order: insertion order by firstMs, smallest
         * first. kWatchCount is 9, so a plain selection pass is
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
            Emit("CTFWATCH-ORDER %s", order);
        } else {
            Emit("CTFWATCH-ORDER (none)");
        }
    }
    /* Repair-17 B: main-thread exit code, read while the handles
     * are still open. STILL-ACTIVE here means the main thread was
     * alive at the verdict (the STILL-ALIVE case, or a process
     * that died from another thread / outside). ERR means the
     * query itself failed. */
    {
        DWORD mtCode = 0;
        if (GetExitCodeThread(pi.hThread, &mtCode)) {
            if (mtCode == STILL_ACTIVE) {
                snprintf(mainThreadCodeStr, sizeof(mainThreadCodeStr),
                         "STILL-ACTIVE");
            } else {
                snprintf(mainThreadCodeStr, sizeof(mainThreadCodeStr),
                         "%lu", (unsigned long)mtCode);
            }
        } else {
            snprintf(mainThreadCodeStr, sizeof(mainThreadCodeStr), "ERR");
        }
    }
    if (stillAlive) {
        Emit("CTFWATCH-EXIT STILL-ALIVE LIFETIME %llums MAIN-THREAD-CODE=%s THREADS-FINAL=%d WINDOWS=%d CHILDREN=%d -- left running (success case, not killed)",
             (unsigned long long)(exitTick - t0), mainThreadCodeStr,
             lastThreadCount, g_winCount, childCount);
    } else {
        Emit("CTFWATCH-EXIT %lu LIFETIME %llums MAIN-THREAD-CODE=%s THREADS-FINAL=%d WINDOWS=%d CHILDREN=%d",
             (unsigned long)exitCode,
             (unsigned long long)(exitTick - t0), mainThreadCodeStr,
             lastThreadCount, g_winCount, childCount);
    }
    /* Repair-17 B: the module list from the last live tick -- a
     * module loaded and then unloaded before exit still shows
     * here, where first-seen alone would hide it. */
    if (lastMods[0] != '\0') {
        Emit("CTFWATCH-FINAL-MODULES %s", lastMods);
    } else {
        Emit("CTFWATCH-FINAL-MODULES (none)");
    }
    if (snapshotErrs > 0) {
        Emit("CTFWATCH-SNAPSHOT-ERR polls-failed=%d", snapshotErrs);
    }
    /* Repair-20 B: WerFault lifetime + WER report queue/archive.
     * Runs after the replay dies (or hits the cap), so a WerFault
     * seen at +891ms has had the rest of the lifetime to write
     * its report. A still-present WerFault means the report may
     * be incomplete -- read PRESENT-AT-DEATH together with the
     * QUEUE/ARCHIVE lines, never alone. */
    if (werPid != 0) {
        int werPresentAtDeath = 0;
        HANDLE prSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (prSnap == INVALID_HANDLE_VALUE) {
            Emit("CTFWATCH-WERFAULT-CHECK-FAIL err=%lu -- final presence snapshot failed, PRESENT-AT-DEATH unknown",
                 (unsigned long)GetLastError());
        } else {
            PROCESSENTRY32 pe3;
            pe3.dwSize = sizeof(pe3);
            if (Process32First(prSnap, &pe3)) {
                do {
                    if (pe3.th32ProcessID == werPid) {
                        werPresentAtDeath = 1;
                        break;
                    }
                } while (Process32Next(prSnap, &pe3));
            }
            CloseHandle(prSnap);
        }
        Emit("CTFWATCH-WERFAULT pid=%lu FIRST-SEEN +%llums LAST-SEEN +%llums PRESENT-AT-DEATH=%d",
             (unsigned long)werPid,
             (unsigned long long)werFirstMs,
             (unsigned long long)werLastMs, werPresentAtDeath);
    } else {
        Emit("CTFWATCH-WERFAULT NOT-SEEN");
    }
    {
        char progData[MAX_PATH];
        DWORD envLen = GetEnvironmentVariableA("ProgramData", progData,
                                               MAX_PATH);
        if (envLen == 0 || envLen >= (DWORD)MAX_PATH) {
            /* %ProgramData% unset or too long for the buffer: fall
             * back to the system-drive ProgramData (winDir is
             * memset to zero above, so winDir[0] is a safe test
             * even when GetWindowsDirectoryA failed). */
            if (winDir[0] != '\0') {
                snprintf(progData, sizeof(progData), "%c:\\ProgramData",
                         winDir[0]);
            } else {
                progData[0] = '\0';
            }
        }
        if (progData[0] == '\0') {
            Emit("CTFWATCH-WER-PROGRAMDATA-UNKNOWN -- cannot locate %%ProgramData%%, WER queue/archive untestable");
        } else {
            char queuePath[MAX_PATH];
            char archPath[MAX_PATH];
            snprintf(queuePath, sizeof(queuePath),
                     "%s\\Microsoft\\Windows\\WER\\ReportQueue", progData);
            snprintf(archPath, sizeof(archPath),
                     "%s\\Microsoft\\Windows\\WER\\ReportArchive", progData);
            EmitWerDir("QUEUE", queuePath);
            EmitWerDir("ARCHIVE", archPath);
        }
    }
    if (!seen[0]) {
        Emit("CTFWATCH-ENUM-FAIL KERNEL32.dll never seen -- module enumeration broken, all NEVER lines on this run are void");
    }

done:
    if (launched) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    printf("[END ctfmon-watch]\n");
    if (g_outFile != NULL) {
        fprintf(g_outFile, "[END ctfmon-watch]\n");
        fclose(g_outFile);
        printf("CTFWATCH-FILE %s\n", outPath);
    }
    fflush(stdout);

    /* Deliberate: a dead ctfmon is data, not a process failure.
     * The verdict lives in the CTFWATCH lines; the exit code is
     * always 0 so the watch can never abort the probe chain
     * (input-probe.cmd must keep running to [END input-probe]). */
    return 0;
}
