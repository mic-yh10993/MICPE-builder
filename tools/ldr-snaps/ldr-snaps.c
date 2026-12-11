/* ldr-snaps.exe -- content-gates-repair-17 A: loader-snaps capture
 * for the Word/Excel 0xc0000135.
 *
 * Why this exists (run 136, head b9defd3): Word, Excel and charmap
 * all still die at 0xc0000135 on both firmwares, and the static chain
 * is already known (EXCEL.EXE -> oart.dll -> gdiplus.dll, SysWOW64
 * has no gdiplus.dll). What is NOT known is what the LOADER does at
 * runtime: the H1 shim is staged in Office16 and its 630 exports +
 * SHA256 read back, yet the failure is unchanged -- so the loader is
 * either not reaching the application directory at all (the
 * KnownDLL hypothesis: gdiplus.dll IS a KnownDLL in the base PE
 * SYSTEM hive, so LdrpFindKnownDll may short-circuit the search
 * before the app-dir shim is ever probed) or it is failing on a
 * DIFFERENT DLL entirely. Only a live loader trace names it, and
 * the E2 "loader snaps" half-step never actually ran.
 *
 * Why a debugger-launcher, and not gflags / DebugView / sxstrace:
 *   - FLG_SHOW_LDR_SNAPS (0x2) makes ntdll's loader emit its trace
 *     via DbgPrint. DbgPrint output goes to the kernel debugger when
 *     one is attached -- and is DISCARDED when none is. There is no
 *     debugger in this PE, no DebugView, and gflags.exe is not even
 *     in the image. Setting the flag and launching Word from Run
 *     would produce zero recoverable output: that is exactly the
 *     no-output design the E2 half-step would have shipped.
 *   - A DBWIN_BUFFER listener (DebugView's mechanism) cannot help:
 *     it only sees OutputDebugString, and the loader calls DbgPrint,
 *     not OutputDebugString.
 *   - sxstrace is SxS-activation only and is already proven blind
 *     to 32-bit loads (run 115: amd64 cmd.exe/conhost.exe entries
 *     only, winword's failed reference never appeared).
 *   - The one consumer DbgPrint DOES have without any external
 *     debugger is a user-mode debugger attached via the Debug API:
 *     when a process is being debugged, the kernel delivers DbgPrint
 *     output to the debugger as OUTPUT_DEBUG_STRING_EVENT.
 *     So THIS tool is the debugger: it launches the target with
 *     DEBUG_ONLY_THIS_PROCESS, collects every debug-string event
 *     (the loader-snaps lines) plus every LOAD_DLL event, and writes
 *     them to files. No debugger binary, no ETW session, no serial
 *     channel needed -- the evidence lands in %WinDir%\Temp files
 *     the existing probe/verifier channels already know how to read
 *     back (input-probe.cmd types verdict files; qemu_verify.py
 *     screenshots typed files).
 *
 * The flag itself is set OFFLINE in the image, not by this tool:
 * config/Edit-MICPEHives.ps1 writes IFEO GlobalFlag=2
 * (FLG_SHOW_LDR_SNAPS) for WINWORD.EXE and EXCEL.EXE into the
 * SOFTWARE hive, and Build-MICPE.ps1 reads it back (a flag that
 * never landed is a build failure, not a silent no-output run).
 * The loader reads IFEO GlobalFlag at process creation, so the flag
 * applies to every launch of those two binaries -- including the
 * plain Run-dialog launches the verifier still does for the gate.
 * Without a debugger attached the snaps lines are discarded
 * silently, so the flag costs nothing on the plain launches.
 *
 * Verdict files (short, ASCII, OCR-friendly -- the prep-verdict
 * pattern from input-probe.cmd section 12):
 *   %WinDir%\Temp\ldr-snaps-<target>.txt       -- summary lines only
 *   %WinDir%\Temp\ldr-snaps-<target>-full.txt  -- every debug string
 *     verbatim (capped at 10000 lines, so the file stays typable;
 *     repair-31: was 2000, which cut off the tail of run 152's
 *     3604-line trace where the fatal load sits)
 * LDRSNAPS-EXIT is the child exit code (0xC0000135 expected);
 * LDRSNAPS-DEBUGSTRINGS is the count of loader-snaps lines the
 * capture actually received. ZERO debug strings with a fast
 * 0xC0000135 is itself the verdict that the flag did not reach the
 * loader or the DbgPrint-to-debugger delivery did not happen --
 * the tool says so in a LDRSNAPS-NOTE line instead of letting an
 * empty capture read as "no missing DLL". LDRSNAPS-GDIPLUS-LOADED
 * is the LOAD_DLL control: YES means gdiplus.dll really entered
 * the process (the shim was reached); NO + a FAIL-LINE naming
 * gdiplus.dll means the loader failed on it before load.
 *
 * Timeout: the loader trace is all emitted during load (the first
 * seconds). If the child is still alive at the cap, the tool
 * detaches (DebugActiveProcessStop) and leaves it running by
 * default, so a healthy Word that opened under observation is not
 * killed -- the verifier's gate screenshots still work. With
 * --kill-on-timeout (the boot probe call site) it terminates the
 * child instead, so no stray Word window survives into the shell
 * startup. Exit code is always 0 by design (a dead target is data,
 * not a probe failure; ctfmon-watch.c follows the same rule) --
 * usage errors return 2.
 *
 * Build (CI, windows-latest runner with MSVC; see
 * .github/workflows/build.yml "Compile ldr-snaps"): this is a
 * 64-bit tool (it debugs the 32-bit Office processes from outside;
 * a 64-bit debugger debugging a WOW64 process is supported, and
 * the LOAD_DLL name read is defensive -- a name that cannot be
 * read counts as LDRSNAPS-LOADED-UNKNOWN, never as a voided run):
 *   cl.exe /nologo /O2 /W4 /EHsc ldr-snaps.c
 * -- no extra libs (kernel32 only), no SDK headers beyond
 * windows.h. No switch/case on computed values anywhere in this
 * file (repair-13 C2051 lesson: HRESULT_FROM_WIN32 is not a
 * constant expression -- not used here at all).
 *
 * NOTE (repair-13 C2051 lesson, repeated): this file has NEVER
 * been compiled. gcc -fsyntax-only on Linux cannot even parse
 * windows.h, so it is reference-only noise; MSVC in CI is the
 * first real compile. If cl.exe fails, build.yml throws and the
 * build stops -- the image must never ship a section 20 that can
 * only report ABSENT.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <ctype.h>

/* Bounds: the loader trace for a full Office load is thousands
 * of lines (run 152: 3604 debug strings for a Word that runs
 * 30s to TIMEOUT). Repair-31 raised the full-file cap from
 * 2000 to 10000: the old cap kept only the FIRST 2000 lines,
 * so the tail -- where the fatal load sits, after 36 DLLs --
 * was cut off and the find passes in input-probe.cmd §20 could
 * never see it. The verdict file keeps only the short summary
 * + the failure/gdiplus lines; the detail cap is 30, not 10,
 * because early SxS manifest probing emits many "failed with
 * status 0xc000008a" lines that would otherwise fill the first
 * 10 FAIL-LINE slots and crowd out the late fatal line (run
 * 152's `"Unknown" failed with status: 0xc0000139.`). The full
 * file keeps every debug string up to the cap so it stays
 * typable on screen (it is only ever read back through find
 * passes, never pasted whole). */
#define kMaxFullLines 10000
#define kMaxVerdictDetailLines 30
#define kMaxLineChars 512
#define kDefaultTimeoutMs 60000

static FILE *g_verdictFile = NULL;
static FILE *g_fullFile = NULL;
static char g_targetBase[64] = "target";

/* One line to stdout AND to the verdict file (when open). A single
 * Emit call is one verdict line -- never print half a line. */
static void Emit(const char *fmt, ...)
{
    char buf[kMaxLineChars + 64];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';
    printf("%s\n", buf);
    fflush(stdout);
    if (g_verdictFile != NULL) {
        fprintf(g_verdictFile, "%s\n", buf);
        fflush(g_verdictFile);
    }
}

/* Case-insensitive substring search (ASCII only -- the verdict
 * tags and the loader's DLL names are ASCII). */
static int ContainsCI(const char *haystack, const char *needle)
{
    size_t nlen, hlen, i, j;
    if (haystack == NULL || needle == NULL) {
        return 0;
    }
    nlen = strlen(needle);
    hlen = strlen(haystack);
    if (nlen == 0 || nlen > hlen) {
        return 0;
    }
    for (i = 0; i + nlen <= hlen; i++) {
        int match = 1;
        for (j = 0; j < nlen; j++) {
            if (tolower((unsigned char)haystack[i + j]) !=
                tolower((unsigned char)needle[j])) {
                match = 0;
                break;
            }
        }
        if (match) {
            return 1;
        }
    }
    return 0;
}

/* Basename without directory or extension, lowercased, sanitised
 * to [a-z0-9-] -- the verdict/full filenames are built from it, so
 * a hostile target path can never smuggle a separator in. */
static void SetTargetBase(const char *target)
{
    const char *base = target;
    const char *dot = NULL;
    const char *p = NULL;
    size_t i = 0;
    size_t len = 0;
    for (p = target; *p != '\0'; p++) {
        if (*p == '\\' || *p == '/' || *p == ':') {
            base = p + 1;
        }
    }
    dot = strrchr(base, '.');
    len = (dot != NULL) ? (size_t)(dot - base) : strlen(base);
    if (len == 0 || len >= sizeof(g_targetBase)) {
        len = (len >= sizeof(g_targetBase)) ? sizeof(g_targetBase) - 1 : len;
        if (len == 0) {
            strcpy(g_targetBase, "target");
            return;
        }
    }
    for (i = 0; i < len; i++) {
        char c = (char)tolower((unsigned char)base[i]);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
            g_targetBase[i] = c;
        } else {
            g_targetBase[i] = '-';
        }
    }
    g_targetBase[len] = '\0';
}

static const char *ExitCodeName(DWORD code)
{
    if (code == 0xC0000135) {
        return "STATUS_DLL_NOT_FOUND";
    }
    if (code == 0xC0000142) {
        return "STATUS_DLL_INIT_FAILED";
    }
    if (code == 0xC0000005) {
        return "STATUS_ACCESS_VIOLATION";
    }
    if (code == 0xC0000139) {
        return "STATUS_ENTRYPOINT_NOT_FOUND";
    }
    if (code == 0xC000007B) {
        return "STATUS_INVALID_IMAGE_FORMAT";
    }
    if (code == 0) {
        return "EXIT-0";
    }
    return "UNKNOWN";
}

/* Strip one pair of surrounding double quotes, in place. */
static void StripQuotes(char *s)
{
    size_t len = strlen(s);
    if (len >= 2 && s[0] == '"' && s[len - 1] == '"') {
        memmove(s, s + 1, len - 2);
        s[len - 2] = '\0';
    }
}

int main(int argc, char **argv)
{
    DWORD timeoutMs = kDefaultTimeoutMs;
    int killOnTimeout = 0;
    const char *target = NULL;
    int argi = 0;
    int childArgStart = 0;
    char targetPath[MAX_PATH];
    char windir[MAX_PATH];
    char verdictPath[MAX_PATH];
    char fullPath[MAX_PATH];
    char cmdline[4096];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ULONGLONG deadline = 0;
    int done = 0;
    int timedOut = 0;
    int launchFailed = 0;
    DWORD launchError = 0;
    DWORD childExit = 0;
    int childExited = 0;
    int sawFirstBreakpoint = 0;
    long debugStrings = 0;
    long loadedCount = 0;
    long loadedUnknown = 0;
    int gdiplusLoaded = 0;
    long failLines = 0;
    long gdiplusLines = 0;
    int verdictOpen = 0;
    int fullOpen = 0;
    size_t pos = 0;
    int i = 0;

    /* Usage: ldr-snaps.exe [--timeout <ms>] [--kill-on-timeout]
     *   <target> [child args...]. Flags must precede the target. */
    for (argi = 1; argi < argc; argi++) {
        if (strcmp(argv[argi], "--timeout") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "ldr-snaps: --timeout needs a value (ms)\n");
                return 2;
            }
            timeoutMs = (DWORD)strtoul(argv[argi + 1], NULL, 10);
            if (timeoutMs == 0) {
                timeoutMs = kDefaultTimeoutMs;
            }
            argi++;
        } else if (strcmp(argv[argi], "--kill-on-timeout") == 0) {
            killOnTimeout = 1;
        } else {
            target = argv[argi];
            childArgStart = argi + 1;
            break;
        }
    }
    if (target == NULL) {
        fprintf(stderr, "usage: ldr-snaps.exe [--timeout <ms>] "
                        "[--kill-on-timeout] <target> [args...]\n");
        return 2;
    }

    /* Resolve the target the way the shell would: a bare name goes
     * through SearchPath (PATH includes Office16 -- see
     * Edit-MICPEHives.ps1 -- so "winword" resolves); a path with a
     * separator is used as given. */
    {
        char targetCopy[MAX_PATH];
        size_t tlen = strlen(target);
        if (tlen >= sizeof(targetCopy)) {
            fprintf(stderr, "ldr-snaps: target path too long\n");
            return 2;
        }
        strcpy(targetCopy, target);
        StripQuotes(targetCopy);
        if (strchr(targetCopy, '\\') == NULL &&
            strchr(targetCopy, '/') == NULL &&
            strchr(targetCopy, ':') == NULL) {
            DWORD found = SearchPathA(NULL, targetCopy, ".exe", MAX_PATH,
                                      targetPath, NULL);
            if (found == 0 || found >= MAX_PATH) {
                fprintf(stderr, "ldr-snaps: cannot resolve target '%s' "
                                "(SearchPath error %lu)\n",
                        targetCopy, (unsigned long)GetLastError());
                return 2;
            }
        } else {
            strcpy(targetPath, targetCopy);
        }
    }
    SetTargetBase(targetPath);

    /* Verdict + full files live in %WinDir%\Temp -- the same
     * directory every other probe verdict file uses, so the
     * existing type-back pattern works unchanged. */
    if (GetWindowsDirectoryA(windir, MAX_PATH) == 0) {
        strcpy(windir, "X:\\Windows");
    }
    _snprintf(verdictPath, sizeof(verdictPath), "%s\\Temp\\ldr-snaps-%s.txt",
              windir, g_targetBase);
    verdictPath[sizeof(verdictPath) - 1] = '\0';
    _snprintf(fullPath, sizeof(fullPath), "%s\\Temp\\ldr-snaps-%s-full.txt",
              windir, g_targetBase);
    fullPath[sizeof(fullPath) - 1] = '\0';
    g_verdictFile = fopen(verdictPath, "w");
    verdictOpen = (g_verdictFile != NULL);
    g_fullFile = fopen(fullPath, "w");
    fullOpen = (g_fullFile != NULL);

    /* Child command line: quoted target + the extra args verbatim
     * (CreateProcess needs a mutable buffer). */
    _snprintf(cmdline, sizeof(cmdline), "\"%s\"", targetPath);
    cmdline[sizeof(cmdline) - 1] = '\0';
    pos = strlen(cmdline);
    for (i = childArgStart; i < argc; i++) {
        size_t alen = strlen(argv[i]);
        if (pos + 1 + alen >= sizeof(cmdline)) {
            break;
        }
        cmdline[pos++] = ' ';
        strcpy(cmdline + pos, argv[i]);
        pos += alen;
    }

    Emit("[BEGIN ldr-snaps]");
    Emit("LDRSNAPS-TARGET %s", g_targetBase);
    if (!verdictOpen) {
        printf("LDRSNAPS-NOTE verdict file could not be opened: %s\n",
               verdictPath);
    }

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE,
                        DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) {
        launchFailed = 1;
        launchError = GetLastError();
        Emit("LDRSNAPS-STATUS LAUNCH-FAILED");
        Emit("LDRSNAPS-ERROR %lu", (unsigned long)launchError);
        Emit("LDRSNAPS-EXIT UNKNOWN");
        Emit("[END ldr-snaps]");
        if (g_verdictFile != NULL) {
            fclose(g_verdictFile);
        }
        if (g_fullFile != NULL) {
            fclose(g_fullFile);
        }
        return 0;
    }

    deadline = GetTickCount64() + timeoutMs;
    while (!done) {
        DEBUG_EVENT ev;
        ULONGLONG now = GetTickCount64();
        DWORD waitMs = 0;
        BOOL got = FALSE;
        DWORD cont = DBG_EXCEPTION_NOT_HANDLED;
        if (now >= deadline) {
            timedOut = 1;
            break;
        }
        waitMs = (DWORD)(deadline - now);
        got = WaitForDebugEvent(&ev, waitMs);
        if (!got) {
            if (GetLastError() == ERROR_SEM_TIMEOUT) {
                timedOut = 1;
                break;
            }
            Emit("LDRSNAPS-NOTE WaitForDebugEvent failed: %lu",
                 (unsigned long)GetLastError());
            timedOut = 1;
            break;
        }
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            if (ev.u.CreateProcessInfo.hFile != NULL) {
                CloseHandle(ev.u.CreateProcessInfo.hFile);
            }
            if (ev.u.CreateProcessInfo.hThread != NULL) {
                CloseHandle(ev.u.CreateProcessInfo.hThread);
            }
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT) {
            if (ev.u.CreateThread.hThread != NULL) {
                CloseHandle(ev.u.CreateThread.hThread);
            }
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            loadedCount++;
            /* The module name is a string in the debuggee's address
             * space (ANSI or Unicode per fUnicode). It is the
             * auxiliary control -- a name that cannot be read counts
             * as UNKNOWN, never as proof the DLL did not load. */
            if (ev.u.LoadDll.lpImageName != NULL) {
                if (ev.u.LoadDll.fUnicode) {
                    WCHAR wname[260];
                    SIZE_T rd = 0;
                    memset(wname, 0, sizeof(wname));
                    if (ReadProcessMemory(pi.hProcess,
                                          ev.u.LoadDll.lpImageName,
                                          wname, sizeof(wname) - 2, &rd)) {
                        char name[260];
                        int n = 0;
                        wname[(sizeof(wname) / sizeof(WCHAR)) - 1] = L'\0';
                        n = WideCharToMultiByte(CP_ACP, 0, wname, -1,
                                                name, sizeof(name) - 1,
                                                NULL, NULL);
                        if (n > 0) {
                            name[sizeof(name) - 1] = '\0';
                            if (ContainsCI(name, "gdiplus.dll")) {
                                gdiplusLoaded = 1;
                            }
                        } else {
                            loadedUnknown++;
                        }
                    } else {
                        loadedUnknown++;
                    }
                } else {
                    char name[260];
                    SIZE_T rd = 0;
                    memset(name, 0, sizeof(name));
                    if (ReadProcessMemory(pi.hProcess,
                                          ev.u.LoadDll.lpImageName,
                                          name, sizeof(name) - 1, &rd)) {
                        name[sizeof(name) - 1] = '\0';
                        if (ContainsCI(name, "gdiplus.dll")) {
                            gdiplusLoaded = 1;
                        }
                    } else {
                        loadedUnknown++;
                    }
                }
            } else {
                loadedUnknown++;
            }
            if (ev.u.LoadDll.hFile != NULL) {
                CloseHandle(ev.u.LoadDll.hFile);
            }
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT) {
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) {
            /* The loader-snaps lines arrive here: when a process is
             * being debugged, the kernel delivers DbgPrint output
             * to the debugger as a debug-string event. The string
             * lives in the debuggee; read it out before continuing. */
            DEBUG_EVENT *pev = &ev;
            DWORD nchars = pev->u.DebugString.nDebugStringLength;
            LPVOID addr = pev->u.DebugString.lpDebugStringData;
            if (pev->u.DebugString.fUnicode) {
                WCHAR wbuf[kMaxLineChars + 1];
                DWORD want = nchars;
                SIZE_T rd = 0;
                if (want > kMaxLineChars) {
                    want = kMaxLineChars;
                }
                if (want > 0 && addr != NULL &&
                    ReadProcessMemory(pi.hProcess, addr, wbuf,
                                      want * sizeof(WCHAR), &rd)) {
                    char line[kMaxLineChars + 1];
                    int n = 0;
                    DWORD gotChars = (DWORD)(rd / sizeof(WCHAR));
                    wbuf[gotChars < kMaxLineChars ? gotChars : kMaxLineChars] = L'\0';
                    n = WideCharToMultiByte(CP_ACP, 0, wbuf, -1,
                                            line, sizeof(line) - 1,
                                            NULL, NULL);
                    if (n > 0) {
                        line[sizeof(line) - 1] = '\0';
                        debugStrings++;
                        if (fullOpen && debugStrings <= kMaxFullLines) {
                            fprintf(g_fullFile, "%s\n", line);
                        }
                        if (ContainsCI(line, "fail") &&
                            failLines < kMaxVerdictDetailLines) {
                            Emit("LDRSNAPS-FAIL-LINE %s", line);
                            failLines++;
                        }
                        if (ContainsCI(line, "gdiplus") &&
                            gdiplusLines < kMaxVerdictDetailLines) {
                            Emit("LDRSNAPS-GDIPLUS-LINE %s", line);
                            gdiplusLines++;
                        }
                    }
                } else {
                    debugStrings++;
                }
            } else {
                char line[kMaxLineChars + 1];
                DWORD want = nchars;
                SIZE_T rd = 0;
                if (want > kMaxLineChars) {
                    want = kMaxLineChars;
                }
                if (want > 0 && addr != NULL &&
                    ReadProcessMemory(pi.hProcess, addr, line, want, &rd)) {
                    line[rd < kMaxLineChars ? rd : kMaxLineChars] = '\0';
                    debugStrings++;
                    if (fullOpen && debugStrings <= kMaxFullLines) {
                        fprintf(g_fullFile, "%s\n", line);
                    }
                    if (ContainsCI(line, "fail") &&
                        failLines < kMaxVerdictDetailLines) {
                        Emit("LDRSNAPS-FAIL-LINE %s", line);
                        failLines++;
                    }
                    if (ContainsCI(line, "gdiplus") &&
                        gdiplusLines < kMaxVerdictDetailLines) {
                        Emit("LDRSNAPS-GDIPLUS-LINE %s", line);
                        gdiplusLines++;
                    }
                } else {
                    debugStrings++;
                }
            }
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            if (!sawFirstBreakpoint && code == EXCEPTION_BREAKPOINT) {
                sawFirstBreakpoint = 1;
                cont = DBG_CONTINUE;
            } else {
                /* A loader hard error (e.g. the 0xc0000135 dialog
                 * path) arrives here first-chance: do NOT swallow
                 * it -- DBG_EXCEPTION_NOT_HANDLED lets the system
                 * show the dialog / terminate the process exactly
                 * as an undebugged launch would. */
                cont = DBG_EXCEPTION_NOT_HANDLED;
            }
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            childExit = ev.u.ExitProcess.dwExitCode;
            childExited = 1;
            done = 1;
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == RIP_EVENT) {
            childExit = 0xC0000000u + (DWORD)ev.u.RipInfo.dwType;
            childExited = 1;
            done = 1;
            cont = DBG_CONTINUE;
        } else {
            cont = DBG_CONTINUE;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }

    if (timedOut) {
        /* The loader trace is all emitted during load; if the child
         * is still alive at the cap, the trace is already complete.
         * Detach and -- by default -- leave the child running so a
         * healthy Word is not killed; --kill-on-timeout (boot probe)
         * terminates it instead. */
        DebugActiveProcessStop(pi.dwProcessId);
        if (killOnTimeout) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 5000);
        }
        Emit("LDRSNAPS-STATUS TIMEOUT");
        Emit("LDRSNAPS-EXIT UNKNOWN");
    } else if (launchFailed) {
        Emit("LDRSNAPS-STATUS LAUNCH-FAILED");
        Emit("LDRSNAPS-EXIT UNKNOWN");
    } else if (childExited) {
        Emit("LDRSNAPS-STATUS OK");
        Emit("LDRSNAPS-EXIT 0x%08lX", (unsigned long)childExit);
        Emit("LDRSNAPS-EXIT-NAME %s", ExitCodeName(childExit));
    } else {
        Emit("LDRSNAPS-STATUS ERROR");
        Emit("LDRSNAPS-EXIT UNKNOWN");
    }
    Emit("LDRSNAPS-DEBUGSTRINGS %ld", debugStrings);
    Emit("LDRSNAPS-LOADED-COUNT %ld", loadedCount);
    if (loadedUnknown > 0) {
        Emit("LDRSNAPS-LOADED-UNKNOWN %ld", loadedUnknown);
    }
    if (gdiplusLoaded) {
        Emit("LDRSNAPS-GDIPLUS-LOADED YES");
    } else {
        Emit("LDRSNAPS-GDIPLUS-LOADED NO");
    }
    if (failLines == 0 && gdiplusLines == 0) {
        Emit("LDRSNAPS-NOTE no FAIL or gdiplus loader line captured");
    }
    if (debugStrings == 0) {
        /* The falsifier for the whole design: loader snaps are
         * emitted only when the IFEO GlobalFlag reached the loader.
         * Zero strings + a fast 0xc0000135 means the flag did not
         * land (build readback is the check) or the DbgPrint
         * delivery did not happen -- NOT "no DLL is missing". */
        Emit("LDRSNAPS-NOTE zero debug strings: IFEO GlobalFlag "
             "may not have reached the loader, or DbgPrint delivery "
             "did not happen; the missing-DLL name is UNPROVEN");
    }
    if (debugStrings > kMaxFullLines) {
        Emit("LDRSNAPS-NOTE full log capped at %d lines", kMaxFullLines);
    }
    Emit("[END ldr-snaps]");

    if (g_verdictFile != NULL) {
        fclose(g_verdictFile);
    }
    if (g_fullFile != NULL) {
        fclose(g_fullFile);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
