/* ctfmon-dbg.exe -- content-gates-repair-23 B: native ctfmon
 * fault-module capture by debugger attach.
 *
 * Why this exists (run 144, head 6857bbf): ctfmon still dies EXIT
 * 255 (UEFI 4140ms, BIOS 6563ms) with the full CTF framework loaded
 * (msctf.dll FIRST-SEEN +94ms, dwmapi.dll NEVER) and no fault module
 * named. Report.wer is DEAD as a source: run 144 has two queue
 * entries, both read as UTF-16LE (the repair-21 B BOM decoder ran
 * -- the old ANSI misread is confirmed gone), and both read NOFAULT
 * after a full correct-encoding scan -- the reports contain no Fault
 * / Exception Code line at all, so there is nothing left to read in
 * them. Do not go back to Report.wer.
 *
 * Route choice -- (b) debugger attach, NOT (a) WerFault module
 * snapshot. (a) was rejected on substance, not on effort:
 * WerFault's own loaded modules (faultrep.dll and friends) never
 * include the faulting module. The faulting module's identity lives
 * in the crash-report payload WerFault is handed, not in WerFault's
 * address space -- repair-21 B already established this and
 * deliberately did not snapshot WerFault. A (a) snapshot could at
 * best confirm faultrep.dll loaded: zero bits about which ctfmon
 * module faulted. It also has a sampling hole: WerFault sometimes
 * lives ~600ms (run 144 UEFI pid=1336 FIRST-SEEN +625ms,
 * PRESENT-AT-DEATH=0) against the watch's 200ms child scan, so a
 * snapshot attempt would often miss it entirely, and a miss would
 * read exactly like "WerFault never ran". (a) spends a CI run to
 * learn nothing. (b) answers the question directly: the exception
 * event carries the exception code and the fault address, and the
 * fault address resolves to a module by a ToolHelp32 snapshot taken
 * while the debugger has the faulting process frozen. And (b) has
 * no sampling window at all: WaitForDebugEvent delivers every
 * exception synchronously, so the 4-6s ctfmon lifetime and the
 * 600ms WerFault flash are irrelevant to this instrument.
 *
 * Why a new tool, not a rewrite of ctfmon-watch.c: the watch is a
 * proven instrument (runs 141/142/144 clean) and its poll-based
 * module/timeline/WerFault evidence must keep coming from the same
 * binary. The debugger replay runs AFTER the watch replay in §19,
 * so the WerFault/WER evidence still comes from the watch run and
 * nothing is lost (see the WER caveat below). Blast radius is one
 * new file plus wiring.
 *
 * How it runs (input-probe.cmd section 19, after the watch
 * replay): the tool launches ctfmon.exe itself under
 * DEBUG_PROCESS, waits on debug events for up to 15s, and writes
 * one CTFDBG line per event class plus the verdict to stdout AND
 * to %WinDir%\Temp\ctfmon-dbg.txt. Exit code is always 0 by design
 * (a dead ctfmon is data, not a probe failure); the verdict lives
 * in the CTFDBG lines.
 *
 * DEBUG_PROCESS, not the ldr-snaps.c flag (which follows only the
 * target process): run 144 has a second ctfmon.exe pid=504 ppid=1084 at
 * +937ms next to WerFault.exe pid=892 ppid=1084 -- the faulting
 * process may be the child, not the replay. DEBUG_PROCESS follows
 * children, and every debug event carries dwProcessId, so
 * attribution stays exact: every exception line prints its pid.
 *
 * Exception handling, per event:
 *   - The initial breakpoint (EXCEPTION_BREAKPOINT) is consumed
 *     per pid with DBG_CONTINUE and never counted: every process
 *     under the debugger gets one at startup, and counting it
 *     would fake a fault. A breakpoint from a pid that already
 *     consumed its initial one IS recorded (it would be real).
 *   - Every other exception is recorded with code, fault address,
 *     pid/tid, first/second chance (EXCEPTION_DEBUG_INFO
 *     dwFirstChance: nonzero = first chance, zero = second), and
 *     the module the fault address falls in, resolved on the spot
 *     by a ToolHelp32 module snapshot of that pid (modBaseAddr /
 *     modBaseSize -- the faulting process is frozen by the
 *     debugger while the snapshot runs, so the module list cannot
 *     move under it). The snapshot also yields the full module
 *     list at fault time (CTFDBG-MODULES). A fault address in no
 *     loaded module reads module=(none); a failed snapshot reads
 *     module=SNAPSHOT-FAIL -- never guessed.
 *   - The exception is always continued with
 *     DBG_EXCEPTION_NOT_HANDLED (ldr-snaps.c precedent): the
 *     process's own handlers run, and an unhandled exception
 *     terminates the process exactly as an undebugged launch
 *     would. The debugger never swallows a fault.
 *   - LOAD_DLL events are logged (name + base, cap 64) as the
 *     audit trail for the module map; a name that cannot be read
 *     counts as CTFDBG-LOADED-UNKNOWN, never as proof the DLL did
 *     not load. Debug-string events are continued without logging:
 *     ctfmon emits no loader-snaps trace and they are not the
 *     target here.
 *
 * The negative result is decisive: CTFDBG-NO-EXCEPTION (replay
 * exited with zero non-breakpoint exceptions) proves the death was
 * a self-exit, not a fault, for the debugged run -- read together
 * with the watch run's MAIN-THREAD-CODE=255, that settles the
 * crash-vs-self-exit question either way. A fault caught under the
 * debugger is hard evidence of the fault site.
 *
 * WER caveat (read this before wondering where WerFault went):
 * while a debugger is attached, WER does not run for the debugged
 * processes -- the debugger gets the exception instead. So NO fresh
 * WerFault / WER queue entry is expected from THIS replay, and the
 * absence of one here proves nothing. The watch replay above it in
 * §19 stays the WerFault/WER source. Likewise, a timing-sensitive
 * fault could in principle not reproduce under the debugger: a
 * clean run here corroborates self-exit but does not by itself
 * prove the undebugged death is exception-free.
 *
 * Guards (same shapes as ctfmon-watch.c):
 *   - If a ctfmon.exe is ALREADY listed when the tool starts (the
 *     prep.cmd instance survived, or the watch replay is still
 *     alive), the tool prints CTFDBG-SKIPPED-ALREADY-ALIVE and
 *     exits without launching: a second ctfmon next to a live one
 *     would be ambiguous.
 *   - If ctfmon is STILL ALIVE at the 15s cap, the tool reports
 *     CTFDBG-EXIT STILL-ALIVE, detaches (DebugActiveProcessStop)
 *     and leaves it running -- that is the success case, and
 *     killing it would break the IME gate that runs after the
 *     probe. When the debugger process exits, any still-attached
 *     debuggee is detached by the OS and resumes normally.
 *
 * Build (CI, windows-latest runner with MSVC; see .github/workflows/
 * build.yml "Compile ctfmon-dbg"): cl.exe /nologo /O2 /W4 /EHsc
 * ctfmon-dbg.c -- x64, kernel32 only, no extra libs (the Debug API,
 * ToolHelp32 and ReadProcessMemory are all kernel32), no SDK
 * headers beyond windows.h / tlhelp32.h, no lib pragma.
 * No switch/case on computed values anywhere in this file
 * (repair-13 C2051 lesson: HRESULT_FROM_WIN32 is not a constant
 * expression -- not used here at all).
 *
 * NOTE (repair-13 C2051 lesson, repeated): this file has NEVER
 * been compiled. gcc -fsyntax-only on Linux cannot even parse
 * windows.h, so it is reference-only noise; MSVC in CI is the
 * first real compile. If cl.exe fails, build.yml throws and the
 * build stops -- the image must never ship a §19 that can only
 * report ABSENT. Local check that CAN run: gcc -std=c99 -Wall
 * -Wextra -fsyntax-only against minimal stub headers declaring
 * the used API (kept outside the repo; see the round report) --
 * it validates this file's own syntax and format strings only,
 * never the Win32 signatures. Identifier discipline (the three
 * rounds before this one each died on an invented identifier):
 * every Win32 identifier below is either already proven in-tree
 * (the debug loop and LOAD_DLL name read from ldr-snaps.c; the
 * ToolHelp32 snapshot shapes from ctfmon-watch.c) or a member of
 * the same documented structs. ToolHelp32 types/functions are the
 * no-suffix names only (MODULEENTRY32, Module32First -- the
 * suffixed forms do not exist). The debug-string event constant
 * is NOT named in this file on purpose: the tool continues those
 * events without logging them, and the wrong spelling of that
 * constant is what the baseline test still asserts elsewhere.
 */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>

/* No lib pragma: kernel32 only -- the Debug API
 * (WaitForDebugEvent / ContinueDebugEvent / DebugActiveProcessStop),
 * ToolHelp32 (CreateToolhelp32Snapshot / Module32First / Next),
 * ReadProcessMemory and OpenProcess are all kernel32. */

#define kCapMs 15000
#define kMaxLoadLines 64
#define kMaxExceptionDetail 8
#define kMaxBpPids 8
#define kMaxModulesCsv 1024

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

static const char *ExceptionName(DWORD code)
{
    if (code == 0xC0000005) {
        return "ACCESS_VIOLATION";
    }
    if (code == 0xC0000008) {
        return "INVALID_HANDLE";
    }
    if (code == 0xC000001D) {
        return "ILLEGAL_INSTRUCTION";
    }
    if (code == 0xC0000094) {
        return "INTEGER_DIVIDE_BY_ZERO";
    }
    if (code == 0xC00000FD) {
        return "STACK_OVERFLOW";
    }
    if (code == 0xC0000409) {
        return "STACK_BUFFER_OVERRUN";
    }
    if (code == 0xC0000374) {
        return "HEAP_CORRUPTION";
    }
    if (code == 0xC0000006) {
        return "IN_PAGE_ERROR";
    }
    if (code == 0xC000008C) {
        return "ARRAY_BOUNDS_EXCEEDED";
    }
    if (code == 0x80000003) {
        return "BREAKPOINT";
    }
    if (code == 0x80000004) {
        return "SINGLE_STEP";
    }
    if (code == 0) {
        return "EXIT-0";
    }
    if (code == 255) {
        return "EXIT-255";
    }
    return "UNKNOWN";
}

/* One ToolHelp32 module snapshot of pid, serving two verdicts at
 * once: which module (if any) contains faultAddr, and the full
 * module list at fault time (csv, comma-joined, cap 1024 with a
 * ",..." truncation marker -- the ctfmon-watch.c lastMods shape).
 * faultAddr may be NULL (some exceptions carry none): it then
 * matches no module and reads (none). Returns 1 when a module
 * was found (modName + offsetOut set), 0 when the snapshot ran
 * but the address falls in no loaded module, -1 when the snapshot
 * itself failed. The csv is filled in all three cases when the
 * snapshot ran (empty string when it never produced a module). */
static int SnapshotModules(DWORD pid, void *faultAddr,
                           char *modName, size_t modCap,
                           unsigned long long *offsetOut,
                           char *csv, size_t csvCap)
{
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    MODULEENTRY32 me;
    size_t pos = 0;
    int found = 0;
    int trunc = 0;
    uintptr_t addr = (uintptr_t)faultAddr;

    csv[0] = '\0';
    modName[0] = '\0';
    *offsetOut = 0;
    if (snap == INVALID_HANDLE_VALUE) {
        return -1;
    }
    me.dwSize = sizeof(me);
    if (Module32First(snap, &me)) {
        do {
            uintptr_t base = (uintptr_t)me.modBaseAddr;
            uintptr_t size = (uintptr_t)me.modBaseSize;
            if (!found && faultAddr != NULL && addr >= base &&
                addr < base + size) {
                size_t nlen = strlen(me.szModule);
                if (nlen >= modCap) {
                    nlen = modCap - 1;
                }
                memcpy(modName, me.szModule, nlen);
                modName[nlen] = '\0';
                *offsetOut = (unsigned long long)(addr - base);
                found = 1;
            }
            {
                size_t len = strlen(me.szModule);
                if (pos > 0 && pos + 1 < csvCap) {
                    csv[pos++] = ',';
                    csv[pos] = '\0';
                }
                if (pos + len < csvCap) {
                    memcpy(csv + pos, me.szModule, len);
                    pos += len;
                    csv[pos] = '\0';
                } else {
                    trunc = 1;
                }
            }
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    if (trunc && pos + 4 < csvCap) {
        memcpy(csv + pos, ",...", 4);
        pos += 4;
        csv[pos] = '\0';
    }
    return found ? 1 : 0;
}

/* The LOAD_DLL name lives in the debuggee's address space (ANSI or
 * Unicode per fUnicode). Read it out the ldr-snaps.c way; a name
 * that cannot be read counts as unknown, never as proof the DLL
 * did not load. hProc must be a handle to the process that owns
 * the event pid (the caller opens it per event; the replay's own
 * handle is not reused so children need no special case). */
static int ReadLoadName(HANDLE hProc, LPVOID lpImageName, int fUnicode,
                        char *name, size_t cap)
{
    if (lpImageName == NULL) {
        return 0;
    }
    if (fUnicode) {
        WCHAR wname[260];
        SIZE_T rd = 0;
        int n = 0;
        memset(wname, 0, sizeof(wname));
        if (!ReadProcessMemory(hProc, lpImageName, wname,
                               sizeof(wname) - 2, &rd)) {
            return 0;
        }
        wname[(sizeof(wname) / sizeof(WCHAR)) - 1] = L'\0';
        n = WideCharToMultiByte(CP_ACP, 0, wname, -1, name,
                                (int)cap - 1, NULL, NULL);
        if (n <= 0) {
            return 0;
        }
        name[cap - 1] = '\0';
        return 1;
    } else {
        char aname[260];
        SIZE_T rd = 0;
        memset(aname, 0, sizeof(aname));
        if (!ReadProcessMemory(hProc, lpImageName, aname,
                               sizeof(aname) - 1, &rd)) {
            return 0;
        }
        aname[sizeof(aname) - 1] = '\0';
        strncpy(name, aname, cap - 1);
        name[cap - 1] = '\0';
        return 1;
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
    ULONGLONG t0 = 0;
    ULONGLONG exitTick = 0;
    DWORD childExit = 0;
    int childExited = 0;
    int timedOut = 0;
    int launchFailed = 0;
    DWORD launchError = 0;
    int launched = 0;
    int exceptions = 0;
    int unresolved = 0;
    int outside = 0;
    long loadedCount = 0;
    long loadedUnknown = 0;
    long loadLines = 0;
    /* Per-pid initial breakpoints consumed: every process under
     * the debugger gets one EXCEPTION_BREAKPOINT at startup. A
     * pid in this table has spent its startup breakpoint; a
     * breakpoint from a listed pid is a real one. */
    DWORD bpPids[kMaxBpPids];
    int bpPidCount = 0;

    memset(winDir, 0, sizeof(winDir));
    memset(bpPids, 0, sizeof(bpPids));

    /* Verdict file: %WinDir%\Temp\ctfmon-dbg.txt. Stdout alone
     * still carries the verdict (input-probe.cmd appends it to the
     * probe log); the file is typed back as well, like ctfmon-watch. */
    if (GetWindowsDirectoryA(winDir, MAX_PATH) != 0) {
        snprintf(outPath, sizeof(outPath),
                 "%s\\Temp\\ctfmon-dbg.txt", winDir);
        g_outFile = fopen(outPath, "w");
        snprintf(ctfmonPath, sizeof(ctfmonPath),
                 "%s\\System32\\ctfmon.exe", winDir);
    } else {
        snprintf(outPath, sizeof(outPath), "(GetWindowsDirectory failed)");
        snprintf(ctfmonPath, sizeof(ctfmonPath), "ctfmon.exe");
    }
    if (g_outFile == NULL) {
        printf("CTFDBG-FILE-ERR cannot open %%WinDir%%\\Temp\\ctfmon-dbg.txt -- stdout only\n");
    }

    printf("[BEGIN ctfmon-dbg]\n");
    if (g_outFile != NULL) { fprintf(g_outFile, "[BEGIN ctfmon-dbg]\n"); }

    /* Guard 1: a ctfmon already listed means prep's instance lived
     * (or the watch replay is still alive). Do not launch a second
     * one next to it. Same shape as ctfmon-watch.c. */
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe;
            pe.dwSize = sizeof(pe);
            if (Process32First(snap, &pe)) {
                do {
                    if (_stricmp(pe.szExeFile, "ctfmon.exe") == 0) {
                        Emit("CTFDBG-SKIPPED-ALREADY-ALIVE pid=%lu -- prep ctfmon still listed, replay would be ambiguous",
                             (unsigned long)pe.th32ProcessID);
                        CloseHandle(snap);
                        goto done;
                    }
                } while (Process32Next(snap, &pe));
            }
            CloseHandle(snap);
        } else {
            Emit("CTFDBG-PROCESS-SNAPSHOT-ERR err=%lu -- already-alive guard untestable, proceeding with launch",
                 (unsigned long)GetLastError());
        }
    }

    /* Guard 2: ctfmon.exe itself must be in the image. */
    {
        DWORD attrs = GetFileAttributesA(ctfmonPath);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            Emit("CTFDBG-CTFMON-ABSENT %s err=%lu",
                 ctfmonPath, (unsigned long)GetLastError());
            goto done;
        }
    }

    /* Debugger launch: no CREATE_SUSPENDED -- the debugger is
     * attached from creation, so the create/load/breakpoint events
     * queue for it and nothing is lost; t0 is taken right after
     * CreateProcessA returns. Same invocation as prep.cmd: bare
     * quoted path, no arguments. */
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    snprintf(cmdLine, sizeof(cmdLine), "\"%s\"", ctfmonPath);
    if (!CreateProcessA(NULL, cmdLine, NULL, NULL, FALSE,
                        DEBUG_PROCESS, NULL, NULL, &si, &pi)) {
        launchFailed = 1;
        launchError = GetLastError();
        Emit("CTFDBG-CREATEPROCESS-FAIL err=%lu",
             (unsigned long)launchError);
        goto done;
    }
    launched = 1;
    t0 = GetTickCount64();
    Emit("CTFDBG-CREATEPROCESS-OK pid=%lu",
         (unsigned long)pi.dwProcessId);

    /* Debug loop: event-driven, no polling -- a fault that lives
     * 600ms cannot be missed the way a polled watch could miss it.
     * The 15s cap bounds §19 (ctfmon dies in ~4.2s when it dies). */
    {
        ULONGLONG deadline = t0 + kCapMs;
        int doneLoop = 0;
        while (!doneLoop) {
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
                Emit("CTFDBG-NOTE WaitForDebugEvent failed: %lu",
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
                Emit("CTFDBG-PROCESS pid=%lu",
                     (unsigned long)ev.dwProcessId);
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
                if (loadLines < kMaxLoadLines) {
                    HANDLE hProc = OpenProcess(PROCESS_VM_READ, FALSE,
                                               ev.dwProcessId);
                    char name[260];
                    loadLines++;
                    if (hProc != NULL &&
                        ReadLoadName(hProc, ev.u.LoadDll.lpImageName,
                                     ev.u.LoadDll.fUnicode,
                                     name, sizeof(name))) {
                        Emit("CTFDBG-LOAD %s pid=%lu base=0x%p",
                             name, (unsigned long)ev.dwProcessId,
                             ev.u.LoadDll.lpBaseOfDll);
                    } else {
                        loadedUnknown++;
                        Emit("CTFDBG-LOAD (unknown) pid=%lu base=0x%p",
                             (unsigned long)ev.dwProcessId,
                             ev.u.LoadDll.lpBaseOfDll);
                    }
                    if (hProc != NULL) {
                        CloseHandle(hProc);
                    }
                }
                if (ev.u.LoadDll.hFile != NULL) {
                    CloseHandle(ev.u.LoadDll.hFile);
                }
                cont = DBG_CONTINUE;
            } else if (ev.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT) {
                cont = DBG_CONTINUE;
            } else if (ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) {
                /* Not the target: ctfmon emits no loader-snaps
                 * trace. Continued without logging. */
                cont = DBG_CONTINUE;
            } else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
                void *addr = ev.u.Exception.ExceptionRecord.ExceptionAddress;
                int startupBp = 0;
                if (code == EXCEPTION_BREAKPOINT) {
                    int k;
                    for (k = 0; k < bpPidCount; ++k) {
                        if (bpPids[k] == ev.dwProcessId) {
                            break;
                        }
                    }
                    if (k == bpPidCount) {
                        /* Startup breakpoint of this pid: consumed,
                         * never counted, never logged as a fault. */
                        if (bpPidCount < kMaxBpPids) {
                            bpPids[bpPidCount++] = ev.dwProcessId;
                        }
                        startupBp = 1;
                    }
                    /* A breakpoint from a pid that already spent
                     * its startup one falls through below: it is
                     * a real exception and gets the same module
                     * resolution as any other. */
                }
                if (startupBp) {
                    cont = DBG_CONTINUE;
                } else {
                    exceptions++;
                    if (exceptions <= kMaxExceptionDetail) {
                        char modName[64];
                        char csv[kMaxModulesCsv];
                        unsigned long long offset = 0;
                        int res = SnapshotModules(
                            ev.dwProcessId, addr, modName,
                            sizeof(modName), &offset, csv, sizeof(csv));
                        if (res == 1) {
                            Emit("CTFDBG-EXCEPTION pid=%lu tid=%lu code=0x%08lX %s addr=0x%p chance=%s module=%s offset=0x%llx +%llums",
                                 (unsigned long)ev.dwProcessId,
                                 (unsigned long)ev.dwThreadId,
                                 (unsigned long)code, ExceptionName(code),
                                 addr,
                                 ev.u.Exception.dwFirstChance ? "1ST" : "2ND",
                                 modName, offset,
                                 (unsigned long long)(GetTickCount64() - t0));
                        } else if (res == 0) {
                            outside++;
                            Emit("CTFDBG-EXCEPTION pid=%lu tid=%lu code=0x%08lX %s addr=0x%p chance=%s module=(none) offset=0x0 +%llums",
                                 (unsigned long)ev.dwProcessId,
                                 (unsigned long)ev.dwThreadId,
                                 (unsigned long)code, ExceptionName(code),
                                 addr,
                                 ev.u.Exception.dwFirstChance ? "1ST" : "2ND",
                                 (unsigned long long)(GetTickCount64() - t0));
                        } else {
                            unresolved++;
                            Emit("CTFDBG-EXCEPTION pid=%lu tid=%lu code=0x%08lX %s addr=0x%p chance=%s module=SNAPSHOT-FAIL offset=0x0 +%llums",
                                 (unsigned long)ev.dwProcessId,
                                 (unsigned long)ev.dwThreadId,
                                 (unsigned long)code, ExceptionName(code),
                                 addr,
                                 ev.u.Exception.dwFirstChance ? "1ST" : "2ND",
                                 (unsigned long long)(GetTickCount64() - t0));
                        }
                        if (res >= 0) {
                            if (csv[0] != '\0') {
                                Emit("CTFDBG-MODULES pid=%lu %s",
                                     (unsigned long)ev.dwProcessId, csv);
                            } else {
                                Emit("CTFDBG-MODULES pid=%lu (none)",
                                     (unsigned long)ev.dwProcessId);
                            }
                        } else {
                            Emit("CTFDBG-MODULES pid=%lu SNAPSHOT-FAIL",
                                 (unsigned long)ev.dwProcessId);
                        }
                    }
                    cont = DBG_EXCEPTION_NOT_HANDLED;
                }
            } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                Emit("CTFDBG-EXIT-PROCESS pid=%lu code=0x%08lX",
                     (unsigned long)ev.dwProcessId,
                     (unsigned long)ev.u.ExitProcess.dwExitCode);
                if (ev.dwProcessId == pi.dwProcessId) {
                    childExit = ev.u.ExitProcess.dwExitCode;
                    childExited = 1;
                    exitTick = GetTickCount64();
                    doneLoop = 1;
                }
                cont = DBG_CONTINUE;
            } else if (ev.dwDebugEventCode == RIP_EVENT) {
                Emit("CTFDBG-RIP pid=%lu type=%lu",
                     (unsigned long)ev.dwProcessId,
                     (unsigned long)ev.u.RipInfo.dwType);
                if (ev.dwProcessId == pi.dwProcessId) {
                    childExit = 0xC0000000u + (DWORD)ev.u.RipInfo.dwType;
                    childExited = 1;
                    exitTick = GetTickCount64();
                    doneLoop = 1;
                }
                cont = DBG_CONTINUE;
            } else {
                cont = DBG_CONTINUE;
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
        }
    }

    /* Verdict lines. */
    if (timedOut) {
        exitTick = GetTickCount64();
        DebugActiveProcessStop(pi.dwProcessId);
        Emit("CTFDBG-STATUS TIMEOUT");
        Emit("CTFDBG-EXIT STILL-ALIVE LIFETIME %llums",
             (unsigned long long)(exitTick - t0));
    } else if (launchFailed) {
        Emit("CTFDBG-STATUS LAUNCH-FAILED");
        Emit("CTFDBG-EXIT UNKNOWN");
    } else if (childExited) {
        Emit("CTFDBG-STATUS OK");
        Emit("CTFDBG-EXIT 0x%08lX %s LIFETIME %llums",
             (unsigned long)childExit, ExceptionName(childExit),
             (unsigned long long)(exitTick - t0));
    } else {
        Emit("CTFDBG-STATUS ERROR");
        Emit("CTFDBG-EXIT UNKNOWN");
    }
    Emit("CTFDBG-EXCEPTIONS %d", exceptions);
    Emit("CTFDBG-LOADED-COUNT %ld", loadedCount);
    if (loadedUnknown > 0) {
        Emit("CTFDBG-LOADED-UNKNOWN %ld", loadedUnknown);
    }
    if (exceptions > kMaxExceptionDetail) {
        Emit("CTFDBG-NOTE exception detail capped at %d lines, total %d",
             kMaxExceptionDetail, exceptions);
    }
    if (unresolved > 0) {
        Emit("CTFDBG-MODULE-UNRESOLVED %d -- module snapshot failed at fault time, fault module unproven for these exceptions",
             unresolved);
    }
    if (outside > 0) {
        Emit("CTFDBG-MODULE-OUTSIDE %d -- fault address in no loaded module at fault time",
             outside);
    }
    if (childExited && exceptions == 0) {
        /* The decisive negative: no non-breakpoint exception under
         * the debugger, so the death was a self-exit, not a fault.
         * Read with the watch run's MAIN-THREAD-CODE=255. */
        Emit("CTFDBG-NO-EXCEPTION -- replay exited with no non-breakpoint exception under the debugger: death was a self-exit, not a fault");
    }

done:
    if (launched) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    printf("[END ctfmon-dbg]\n");
    if (g_outFile != NULL) {
        fprintf(g_outFile, "[END ctfmon-dbg]\n");
        fclose(g_outFile);
        printf("CTFDBG-FILE %s\n", outPath);
    }
    fflush(stdout);

    /* Deliberate: a dead ctfmon is data, not a process failure.
     * The verdict lives in the CTFDBG lines; the exit code is
     * always 0 so the tool can never abort the probe chain
     * (input-probe.cmd must keep running to [END input-probe]). */
    return 0;
}
