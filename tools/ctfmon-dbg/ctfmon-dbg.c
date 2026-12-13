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
 * Repair-43 C (run 165: ctfmon EXIT 255, LIFETIME ~5109ms BIOS,
 * WER NOFAULT, LanguageBar E_FAIL the nearest known failure
 * point): the repair-23 skeleton already had the debugger loop,
 * first/second-chance recording and a ToolHelp32 snapshot at
 * fault time, but three gaps kept the abnormal-termination line
 * from ever landing complete in the paged OCR: (1) LOAD_DLL
 * names were read AT lpImageName -- ldr-snaps repair-40 proved
 * lpImageName points to a POINTER to the name, so names mostly
 * failed; (2) no AV access-type/fault-address, no contained flag,
 * no FAULT summary, no last-loaded-module record, so even a
 * caught exception lacked its context; (3) no stack scan, so a
 * second-chance fault named one frame only. This round ports
 * the ldr-snaps repair-40/42 shapes to this 64-bit target: a
 * per-pid module table (CREATE_PROCESS/LOAD_DLL base +
 * PE SizeOfImage + name via GetFinalPathNameByHandleA, falling
 * back to the double-indirection lpImageName read), exception
 * lines carrying contained= plus AV access=/fault-addr= plus
 * lastmod= (last module loaded in that pid before the
 * exception), a native 64-bit stack scan at the first
 * second-chance exception (GetThreadContext Rip/Rsp/Rbp chain
 * + linear scan, contained candidates only -- ctfmon is a
 * native x64 process, the WOW64 scan shape is Word's, not
 * used here), debug-string tail capture, and the exit-tail
 * summary CTFDBG-FAULT / CTFDBG-LAST-MODULES /
 * CTFDBG-ELAPSED-MS / CTFDBG-TAIL emitted before STATUS so
 * the segments digest and the final typed-back screen carry
 * them. The ToolHelp32 snapshot at fault time stays as the
 * cross-check (CTFDBG-MODULES) and as the module-name fallback
 * when the table cannot contain the address. New identifiers
 * (GetFinalPathNameByHandleA, FILE_NAME_NORMALIZED,
 * VOLUME_NAME_DOS, IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE,
 * OpenThread, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
 * PROCESS_QUERY_INFORMATION, GetThreadContext,
 * CONTEXT_CONTROL) are the same SDK declarations ldr-snaps.c
 * already builds against in CI; the local stub-header syntax
 * check covers this file's own syntax only.
 *
 * Repair-44 (run 168: CTFDBG-FAULT code=0x80000003 BREAKPOINT
 * module=TextInputFramework.dll offset=0x9CBB7): offline
 * report B convicted +0x9CBB7 as the int3 inside the module's
 * WIL fail-fast trampoline -- TextInputServerCreate's
 * Initialize failed a FAIL_FAST check (CoreMessaging client
 * creation cluster, source lines 0x93-0x9E) and the process
 * terminated itself; the debugger only changed the recorded
 * death code. The failing HRESULT and source line sit in the
 * EXCEPTION_RECORD the trampoline builds at [rsp+0x20], so
 * this round dumps that record at the breakpoint
 * (CTFDBG-FAILFAST line, DumpFailfast below): one run names
 * the exact failing operation instead of the cluster. No new
 * identifiers: GetThreadContext / CONTEXT_CONTROL /
 * OpenThread / ReadProcessMemory / EXCEPTION_RECORD are all
 * already used in this file.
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
#define kMaxExceptionDetail 20
#define kMaxBpPids 8
#define kMaxModulesCsv 1024
#define kMaxTableModules 256
#define kMaxLastModules 8
#define kMaxTailLines 8
#define kMaxTailChars 120
#define kMaxStackLines 16
#define kMaxFrameWalk 32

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


/* ---- Repair-43 C: per-pid module table (ldr-snaps repair-40
 * shape, native x64). The table resolves exception/stack
 * addresses even when the fault-time ToolHelp32 snapshot fails,
 * and its contained flag keeps a nearest-base guess from ever
 * reading as proof. ---- */
typedef struct TableModule {
    DWORD pid;
    ULONGLONG base;
    DWORD size;
    int active;
    char name[64];
    char path[260];
} TableModule;

static TableModule g_table[kMaxTableModules];
static int g_tableCount = 0;
static long g_tableOverflow = 0;
static char g_lastMods[kMaxLastModules][96];
static int g_lastModCount = 0;
static char g_tail[kMaxTailLines][kMaxTailChars + 1];
static int g_tailCount = 0;
static long g_debugStrings = 0;
static int g_stackScanned = 0;
/* Last exception (any chance) and last second-chance one: the
 * CTFDBG-FAULT summary prefers the second-chance record and
 * falls back to the last exception only when the process
 * exited with an NTSTATUS-shaped code. */
static int g_lastExc = 0;
static DWORD g_lastExcCode = 0;
static ULONGLONG g_lastExcAddr = 0;
static ULONGLONG g_lastExcOff = 0;
static int g_lastExcContained = 0;
static DWORD g_lastExcPid = 0;
static char g_lastExcModule[64] = "";
static int g_fault = 0;
static DWORD g_faultCode = 0;
static ULONGLONG g_faultAddr = 0;
static ULONGLONG g_faultOff = 0;
static int g_faultContained = 0;
static DWORD g_faultPid = 0;
static char g_faultModule[64] = "";

static void NoteLastModule(DWORD pid, const char *name)
{
    int i = 0;
    if (name == NULL || name[0] == '\0') {
        return;
    }
    if (g_lastModCount == kMaxLastModules) {
        for (i = 1; i < kMaxLastModules; i++) {
            strcpy(g_lastMods[i - 1], g_lastMods[i]);
        }
        g_lastModCount = kMaxLastModules - 1;
    }
    snprintf(g_lastMods[g_lastModCount], sizeof(g_lastMods[0]),
             "%lu:%s", (unsigned long)pid, name);
    g_lastModCount++;
}

static const char *LastModuleForPid(DWORD pid)
{
    char prefix[24];
    int i = 0;
    snprintf(prefix, sizeof(prefix), "%lu:", (unsigned long)pid);
    for (i = g_lastModCount - 1; i >= 0; i--) {
        if (strncmp(g_lastMods[i], prefix, strlen(prefix)) == 0) {
            return g_lastMods[i] + strlen(prefix);
        }
    }
    return "(none)";
}

static void NoteTailLine(const char *line)
{
    int i = 0;
    size_t j = 0;
    char *dst = NULL;
    if (line == NULL) {
        return;
    }
    if (g_tailCount == kMaxTailLines) {
        for (i = 1; i < kMaxTailLines; i++) {
            strcpy(g_tail[i - 1], g_tail[i]);
        }
        g_tailCount = kMaxTailLines - 1;
    }
    dst = g_tail[g_tailCount];
    for (j = 0; j < kMaxTailChars && line[j] != '\0'; j++) {
        char c = line[j];
        dst[j] = (c == '\r' || c == '\n') ? ' ' : c;
    }
    dst[j] = '\0';
    g_tailCount++;
}

static void CopyBasename(const char *path, char *out, size_t outSize)
{
    const char *base = path;
    const char *p = NULL;
    size_t i = 0;
    if (outSize == 0) {
        return;
    }
    for (p = path; *p != '\0'; p++) {
        if (*p == '\\' || *p == '/') {
            base = p + 1;
        }
    }
    for (i = 0; i + 1 < outSize && base[i] != '\0'; i++) {
        out[i] = base[i];
    }
    out[i] = '\0';
}

/* SizeOfImage from the debuggee's PE headers, 0 on any doubt
 * (ldr-snaps shape; OptionalHeader.SizeOfImage sits at
 * NT+24+56 in both PE32 and PE32+). */
static DWORD ReadSizeOfImage(HANDLE hProcess, ULONGLONG base)
{
    IMAGE_DOS_HEADER dos;
    SIZE_T rd = 0;
    DWORD sig = 0;
    DWORD sizeOfImage = 0;
    ULONGLONG ntAddr = 0;
    memset(&dos, 0, sizeof(dos));
    if (!ReadProcessMemory(hProcess, (LPVOID)(ULONG_PTR)base,
                           &dos, sizeof(dos), &rd) ||
        rd != sizeof(dos)) {
        return 0;
    }
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return 0;
    }
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 4096) {
        return 0;
    }
    ntAddr = base + (ULONGLONG)(DWORD)dos.e_lfanew;
    if (!ReadProcessMemory(hProcess, (LPVOID)(ULONG_PTR)ntAddr,
                           &sig, sizeof(sig), &rd) ||
        rd != sizeof(sig)) {
        return 0;
    }
    if (sig != IMAGE_NT_SIGNATURE) {
        return 0;
    }
    if (!ReadProcessMemory(hProcess,
                           (LPVOID)(ULONG_PTR)(ntAddr + 24 + 56),
                           &sizeOfImage, sizeof(sizeOfImage), &rd) ||
        rd != sizeof(sizeOfImage)) {
        return 0;
    }
    if (sizeOfImage == 0 || sizeOfImage >= 0x80000000u) {
        return 0;
    }
    return sizeOfImage;
}

/* Module name for a CREATE_PROCESS / LOAD_DLL event: hFile via
 * GetFinalPathNameByHandleA first, then the documented
 * double-indirection read of lpImageName (it points to a
 * POINTER to the name string). The pre-repair-43 code read the
 * string AT lpImageName, which is why LOAD names mostly
 * failed. Returns 1 when a non-empty name was read. */
static int ReadTableName(HANDLE hProcess, HANDLE hFile,
                         LPVOID lpImageName, WORD fUnicode,
                         char *out, size_t outSize)
{
    if (outSize == 0) {
        return 0;
    }
    out[0] = '\0';
    if (hFile != NULL && hFile != INVALID_HANDLE_VALUE) {
        DWORD n = GetFinalPathNameByHandleA(
            hFile, out, (DWORD)outSize,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n > 0 && n < (DWORD)outSize) {
            if (strncmp(out, "\\\\?\\UNC\\", 8) == 0) {
                memmove(out + 1, out + 7, strlen(out + 7) + 1);
                out[0] = '\\';
            } else if (strncmp(out, "\\\\?\\", 4) == 0) {
                memmove(out, out + 4, strlen(out + 4) + 1);
            }
            if (out[0] != '\0') {
                return 1;
            }
        }
        out[0] = '\0';
    }
    if (lpImageName != NULL) {
        LPVOID namePtr = NULL;
        SIZE_T rd = 0;
        if (ReadProcessMemory(hProcess, lpImageName, &namePtr,
                              sizeof(namePtr), &rd) &&
            rd == sizeof(namePtr) && namePtr != NULL) {
            if (fUnicode) {
                WCHAR wname[260];
                int n = 0;
                memset(wname, 0, sizeof(wname));
                rd = 0;
                if (ReadProcessMemory(hProcess, namePtr, wname,
                                      sizeof(wname) - 2, &rd)) {
                    wname[(sizeof(wname) / sizeof(WCHAR)) - 1] = L'\0';
                    n = WideCharToMultiByte(CP_ACP, 0, wname, -1,
                                            out, (int)outSize - 1,
                                            NULL, NULL);
                    if (n > 0) {
                        out[outSize - 1] = '\0';
                        return 1;
                    }
                }
            } else {
                rd = 0;
                if (ReadProcessMemory(hProcess, namePtr, out,
                                      outSize - 1, &rd)) {
                    out[outSize - 1] = '\0';
                    if (out[0] != '\0') {
                        return 1;
                    }
                }
            }
        }
    }
    out[0] = '\0';
    return 0;
}

static TableModule *RecordTableModule(DWORD pid, HANDLE hProcess,
                                      ULONGLONG base, HANDLE hFile,
                                      LPVOID lpImageName,
                                      WORD fUnicode)
{
    TableModule *m = NULL;
    char path[260];
    int i = 0;
    for (i = 0; i < g_tableCount; i++) {
        if (g_table[i].pid == pid && g_table[i].base == base) {
            m = &g_table[i];
            break;
        }
    }
    if (m == NULL) {
        if (g_tableCount >= kMaxTableModules) {
            g_tableOverflow++;
            return NULL;
        }
        m = &g_table[g_tableCount++];
    }
    m->pid = pid;
    m->base = base;
    m->active = 1;
    m->size = ReadSizeOfImage(hProcess, base);
    if (ReadTableName(hProcess, hFile, lpImageName, fUnicode,
                      path, sizeof(path))) {
        strncpy(m->path, path, sizeof(m->path) - 1);
        m->path[sizeof(m->path) - 1] = '\0';
        CopyBasename(path, m->name, sizeof(m->name));
    } else {
        m->path[0] = '\0';
        m->name[0] = '\0';
    }
    return m;
}

static void MarkTableUnloaded(DWORD pid, ULONGLONG base)
{
    int i = 0;
    for (i = 0; i < g_tableCount; i++) {
        if (g_table[i].pid == pid && g_table[i].base == base) {
            g_table[i].active = 0;
        }
    }
}

/* Contained (base <= addr < base+size) wins; otherwise the
 * nearest base at or below addr in the same pid, flagged
 * contained=0. NULL when no base is <= addr. */
static const TableModule *ResolveTable(DWORD pid, ULONGLONG addr,
                                       ULONGLONG *offsetOut,
                                       int *containedOut)
{
    const TableModule *best = NULL;
    ULONGLONG bestOffset = 0;
    int i = 0;
    *offsetOut = 0;
    *containedOut = 0;
    for (i = 0; i < g_tableCount; i++) {
        const TableModule *m = &g_table[i];
        if (!m->active || m->pid != pid || m->base == 0) {
            continue;
        }
        if (addr >= m->base && m->size > 0 &&
            addr < m->base + (ULONGLONG)m->size) {
            *offsetOut = addr - m->base;
            *containedOut = 1;
            return m;
        }
        if (addr >= m->base &&
            (best == NULL || m->base > best->base)) {
            best = m;
            bestOffset = addr - m->base;
        }
    }
    if (best != NULL) {
        *offsetOut = bestOffset;
    }
    return best;
}

static void TableDisplayName(const TableModule *m, char *out,
                             size_t outSize)
{
    if (outSize == 0) {
        return;
    }
    if (m == NULL) {
        snprintf(out, outSize, "UNRESOLVED");
    } else if (m->name[0] != '\0') {
        snprintf(out, outSize, "%s", m->name);
    } else {
        snprintf(out, outSize, "base-0x%llX",
                 (unsigned long long)m->base);
    }
    out[outSize - 1] = '\0';
}

static const char *AvAccessName(DWORD accessType)
{
    if (accessType == 0) {
        return "read";
    }
    if (accessType == 1) {
        return "write";
    }
    if (accessType == 8) {
        return "exec";
    }
    return "unknown";
}

static void EmitStackCandidate(DWORD pid, ULONGLONG addr,
                               int *emitted, ULONGLONG skipAddr)
{
    ULONGLONG off = 0;
    int contained = 0;
    const TableModule *m = NULL;
    char disp[96];
    if (*emitted >= kMaxStackLines) {
        return;
    }
    if (addr == 0 || addr == skipAddr) {
        return;
    }
    m = ResolveTable(pid, addr, &off, &contained);
    if (m == NULL || !contained) {
        return;
    }
    TableDisplayName(m, disp, sizeof(disp));
    Emit("CTFDBG-STACK %d pid=%lu addr=0x%016llX module=%s offset=0x%llX",
         *emitted, (unsigned long)pid, (unsigned long long)addr,
         disp, (unsigned long long)off);
    (*emitted)++;
}

/* Bounded native x64 stack scan at the first second-chance
 * exception, while the faulting thread is stopped at the
 * debug event: Rbp chain first, then a linear scan from Rsp.
 * ctfmon is a native 64-bit process -- no WOW64 context here.
 * Every failure is a NOTE, never a voided capture. */
static void ScanStack64(DWORD pid, DWORD threadId)
{
    HANDLE hProcess = NULL;
    HANDLE hThread = NULL;
    CONTEXT ctx;
    ULONGLONG rip = 0;
    ULONGLONG sp = 0;
    ULONGLONG frame = 0;
    int emitted = 0;
    int i = 0;
    hProcess = OpenProcess(PROCESS_VM_READ |
                           PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (hProcess == NULL) {
        Emit("CTFDBG-NOTE stack scan: OpenProcess failed %lu",
             (unsigned long)GetLastError());
        return;
    }
    hThread = OpenThread(THREAD_GET_CONTEXT |
                         THREAD_QUERY_INFORMATION, FALSE, threadId);
    if (hThread == NULL) {
        Emit("CTFDBG-NOTE stack scan: OpenThread failed %lu",
             (unsigned long)GetLastError());
        CloseHandle(hProcess);
        return;
    }
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(hThread, &ctx)) {
        Emit("CTFDBG-NOTE stack scan: GetThreadContext failed %lu",
             (unsigned long)GetLastError());
        CloseHandle(hThread);
        CloseHandle(hProcess);
        return;
    }
    rip = (ULONGLONG)ctx.Rip;
    sp = (ULONGLONG)ctx.Rsp;
    frame = (ULONGLONG)ctx.Rbp;
    Emit("CTFDBG-STACK-REG pid=%lu rip=0x%016llX rsp=0x%016llX rbp=0x%016llX",
         (unsigned long)pid, (unsigned long long)rip,
         (unsigned long long)sp, (unsigned long long)frame);
    for (i = 0; i < kMaxFrameWalk && frame != 0 &&
         emitted < kMaxStackLines; i++) {
        ULONGLONG prev = 0;
        ULONGLONG ret = 0;
        SIZE_T rd = 0;
        if (!ReadProcessMemory(hProcess,
                               (LPVOID)(ULONG_PTR)frame,
                               &prev, sizeof(prev), &rd) ||
            rd != sizeof(prev)) {
            break;
        }
        if (!ReadProcessMemory(hProcess,
                               (LPVOID)(ULONG_PTR)(frame + 8),
                               &ret, sizeof(ret), &rd) ||
            rd != sizeof(ret)) {
            break;
        }
        EmitStackCandidate(pid, ret, &emitted, rip);
        if (prev <= frame) {
            break;
        }
        frame = prev;
    }
    for (i = 0; i < 8 && emitted < kMaxStackLines; i++) {
        ULONGLONG buf[64];
        SIZE_T rd = 0;
        ULONGLONG chunkAddr = sp + (ULONGLONG)(i * 64) * sizeof(ULONGLONG);
        int j = 0;
        int words = 0;
        if (!ReadProcessMemory(hProcess,
                               (LPVOID)(ULONG_PTR)chunkAddr,
                               buf, sizeof(buf), &rd) ||
            rd == 0) {
            break;
        }
        words = (int)(rd / sizeof(ULONGLONG));
        for (j = 0; j < words && emitted < kMaxStackLines; j++) {
            EmitStackCandidate(pid, buf[j], &emitted, rip);
        }
        if (rd < sizeof(buf)) {
            break;
        }
    }
    CloseHandle(hThread);
    CloseHandle(hProcess);
}

/* ---- Repair-44: WIL failfast record dump ----
 * Round-44 offline report B (TextInputFramework-9CBB7.md)
 * convicted the ctfmon death: TextInputFramework+0x9CBB7 is
 * the int3 inside the module's WIL fail-fast trampoline
 * (RVA 0x9CB34), reached when TextInputServerCreate's
 * Initialize hits a FAIL_FAST check -- most likely the
 * CoreMessaging/CoreUI client-creation cluster (source lines
 * 0x93/0x94/0x95/0x9E) because the CoreMessagingRegistrar
 * service is absent in the DWM-off build. The int3 itself
 * carries no "which operation failed" information; the
 * trampoline writes it into the EXCEPTION_RECORD it builds
 * on its own stack before the int3:
 *   [rsp+0x20] record start (0x98 bytes, memset by the
 *              trampoline; ExceptionCode field 0x675,
 *              ExceptionFlags 1, NumberParameters 3)
 *   [rsp+0x30] ExceptionAddress = trampoline return address
 *   [rsp+0x40] ExceptionInformation[0] = the failed HRESULT
 *   [rsp+0x48] ExceptionInformation[1] = auxiliary pointer
 *   [rsp+0x50] ExceptionInformation[2] = WIL source line
 * At the int3, Rsp is the trampoline frame's rsp (the
 * function did sub rsp,0xD8; the return address sits at
 * [rsp+0xD8]), so the record is [Rsp+0x20, +0x98). This dump
 * reads it while the thread is stopped at the debug event
 * and emits one CTFDBG-FAILFAST line: hr + line name the
 * failing operation and its source site in one run (line
 * 0x93/0x94/0x95/0x9E = the CoreMessaging cluster; hr
 * separates service-absent from access-denied classes).
 * addrfield (the record's ExceptionAddress) should resolve
 * near the trampoline's caller -- a self-check that the
 * bytes read really are the trampoline's record.
 * Trigger discipline: only when the fault module resolves
 * to TextInputFramework.dll OR the code is a breakpoint /
 * failfast class (0x80000003 / 0xC0000409), and only on
 * second chance or a breakpoint/failfast-class exception
 * (first-chance C++ exceptions 0xE06D7363 must not dump --
 * their rsp is not a trampoline frame). At most once per
 * pid: the same int3 arrives first- and second-chance, and
 * one dump is the evidence. Every read failure is a
 * CTFDBG-FAILFAST READ-FAIL line with the error, never
 * silence. The existing CTFDBG-EXCEPTION / CTFDBG-FAULT
 * lines are unchanged. */
#define kMaxFailfastPids 8
static DWORD g_ffPids[kMaxFailfastPids];
static int g_ffPidCount = 0;

static int FailfastAlreadyDumped(DWORD pid)
{
    int i = 0;
    for (i = 0; i < g_ffPidCount; i++) {
        if (g_ffPids[i] == pid) {
            return 1;
        }
    }
    if (g_ffPidCount < kMaxFailfastPids) {
        g_ffPids[g_ffPidCount++] = pid;
    }
    return 0;
}

static void DumpFailfast(DWORD pid, DWORD threadId,
                         const char *moduleName,
                         ULONGLONG moduleOffset)
{
    HANDLE hProcess = NULL;
    HANDLE hThread = NULL;
    CONTEXT ctx;
    ULONGLONG rsp = 0;
    BYTE raw[0x98];
    EXCEPTION_RECORD rec;
    SIZE_T rd = 0;
    DWORD err = 0;
    hProcess = OpenProcess(PROCESS_VM_READ |
                           PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (hProcess == NULL) {
        err = GetLastError();
        Emit("CTFDBG-FAILFAST pid=%lu module=%s offset=0x%llx READ-FAIL err=%lu",
             (unsigned long)pid, moduleName,
             (unsigned long long)moduleOffset, (unsigned long)err);
        return;
    }
    hThread = OpenThread(THREAD_GET_CONTEXT |
                         THREAD_QUERY_INFORMATION, FALSE, threadId);
    if (hThread == NULL) {
        err = GetLastError();
        Emit("CTFDBG-FAILFAST pid=%lu module=%s offset=0x%llx READ-FAIL err=%lu",
             (unsigned long)pid, moduleName,
             (unsigned long long)moduleOffset, (unsigned long)err);
        CloseHandle(hProcess);
        return;
    }
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(hThread, &ctx)) {
        err = GetLastError();
        Emit("CTFDBG-FAILFAST pid=%lu module=%s offset=0x%llx READ-FAIL err=%lu",
             (unsigned long)pid, moduleName,
             (unsigned long long)moduleOffset, (unsigned long)err);
        CloseHandle(hThread);
        CloseHandle(hProcess);
        return;
    }
    rsp = (ULONGLONG)ctx.Rsp;
    memset(raw, 0, sizeof(raw));
    if (!ReadProcessMemory(hProcess,
                           (LPVOID)(ULONG_PTR)(rsp + 0x20),
                           raw, sizeof(raw), &rd) ||
        rd != sizeof(raw)) {
        err = GetLastError();
        Emit("CTFDBG-FAILFAST pid=%lu module=%s offset=0x%llx READ-FAIL err=%lu",
             (unsigned long)pid, moduleName,
             (unsigned long long)moduleOffset, (unsigned long)err);
        CloseHandle(hThread);
        CloseHandle(hProcess);
        return;
    }
    /* sizeof(EXCEPTION_RECORD) is 0x98 on x64 (4+4+8+8+4+4 pad
     * + 15*8); the trampoline memsets exactly 0x98 bytes. */
    memset(&rec, 0, sizeof(rec));
    memcpy(&rec, raw,
           sizeof(rec) < sizeof(raw) ? sizeof(rec) : sizeof(raw));
    Emit("CTFDBG-FAILFAST pid=%lu module=%s offset=0x%llx hr=0x%08lX line=0x%llx ptr=0x%p code=0x%08lX flags=0x%lX nparams=%lu addrfield=0x%p",
         (unsigned long)pid, moduleName,
         (unsigned long long)moduleOffset,
         (unsigned long)(DWORD)rec.ExceptionInformation[0],
         (unsigned long long)rec.ExceptionInformation[2],
         (void *)(ULONG_PTR)rec.ExceptionInformation[1],
         (unsigned long)rec.ExceptionCode,
         (unsigned long)rec.ExceptionFlags,
         (unsigned long)rec.NumberParameters,
         rec.ExceptionAddress);
    CloseHandle(hThread);
    CloseHandle(hProcess);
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
                {
                    HANDLE hProc = OpenProcess(
                        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                        FALSE, ev.dwProcessId);
                    if (hProc != NULL) {
                        TableModule *mainMod = RecordTableModule(
                            ev.dwProcessId, hProc,
                            (ULONGLONG)(ULONG_PTR)
                                ev.u.CreateProcessInfo.lpBaseOfImage,
                            ev.u.CreateProcessInfo.hFile,
                            ev.u.CreateProcessInfo.lpImageName,
                            ev.u.CreateProcessInfo.fUnicode);
                        if (mainMod != NULL) {
                            NoteLastModule(ev.dwProcessId, mainMod->name);
                        }
                        CloseHandle(hProc);
                    }
                }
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
                TableModule *mod = NULL;
                loadedCount++;
                {
                    HANDLE hProc = OpenProcess(
                        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                        FALSE, ev.dwProcessId);
                    if (hProc != NULL) {
                        mod = RecordTableModule(
                            ev.dwProcessId, hProc,
                            (ULONGLONG)(ULONG_PTR)
                                ev.u.LoadDll.lpBaseOfDll,
                            ev.u.LoadDll.hFile,
                            ev.u.LoadDll.lpImageName,
                            ev.u.LoadDll.fUnicode);
                        CloseHandle(hProc);
                    }
                }
                if (mod == NULL || mod->name[0] == '\0') {
                    loadedUnknown++;
                } else {
                    NoteLastModule(ev.dwProcessId, mod->name);
                }
                if (loadLines < kMaxLoadLines) {
                    loadLines++;
                    if (mod != NULL && mod->name[0] != '\0') {
                        Emit("CTFDBG-LOAD %s pid=%lu base=0x%p size=0x%lX +%llums",
                             mod->name, (unsigned long)ev.dwProcessId,
                             ev.u.LoadDll.lpBaseOfDll,
                             (unsigned long)mod->size,
                             (unsigned long long)(GetTickCount64() - t0));
                    } else {
                        Emit("CTFDBG-LOAD (unknown) pid=%lu base=0x%p +%llums",
                             (unsigned long)ev.dwProcessId,
                             ev.u.LoadDll.lpBaseOfDll,
                             (unsigned long long)(GetTickCount64() - t0));
                    }
                }
                if (ev.u.LoadDll.hFile != NULL) {
                    CloseHandle(ev.u.LoadDll.hFile);
                }
                cont = DBG_CONTINUE;
            } else if (ev.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT) {
                MarkTableUnloaded(ev.dwProcessId,
                                  (ULONGLONG)(ULONG_PTR)
                                      ev.u.UnloadDll.lpBaseOfDll);
                cont = DBG_CONTINUE;
            } else if (ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) {
                /* Repair-43 C: capture the last debug strings as
                 * the exit tail (msutb/msctf may OutputDebugString
                 * on the failure path); counted, never verdict
                 * lines of their own until the summary. */
                DWORD nchars = ev.u.DebugString.nDebugStringLength;
                LPVOID dsAddr = ev.u.DebugString.lpDebugStringData;
                HANDLE hProc = OpenProcess(PROCESS_VM_READ, FALSE,
                                           ev.dwProcessId);
                g_debugStrings++;
                if (hProc != NULL && dsAddr != NULL && nchars > 0) {
                    if (ev.u.DebugString.fUnicode) {
                        WCHAR wbuf[256];
                        DWORD want = nchars;
                        SIZE_T rd = 0;
                        if (want > 255) {
                            want = 255;
                        }
                        if (ReadProcessMemory(hProc, dsAddr, wbuf,
                                              want * sizeof(WCHAR), &rd)) {
                            char line[256];
                            int n = 0;
                            DWORD gotChars = (DWORD)(rd / sizeof(WCHAR));
                            wbuf[gotChars < 255 ? gotChars : 255] = L'\0';
                            n = WideCharToMultiByte(CP_ACP, 0, wbuf, -1,
                                                    line, sizeof(line) - 1,
                                                    NULL, NULL);
                            if (n > 0) {
                                line[sizeof(line) - 1] = '\0';
                                NoteTailLine(line);
                            }
                        }
                    } else {
                        char line[256];
                        DWORD want = nchars;
                        SIZE_T rd = 0;
                        if (want > 255) {
                            want = 255;
                        }
                        if (ReadProcessMemory(hProc, dsAddr, line,
                                              want, &rd)) {
                            line[rd < 255 ? rd : 255] = '\0';
                            NoteTailLine(line);
                        }
                    }
                }
                if (hProc != NULL) {
                    CloseHandle(hProc);
                }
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
                    const EXCEPTION_RECORD *er =
                        &ev.u.Exception.ExceptionRecord;
                    ULONGLONG addr64 = (ULONGLONG)(ULONG_PTR)addr;
                    ULONGLONG toff = 0;
                    int tcontained = 0;
                    const TableModule *tm = ResolveTable(
                        ev.dwProcessId, addr64, &toff, &tcontained);
                    int isAv = (code == 0xC0000005 &&
                                er->NumberParameters >= 2);
                    DWORD avAccess = isAv ?
                        (DWORD)er->ExceptionInformation[0] : 0;
                    ULONGLONG avAddr = isAv ?
                        (ULONGLONG)er->ExceptionInformation[1] : 0;
                    char disp[96];
                    exceptions++;
                    TableDisplayName(tm, disp, sizeof(disp));
                    g_lastExc = 1;
                    g_lastExcCode = code;
                    g_lastExcAddr = addr64;
                    g_lastExcOff = toff;
                    g_lastExcContained = tcontained;
                    g_lastExcPid = ev.dwProcessId;
                    strncpy(g_lastExcModule, disp,
                            sizeof(g_lastExcModule) - 1);
                    g_lastExcModule[sizeof(g_lastExcModule) - 1] = '\0';
                    if (!ev.u.Exception.dwFirstChance) {
                        g_fault = 1;
                        g_faultCode = code;
                        g_faultAddr = addr64;
                        g_faultOff = toff;
                        g_faultContained = tcontained;
                        g_faultPid = ev.dwProcessId;
                        strncpy(g_faultModule, disp,
                                sizeof(g_faultModule) - 1);
                        g_faultModule[sizeof(g_faultModule) - 1] = '\0';
                    }
                    if (exceptions <= kMaxExceptionDetail) {
                        char modName[64];
                        char csv[kMaxModulesCsv];
                        unsigned long long offset = 0;
                        int res = SnapshotModules(
                            ev.dwProcessId, addr, modName,
                            sizeof(modName), &offset, csv, sizeof(csv));
                        /* Table-contained wins for the module
                         * field; the snapshot stays the fallback
                         * and the MODULES cross-check. The
                         * " module=X offset=" adjacency is the
                         * verifier parser's contract -- extra
                         * fields go after the +ms field. */
                        if (tm != NULL && tcontained) {
                            if (isAv) {
                                Emit("CTFDBG-EXCEPTION pid=%lu tid=%lu code=0x%08lX %s addr=0x%p chance=%s module=%s offset=0x%llx +%llums contained=1 access=%s fault-addr=0x%016llX lastmod=%s",
                                     (unsigned long)ev.dwProcessId,
                                     (unsigned long)ev.dwThreadId,
                                     (unsigned long)code, ExceptionName(code),
                                     addr,
                                     ev.u.Exception.dwFirstChance ? "1ST" : "2ND",
                                     disp, (unsigned long long)toff,
                                     (unsigned long long)(GetTickCount64() - t0),
                                     AvAccessName(avAccess),
                                     (unsigned long long)avAddr,
                                     LastModuleForPid(ev.dwProcessId));
                            } else {
                                Emit("CTFDBG-EXCEPTION pid=%lu tid=%lu code=0x%08lX %s addr=0x%p chance=%s module=%s offset=0x%llx +%llums contained=1 lastmod=%s",
                                     (unsigned long)ev.dwProcessId,
                                     (unsigned long)ev.dwThreadId,
                                     (unsigned long)code, ExceptionName(code),
                                     addr,
                                     ev.u.Exception.dwFirstChance ? "1ST" : "2ND",
                                     disp, (unsigned long long)toff,
                                     (unsigned long long)(GetTickCount64() - t0),
                                     LastModuleForPid(ev.dwProcessId));
                            }
                        } else if (res == 1) {
                            Emit("CTFDBG-EXCEPTION pid=%lu tid=%lu code=0x%08lX %s addr=0x%p chance=%s module=%s offset=0x%llx +%llums contained=0 table=%s lastmod=%s",
                                 (unsigned long)ev.dwProcessId,
                                 (unsigned long)ev.dwThreadId,
                                 (unsigned long)code, ExceptionName(code),
                                 addr,
                                 ev.u.Exception.dwFirstChance ? "1ST" : "2ND",
                                 modName, offset,
                                 (unsigned long long)(GetTickCount64() - t0),
                                 disp,
                                 LastModuleForPid(ev.dwProcessId));
                        } else if (res == 0) {
                            outside++;
                            Emit("CTFDBG-EXCEPTION pid=%lu tid=%lu code=0x%08lX %s addr=0x%p chance=%s module=(none) offset=0x0 +%llums contained=0 table=%s lastmod=%s",
                                 (unsigned long)ev.dwProcessId,
                                 (unsigned long)ev.dwThreadId,
                                 (unsigned long)code, ExceptionName(code),
                                 addr,
                                 ev.u.Exception.dwFirstChance ? "1ST" : "2ND",
                                 (unsigned long long)(GetTickCount64() - t0),
                                 disp,
                                 LastModuleForPid(ev.dwProcessId));
                        } else {
                            unresolved++;
                            Emit("CTFDBG-EXCEPTION pid=%lu tid=%lu code=0x%08lX %s addr=0x%p chance=%s module=SNAPSHOT-FAIL offset=0x0 +%llums contained=0 table=%s lastmod=%s",
                                 (unsigned long)ev.dwProcessId,
                                 (unsigned long)ev.dwThreadId,
                                 (unsigned long)code, ExceptionName(code),
                                 addr,
                                 ev.u.Exception.dwFirstChance ? "1ST" : "2ND",
                                 (unsigned long long)(GetTickCount64() - t0),
                                 disp,
                                 LastModuleForPid(ev.dwProcessId));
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
                    /* Repair-44: WIL failfast record dump (see
                     * DumpFailfast). Second chance or a
                     * breakpoint/failfast-class exception, in
                     * TextInputFramework or any module for the
                     * failfast classes; once per pid. */
                    {
                        int isBpFf = (code == 0x80000003 ||
                                      code == 0xC0000409);
                        int isTif = (tm != NULL && tcontained &&
                                     tm->name[0] != '\0' &&
                                     _stricmp(tm->name,
                                              "TextInputFramework.dll") == 0);
                        if ((isTif || isBpFf) &&
                            (!ev.u.Exception.dwFirstChance || isBpFf) &&
                            !FailfastAlreadyDumped(ev.dwProcessId)) {
                            DumpFailfast(ev.dwProcessId,
                                         ev.dwThreadId, disp, toff);
                        }
                    }
                    if (!ev.u.Exception.dwFirstChance &&
                        !g_stackScanned) {
                        g_stackScanned = 1;
                        ScanStack64(ev.dwProcessId, ev.dwThreadId);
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

    /* Repair-43 C exit tail, BEFORE the STATUS summary so the
     * summary stays on the final typed-back screen: last debug
     * strings, the FAULT verdict (second-chance preferred;
     * second-chance=0 marks the fallback to the last
     * first-chance exception when the process exited with an
     * NTSTATUS-shaped code; NONE when no exception at all),
     * last-loaded modules, and elapsed lifetime. */
    {
        int ti = 0;
        int mi = 0;
        ULONGLONG elapsed = (exitTick != 0 ? exitTick
                                           : GetTickCount64()) - t0;
        for (ti = 0; ti < g_tailCount; ti++) {
            Emit("CTFDBG-TAIL %d %s", ti + 1, g_tail[ti]);
        }
        if (g_fault) {
            Emit("CTFDBG-FAULT pid=%lu code=0x%08lX %s addr=0x%016llX module=%s offset=0x%llX contained=%d second-chance=1",
                 (unsigned long)g_faultPid,
                 (unsigned long)g_faultCode, ExceptionName(g_faultCode),
                 (unsigned long long)g_faultAddr, g_faultModule,
                 (unsigned long long)g_faultOff, g_faultContained);
        } else if (g_lastExc && childExited &&
                   (childExit & 0xF0000000u) == 0xC0000000u) {
            Emit("CTFDBG-FAULT pid=%lu code=0x%08lX %s addr=0x%016llX module=%s offset=0x%llX contained=%d second-chance=0",
                 (unsigned long)g_lastExcPid,
                 (unsigned long)g_lastExcCode, ExceptionName(g_lastExcCode),
                 (unsigned long long)g_lastExcAddr, g_lastExcModule,
                 (unsigned long long)g_lastExcOff, g_lastExcContained);
        } else {
            Emit("CTFDBG-FAULT NONE");
        }
        if (g_lastModCount > 0) {
            char joined[512];
            size_t pos = 0;
            joined[0] = '\0';
            for (mi = 0; mi < g_lastModCount; mi++) {
                size_t len = strlen(g_lastMods[mi]);
                if (pos > 0 && pos + 1 < sizeof(joined)) {
                    joined[pos++] = ',';
                    joined[pos] = '\0';
                }
                if (pos + len < sizeof(joined)) {
                    memcpy(joined + pos, g_lastMods[mi], len);
                    pos += len;
                    joined[pos] = '\0';
                }
            }
            Emit("CTFDBG-LAST-MODULES %s", joined);
        } else {
            Emit("CTFDBG-LAST-MODULES (none)");
        }
        Emit("CTFDBG-ELAPSED-MS %llu", (unsigned long long)elapsed);
        Emit("CTFDBG-DEBUGSTRINGS %ld", g_debugStrings);
        if (g_tableOverflow > 0) {
            Emit("CTFDBG-NOTE module table overflow %ld -- resolution degraded for late modules",
                 g_tableOverflow);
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
