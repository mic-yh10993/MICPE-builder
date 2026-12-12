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
 * Repair-40 adds the fault capture for run 161's 0xC0000005:
 * LDRSNAPS-EXCEPTION lines resolve each exception address to
 * module+offset via a CREATE_PROCESS/LOAD_DLL module table,
 * LDRSNAPS-STACK lines are bounded stack-scan return-address
 * candidates at the first unhandled exception, and the
 * LDRSNAPS-FAULT summary names the unhandled exception's
 * module and offset (or NONE). See the repair-40 block above
 * the module table for the full design. Repair-42 adds the
 * clean-exit tail for run 164 (STATUS OK, EXIT-0, FAULT
 * NONE -- Word self-exits after init): LDRSNAPS-ELAPSED-MS
 * (launch -> exit), LDRSNAPS-LAST-MODULES (last 8 loads, in
 * order), LDRSNAPS-TAIL (last 8 debug strings verbatim,
 * emitted before the STATUS summary).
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
 * NOTE (repair-13 C2051 lesson, repeated): the repair-17
 * original of this file had never been compiled before CI
 * (gcc -fsyntax-only on Linux cannot parse windows.h; MSVC
 * in CI was the first real compile, and run 140 caught an
 * invented constant name, OUTPUT_DEBUG_STRING_DEBUG_EVENT).
 * The repair-40 additions follow the same discipline: every
 * new Windows identifier (GetFinalPathNameByHandleA,
 * FILE_NAME_NORMALIZED, VOLUME_NAME_DOS, IsWow64Process,
 * Wow64GetThreadContext, WOW64_CONTEXT_CONTROL,
 * CONTEXT_CONTROL, OpenThread, THREAD_GET_CONTEXT,
 * IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE) was checked
 * against the SDK declarations before use, and the file
 * passed a stub-header syntax check locally; MSVC in CI is
 * still the first real compile of the new code. If cl.exe
 * fails, build.yml throws and the build stops -- the image
 * must never ship a section 20 that can only report ABSENT.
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

/* Repair-40: AV fault capture. Run 161: Word's static chain is
 * fully loaded (MSO.dll + clients RETURN 0x00000000) and
 * msi.dll delay-loads fine, then WINWORD.EXE dies 0xC0000005
 * with no faulting module named -- the debug-string trace ends
 * at the gdiplus SxS redirect lines, which are only the last
 * loader activity, not proof of the fault site. The debugger
 * already receives EXCEPTION_DEBUG_EVENTs; this round records
 * them. A module table (base + SizeOfImage + name per
 * CREATE_PROCESS / LOAD_DLL) resolves each exception address
 * to module+offset. Names come from GetFinalPathNameByHandleA
 * on the event's hFile, falling back to the documented
 * double-indirection read of lpImageName (lpImageName points
 * to a POINTER to the name; the pre-repair-40 code read the
 * string AT lpImageName, which is why LOAD_DLL names mostly
 * failed and the GDIPLUS-LOADED control read weak).
 * LDRSNAPS-EXCEPTION lines carry code / first-chance /
 * address / module / offset (an AV adds access type + fault
 * address); the first second-chance (unhandled) exception
 * also gets a bounded stack scan (EBP/RBP chain + linear
 * scan; WOW64 via Wow64GetThreadContext) emitted as
 * LDRSNAPS-STACK candidate return addresses; the summary
 * LDRSNAPS-FAULT line names the unhandled exception's module
 * and offset (second-chance=0 marks the fallback: process
 * exited with an exception code but no second-chance event
 * was seen, so the last first-chance exception is reported).
 * Continue semantics are unchanged -- first breakpoint
 * DBG_CONTINUE, everything else DBG_EXCEPTION_NOT_HANDLED:
 * the capture observes the death, it does not alter it. */
#define kMaxModules 256
#define kMaxExceptionLines 20
#define kMaxStackLines 16
#define kMaxStackScanWords 512
#define kMaxFrameWalk 32

typedef struct ModuleInfo {
    ULONGLONG base;
    DWORD size;
    int active;
    char name[260];
    char path[260];
} ModuleInfo;

static ModuleInfo g_modules[kMaxModules];
static int g_moduleCount = 0;
static long g_moduleOverflow = 0;
static long g_exceptionCount = 0;
static long g_exceptionLines = 0;
static int g_stackScanned = 0;
/* Last exception seen (any chance) and last unhandled
 * (second-chance) exception: the FAULT summary prefers the
 * unhandled one and falls back to the last one only when the
 * process exited with an exception code. */
static int g_lastExcRecorded = 0;
static DWORD g_lastExcCode = 0;
static ULONGLONG g_lastExcAddr = 0;
static ULONGLONG g_lastExcOffset = 0;
static int g_lastExcContained = 0;
static int g_lastExcIsAv = 0;
static DWORD g_lastExcAccessType = 0;
static ULONGLONG g_lastExcAccessAddr = 0;
static char g_lastExcModule[300] = "";
static int g_faultRecorded = 0;
static DWORD g_faultCode = 0;
static ULONGLONG g_faultAddr = 0;
static ULONGLONG g_faultOffset = 0;
static int g_faultContained = 0;
static int g_faultIsAv = 0;
static DWORD g_faultAccessType = 0;
static ULONGLONG g_faultAccessAddr = 0;
static char g_faultModule[300] = "";

/* Repair-42: run 164's Word dies clean (EXIT-0, FAULT NONE)
 * after init -- the deciding evidence is what happened LAST:
 * how long the process lived, which modules loaded last, and
 * the final debug strings before exit. These rings keep the
 * last kMaxLastModules loaded-module names (load order) and
 * the last kMaxTailLines debug strings (truncated to
 * kMaxTailChars); the summary emits them as
 * LDRSNAPS-LAST-MODULES / LDRSNAPS-TAIL plus
 * LDRSNAPS-ELAPSED-MS, so the typed-back verdict frame
 * carries the exit tail even when pager tail capture
 * truncates (run 164 BIOS stopped at 96/173 pages). */
#define kMaxLastModules 8
#define kMaxTailLines 8
#define kMaxTailChars 120
static char g_lastModules[kMaxLastModules][260];
static int g_lastModuleCount = 0;
static char g_tailLines[kMaxTailLines][kMaxTailChars + 1];
static int g_tailCount = 0;

static void NoteLoadedModule(const char *name)
{
    int i = 0;
    if (name == NULL || name[0] == '\0') {
        return;
    }
    if (g_lastModuleCount == kMaxLastModules) {
        for (i = 1; i < kMaxLastModules; i++) {
            strcpy(g_lastModules[i - 1], g_lastModules[i]);
        }
        g_lastModuleCount = kMaxLastModules - 1;
    }
    strncpy(g_lastModules[g_lastModuleCount], name,
            sizeof(g_lastModules[0]) - 1);
    g_lastModules[g_lastModuleCount][sizeof(g_lastModules[0]) - 1] = '\0';
    g_lastModuleCount++;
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
            strcpy(g_tailLines[i - 1], g_tailLines[i]);
        }
        g_tailCount = kMaxTailLines - 1;
    }
    dst = g_tailLines[g_tailCount];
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
 * (a size-0 module still resolves by nearest base, flagged
 * contained=0 -- never as proof of containment). */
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
    /* OptionalHeader.SizeOfImage sits at NT+24+56 in both PE32
     * and PE32+ (every field before it coincides). */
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

/* Module name for a CREATE_PROCESS / LOAD_DLL event: the
 * event's hFile via GetFinalPathNameByHandleA first (the
 * reliable route), then the documented double-indirection
 * read of lpImageName (it points to a POINTER to the name
 * string, in the debuggee's address space). Returns 1 when a
 * non-empty name was read. */
static int ReadModuleName(HANDLE hProcess, HANDLE hFile,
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
            /* Strip the \\?\ prefix (\\?\UNC\ -> \\). */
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

/* Record one module in the table. Returns the slot, or NULL
 * when the table is full (counted as overflow, never fatal:
 * resolution degrades to nearest-base, it does not void the
 * capture). A reload at the same base reuses its slot. */
static ModuleInfo *RecordModule(HANDLE hProcess, ULONGLONG base,
                                HANDLE hFile, LPVOID lpImageName,
                                WORD fUnicode)
{
    ModuleInfo *m = NULL;
    char path[260];
    int i = 0;
    for (i = 0; i < g_moduleCount; i++) {
        if (g_modules[i].base == base) {
            m = &g_modules[i];
            break;
        }
    }
    if (m == NULL) {
        if (g_moduleCount >= kMaxModules) {
            g_moduleOverflow++;
            return NULL;
        }
        m = &g_modules[g_moduleCount++];
    }
    m->base = base;
    m->active = 1;
    m->size = ReadSizeOfImage(hProcess, base);
    if (ReadModuleName(hProcess, hFile, lpImageName, fUnicode,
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

static void MarkModuleUnloaded(ULONGLONG base)
{
    int i = 0;
    for (i = 0; i < g_moduleCount; i++) {
        if (g_modules[i].base == base) {
            g_modules[i].active = 0;
        }
    }
}

static int ActiveModuleCount(void)
{
    int n = 0;
    int i = 0;
    for (i = 0; i < g_moduleCount; i++) {
        if (g_modules[i].active) {
            n++;
        }
    }
    return n;
}

/* Resolve an address to a module: contained (base <= addr <
 * base+size) wins; otherwise the nearest base at or below the
 * address, flagged contained=0 so a nearest-base guess is
 * never read as proof. NULL when no module base is <= addr. */
static const ModuleInfo *ResolveModule(ULONGLONG addr,
                                       ULONGLONG *offsetOut,
                                       int *containedOut)
{
    const ModuleInfo *best = NULL;
    ULONGLONG bestOffset = 0;
    int i = 0;
    *offsetOut = 0;
    *containedOut = 0;
    for (i = 0; i < g_moduleCount; i++) {
        const ModuleInfo *m = &g_modules[i];
        if (!m->active || m->base == 0) {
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

static void ModuleDisplayName(const ModuleInfo *m, char *out,
                              size_t outSize)
{
    if (outSize == 0) {
        return;
    }
    if (m == NULL) {
        _snprintf(out, outSize, "UNRESOLVED");
    } else if (m->name[0] != '\0') {
        _snprintf(out, outSize, "%s", m->name);
    } else {
        _snprintf(out, outSize, "base-0x%llX",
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

/* One stack-scan candidate: emit only values that resolve
 * INSIDE a module (contained) and are not the faulting
 * instruction itself -- a raw stack word that merely sits
 * above some base is noise, not a return address. */
static void EmitStackCandidate(ULONGLONG addr, int *emitted,
                               ULONGLONG skipAddr)
{
    ULONGLONG off = 0;
    int contained = 0;
    const ModuleInfo *m = NULL;
    char disp[300];
    if (*emitted >= kMaxStackLines) {
        return;
    }
    if (addr == 0 || addr == skipAddr) {
        return;
    }
    m = ResolveModule(addr, &off, &contained);
    if (m == NULL || !contained) {
        return;
    }
    ModuleDisplayName(m, disp, sizeof(disp));
    Emit("LDRSNAPS-STACK %d addr=0x%016llX module=%s offset=0x%llX",
         *emitted, (unsigned long long)addr, disp,
         (unsigned long long)off);
    (*emitted)++;
}

/* Bounded stack scan at the first second-chance exception,
 * while the faulting thread is stopped at the debug event:
 * EBP/RBP chain first (real return addresses), then a linear
 * scan from ESP/RSP. WOW64 targets go through
 * Wow64GetThreadContext; native 64-bit targets through
 * GetThreadContext. Every failure is a NOTE, never a voided
 * capture. */
static void ScanStack(HANDLE hProcess, DWORD threadId)
{
    HANDLE hThread = NULL;
    BOOL isWow64 = FALSE;
    int emitted = 0;
    int i = 0;
    hThread = OpenThread(THREAD_GET_CONTEXT |
                         THREAD_QUERY_INFORMATION,
                         FALSE, threadId);
    if (hThread == NULL) {
        Emit("LDRSNAPS-NOTE stack scan: OpenThread failed %lu",
             (unsigned long)GetLastError());
        return;
    }
    if (!IsWow64Process(hProcess, &isWow64)) {
        Emit("LDRSNAPS-NOTE stack scan: IsWow64Process failed %lu",
             (unsigned long)GetLastError());
        CloseHandle(hThread);
        return;
    }
    if (isWow64) {
        WOW64_CONTEXT wc;
        ULONGLONG eip = 0;
        ULONGLONG sp = 0;
        ULONGLONG frame = 0;
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (!Wow64GetThreadContext(hThread, &wc)) {
            Emit("LDRSNAPS-NOTE stack scan: "
                 "Wow64GetThreadContext failed %lu",
                 (unsigned long)GetLastError());
            CloseHandle(hThread);
            return;
        }
        eip = (ULONGLONG)wc.Eip;
        sp = (ULONGLONG)wc.Esp;
        frame = (ULONGLONG)wc.Ebp;
        Emit("LDRSNAPS-STACK-REG eip=0x%08llX esp=0x%08llX "
             "ebp=0x%08llX",
             (unsigned long long)eip,
             (unsigned long long)sp,
             (unsigned long long)frame);
        for (i = 0; i < kMaxFrameWalk && frame != 0 &&
             emitted < kMaxStackLines; i++) {
            DWORD prev = 0;
            DWORD ret = 0;
            SIZE_T rd = 0;
            if (!ReadProcessMemory(hProcess,
                                   (LPVOID)(ULONG_PTR)frame,
                                   &prev, sizeof(prev), &rd) ||
                rd != sizeof(prev)) {
                break;
            }
            if (!ReadProcessMemory(hProcess,
                                   (LPVOID)(ULONG_PTR)(frame + 4),
                                   &ret, sizeof(ret), &rd) ||
                rd != sizeof(ret)) {
                break;
            }
            EmitStackCandidate((ULONGLONG)ret, &emitted, eip);
            if ((ULONGLONG)prev <= frame) {
                break;
            }
            frame = (ULONGLONG)prev;
        }
        for (i = 0; i < kMaxStackScanWords / 64 &&
             emitted < kMaxStackLines; i++) {
            DWORD buf[64];
            SIZE_T rd = 0;
            ULONGLONG chunkAddr =
                sp + (ULONGLONG)(i * 64) * sizeof(DWORD);
            int j = 0;
            int words = 0;
            if (!ReadProcessMemory(hProcess,
                                   (LPVOID)(ULONG_PTR)chunkAddr,
                                   buf, sizeof(buf), &rd) ||
                rd == 0) {
                break;
            }
            words = (int)(rd / sizeof(DWORD));
            for (j = 0; j < words && emitted < kMaxStackLines; j++) {
                EmitStackCandidate((ULONGLONG)buf[j], &emitted, eip);
            }
            if (rd < sizeof(buf)) {
                break;
            }
        }
    } else {
        CONTEXT ctx;
        ULONGLONG rip = 0;
        ULONGLONG sp = 0;
        ULONGLONG frame = 0;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(hThread, &ctx)) {
            Emit("LDRSNAPS-NOTE stack scan: "
                 "GetThreadContext failed %lu",
                 (unsigned long)GetLastError());
            CloseHandle(hThread);
            return;
        }
        rip = (ULONGLONG)ctx.Rip;
        sp = (ULONGLONG)ctx.Rsp;
        frame = (ULONGLONG)ctx.Rbp;
        Emit("LDRSNAPS-STACK-REG rip=0x%016llX rsp=0x%016llX "
             "rbp=0x%016llX",
             (unsigned long long)rip,
             (unsigned long long)sp,
             (unsigned long long)frame);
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
            EmitStackCandidate(ret, &emitted, rip);
            if (prev <= frame) {
                break;
            }
            frame = prev;
        }
        for (i = 0; i < kMaxStackScanWords / 64 &&
             emitted < kMaxStackLines; i++) {
            ULONGLONG buf[64];
            SIZE_T rd = 0;
            ULONGLONG chunkAddr =
                sp + (ULONGLONG)(i * 64) * sizeof(ULONGLONG);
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
                EmitStackCandidate(buf[j], &emitted, rip);
            }
            if (rd < sizeof(buf)) {
                break;
            }
        }
    }
    CloseHandle(hThread);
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
    ULONGLONG launchTick = 0;
    ULONGLONG exitTick = 0;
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

    launchTick = GetTickCount64();
    deadline = launchTick + timeoutMs;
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
            ModuleInfo *mainMod = NULL;
            /* Repair-40: record the main module before closing
             * the file handle (GetFinalPathNameByHandleA needs
             * it open). */
            mainMod = RecordModule(pi.hProcess,
                         (ULONGLONG)(ULONG_PTR)
                             ev.u.CreateProcessInfo.lpBaseOfImage,
                         ev.u.CreateProcessInfo.hFile,
                         ev.u.CreateProcessInfo.lpImageName,
                         ev.u.CreateProcessInfo.fUnicode);
            if (mainMod != NULL) {
                NoteLoadedModule(mainMod->name);
            }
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
            ModuleInfo *mod = NULL;
            loadedCount++;
            /* Repair-40: record base + SizeOfImage + name in the
             * module table (name via GetFinalPathNameByHandleA
             * on hFile, falling back to the double-indirection
             * lpImageName read -- the pre-repair-40 direct read
             * AT lpImageName read pointer bytes as characters,
             * which is why names mostly failed). A name that
             * still cannot be read counts as UNKNOWN, never as
             * proof the DLL did not load. */
            mod = RecordModule(pi.hProcess,
                               (ULONGLONG)(ULONG_PTR)
                                   ev.u.LoadDll.lpBaseOfDll,
                               ev.u.LoadDll.hFile,
                               ev.u.LoadDll.lpImageName,
                               ev.u.LoadDll.fUnicode);
            if (mod == NULL || mod->name[0] == '\0') {
                loadedUnknown++;
            } else {
                NoteLoadedModule(mod->name);
                if (ContainsCI(mod->path, "gdiplus.dll")) {
                    gdiplusLoaded = 1;
                }
            }
            if (ev.u.LoadDll.hFile != NULL) {
                CloseHandle(ev.u.LoadDll.hFile);
            }
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT) {
            MarkModuleUnloaded((ULONGLONG)(ULONG_PTR)
                                   ev.u.UnloadDll.lpBaseOfDll);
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
                        NoteTailLine(line);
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
                    NoteTailLine(line);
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
                /* Repair-40: record the exception against the
                 * module table, then pass it through UNCHANGED
                 * (DBG_EXCEPTION_NOT_HANDLED) -- a loader hard
                 * error or an AV must behave exactly as in an
                 * undebugged launch; the capture observes the
                 * death, it does not alter it. The first
                 * second-chance (unhandled) exception also gets
                 * the bounded stack scan, while the faulting
                 * thread is still stopped at this event. */
                const EXCEPTION_RECORD *er =
                    &ev.u.Exception.ExceptionRecord;
                DWORD firstChance = ev.u.Exception.dwFirstChance;
                ULONGLONG addr =
                    (ULONGLONG)(ULONG_PTR)er->ExceptionAddress;
                ULONGLONG off = 0;
                int contained = 0;
                const ModuleInfo *m =
                    ResolveModule(addr, &off, &contained);
                char disp[300];
                int isAv = (code == 0xC0000005 &&
                            er->NumberParameters >= 2);
                ModuleDisplayName(m, disp, sizeof(disp));
                g_exceptionCount++;
                g_lastExcRecorded = 1;
                g_lastExcCode = code;
                g_lastExcAddr = addr;
                g_lastExcOffset = off;
                g_lastExcContained = contained;
                g_lastExcIsAv = isAv;
                if (isAv) {
                    g_lastExcAccessType =
                        (DWORD)er->ExceptionInformation[0];
                    g_lastExcAccessAddr =
                        (ULONGLONG)er->ExceptionInformation[1];
                }
                strncpy(g_lastExcModule, disp,
                        sizeof(g_lastExcModule) - 1);
                g_lastExcModule[sizeof(g_lastExcModule) - 1] = '\0';
                if (g_exceptionLines < kMaxExceptionLines) {
                    if (isAv) {
                        Emit("LDRSNAPS-EXCEPTION code=0x%08lX "
                             "first-chance=%lu addr=0x%016llX "
                             "module=%s offset=0x%llX contained=%d "
                             "access=%s fault-addr=0x%016llX",
                             (unsigned long)code,
                             (unsigned long)firstChance,
                             (unsigned long long)addr, disp,
                             (unsigned long long)off, contained,
                             AvAccessName(g_lastExcAccessType),
                             (unsigned long long)g_lastExcAccessAddr);
                    } else {
                        Emit("LDRSNAPS-EXCEPTION code=0x%08lX "
                             "first-chance=%lu addr=0x%016llX "
                             "module=%s offset=0x%llX contained=%d",
                             (unsigned long)code,
                             (unsigned long)firstChance,
                             (unsigned long long)addr, disp,
                             (unsigned long long)off, contained);
                    }
                    g_exceptionLines++;
                }
                if (firstChance == 0) {
                    g_faultRecorded = 1;
                    g_faultCode = code;
                    g_faultAddr = addr;
                    g_faultOffset = off;
                    g_faultContained = contained;
                    g_faultIsAv = isAv;
                    if (isAv) {
                        g_faultAccessType = g_lastExcAccessType;
                        g_faultAccessAddr = g_lastExcAccessAddr;
                    }
                    strncpy(g_faultModule, disp,
                            sizeof(g_faultModule) - 1);
                    g_faultModule[sizeof(g_faultModule) - 1] = '\0';
                    if (!g_stackScanned) {
                        g_stackScanned = 1;
                        ScanStack(pi.hProcess, ev.dwThreadId);
                    }
                }
                cont = DBG_EXCEPTION_NOT_HANDLED;
            }
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            childExit = ev.u.ExitProcess.dwExitCode;
            childExited = 1;
            exitTick = GetTickCount64();
            done = 1;
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == RIP_EVENT) {
            childExit = 0xC0000000u + (DWORD)ev.u.RipInfo.dwType;
            childExited = 1;
            exitTick = GetTickCount64();
            done = 1;
            cont = DBG_CONTINUE;
        } else {
            cont = DBG_CONTINUE;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }

    /* Repair-42: the exit tail, emitted BEFORE the STATUS
     * summary so the summary stays on the typed-back frame's
     * final screen (the tail also reaches the segments digest
     * and the probe log tail type-back). */
    {
        int ti = 0;
        for (ti = 0; ti < g_tailCount; ti++) {
            Emit("LDRSNAPS-TAIL %d %s", ti + 1, g_tailLines[ti]);
        }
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
    /* Repair-42: process lifetime + last-loaded modules. A
     * clean self-exit (run 164: STATUS OK, EXIT-0, FAULT
     * NONE) is convicted by WHEN it left and WHAT loaded
     * last, not by any fault line. ELAPSED is launch ->
     * EXIT_PROCESS (or -> summary on timeout, where it reads
     * ~the cap: the process outlived it). */
    {
        ULONGLONG elapsed = (exitTick != 0 ? exitTick
                                           : GetTickCount64()) -
                            launchTick;
        int mi = 0;
        char joined[kMaxLineChars];
        size_t jpos = 0;
        Emit("LDRSNAPS-ELAPSED-MS %llu",
             (unsigned long long)elapsed);
        joined[0] = '\0';
        for (mi = 0; mi < g_lastModuleCount; mi++) {
            size_t nlen = strlen(g_lastModules[mi]);
            if (jpos + nlen + 2 >= sizeof(joined)) {
                break;
            }
            if (mi > 0) {
                joined[jpos++] = ',';
            }
            strcpy(joined + jpos, g_lastModules[mi]);
            jpos += nlen;
        }
        Emit("LDRSNAPS-LAST-MODULES %s",
             g_lastModuleCount > 0 ? joined : "NONE");
    }
    /* Repair-40 summary: the fault line names the unhandled
     * (second-chance) exception's module+offset. The
     * second-chance=0 fallback fires only when the process
     * exited with an exception code but no second-chance
     * event was seen (its own handler caught and exited) --
     * the last first-chance exception is reported, marked as
     * such, never silently upgraded to proven. */
    Emit("LDRSNAPS-MODULES %d", ActiveModuleCount());
    Emit("LDRSNAPS-EXCEPTIONS %ld", g_exceptionCount);
    if (g_faultRecorded) {
        if (g_faultIsAv) {
            Emit("LDRSNAPS-FAULT module=%s offset=0x%llX "
                 "code=0x%08lX addr=0x%016llX contained=%d "
                 "second-chance=1 access=%s fault-addr=0x%016llX",
                 g_faultModule,
                 (unsigned long long)g_faultOffset,
                 (unsigned long)g_faultCode,
                 (unsigned long long)g_faultAddr,
                 g_faultContained,
                 AvAccessName(g_faultAccessType),
                 (unsigned long long)g_faultAccessAddr);
        } else {
            Emit("LDRSNAPS-FAULT module=%s offset=0x%llX "
                 "code=0x%08lX addr=0x%016llX contained=%d "
                 "second-chance=1",
                 g_faultModule,
                 (unsigned long long)g_faultOffset,
                 (unsigned long)g_faultCode,
                 (unsigned long long)g_faultAddr,
                 g_faultContained);
        }
    } else if (childExited && childExit >= 0x80000000u &&
               g_lastExcRecorded) {
        if (g_lastExcIsAv) {
            Emit("LDRSNAPS-FAULT module=%s offset=0x%llX "
                 "code=0x%08lX addr=0x%016llX contained=%d "
                 "second-chance=0 access=%s fault-addr=0x%016llX",
                 g_lastExcModule,
                 (unsigned long long)g_lastExcOffset,
                 (unsigned long)g_lastExcCode,
                 (unsigned long long)g_lastExcAddr,
                 g_lastExcContained,
                 AvAccessName(g_lastExcAccessType),
                 (unsigned long long)g_lastExcAccessAddr);
        } else {
            Emit("LDRSNAPS-FAULT module=%s offset=0x%llX "
                 "code=0x%08lX addr=0x%016llX contained=%d "
                 "second-chance=0",
                 g_lastExcModule,
                 (unsigned long long)g_lastExcOffset,
                 (unsigned long)g_lastExcCode,
                 (unsigned long long)g_lastExcAddr,
                 g_lastExcContained);
        }
    } else {
        Emit("LDRSNAPS-FAULT NONE");
    }
    if (g_moduleOverflow > 0) {
        Emit("LDRSNAPS-NOTE module table overflow %ld",
             g_moduleOverflow);
    }
    if (g_exceptionCount > g_exceptionLines) {
        Emit("LDRSNAPS-NOTE exception lines capped at %d of %ld",
             kMaxExceptionLines, g_exceptionCount);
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
