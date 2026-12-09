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
 * ctfmon-watch.c -- no extra libs (kernel32 only), no SDK headers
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
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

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
            PROCESSENTRY32A pe;
            pe.dwSize = sizeof(pe);
            if (Process32FirstA(snap, &pe)) {
                do {
                    if (_stricmp(pe.szExeFile, "ctfmon.exe") == 0) {
                        Emit("CTFWATCH-SKIPPED-ALREADY-ALIVE pid=%lu -- prep ctfmon still listed, replay would be ambiguous",
                             (unsigned long)pe.th32ProcessID);
                        CloseHandle(snap);
                        goto done;
                    }
                } while (Process32NextA(snap, &pe));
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
     * ~5s of start, usually much faster); the 30s cap bounds §19. */
    for (;;) {
        ULONGLONG now = GetTickCount64();
        ULONGLONG elapsed = now - t0;
        HANDLE modSnap;
        MODULEENTRY32A me;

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
            me.dwSize = sizeof(me);
            if (Module32FirstA(modSnap, &me)) {
                do {
                    for (i = 0; i < kWatchCount; ++i) {
                        if (!seen[i] &&
                            _stricmp(me.szModule, kWatch[i]) == 0) {
                            seen[i] = 1;
                            firstMs[i] = GetTickCount64() - t0;
                        }
                    }
                } while (Module32NextA(modSnap, &me));
            }
            CloseHandle(modSnap);
        }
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
    if (stillAlive) {
        Emit("CTFWATCH-EXIT STILL-ALIVE LIFETIME %llums -- left running (success case, not killed)",
             (unsigned long long)(exitTick - t0));
    } else {
        Emit("CTFWATCH-EXIT %lu LIFETIME %llums",
             (unsigned long)exitCode,
             (unsigned long long)(exitTick - t0));
    }
    if (snapshotErrs > 0) {
        Emit("CTFWATCH-SNAPSHOT-ERR polls-failed=%d", snapshotErrs);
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
