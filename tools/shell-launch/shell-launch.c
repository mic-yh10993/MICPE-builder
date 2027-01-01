/* shell-launch.exe -- MICPE shell launch wrapper (repair-46/47).
 *
 * Last winpeshl LaunchApps item. GUI subsystem on purpose: the
 * repair-46 cmd wrapper's console window covered the probe pager
 * console for the whole attempt (run 174: 0 probe pages OCRed).
 * This launcher has no window while the shell lives.
 *
 * Behaviour:
 *   1. appends SHELLWATCH start/launch lines to
 *      %WinDir%\Temp\shell-watch.log,
 *   2. CreateProcess MICPE-Shell.exe -winpe (the core's PE mode:
 *      forces startup_desktop, sets _isWinPE) and waits for it,
 *   3. on shell exit records SHELLWATCH exit=<dec> (0x<hex>) and
 *      relaunches the shell automatically (parallel/
 *      shell-watch-relaunch; user 503 VMware: killing the shell
 *      popped this wrapper's holding console and the shell only
 *      came back after the console was closed -- PECMD SHEL then
 *      restarted the wrapper). No console is allocated on the
 *      relaunch path; prep.cmd spawns on the first attempt only.
 *   4. Crash-loop guard: 5 exits with uptime <60s each (or 50
 *      attempts total) gives up -- appends tasklist + recent
 *      Application errors (WER fault module/offset) to the log,
 *      AllocConsole, prints the log, then holds the session open
 *      (SHELLWATCH-HOLD every 30s) so a dead shell no longer ends
 *      the WinPE session before evidence is captured.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "user32.lib") /* repair-67b: FindWindowW (run 198 LNK2019) */

static WCHAR g_logPath[MAX_PATH];
static WCHAR g_winDir[MAX_PATH];

static void LogLine(const char *text)
{
    HANDLE h = CreateFileW(g_logPath, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return;
    DWORD written = 0;
    WriteFile(h, text, (DWORD)strlen(text), &written, NULL);
    WriteFile(h, "\r\n", 2, &written, NULL);
    CloseHandle(h);
}

static void LogStamped(const char *tag)
{
    SYSTEMTIME st;
    char buf[128];
    GetLocalTime(&st);
    _snprintf(buf, sizeof(buf), "SHELLWATCH %s %04d-%02d-%02d %02d:%02d:%02d",
              tag, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
              st.wSecond);
    buf[sizeof(buf) - 1] = '\0';
    LogLine(buf);
}

/* Run a command with stdout+stderr appended to the log file. */
static void RunToLog(const WCHAR *cmdline)
{
    HANDLE h = CreateFileW(g_logPath, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = h;
    si.hStdError = h;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    WCHAR cmd[MAX_PATH * 2];
    _snwprintf(cmd, MAX_PATH * 2, L"%s", cmdline);
    cmd[MAX_PATH * 2 - 1] = L'\0';
    if (CreateProcessW(NULL, cmd, NULL, NULL, TRUE,
                       CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 30000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(h);
}

static void PrintLogToConsole(void)
{
    HANDLE h = CreateFileW(g_logPath, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return;
    char buf[4096];
    DWORD read = 0;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    while (ReadFile(h, buf, sizeof(buf), &read, NULL) && read > 0) {
        DWORD written = 0;
        WriteFile(out, buf, read, &written, NULL);
    }
    CloseHandle(h);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                    LPWSTR lpCmdLine, int nShowCmd)
{
    (void)hInstance;
    (void)hPrevInstance;
    (void)lpCmdLine;
    (void)nShowCmd;

    if (GetWindowsDirectoryW(g_winDir, MAX_PATH) == 0)
        _snwprintf(g_winDir, MAX_PATH, L"X:\\Windows");
    _snwprintf(g_logPath, MAX_PATH, L"%s\\Temp\\shell-watch.log", g_winDir);

    LogStamped("start");
    int attempt = 0;
    int rapidExits = 0;
    int prepSpawned = 0;
    for (;;) {
    attempt++;
    ULONGLONG launchTick = GetTickCount64();
    {
        char buf[128];
        _snprintf(buf, sizeof(buf),
                  "SHELLWATCH launch: MICPE-Shell.exe -winpe attempt=%d",
                  attempt);
        buf[sizeof(buf) - 1] = '\0';
        LogLine(buf);
    }

    WCHAR shellPath[MAX_PATH];
    _snwprintf(shellPath, MAX_PATH,
               L"%s\\System32\\MICPE\\MICPE-Shell\\MICPE-Shell.exe",
               g_winDir);
    WCHAR cmdline[MAX_PATH + 16];
    _snwprintf(cmdline, MAX_PATH + 16, L"\"%s\" -winpe", shellPath);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    DWORD exitCode = 0;
    if (!CreateProcessW(shellPath, cmdline, NULL, NULL, FALSE, 0,
                        NULL, NULL, &si, &pi)) {
        char buf[128];
        _snprintf(buf, sizeof(buf),
                  "SHELLWATCH exit=createprocess-failed gle=%lu",
                  (unsigned long)GetLastError());
        buf[sizeof(buf) - 1] = '\0';
        LogLine(buf);
    } else {
        /* Repair-67: shell first. Spawn post-shell prep hidden
         * (services/network/SPP/IME setup) so the desktop is
         * not gated on it; winpeshl no longer runs prep.cmd
         * before the shell. Then log when the taskbar window
         * appears (boot-to-desktop evidence).
         * Repair-208bk first-frame watchdog/calibration:
         * the old 60s desktop-visible criterion false-fired
         * under QEMU TCG (first frame ~304s, run 423) and
         * must not be read as the VMware black-screen fault
         * (shell alive, no desktop in 10 min, run 422).
         * Poll up to 900s, heartbeat every 60s with shell
         * liveness, stop early if the shell exits, and log
         * elapsed seconds either way -- QEMU criterion is
         * visible<=900s; VMware is judged separately on
         * its own evidence. Prep spawn is deferred until
         * the taskbar is visible or 30s pass (whichever
         * first) so prep I/O does not contend with the
         * shell's first frame; a dead shell spawns prep
         * immediately so probe evidence still runs. */
        {
            int waited = 0;      /* half-seconds */
            int visible = 0;
            int shellDead = 0;
            while (waited < 1800) {
                if (FindWindowW(L"Shell_TrayWnd", NULL) != NULL) {
                    visible = 1;
                    break;
                }
                if (WaitForSingleObject(pi.hProcess, 0)
                        == WAIT_OBJECT_0) {
                    shellDead = 1;
                    break;
                }
                if (!prepSpawned && waited >= 60) {
                    /* 30s without a taskbar: prep anyway. */
                    prepSpawned = 1;
                    WCHAR postCmd[MAX_PATH * 2];
                    _snwprintf(postCmd, MAX_PATH * 2,
                       L"\"%s\\System32\\cmd.exe\" /c \"%s\\System32\\prep.cmd\"",
                       g_winDir, g_winDir);
                    STARTUPINFOW psi;
                    PROCESS_INFORMATION ppi;
                    memset(&psi, 0, sizeof(psi));
                    memset(&ppi, 0, sizeof(ppi));
                    psi.cb = sizeof(psi);
                    if (CreateProcessW(NULL, postCmd, NULL, NULL,
                                       FALSE, CREATE_NO_WINDOW,
                                       NULL, NULL, &psi, &ppi)) {
                        LogLine("SHELLWATCH postshell prep spawned");
                        CloseHandle(ppi.hThread);
                        CloseHandle(ppi.hProcess);
                    } else {
                        LogLine("SHELLWATCH postshell spawn failed");
                    }
                }
                Sleep(500);
                waited++;
                if (waited % 120 == 0) {
                    char buf[128];
                    _snprintf(buf, sizeof(buf),
                        "SHELLWATCH first-frame waiting elapsed=%ds "
                        "shell-alive=1", waited / 2);
                    buf[sizeof(buf) - 1] = '\0';
                    LogLine(buf);
                }
            }
            if (visible) {
                char buf[128];
                LogStamped("desktop-visible");
                _snprintf(buf, sizeof(buf),
                    "SHELLWATCH desktop-visible elapsed=%ds",
                    waited / 2);
                buf[sizeof(buf) - 1] = '\0';
                LogLine(buf);
            } else if (shellDead) {
                char buf[128];
                _snprintf(buf, sizeof(buf),
                    "SHELLWATCH desktop-never shell-exited "
                    "elapsed=%ds", waited / 2);
                buf[sizeof(buf) - 1] = '\0';
                LogLine(buf);
            } else {
                char buf[160];
                _snprintf(buf, sizeof(buf),
                    "SHELLWATCH desktop-visible timeout "
                    "elapsed=%ds shell-alive=1", waited / 2);
                buf[sizeof(buf) - 1] = '\0';
                LogLine(buf);
            }
            if (!prepSpawned) {
                prepSpawned = 1;
                WCHAR postCmd[MAX_PATH * 2];
                _snwprintf(postCmd, MAX_PATH * 2,
                   L"\"%s\\System32\\cmd.exe\" /c \"%s\\System32\\prep.cmd\"",
                   g_winDir, g_winDir);
                STARTUPINFOW psi;
                PROCESS_INFORMATION ppi;
                memset(&psi, 0, sizeof(psi));
                memset(&ppi, 0, sizeof(ppi));
                psi.cb = sizeof(psi);
                if (CreateProcessW(NULL, postCmd, NULL, NULL,
                                   FALSE, CREATE_NO_WINDOW,
                                   NULL, NULL, &psi, &ppi)) {
                    LogLine("SHELLWATCH postshell prep spawned");
                    CloseHandle(ppi.hThread);
                    CloseHandle(ppi.hProcess);
                } else {
                    LogLine("SHELLWATCH postshell spawn failed");
                }
            }
        }
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        char buf[128];
        _snprintf(buf, sizeof(buf), "SHELLWATCH exit=%ld (0x%08lx)",
                  (long)(int)exitCode, (unsigned long)exitCode);
        buf[sizeof(buf) - 1] = '\0';
        LogLine(buf);
    }

    {
        DWORD uptimeS = (DWORD)((GetTickCount64() - launchTick) / 1000);
        if (uptimeS >= 60)
            rapidExits = 0;
        else
            rapidExits++;
        if (rapidExits >= 5 || attempt >= 50) {
            char buf[160];
            _snprintf(buf, sizeof(buf),
                      "SHELLWATCH giveup attempt=%d rapid=%d uptime=%lus",
                      attempt, rapidExits, (unsigned long)uptimeS);
            buf[sizeof(buf) - 1] = '\0';
            LogLine(buf);
            break;
        }
        DWORD delayS = uptimeS >= 60 ? 1
                       : (rapidExits * 2 > 10 ? 10 : rapidExits * 2);
        char buf[160];
        _snprintf(buf, sizeof(buf),
                  "SHELLWATCH relaunch attempt=%d delay=%lus uptime=%lus rapid=%d",
                  attempt + 1, (unsigned long)delayS,
                  (unsigned long)uptimeS, rapidExits);
        buf[sizeof(buf) - 1] = '\0';
        LogLine(buf);
        Sleep(delayS * 1000);
    }
    } /* relaunch loop */

    WCHAR cmd[MAX_PATH * 2];
    _snwprintf(cmd, MAX_PATH * 2, L"\"%s\\System32\\tasklist.exe\"",
               g_winDir);
    RunToLog(cmd);
    _snwprintf(cmd, MAX_PATH * 2,
               L"\"%s\\System32\\wevtutil.exe\" qe Application /c:20 "
               L"/rd:true /f:text",
               g_winDir);
    RunToLog(cmd);
    LogLine("SHELLWATCH holding session for diagnosis");

    if (AllocConsole()) {
        SetConsoleTitleW(L"MICPE shell-watch");
        PrintLogToConsole();
    }
    for (;;) {
        Sleep(30000);
        LogStamped("hold");
        if (GetConsoleWindow() != NULL) {
            const char *msg = "SHELLWATCH-HOLD\r\n";
            DWORD written = 0;
            WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), msg,
                      (DWORD)strlen(msg), &written, NULL);
        }
    }
    return 0;
}
