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
 *   3. on shell exit records SHELLWATCH exit=<dec> (0x<hex>),
 *      appends tasklist + recent Application errors (WER fault
 *      module/offset) to the log,
 *   4. AllocConsole, prints the log, then holds the session open
 *      (SHELLWATCH-HOLD every 30s) so a dead shell no longer ends
 *      the WinPE session before evidence is captured.
 * A healthy shell never returns from the wait, so step 3-4 are
 * unreachable in the good case.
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
    LogLine("SHELLWATCH launch: MICPE-Shell.exe -winpe");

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
         * appears (boot-to-desktop evidence). */
        {
            WCHAR postCmd[MAX_PATH * 2];
            _snwprintf(postCmd, MAX_PATH * 2,
                       L"\"%s\\System32\\cmd.exe\" /c \"%s\\System32\\prep.cmd\"",
                       g_winDir, g_winDir);
            STARTUPINFOW psi;
            PROCESS_INFORMATION ppi;
            memset(&psi, 0, sizeof(psi));
            memset(&ppi, 0, sizeof(ppi));
            psi.cb = sizeof(psi);
            if (CreateProcessW(NULL, postCmd, NULL, NULL, FALSE,
                               CREATE_NO_WINDOW, NULL, NULL,
                               &psi, &ppi)) {
                LogLine("SHELLWATCH postshell prep spawned");
                CloseHandle(ppi.hThread);
                CloseHandle(ppi.hProcess);
            } else {
                LogLine("SHELLWATCH postshell spawn failed");
            }
            int waited = 0;
            while (waited < 120) {
                if (FindWindowW(L"Shell_TrayWnd", NULL) != NULL) {
                    LogStamped("desktop-visible");
                    break;
                }
                Sleep(500);
                waited++;
            }
            if (waited >= 120)
                LogLine("SHELLWATCH desktop-visible timeout");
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
