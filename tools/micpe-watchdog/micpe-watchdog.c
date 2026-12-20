/* micpe-watchdog.c -- repair-202: independent shell watchdog + escape
 * channel for MICPE (user VMware run 350: Explorer enumeration hang
 * froze the whole shell UI and the shell-hosted Ctrl+Alt+Del capture
 * died with it, leaving no escape).
 *
 * This process is deliberately independent of the shell: it runs its
 * own message loop, registers Ctrl+Alt+End as a global hotkey that
 * launches the task manager, and polls the shell's top-level windows
 * with SendMessageTimeout(WM_NULL, SMTO_ABORTIFHUNG). A hung
 * MICPE-Explorer window (3 consecutive timeouts) gets its process
 * terminated; a hung Shell_TrayWnd (5 timeouts) restarts the shell
 * core. Every action is logged to %TEMP%\micpe-watchdog.log and
 * copied to any rescue volume (C:/D: \MICPE-LOGS) when present.
 *
 * Ctrl+Alt+End is used because Ctrl+Alt+Del cannot be registered
 * with RegisterHotKey (winlogon owns the SAS) and the shell's
 * WH_KEYBOARD_LL capture dies with the shell message loop.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

static FILE *g_log = NULL;
static wchar_t g_shell_dir[MAX_PATH];
static wchar_t g_sys32[MAX_PATH];

static void wlog(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    SYSTEMTIME st;
    GetLocalTime(&st);
    if (g_log) {
        fprintf(g_log, "%02d:%02d:%02d %s\n", st.wHour, st.wMinute,
                st.wSecond, buf);
        fflush(g_log);
    }
    /* Mirror action lines to rescue volumes when they exist. */
    if (strstr(buf, "ACTION") || strstr(buf, "START")) {
        const wchar_t *drives[] = {L"C:\\MICPE-LOGS\\micpe-watchdog.log",
                                   L"D:\\MICPE-LOGS\\micpe-watchdog.log"};
        for (int i = 0; i < 2; i++) {
            FILE *f = _wfopen(drives[i], L"a");
            if (f) {
                fprintf(f, "%02d:%02d:%02d %s\n", st.wHour, st.wMinute,
                        st.wSecond, buf);
                fclose(f);
            }
        }
    }
}

static BOOL launch_exe(const wchar_t *path)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    wchar_t cmd[MAX_PATH + 4];
    wsprintfW(cmd, L"\"%s\"", path);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL,
                             &si, &pi);
    if (ok) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return ok;
}

static void launch_taskmgr(void)
{
    wchar_t path[MAX_PATH];
    wsprintfW(path, L"%s\\MICPE-TaskMgr.exe", g_shell_dir);
    BOOL ok = launch_exe(path);
    wlog("ACTION hotkey taskmgr launch ok=%d gle=%lu", ok,
         ok ? 0UL : GetLastError());
}

/* Per-window hang tracking (small fixed table). */
typedef struct {
    HWND hwnd;
    DWORD pid;
    int fails;
    int is_tray;
} Track;
static Track g_track[32];

static Track *track_for(HWND hwnd, DWORD pid, int is_tray)
{
    for (int i = 0; i < 32; i++) {
        if (g_track[i].hwnd == hwnd)
            return &g_track[i];
    }
    for (int i = 0; i < 32; i++) {
        if (g_track[i].hwnd == NULL) {
            g_track[i].hwnd = hwnd;
            g_track[i].pid = pid;
            g_track[i].fails = 0;
            g_track[i].is_tray = is_tray;
            return &g_track[i];
        }
    }
    return NULL;
}

static void kill_pid(DWORD pid, const char *why)
{
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!h) {
        wlog("ACTION kill pid=%lu why=%s open failed gle=%lu", pid, why,
             GetLastError());
        return;
    }
    BOOL ok = TerminateProcess(h, 1);
    wlog("ACTION kill pid=%lu why=%s ok=%d gle=%lu", pid, why, ok,
         ok ? 0UL : GetLastError());
    CloseHandle(h);
}

static void restart_shell(DWORD pid)
{
    kill_pid(pid, "tray-hung");
    Sleep(1500);
    wchar_t path[MAX_PATH];
    wsprintfW(path, L"%s\\MICPE-Shell.exe", g_shell_dir);
    BOOL ok = launch_exe(path);
    wlog("ACTION shell restart ok=%d gle=%lu", ok,
         ok ? 0UL : GetLastError());
}

static BOOL CALLBACK enum_cb(HWND hwnd, LPARAM lp)
{
    (void)lp;
    if (!IsWindowVisible(hwnd))
        return TRUE;
    wchar_t cls[128];
    if (!GetClassNameW(hwnd, cls, 128))
        return TRUE;
    int is_explorer = (wcscmp(cls, L"MicpeExplorerWindowClass") == 0);
    int is_tray = (wcscmp(cls, L"Shell_TrayWnd") == 0);
    if (!is_explorer && !is_tray)
        return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    Track *t = track_for(hwnd, pid, is_tray);
    if (!t)
        return TRUE;
    DWORD_PTR res = 0;
    LRESULT r = SendMessageTimeoutW(hwnd, WM_NULL, 0, 0,
                                    SMTO_ABORTIFHUNG | SMTO_BLOCK, 1500,
                                    &res);
    if (r == 0) {
        t->fails++;
        wlog("poll hwnd=%p pid=%lu tray=%d timeout fails=%d gle=%lu",
             (void *)hwnd, pid, is_tray, t->fails, GetLastError());
        if (is_explorer && t->fails >= 3) {
            kill_pid(pid, "explorer-hung");
            t->hwnd = NULL;
            t->fails = 0;
        } else if (is_tray && t->fails >= 5) {
            restart_shell(pid);
            t->hwnd = NULL;
            t->fails = 0;
        }
    } else {
        t->fails = 0;
    }
    return TRUE;
}

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_HOTKEY && wp == 1) {
        launch_taskmgr();
        return 0;
    }
    if (msg == WM_TIMER && wp == 1) {
        EnumWindows(enum_cb, 0);
        return 0;
    }
    if (msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
    (void)prev; (void)cmd; (void)show;
    HANDLE mutex = CreateMutexW(NULL, TRUE, L"MICPE-Watchdog-202");
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS)
        return 0;

    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wchar_t logpath[MAX_PATH];
    wsprintfW(logpath, L"%smicpe-watchdog.log", tmp);
    g_log = _wfopen(logpath, L"a");

    GetSystemDirectoryW(g_sys32, MAX_PATH);
    wsprintfW(g_shell_dir, L"%s\\MICPE\\MICPE-Shell", g_sys32);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = wndproc;
    wc.hInstance = inst;
    wc.lpszClassName = L"MicpeWatchdogClass";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowW(wc.lpszClassName, L"micpe-watchdog", 0,
                              0, 0, 0, 0, NULL, NULL, inst, NULL);
    BOOL hk = RegisterHotKey(hwnd, 1, MOD_CONTROL | MOD_ALT, VK_END);
    SetTimer(hwnd, 1, 3000, NULL);
    wlog("START watchdog hotkey=%d gle=%lu shelldir=%ls", hk,
         hk ? 0UL : GetLastError(), g_shell_dir);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}
