/* mso-probe.exe -- content-gates-repair-44: MSO localized-library
 * runtime discriminator (x86).
 *
 * Why this exists (run 168 + round-44 offline report A,
 * MSO99L-C82EF.md): Excel dies on a deterministic failfast at
 * MSO99LWIN32CLIENT.DLL+0xC82EF. Offline disassembly convicted
 * the mechanism: the failfast is reached only when (1) Mso20
 * ordinal 1483 (install-form judgment) returns neither 3 nor 4,
 * (2) MsoGetHinstIntl() is 0, and (3) MsoGimmeLocalizedLibrary
 * (MSO99L ordinal 1060) with token=2 returns NULL after both the
 * expected-location load and the installer component lookup
 * fail. What static analysis cannot read is token 2's runtime
 * identity: the token table is built at runtime, so the file
 * name, fid, expected wzPath and component GUID exist only in
 * the MSO trace strings the load path emits ("called on token",
 * "file found/not found", "LoadLocalizedLibraryExisting ...
 * wzPath=", "MsoFGimmeComponentFull ... wzGuid="). This probe
 * produces those runtime facts in the PE itself:
 *   - Mso20 ordinal 1483's return value (tests the "neither 3
 *     nor 4" inference directly);
 *   - MSO99L ordinal 1060 with token=2: return handle + the
 *     out-parameter path string;
 *   - every OutputDebugString the MSO load path emits during
 *     those calls, forwarded verbatim (MSOPROBE-TRACE lines).
 * Discriminator reading: wzPath names a file absent from the
 * image (or a wrong language segment) -> placement convicted;
 * wzPath correct but the load still returns NULL -> the named
 * file's own dependency chain is the next suspect; ordinal 1483
 * returning 3 or 4 -> the failfast's first gate is not the one
 * holding in this image and the offline chain needs rework.
 *
 * Shape: the parent launches ITSELF as a child (--child) under
 * DEBUG_ONLY_THIS_PROCESS and forwards the child's debug
 * strings; the child does the LoadLibrary / ordinal calls. The
 * debugger parent is what makes the trace capturable at all --
 * OutputDebugString has no other reader in the PE. The child
 * is a separate process so a crash inside an ordinal call (the
 * signature is reconstructed from disassembly, see below) is
 * recorded as MSOPROBE-EXCEPTION + MSOPROBE-CHILD-EXIT instead
 * of killing the instrument. Parent cap is 15s: on expiry it
 * prints MSOPROBE-TIMEOUT and terminates the child.
 *
 * Ordinal signatures (round-44 offline report A, section 3.1,
 * disassembly of MSO99L RVA 0xAF37, the ordinal-2418 export):
 *   - Mso20 ordinal 1483: called with NO stack arguments
 *     (call at 0x1000AF3B, result compared against 3 and 4).
 *     Zero-argument x86 calls are convention-insensitive (no
 *     stack to clean either way), so the probe calls it as
 *     int (WINAPI *)(void) and prints the return value.
 *   - MSO99L ordinal 1060 (MsoGimmeLocalizedLibrary): the
 *     caller pushes, right to left, 0x8007 (flags), 0x104
 *     (buffer length in wide chars), a 260-wide-char out
 *     buffer, 0x22, &language-quantity, token=2 -- i.e.
 *     (token, &lang, 0x22, outBuf, 0x104, 0x8007). The caller
 *     does NOT clean the stack after the call (the next
 *     instruction at 0x1000AF7D is mov eax,esi), so the callee
 *     cleans: WINAPI (stdcall). The language quantity in the
 *     real caller is Mso30 ordinal 1247's return value; the
 *     probe passes 0x804 (zh-CN LCID) and prints both the
 *     value passed and the value after the call, so a
 *     language-segment surprise is visible in the line.
 * Both ordinals are resolved with MAKEINTRESOURCEA -- these
 * DLLs export by ordinal, there are no names to look up.
 *
 * DLL paths: <systemdrive>\Program Files (x86)\Common Files\
 * Microsoft Shared\Office16\ (X: in the PE, derived from
 * GetWindowsDirectoryW so the same binary works on a dev box).
 * Mso20Win32Client.dll loads first (MSO99L imports it by
 * ordinal), then MSO99LWIN32CLIENT.DLL. A load failure is an
 * MSOPROBE-LOAD ERR line with GetLastError, never silence:
 * MSO99L failing to load names its own missing dependency
 * class (126 = a dependency DLL absent).
 *
 * Output: MSOPROBE lines to stdout AND to
 * %WinDir%\Temp\mso-probe.txt (the parent opens the file "w"
 * and writes BEGIN/TRACE/EXCEPTION/CHILD-EXIT/TIMEOUT/END; the
 * child opens it "a" and writes LOAD/ORD lines -- MSVC fopen
 * shares by default and every Emit flushes, so both writers
 * land; stdout is the ordering authority if the file
 * interleaves). Exit code is always 0: a failed load or a
 * crashed child is data, not a probe failure.
 *
 * Build (CI, windows-latest runner, x86 toolset -- the MSO
 * client DLLs are 32-bit, a 64-bit probe could not load them):
 * vcvarsall x86, then cl.exe /nologo /O2 /W4 /EHsc mso-probe.c
 * -- kernel32 only (CreateProcess / debug API / LoadLibrary),
 * no lib pragma, no SDK headers beyond windows.h. The binary
 * is an exe (no exports), so x86 export-decoration checks do
 * not apply; the ordinal calls go through MAKEINTRESOURCEA.
 * No switch/case on computed values (repair-13 C2051 lesson).
 *
 * Repair-45 v2: real language chain (Mso30 ordinal 1247 -> 1060
 * chain call + 0x804 fixed control), wzPath existence + returned
 * handle identity, 1483 pre/post, registry-seed and SHGetFolderPath
 * readbacks from the 32-bit view, expected-location checks, one
 * MSOPROBE-VERDICT class line (A language chain / B placement-load
 * / C downstream gate), and a filtered trace (deciding lines only).
 * Run 172 convicted Excel's failfast as closed (language pin 2052 +
 * MSOINTL placement) with Word/Excel still self-exiting; v2 names
 * which side of MSOINTL the next gate sits on.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
/* Repair-45 v2: RegGetValueW (advapi32) + SHGetFolderPathW
 * (shell32). Pragma form keeps build.yml's cl line unchanged. */
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#include <shlwapi.h>
#pragma comment(lib, "shlwapi.lib")
#include <stdio.h>
#include <wchar.h>
#include <stdarg.h>
#include <string.h>

#define kCapMs 15000
#define kMaxTraceLines 128

static FILE *g_outFile = NULL;

/* One line to stdout AND to the verdict file (when open), flushed
 * immediately: the parent and the child write the same file, and
 * the child's stdout ordering against the parent's TRACE lines
 * is only meaningful if nothing sits in a buffer. */
static void Emit(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    printf("%s\n", buf);
    fflush(stdout);
    if (g_outFile != NULL) {
        fprintf(g_outFile, "%s\n", buf);
        fflush(g_outFile);
    }
}

/* Verdict file path from GetWindowsDirectoryA (X:\Windows in the
 * PE). Returns 1 when a path was built. */
static int BuildOutPath(char *outPath, size_t outCap)
{
    char winDir[MAX_PATH];
    if (GetWindowsDirectoryA(winDir, MAX_PATH) == 0) {
        return 0;
    }
    snprintf(outPath, outCap, "%s\\Temp\\mso-probe.txt", winDir);
    return 1;
}

/* ---------------- child ---------------- */

/* Mso20 ordinal 1483: zero arguments, int return (see header).
 * MSO99L ordinal 1060: (token, &lang, 0x22, outBuf, 0x104,
 * 0x8007), returns a module-handle-shaped pointer, stdcall. */
typedef int (WINAPI *PFN_MsoOrd1483)(void);
typedef void *(WINAPI *PFN_MsoOrd1060)(DWORD token, DWORD *pLang,
                                       DWORD arg3, WCHAR *outBuf,
                                       DWORD cchBuf, DWORD flags);

static HMODULE LoadMsoDll(const WCHAR *dir, const WCHAR *name,
                          const char *tag)
{
    WCHAR path[MAX_PATH];
    HMODULE h = NULL;
    swprintf(path, MAX_PATH, L"%s%s", dir, name);
    path[MAX_PATH - 1] = L'\0';
    h = LoadLibraryW(path);
    if (h == NULL) {
        Emit("MSOPROBE-LOAD %s ERR %lu", tag,
             (unsigned long)GetLastError());
    } else {
        Emit("MSOPROBE-LOAD %s OK", tag);
    }
    return h;
}

/* ---- repair-45 v2 helpers ---- */

static void WideToAnsi(const WCHAR *w, char *out, size_t cap)
{
    out[0] = '\0';
    if (w[0] == L'\0') {
        return;
    }
    if (WideCharToMultiByte(CP_ACP, 0, w, -1, out, (int)cap - 1,
                            NULL, NULL) <= 0) {
        snprintf(out, cap, "(unconvertible)");
    }
}

/* One 1060 call + placement verdicts. Returns 1 when wzPath names
 * an existing file AND the returned handle is that file. */
static int Run1060(PFN_MsoOrd1060 pfn1060, const char *tag,
                   DWORD langIn, int *foundOut)
{
    DWORD lang = langIn;
    WCHAR wpath[260];
    char apath[520];
    void *ret = NULL;
    DWORD attr = INVALID_FILE_ATTRIBUTES;
    int found = 0;
    int hinstMatch = 0;

    memset(wpath, 0, sizeof(wpath));
    ret = pfn1060(2, &lang, 0x22, wpath, 0x104, 0x8007);
    wpath[259] = L'\0';
    WideToAnsi(wpath, apath, sizeof(apath));
    Emit("MSOPROBE-ORD1060 langsrc=%s langin=0x%lX langout=0x%lX "
         "ret=0x%p wzPath=%s",
         tag, (unsigned long)langIn, (unsigned long)lang, ret,
         apath[0] != '\0' ? apath : "(empty)");
    if (wpath[0] != L'\0') {
        attr = GetFileAttributesW(wpath);
        if (attr != INVALID_FILE_ATTRIBUTES) {
            found = 1;
            Emit("MSOPROBE-FOUND langsrc=%s path=%s attr=0x%lX",
                 tag, apath, (unsigned long)attr);
        } else {
            Emit("MSOPROBE-NOTFOUND langsrc=%s path=%s err=%lu",
                 tag, apath, (unsigned long)GetLastError());
        }
    } else {
        Emit("MSOPROBE-NOTFOUND langsrc=%s path=(empty) err=0", tag);
    }
    if (ret != NULL) {
        WCHAR hpath[MAX_PATH];
        char ahpath[520];
        DWORD n = GetModuleFileNameW((HMODULE)ret, hpath, MAX_PATH);
        if (n > 0) {
            hpath[MAX_PATH - 1] = L'\0';
            WideToAnsi(hpath, ahpath, sizeof(ahpath));
            hinstMatch = (wpath[0] != L'\0' &&
                          _wcsicmp(hpath, wpath) == 0) ? 1 : 0;
            Emit("MSOPROBE-HINST langsrc=%s path=%s match=%d",
                 tag, ahpath, hinstMatch);
        } else {
            Emit("MSOPROBE-HINST langsrc=%s ERR gle=%lu", tag,
                 (unsigned long)GetLastError());
        }
    }
    *foundOut = found;
    return (found && ret != NULL && hinstMatch) ? 1 : 0;
}

static int RunChild(void)
{
    char outPath[MAX_PATH];
    WCHAR winDirW[MAX_PATH];
    WCHAR dir[MAX_PATH];
    HMODULE hMso20 = NULL;
    HMODULE hMso30 = NULL;
    HMODULE hMso99l = NULL;
    DWORD lang1247 = 0;
    int have1247 = 0;
    int chainFound = 0;
    int fixedFound = 0;
    int chainClosed = 0;
    int fixedClosed = 0;
    int regSkuOk = 0;
    int shgetOk = 0;
    int ord1483pre = -1;
    int ord1483post = -1;

    if (BuildOutPath(outPath, sizeof(outPath))) {
        g_outFile = fopen(outPath, "a");
    }
    if (g_outFile == NULL) {
        printf("MSOPROBE-FILE-ERR child cannot append %%WinDir%%\\Temp\\mso-probe.txt -- stdout only\n");
        fflush(stdout);
    }

    /* Office16 client directory on the system drive (X: in PE). */
    if (GetWindowsDirectoryW(winDirW, MAX_PATH) != 0 &&
        winDirW[0] != L'\0' && winDirW[1] == L':') {
        swprintf(dir, MAX_PATH,
                   L"%c:\\Program Files (x86)\\Common Files\\Microsoft Shared\\Office16\\",
                   winDirW[0]);
    } else {
        swprintf(dir, MAX_PATH,
                   L"X:\\Program Files (x86)\\Common Files\\Microsoft Shared\\Office16\\");
    }
    dir[MAX_PATH - 1] = L'\0';

    /* Repair-45 v2: registry seeds + user environment as seen from
     * THIS 32-bit process (the view Word actually gets). Run 170
     * proved a seed can read back at build time yet be invisible
     * in the runtime view; SHGetFolderPath is the API Word's
     * first-run path uses for APPDATA. All read-only. */
    {
        DWORD sku = 0;
        DWORD cb = sizeof(sku);
        LSTATUS st = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Office\\16.0\\Common\\LanguageResources",
            L"SKULanguage", RRF_RT_REG_DWORD, NULL, &sku, &cb);
        if (st == ERROR_SUCCESS) {
            Emit("MSOPROBE-REG SKULanguage=%lu", (unsigned long)sku);
            regSkuOk = (sku == 2052) ? 1 : 0;
        } else {
            Emit("MSOPROBE-REG SKULanguage=ABSENT err=%ld", (long)st);
        }
    }
    {
        static const WCHAR *names[2] = { L"UILanguage",
                                         L"InstallLanguage" };
        int i = 0;
        for (i = 0; i < 2; i++) {
            DWORD v = 0;
            DWORD cb = sizeof(v);
            char aname[64];
            LSTATUS st = RegGetValueW(
                HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Office\\16.0\\Common\\LanguageResources",
                names[i], RRF_RT_REG_DWORD, NULL, &v, &cb);
            WideToAnsi(names[i], aname, sizeof(aname));
            if (st == ERROR_SUCCESS) {
                Emit("MSOPROBE-REG %s=%lu", aname, (unsigned long)v);
            } else {
                Emit("MSOPROBE-REG %s=ABSENT err=%ld", aname, (long)st);
            }
        }
    }
    {
        WCHAR vbuf[MAX_PATH];
        DWORD cb = sizeof(vbuf);
        char abuf[520];
        LSTATUS st = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Office\\16.0\\Common\\InstallRoot",
            L"Path", RRF_RT_REG_SZ, NULL, vbuf, &cb);
        if (st == ERROR_SUCCESS) {
            vbuf[MAX_PATH - 1] = L'\0';
            WideToAnsi(vbuf, abuf, sizeof(abuf));
            Emit("MSOPROBE-REG InstallRootPath=%s", abuf);
        } else {
            Emit("MSOPROBE-REG InstallRootPath=ABSENT err=%ld",
                 (long)st);
        }
        cb = sizeof(vbuf);
        st = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Office\\16.0\\Common\\FilesPaths",
            L"mso.dll", RRF_RT_REG_SZ, NULL, vbuf, &cb);
        if (st == ERROR_SUCCESS) {
            vbuf[MAX_PATH - 1] = L'\0';
            WideToAnsi(vbuf, abuf, sizeof(abuf));
            Emit("MSOPROBE-REG FilesPathsMsoDll=%s", abuf);
        } else {
            Emit("MSOPROBE-REG FilesPathsMsoDll=ABSENT err=%ld",
                 (long)st);
        }
    }
    {
        WCHAR pbuf[MAX_PATH];
        char abuf[520];
        HRESULT hr = SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL,
                                      SHGFP_TYPE_CURRENT, pbuf);
        if (SUCCEEDED(hr)) {
            DWORD attr = GetFileAttributesW(pbuf);
            WideToAnsi(pbuf, abuf, sizeof(abuf));
            Emit("MSOPROBE-SHGET appdata=%s direxists=%d", abuf,
                 (attr != INVALID_FILE_ATTRIBUTES &&
                  (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) ? 1 : 0);
            shgetOk = (attr != INVALID_FILE_ATTRIBUTES) ? 1 : 0;
        } else {
            Emit("MSOPROBE-SHGET appdata=ERR hr=0x%08lX",
                 (unsigned long)hr);
        }
        hr = SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL,
                              SHGFP_TYPE_CURRENT, pbuf);
        if (SUCCEEDED(hr)) {
            DWORD attr = GetFileAttributesW(pbuf);
            WideToAnsi(pbuf, abuf, sizeof(abuf));
            Emit("MSOPROBE-SHGET localappdata=%s direxists=%d", abuf,
                 (attr != INVALID_FILE_ATTRIBUTES &&
                  (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) ? 1 : 0);
        } else {
            Emit("MSOPROBE-SHGET localappdata=ERR hr=0x%08lX",
                 (unsigned long)hr);
        }
    }

    /* Repair-49: load MSO.DLL first, as WINWORD does. Run 177:
     * without it, ordinal 1483 reads 1, LANG1247 reads 0x400 and
     * ordinal 1060 returns NULL with an empty wzPath even at
     * lang=0x804 with MSOINTL placed -- the token table the
     * 1060 path walks is built by MSO initialization, which
     * this probe skipped. MSO.DLL's DllMain/load chain is the
     * initialization WINWORD performs before its first MSO
     * call; replicate it, then re-read the ordinals. */
    {
        HMODULE hMso = LoadMsoDll(dir, L"MSO.DLL", "MSO");
        (void)hMso;
    }
    hMso20 = LoadMsoDll(dir, L"Mso20Win32Client.dll",
                        "Mso20Win32Client.dll");
    hMso30 = LoadMsoDll(dir, L"Mso30Win32Client.dll",
                        "Mso30Win32Client.dll");
    hMso99l = LoadMsoDll(dir, L"MSO99LWIN32CLIENT.DLL",
                         "MSO99LWIN32CLIENT.DLL");

        /* Repair-48: licensing discriminator. Word/Excel initialize
 * deep (HKCU Office key written, run 176) then exit clean;
 * the next gate candidate is the SLC/SPPC licensing check
 * (osppsvc absent in this PE). Report SLOpen +
 * SLGetLicensingStatusInformation results so the licensing
 * branch is answered with data, not inference. Dynamic load:
 * slc.dll forwards to SPPC.dll. */
{
    HMODULE hSlc = LoadLibraryW(L"slc.dll");
    if (hSlc == NULL) {
        Emit("MSOPROBE-SLC load ERR gle=%lu", (unsigned long)GetLastError());
    } else {
        typedef HRESULT (WINAPI *PFN_SLOpen)(void **);
        typedef HRESULT (WINAPI *PFN_SLGetLic)(void *, const void *,
                                               const void *, const WCHAR *,
                                               UINT *, void **);
        PFN_SLOpen pOpen = (PFN_SLOpen)GetProcAddress(hSlc, "SLOpen");
        PFN_SLGetLic pGet = (PFN_SLGetLic)GetProcAddress(
            hSlc, "SLGetLicensingStatusInformation");
        if (pOpen == NULL || pGet == NULL) {
            Emit("MSOPROBE-SLC procs ERR gle=%lu", (unsigned long)GetLastError());
        } else {
            void *hSLC = NULL;
            HRESULT hrOpen = pOpen(&hSLC);
            if (hrOpen != 0 || hSLC == NULL) {
                Emit("MSOPROBE-SLC SLOpen hr=0x%08lX", (unsigned long)hrOpen);
            } else {
                /* Repair-124: native license-install
                 * discrimination. slmgr /rilc runs through
                 * the script engine; call SLInstallLicense
                 * directly on the issuance license bytes so
                 * the SPP license-install phase answers with
                 * its own HRESULT. */
                {
                    typedef HRESULT (WINAPI *PFN_SLInstallLicense)(void *,
                        UINT, const unsigned char *, void *);
                    PFN_SLInstallLicense pInst =
                        (PFN_SLInstallLicense)GetProcAddress(hSlc, "SLInstallLicense");
                    if (pInst == NULL) {
                        Emit("MSOPROBE-SLC install-proc ERR gle=%lu",
                             (unsigned long)GetLastError());
                    } else {
                        FILE *lf = fopen("X:\\Windows\\System32\\spp\\tokens\\issuance\\client-issuance-stil.xrm-ms", "rb");
                        if (lf == NULL) {
                            Emit("MSOPROBE-SLC install-file ERR gle=%lu",
                                 (unsigned long)GetLastError());
                        } else {
                            static unsigned char licBuf[262144];
                            size_t nRead = fread(licBuf, 1, sizeof(licBuf), lf);
                            fclose(lf);
                            {
                                unsigned char licId[16];
                                HRESULT hrInst = pInst(hSLC, (UINT)nRead, licBuf, licId);
                                Emit("MSOPROBE-SLC SLInstallLicense hr=0x%08lX bytes=%u",
                                     (unsigned long)hrInst, (unsigned)nRead);
                            }
                        }
                    }
                }
                UINT nStatus = 0;
                void *pStatus = NULL;
                HRESULT hrGet = pGet(hSLC, NULL, NULL, NULL,
                                     &nStatus, &pStatus);
                Emit("MSOPROBE-SLC status hr=0x%08lX count=%u",
                     (unsigned long)hrGet, (unsigned)nStatus);
                /* Repair-50: Office app licensing status. The
                 * all-apps query can succeed while the Office
                 * app id {0FF1CE15-A989-479D-AF46-F275C6370663}
                 * (Office 2013/2016) has no status -- the ospp
                 * plugin layer Word actually checks. */
                {
                    static const unsigned char officeAppId[16] = {
                        0x15, 0xCE, 0xF1, 0x0F, 0x89, 0xA9, 0x9D, 0x47,
                        0xAF, 0x46, 0xF2, 0x75, 0xC6, 0x37, 0x06, 0x63
                    };
                    UINT nOff = 0;
                    void *pOff = NULL;
                    HRESULT hrOff = pGet(hSLC, officeAppId, NULL, NULL,
                                         &nOff, &pOff);
                    Emit("MSOPROBE-SLC office hr=0x%08lX count=%u",
                         (unsigned long)hrOff, (unsigned)nOff);
                }
            }
        }
    }
}

    if (hMso20 != NULL) {
        PFN_MsoOrd1483 pfn1483 = (PFN_MsoOrd1483)GetProcAddress(
            hMso20, MAKEINTRESOURCEA(1483));
        if (pfn1483 == NULL) {
    Emit("MSOPROBE-ORD1483 phase=pre ERR gle=%lu",
                 (unsigned long)GetLastError());
        } else {
            ord1483pre = pfn1483();
            Emit("MSOPROBE-ORD1483 phase=pre ret=%d", ord1483pre);
        }
    } else {
        Emit("MSOPROBE-ORD1483 phase=pre ERR mso20-not-loaded");
    }

    /* Repair-45 v2: the REAL language chain. Mso30 ordinal 1247
     * wraps LocaleNameToLCID(global locale name, 0) -- zero-arg
     * form per the round-44 seed report (VA 0x10009157 reads the
     * global at 0x102DEE20 itself). The v1 probe hard-coded 0x804,
     * which only proved the 2052 placement, not the chain Word
     * walks. A wrong signature crashes THIS child only; the
     * parent records MSOPROBE-EXCEPTION, itself readable. */
    if (hMso30 != NULL) {
        PFN_MsoOrd1483 pfn1247 = (PFN_MsoOrd1483)GetProcAddress(
            hMso30, MAKEINTRESOURCEA(1247));
        if (pfn1247 == NULL) {
            Emit("MSOPROBE-LANG1247 ERR gle=%lu",
                 (unsigned long)GetLastError());
        } else {
            lang1247 = (DWORD)pfn1247();
            have1247 = 1;
            Emit("MSOPROBE-LANG1247 ret=0x%lX",
                 (unsigned long)lang1247);
            /* Repair-50: locale-init discriminator. Offline
             * (run 178 follow-up): ordinal 1247 returns 0x400
             * while the Mso30 locale-name global (VA
             * 0x102DEE20) is empty; the lazy init at RVA
             * 0x7c4d (thunk RVA 0x7c45, stdcall 1 arg) fills
             * it from the registry and is what MSO init calls
             * before any localized load. Call it via the
             * ordinal-1247 VA delta, then re-read 1247: a
             * 0x804 result proves Word's own chain closes and
             * the remaining gate is downstream (licensing). */
            Emit("MSOPROBE-LOCALE user=%lu system=%lu",
                 (unsigned long)GetUserDefaultLCID(),
                 (unsigned long)GetSystemDefaultLCID());
            Emit("MSOPROBE-UILANG user=0x%lX system=0x%lX",
                 (unsigned long)GetUserDefaultUILanguage(),
                 (unsigned long)GetSystemDefaultUILanguage());
            {
                typedef int (WINAPI *PFN_LocaleInit)(int);
                PFN_LocaleInit pInit = (PFN_LocaleInit)
                    ((const unsigned char *)pfn1247 - 0x9157 + 0x7c45);
                int initRet = pInit(0);
                DWORD langAfter = (DWORD)pfn1247();
                Emit("MSOPROBE-LOCALEINIT ret=%d lang1247=0x%lX",
                     initRet, (unsigned long)langAfter);
                lang1247 = langAfter;
            }
        }
    } else {
        Emit("MSOPROBE-LANG1247 ERR mso30-not-loaded");
    }

    if (hMso99l != NULL) {
        PFN_MsoOrd1060 pfn1060 = (PFN_MsoOrd1060)GetProcAddress(
            hMso99l, MAKEINTRESOURCEA(1060));
        if (pfn1060 == NULL) {
            Emit("MSOPROBE-ORD1060 ERR gle=%lu",
                 (unsigned long)GetLastError());
        } else {
            if (have1247) {
                chainClosed = Run1060(pfn1060, "chain", lang1247,
                                      &chainFound);
            } else {
                Emit("MSOPROBE-ORD1060 langsrc=chain SKIPPED "
                     "no-1247");
            }
            fixedClosed = Run1060(pfn1060, "fixed", 0x804,
                                  &fixedFound);
        }
    } else {
        Emit("MSOPROBE-ORD1060 ERR mso99l-not-loaded");
    }

    /* Expected-location placement, independent of the 1060 path
     * composition: the two language segments next to the clients. */
    {
        static const WCHAR *segs[2] = { L"2052", L"1033" };
        int i = 0;
        for (i = 0; i < 2; i++) {
            WCHAR epath[MAX_PATH];
            char apath[520];
            DWORD attr = INVALID_FILE_ATTRIBUTES;
            swprintf(epath, MAX_PATH, L"%s%s\\MSOINTL.DLL", dir,
                     segs[i]);
            epath[MAX_PATH - 1] = L'\0';
            WideToAnsi(epath, apath, sizeof(apath));
            attr = GetFileAttributesW(epath);
            if (attr != INVALID_FILE_ATTRIBUTES) {
                Emit("MSOPROBE-EXPECTED seg=%s found=1 path=%s",
                     i == 0 ? "2052" : "1033", apath);
            } else {
                Emit("MSOPROBE-EXPECTED seg=%s found=0 path=%s "
                     "err=%lu",
                     i == 0 ? "2052" : "1033", apath,
                     (unsigned long)GetLastError());
            }
        }
    }

    if (hMso20 != NULL) {
        PFN_MsoOrd1483 pfn1483 = (PFN_MsoOrd1483)GetProcAddress(
            hMso20, MAKEINTRESOURCEA(1483));
        if (pfn1483 != NULL) {
            ord1483post = pfn1483();
            Emit("MSOPROBE-ORD1483 phase=post ret=%d", ord1483post);
        }
    }

    /* Repair-45 v2 discrimination classes (EVIDENCE-CHANNEL 4.3):
     * A language chain not closed (1247 != 0x804, or chain
     *   NOTFOUND while fixed FOUND);
     * B placement/load not closed (chain path composed but file
     *   missing, or handle identity wrong);
     * C MSOINTL chain fully closed -- Word's self-exit is a
     *   downstream gate (read with section-23 post-exit state). */
    {
        char cls = 'C';
        const char *why = "chain-closed";
        if (!have1247 || lang1247 != 0x804) {
            cls = 'A';
            why = "lang1247-not-0804";
        } else if (!chainFound && fixedFound) {
            cls = 'A';
            why = "chain-notfound-fixed-found";
        } else if (!chainClosed) {
            cls = 'B';
            why = "chain-load-or-hinst";
        } else if (!regSkuOk || !shgetOk) {
            cls = 'B';
            why = "reg-or-shget";
        }
        Emit("MSOPROBE-VERDICT class=%c why=%s lang1247=0x%lX "
             "chainfound=%d chainclosed=%d fixedfound=%d "
             "fixedclosed=%d ord1483pre=%d ord1483post=%d "
             "regsku=%d shget=%d",
             cls, why, (unsigned long)lang1247, chainFound,
             chainClosed, fixedFound, fixedClosed, ord1483pre,
             ord1483post, regSkuOk, shgetOk);
    }

    if (hMso99l != NULL) {
        FreeLibrary(hMso99l);
    }
    if (hMso30 != NULL) {
        FreeLibrary(hMso30);
    }
    if (hMso20 != NULL) {
        FreeLibrary(hMso20);
    }
    if (g_outFile != NULL) {
        fclose(g_outFile);
        g_outFile = NULL;
    }
    return 0;
}

/* ---------------- parent ---------------- */

/* Read one OUTPUT_DEBUG_STRING_EVENT payload and forward it as
 * an MSOPROBE-TRACE line. Returns the (possibly truncated)
 * string in buf; empty string when the read failed. */
static void ReadDebugString(DWORD pid, const DEBUG_EVENT *ev,
                            char *buf, size_t bufCap)
{
    HANDLE hProc = NULL;
    DWORD nchars = ev->u.DebugString.nDebugStringLength;
    LPVOID addr = ev->u.DebugString.lpDebugStringData;
    buf[0] = '\0';
    if (addr == NULL || nchars == 0 || bufCap < (size_t)2) {
        return;
    }
    hProc = OpenProcess(PROCESS_VM_READ, FALSE, pid);
    if (hProc == NULL) {
        return;
    }
    if (ev->u.DebugString.fUnicode) {
        WCHAR wbuf[512];
        DWORD want = nchars;
        SIZE_T rd = 0;
        if (want > 511) {
            want = 511;
        }
        if (ReadProcessMemory(hProc, addr, wbuf,
                              want * sizeof(WCHAR), &rd)) {
            DWORD got = (DWORD)(rd / sizeof(WCHAR));
            int n = 0;
            wbuf[got < 511 ? got : 511] = L'\0';
            n = WideCharToMultiByte(CP_ACP, 0, wbuf, -1, buf,
                                    (int)bufCap - 1, NULL, NULL);
            if (n <= 0) {
                buf[0] = '\0';
            }
        }
    } else {
        DWORD want = nchars;
        SIZE_T rd = 0;
        if (want > (DWORD)bufCap - 1) {
            want = (DWORD)bufCap - 1;
        }
        if (ReadProcessMemory(hProc, addr, buf, want, &rd)) {
            buf[rd < bufCap ? rd : bufCap - 1] = '\0';
        }
    }
    CloseHandle(hProc);
    /* Debug strings usually end with \r\n; the verdict line is
     * one line, so trailing line breaks are trimmed (the text
     * itself is forwarded verbatim otherwise). */
    {
        size_t len = strlen(buf);
        while (len > 0 && (buf[len - 1] == '\r' ||
                           buf[len - 1] == '\n')) {
            buf[--len] = '\0';
        }
    }
}

static int RunParent(void)
{
    char outPath[MAX_PATH];
    char selfPath[MAX_PATH];
    char cmdLine[MAX_PATH + 16];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ULONGLONG deadline = 0;
    int childExited = 0;
    int timedOut = 0;
    DWORD childExit = 0;
    long traceCount = 0;
    long shownCount = 0;
    int sawStartupBp = 0;

    if (BuildOutPath(outPath, sizeof(outPath))) {
        g_outFile = fopen(outPath, "w");
    }
    if (g_outFile == NULL) {
        printf("MSOPROBE-FILE-ERR cannot open %%WinDir%%\\Temp\\mso-probe.txt -- stdout only\n");
        fflush(stdout);
    }
    Emit("MSOPROBE-BEGIN");

    if (GetModuleFileNameA(NULL, selfPath, MAX_PATH) == 0) {
        Emit("MSOPROBE-CREATEPROCESS-FAIL err=%lu (GetModuleFileName)",
             (unsigned long)GetLastError());
        Emit("MSOPROBE-END");
        if (g_outFile != NULL) {
            fclose(g_outFile);
        }
        return 0;
    }
    /* Repair-48: this x86 parent runs under WOW64; its
     * CreateProcess of the System32 self path is redirected to
     * SysWOW64, where mso-probe.exe does not exist (run 176:
     * MSOPROBE-CREATEPROCESS-FAIL err=2, verdict file held only
     * BEGIN/END). Launch the child through the Sysnative alias
     * so the real System32 binary is found. */
    {
        char *sys32 = strstr(selfPath, "\\System32\\");
        if (sys32 == NULL) {
            sys32 = strstr(selfPath, "\\system32\\");
        }
        if (sys32 != NULL) {
            char fixedPath[MAX_PATH];
            size_t headLen = (size_t)(sys32 - selfPath);
            snprintf(fixedPath, sizeof(fixedPath), "%.*s\\Sysnative\\%s",
                     (int)headLen, selfPath, sys32 + 10);
            snprintf(selfPath, sizeof(selfPath), "%s", fixedPath);
        }
    }
    Emit("MSOPROBE-SELF %s", selfPath);
    snprintf(cmdLine, sizeof(cmdLine), "\"%s\" --child", selfPath);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmdLine, NULL, NULL, FALSE,
                        DEBUG_ONLY_THIS_PROCESS, NULL, NULL,
                        &si, &pi)) {
        Emit("MSOPROBE-CREATEPROCESS-FAIL err=%lu",
             (unsigned long)GetLastError());
        Emit("MSOPROBE-END");
        if (g_outFile != NULL) {
            fclose(g_outFile);
        }
        return 0;
    }
    deadline = GetTickCount64() + kCapMs;

    while (!childExited) {
        DEBUG_EVENT ev;
        ULONGLONG now = GetTickCount64();
        DWORD waitMs = 0;
        DWORD cont = DBG_CONTINUE;
        if (now >= deadline) {
            timedOut = 1;
            break;
        }
        waitMs = (DWORD)(deadline - now);
        if (!WaitForDebugEvent(&ev, waitMs)) {
            if (GetLastError() == ERROR_SEM_TIMEOUT) {
                timedOut = 1;
            } else {
                Emit("MSOPROBE-NOTE WaitForDebugEvent failed: %lu",
                     (unsigned long)GetLastError());
                timedOut = 1;
            }
            break;
        }
        if (ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) {
            char line[1024];
            /* Repair-45 v2: forward only the deciding trace lines
             * (token/wzPath/wzGuid/found/LoadLocalized); the rest
             * are counted. v1 forwarded up to 128 lines, which
             * buried the verdict lines in section 20b's pager
             * footprint. Case-insensitive substring match. */
            static const char *keys[5] = { "token", "wzPath",
                                           "wzGuid", "found",
                                           "LoadLocalized" };
            int ki = 0;
            int keep = 0;
            ReadDebugString(ev.dwProcessId, &ev, line, sizeof(line));
            traceCount++;
            for (ki = 0; ki < 5; ki++) {
                if (StrStrIA(line, keys[ki]) != NULL) {
                    keep = 1;
                    break;
                }
            }
            if (keep) {
                shownCount++;
                if (shownCount <= kMaxTraceLines) {
                    Emit("MSOPROBE-TRACE %s",
                         line[0] != '\0' ? line : "(unreadable)");
                } else if (shownCount == kMaxTraceLines + 1) {
                    Emit("MSOPROBE-TRACE-TRUNCATED cap=%d -- further deciding debug strings counted, not forwarded",
                         kMaxTraceLines);
                }
            }
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            if (code == EXCEPTION_BREAKPOINT && !sawStartupBp) {
                /* The child's startup breakpoint: consumed,
                 * never reported (ctfmon-dbg shape). */
                sawStartupBp = 1;
                cont = DBG_CONTINUE;
            } else {
                Emit("MSOPROBE-EXCEPTION code=0x%08lX addr=0x%p chance=%s",
                     (unsigned long)code,
                     ev.u.Exception.ExceptionRecord.ExceptionAddress,
                     ev.u.Exception.dwFirstChance ? "1ST" : "2ND");
                /* Never swallow: the child's own handlers (or
                 * its death) decide the outcome. */
                cont = DBG_EXCEPTION_NOT_HANDLED;
            }
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            childExit = ev.u.ExitProcess.dwExitCode;
            childExited = 1;
            cont = DBG_CONTINUE;
        } else if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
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
        } else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            if (ev.u.LoadDll.hFile != NULL) {
                CloseHandle(ev.u.LoadDll.hFile);
            }
            cont = DBG_CONTINUE;
        } else {
            cont = DBG_CONTINUE;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }

    if (timedOut) {
        Emit("MSOPROBE-TIMEOUT cap=%dms -- terminating child", kCapMs);
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 2000);
        if (!GetExitCodeProcess(pi.hProcess, &childExit)) {
            childExit = (DWORD)-1;
        }
    }
    Emit("MSOPROBE-TRACE-COUNT total=%ld shown=%ld",
         traceCount,
         shownCount > kMaxTraceLines ? (long)kMaxTraceLines
                                      : shownCount);
    Emit("MSOPROBE-CHILD-EXIT code=0x%08lX (%lu)%s",
         (unsigned long)childExit, (unsigned long)childExit,
         timedOut ? " after-timeout" : "");
    Emit("MSOPROBE-END");
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (g_outFile != NULL) {
        fclose(g_outFile);
        printf("MSOPROBE-FILE %s\n", outPath);
        fflush(stdout);
    }
    return 0;
}

int main(int argc, char **argv)
{
    int i = 0;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--child") == 0) {
            return RunChild();
        }
    }
    return RunParent();
}
