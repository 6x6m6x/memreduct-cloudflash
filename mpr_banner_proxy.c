#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>

// Proxy the single import DiskGenius needs from MPR.dll to the real System32 DLL.
typedef DWORD (WINAPI *tWNetGetConnectionW)(LPCWSTR, LPWSTR, LPDWORD);
static tWNetGetConnectionW real_WNetGetConnectionW = NULL;

#pragma comment(linker, "/export:WNetGetConnectionW")
DWORD WINAPI WNetGetConnectionW(LPCWSTR lpLocalName, LPWSTR lpRemoteName, LPDWORD lpnLength) {
    if (!real_WNetGetConnectionW) {
        WCHAR sys[MAX_PATH];
        UINT n = GetSystemDirectoryW(sys, MAX_PATH);
        if (n && n + 12 < MAX_PATH) {
            lstrcatW(sys, L"\\mpr.dll");
            HMODULE m = LoadLibraryW(sys);
            if (m) real_WNetGetConnectionW = (tWNetGetConnectionW)(FARPROC)GetProcAddress(m, "WNetGetConnectionW");
        }
    }
    if (real_WNetGetConnectionW) return real_WNetGetConnectionW(lpLocalName, lpRemoteName, lpnLength);
    SetLastError(ERROR_PROC_NOT_FOUND);
    return (DWORD)ERROR_PROC_NOT_FOUND;
}

static HHOOK g_cbt_hook = NULL;

static LRESULT CALLBACK CbtProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HCBT_CREATEWND) {
        CBT_CREATEWNDW* cbt = (CBT_CREATEWNDW*)lParam;
        if (cbt && cbt->lpcs) {
            WCHAR cls[128];
            if (IS_INTRESOURCE(cbt->lpcs->lpszClass)) GetClassNameW((HWND)wParam, cls, 128);
            else lstrcpynW(cls, cbt->lpcs->lpszClass, 128);
            if (lstrcmpW(cls, L"Static") == 0 &&
                cbt->lpcs->cx >= 400 && cbt->lpcs->cx <= 600 &&
                cbt->lpcs->cy >= 40 && cbt->lpcs->cy <= 65) {
                cbt->lpcs->style &= ~WS_VISIBLE;
            }
        }
    }
    return CallNextHookEx(NULL, nCode, wParam, lParam);
}

typedef struct { HWND main; DWORD pid; int hidden; } CTX;

static BOOL CALLBACK top_cb(HWND h, LPARAM lp) {
    CTX* c = (CTX*)lp;
    DWORD p = 0;
    GetWindowThreadProcessId(h, &p);
    if (p != c->pid || !IsWindowVisible(h)) return TRUE;
    WCHAR t[256];
    int n = GetWindowTextW(h, t, 256);
    if (n > 8 && wcsstr(t, L"DiskGenius") != NULL) c->main = h;
    return TRUE;
}

static BOOL CALLBACK child_cb(HWND h, LPARAM lp) {
    CTX* c = (CTX*)lp;
    DWORD p = 0;
    GetWindowThreadProcessId(h, &p);
    if (p != c->pid) return TRUE;
    WCHAR cls[128];
    GetClassNameW(h, cls, 128);
    if (lstrcmpW(cls, L"Static") != 0 || GetWindowTextLengthW(h) > 0) return TRUE;
    RECT r, mr;
    GetWindowRect(h, &r);
    GetWindowRect(c->main, &mr);
    int w = r.right - r.left, hh = r.bottom - r.top;
    int rel_y = r.top - mr.top;
    if (w >= 400 && w <= 600 && hh >= 40 && hh <= 65 && rel_y >= 35 && rel_y <= 75) {
        if (IsWindowVisible(h)) ShowWindow(h, SW_HIDE);
        c->hidden = 1;
    }
    return TRUE;
}

static DWORD WINAPI BannerThread(LPVOID arg) {
    (void)arg;
    Sleep(300);  // leave loader lock before any user32 hook calls
    DWORD pid = GetCurrentProcessId();
    int hook_done = 0;
    for (int i = 0; i < 500; i++) {  // up to 10s
        Sleep(20);
        CTX c = {0};
        c.pid = pid;
        EnumWindows(top_cb, (LPARAM)&c);
        if (c.main) {
            if (!hook_done) {
                DWORD tid = GetWindowThreadProcessId(c.main, NULL);
                g_cbt_hook = SetWindowsHookExW(WH_CBT, CbtProc, NULL, tid);
                hook_done = 1;
            }
            EnumChildWindows(c.main, child_cb, (LPARAM)&c);
            if (c.hidden) break;
        }
    }
    if (g_cbt_hook) { UnhookWindowsHookEx(g_cbt_hook); g_cbt_hook = NULL; }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        HANDLE t = CreateThread(NULL, 0, BannerThread, NULL, 0, NULL);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
