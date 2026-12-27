#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>

// Proxy the single import DiskGenius needs from MPR.dll to the real System32 DLL.
// A linker forwarder "mpr.func" would re-resolve to this local proxy and recurse.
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

static DWORD g_main_tid = 0;
static HHOOK g_msg_hook = NULL;
static HHOOK g_cbt_hook = NULL;

// Strip WS_VISIBLE from the banner Static control at creation time: never paints a frame.
static LRESULT CALLBACK CbtProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HCBT_CREATEWND) {
        CBT_CREATEWNDW* cbt = (CBT_CREATEWNDW*)lParam;
        if (cbt && cbt->lpcs) {
            WCHAR cls[128];
            if (IS_INTRESOURCE(cbt->lpcs->lpszClass)) {
                GetClassNameW((HWND)wParam, cls, 128);
            } else {
                lstrcpynW(cls, cbt->lpcs->lpszClass, 128);
            }
            if (lstrcmpW(cls, L"Static") == 0) {
                int w = cbt->lpcs->cx, hh = cbt->lpcs->cy;
                if (w >= 400 && w <= 600 && hh >= 40 && hh <= 65) {
                    cbt->lpcs->style &= ~WS_VISIBLE;
                }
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
    g_cbt_hook = SetWindowsHookExW(WH_CBT, CbtProc, NULL, g_main_tid);
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 500; i++) {  // fallback poll up to 10s
        Sleep(20);
        CTX c = {0};
        c.pid = pid;
        EnumWindows(top_cb, (LPARAM)&c);
        if (c.main) EnumChildWindows(c.main, child_cb, (LPARAM)&c);
        if (c.hidden) break;
    }
    if (g_cbt_hook) { UnhookWindowsHookEx(g_cbt_hook); g_cbt_hook = NULL; }
    return 0;
}

// Defer thread creation until loader lock is released (first message dispatched on main thread).
static LRESULT CALLBACK GetMsgProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode >= 0 && g_msg_hook) {
        HHOOK old = g_msg_hook;
        g_msg_hook = NULL;
        UnhookWindowsHookEx(old);
        HANDLE t = CreateThread(NULL, 0, BannerThread, NULL, 0, NULL);
        if (t) CloseHandle(t);
    }
    return CallNextHookEx(NULL, nCode, wParam, lParam);
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        g_main_tid = GetCurrentThreadId();
        g_msg_hook = SetWindowsHookExW(WH_GETMESSAGE, GetMsgProc, NULL, g_main_tid);
    }
    return TRUE;
}
