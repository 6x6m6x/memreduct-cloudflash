#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>

// Proxy the single import DiskGenius needs from MPR.dll to the real System32 DLL.
// Do NOT use a linker forwarder to "mpr.func": the loader would re-resolve mpr.dll
// to this local proxy and recurse. Resolve System32\mpr.dll explicitly instead.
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

typedef struct {
    HWND main;
    DWORD pid;
    int found;
} CTX;

static BOOL CALLBACK top_cb(HWND h, LPARAM lp) {
    CTX* c = (CTX*)lp;
    DWORD p = 0;
    GetWindowThreadProcessId(h, &p);
    if (p != c->pid || !IsWindowVisible(h)) return TRUE;
    WCHAR t[256];
    int n = GetWindowTextW(h, t, 256);
    if (n > 8 && wcsstr(t, L"DiskGenius") != NULL) {
        c->main = h;
        c->found = 1;
    }
    return TRUE;
}

static BOOL CALLBACK child_cb(HWND h, LPARAM lp) {
    CTX* c = (CTX*)lp;
    DWORD p = 0;
    GetWindowThreadProcessId(h, &p);
    if (p != c->pid || !IsWindowVisible(h)) return TRUE;
    WCHAR cls[128], txt[64];
    GetClassNameW(h, cls, 128);
    if (lstrcmpW(cls, L"Static") != 0) return TRUE;
    if (GetWindowTextLengthW(h) > 0) return TRUE;
    RECT r, mr;
    GetWindowRect(h, &r);
    GetWindowRect(c->main, &mr);
    int w = r.right - r.left, hh = r.bottom - r.top;
    int rel_y = r.top - mr.top;
    if (w >= 400 && w <= 600 && hh >= 40 && hh <= 65 && rel_y >= 35 && rel_y <= 75) {
        ShowWindow(h, SW_HIDE);
        c->found = 2;
    }
    return TRUE;
}

static DWORD WINAPI BannerThread(LPVOID arg) {
    (void)arg;
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 1500; i++) {  // up to 30s at 20ms
        Sleep(20);
        CTX c = {0};
        c.pid = pid;
        EnumWindows(top_cb, (LPARAM)&c);
        if (!c.main) continue;
        ShowWindow(c.main, SW_SHOW);  // let toolbar create its children off-screen
        WINDOWPLACEMENT wp;
        wp.length = sizeof(wp);
        int normal_x = 0, normal_y = 0, has_normal = 0;
        if (GetWindowPlacement(c.main, &wp)) {
            normal_x = wp.rcNormalPosition.left;
            normal_y = wp.rcNormalPosition.top;
            has_normal = 1;
        }
        // Keep window off-screen until the banner child is hidden.
        SetWindowPos(c.main, NULL, -3000, -3000, 0, 0, 0x0001 | 0x0004 | 0x0010);
        c.found = 1;
        EnumChildWindows(c.main, child_cb, (LPARAM)&c);
        if (c.found == 2) {
            if (has_normal) {
                SetWindowPos(c.main, NULL, normal_x, normal_y, 0, 0,
                             0x0001 | 0x0004 | 0x0010);
            }
            return 0;
        }
    }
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
