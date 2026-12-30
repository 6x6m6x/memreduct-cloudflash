/* ZProtect license storage & dialog creation trace DLL (x86). */
#include <windows.h>

typedef HKEY (WINAPI *PFN_RegOpenW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LONG (WINAPI *PFN_RegQueryW)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef HWND (WINAPI *PFN_CreateWinW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
typedef int (WINAPI *PFN_MBA)(HWND, LPCSTR, LPCSTR, UINT);

static PFN_RegOpenW g_regopen = NULL;
static PFN_RegQueryW g_regquery = NULL;
static PFN_CreateWinW g_createwin = NULL;
static PFN_MBA g_mba = NULL;
static BYTE g_o_regopen[5], g_o_regquery[5], g_o_createwin[5], g_o_mba[5];
static LONG g_on = 0;

static void logline(const char *s) {
    HANDLE h = CreateFileA("C:\\Users\\Hasee\\AppData\\Local\\Temp\\zp_crack.log",
        GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END);
    DWORD w = 0, n = 0;
    while (s[n]) n++;
    WriteFile(h, s, n, &w, NULL);
    CloseHandle(h);
}
static void log_w(const char *tag, LPCWSTR s) {
    if (!s) return;
    char buf[256]; int n = 0;
    __try {
        for (int i = 0; i < 128 && s[i]; i++) {
            WCHAR c = s[i];
            buf[n++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '.';
        }
        buf[n] = 0;
        if (n) { logline(tag); logline(buf); logline("\n"); }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}
static int has_tag(const char *s) {
    static const unsigned char TAG[14] = {
        0x48,0x69,0x67,0x68,0x53,0x65,0x61,0x53,0x61,0x67,0x61,0x44,0x58,0x31
    };
    if (!s) return 0;
    __try {
        for (int i = 0; s[i] && i < 512; i++) {
            int j = 0; while (j < 14 && s[i + j] == (char)TAG[j]) j++;
            if (j == 14) return 1;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return 0;
}
static void call_orig_rehook(void *real, void *det, unsigned char *orig) {
    DWORD op;
    VirtualProtect(real, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy(real, orig, 5);
    VirtualProtect(real, 5, op, &op);
}

static LONG WINAPI my_regopen(HKEY root, LPCWSTR sub, DWORD opt, REGSAM sam, PHKEY out) {
    log_w("REGOPEN ", sub);
    call_orig_rehook(g_regopen, my_regopen, g_o_regopen);
    LONG r = g_regopen(root, sub, opt, sam, out);
    DWORD op; VirtualProtect((void*)g_regopen, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_regopen = 0xE9; *(DWORD*)((BYTE*)g_regopen + 1) = (DWORD)my_regopen - (DWORD)g_regopen - 5;
    VirtualProtect((void*)g_regopen, 5, op, &op);
    return r;
}
static LONG WINAPI my_regquery(HKEY key, LPCWSTR name, LPDWORD type, LPDWORD data, LPBYTE buf, LPDWORD size) {
    log_w("REGQUERY ", name);
    call_orig_rehook(g_regquery, my_regquery, g_o_regquery);
    LONG r = g_regquery(key, name, type, data, buf, size);
    if (r == 0 && buf && size && *size <= 128) {
        char line[256]; int n = 0;
        for (DWORD i = 0; i < *size; i++) {
            unsigned char c = buf[i];
            line[n++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '.';
        }
        line[n] = 0; logline("  VAL="); logline(line); logline("\n");
    }
    DWORD op; VirtualProtect((void*)g_regquery, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_regquery = 0xE9; *(DWORD*)((BYTE*)g_regquery + 1) = (DWORD)my_regquery - (DWORD)g_regquery - 5;
    VirtualProtect((void*)g_regquery, 5, op, &op);
    return r;
}
static HWND WINAPI my_createwin(DWORD ex, LPCWSTR cls, LPCWSTR name, DWORD st,
                                int x, int y, int w, int h, HWND parent, HMENU menu,
                                HINSTANCE inst, LPVOID param) {
    if ((DWORD)cls > 0x10000) {
        __try {
            if (wcsstr(cls, L"#32770") != NULL) {
                log_w("CREATEWND CLS ", cls);
                log_w("CREATEWND NAME ", name);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    call_orig_rehook(g_createwin, my_createwin, g_o_createwin);
    HWND r = g_createwin(ex, cls, name, st, x, y, w, h, parent, menu, inst, param);
    DWORD op; VirtualProtect((void*)g_createwin, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_createwin = 0xE9; *(DWORD*)((BYTE*)g_createwin + 1) = (DWORD)my_createwin - (DWORD)g_createwin - 5;
    VirtualProtect((void*)g_createwin, 5, op, &op);
    return r;
}
static int WINAPI my_mba(HWND h, LPCSTR t, LPCSTR c, UINT u) {
    if (has_tag(t)) { logline("SUPPRESS error MessageBoxA\n"); return 1; }
    call_orig_rehook(g_mba, my_mba, g_o_mba);
    int r = g_mba(h, t, c, u);
    DWORD op; VirtualProtect((void*)g_mba, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_mba = 0xE9; *(DWORD*)((BYTE*)g_mba + 1) = (DWORD)my_mba - (DWORD)g_mba - 5;
    VirtualProtect((void*)g_mba, 5, op, &op);
    return r;
}
static void install(void *real, void *det, unsigned char *orig) {
    if (!real) return;
    memcpy(orig, real, 5);
    DWORD op;
    if (!VirtualProtect(real, 5, PAGE_EXECUTE_READWRITE, &op)) return;
    *(BYTE*)real = 0xE9;
    *(DWORD*)((BYTE*)real + 1) = (DWORD)det - (DWORD)real - 5;
    VirtualProtect(real, 5, op, &op);
    FlushInstructionCache(GetCurrentProcess(), real, 5);
}
__declspec(dllexport) void StartProbe(void) {
    if (InterlockedExchange(&g_on, 1)) return;
    DeleteFileA("C:\\Users\\Hasee\\AppData\\Local\\Temp\\zp_crack.log");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE u = LoadLibraryA("user32.dll");
    if (adv) {
        g_regopen = (PFN_RegOpenW)GetProcAddress(adv, "RegOpenKeyExW");
        g_regquery = (PFN_RegQueryW)GetProcAddress(adv, "RegQueryValueExW");
        install((void*)g_regopen, (void*)my_regopen, g_o_regopen);
        install((void*)g_regquery, (void*)my_regquery, g_o_regquery);
    }
    if (u) {
        g_createwin = (PFN_CreateWinW)GetProcAddress(u, "CreateWindowExW");
        g_mba = (PFN_MBA)GetProcAddress(u, "MessageBoxA");
        install((void*)g_createwin, (void*)my_createwin, g_o_createwin);
        install((void*)g_mba, (void*)my_mba, g_o_mba);
    }
    logline("HOOKS OK\n");
}
BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved; return TRUE;
}
