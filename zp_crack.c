/* ZProtect serial recovery DLL (x86, injected): capture compare strings + stack strings. */
#include <windows.h>

typedef int (WINAPI *PFN_MBA)(HWND, LPCSTR, LPCSTR, UINT);
typedef int (WINAPI *PFN_LStrCmpA)(LPCSTR, LPCSTR);
typedef int (WINAPI *PFN_LStrCmpW)(LPCWSTR, LPCWSTR);
static PFN_MBA g_mba = NULL;
static PFN_LStrCmpA g_cmpa = NULL, g_cmpi_a = NULL;
static PFN_LStrCmpW g_cmpw = NULL, g_cmpi_w = NULL;
static BYTE g_o_mba[5], g_o_cmpa[5], g_o_cmpi_a[5], g_o_cmpw[5], g_o_cmpi_w[5];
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

static void log_ascii(const char *tag, const char *s, int maxn) {
    if (!s) return;
    __try {
        char buf[256]; int n = 0;
        for (int i = 0; i < maxn; i++) {
            char c = s[i];
            if (!c) break;
            if ((unsigned char)c < 0x20 || (unsigned char)c > 0x7e) { buf[n++] = '.'; continue; }
            buf[n++] = c;
        }
        buf[n] = 0;
        if (n >= 3) { logline(tag); logline(buf); logline("\n"); }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static void log_wide(const char *tag, LPCWSTR s, int maxn) {
    if (!s) return;
    __try {
        char buf[256]; int n = 0;
        for (int i = 0; i < maxn; i++) {
            WCHAR c = s[i];
            if (!c) break;
            if (c < 0x20 || c > 0x7e) { buf[n++] = '.'; continue; }
            buf[n++] = (char)c;
        }
        buf[n] = 0;
        if (n >= 3) { logline(tag); logline(buf); logline("\n"); }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static int has_tag(const char *s) {
    static const unsigned char TAG[14] = {
        0x48,0x69,0x67,0x68,0x53,0x65,0x61,0x53,0x61,0x67,0x61,0x44,0x58,0x31
    };
    if (!s) return 0;
    __try {
        for (int i = 0; s[i] && i < 512; i++) {
            int j = 0;
            while (j < 14 && s[i + j] == (char)TAG[j]) j++;
            if (j == 14) return 1;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return 0;
}

static void scan_stack_strings(void) {
    DWORD esp = 0;
    __asm { mov esp, esp }
    __try {
        DWORD *p = (DWORD*)esp;
        for (int i = 0; i < 768; i++) {
            DWORD v = p[i];
            if (v < 0x10000 || v >= 0x7FFF0000) continue;
            /* ASCII */
            const char *a = (const char*)v;
            int n = 0;
            for (; n < 100; n++) {
                unsigned char c = (unsigned char)a[n];
                if (!c) break;
                if (c < 0x20 || c > 0x7e) { n = -1; break; }
            }
            if (n >= 4 && n <= 96) log_ascii("STACK_A ", a, n);
            /* UTF-16LE */
            const WCHAR *w = (const WCHAR*)v;
            int m = 0;
            for (; m < 64; m++) {
                WCHAR c = w[m];
                if (!c) break;
                if (c < 0x20 || c > 0x7e) { m = -1; break; }
            }
            if (m >= 4 && m <= 64) log_wide("STACK_W ", w, m);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static int WINAPI my_mba(HWND h, LPCSTR t, LPCSTR c, UINT u) {
    if (has_tag(t)) {
        logline("SUPPRESS error MessageBoxA\n");
        scan_stack_strings();
        return 1;
    }
    DWORD op;
    VirtualProtect((void*)g_mba, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_mba, g_o_mba, 5);
    VirtualProtect((void*)g_mba, 5, op, &op);
    int r = g_mba(h, t, c, u);
    VirtualProtect((void*)g_mba, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_mba = 0xE9;
    *(DWORD*)((BYTE*)g_mba + 1) = (DWORD)my_mba - (DWORD)g_mba - 5;
    VirtualProtect((void*)g_mba, 5, op, &op);
    return r;
}

#define CMP_DETOUR(NAME, TYPE, ORIG, REAL, LOGGER) \
static int WINAPI my_##NAME(TYPE a, TYPE b) { \
    LOGGER("CMP_A ", a, 96); LOGGER("CMP_B ", b, 96); \
    DWORD op; \
    VirtualProtect((void*)(REAL), 5, PAGE_EXECUTE_READWRITE, &op); \
    memcpy((void*)(REAL), (ORIG), 5); \
    VirtualProtect((void*)(REAL), 5, op, &op); \
    int r = (REAL)(a, b); \
    VirtualProtect((void*)(REAL), 5, PAGE_EXECUTE_READWRITE, &op); \
    *(BYTE*)(REAL) = 0xE9; \
    *(DWORD*)((BYTE*)(REAL) + 1) = (DWORD)my_##NAME - (DWORD)(REAL) - 5; \
    VirtualProtect((void*)(REAL), 5, op, &op); \
    return r; \
}
CMP_DETOUR(cmpa, LPCSTR, g_o_cmpa, g_cmpa, log_ascii)
CMP_DETOUR(cmpi_a, LPCSTR, g_o_cmpi_a, g_cmpi_a, log_ascii)
CMP_DETOUR(cmpw, LPCWSTR, g_o_cmpw, g_cmpw, log_wide)
CMP_DETOUR(cmpi_w, LPCWSTR, g_o_cmpi_w, g_cmpi_w, log_wide)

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
    HMODULE k = GetModuleHandleA("kernel32.dll");
    HMODULE u = GetModuleHandleA("user32.dll");
    if (u) { g_mba = (PFN_MBA)GetProcAddress(u, "MessageBoxA"); install((void*)g_mba, (void*)my_mba, g_o_mba); }
    if (k) {
        g_cmpa = (PFN_LStrCmpA)GetProcAddress(k, "lstrcmpA"); install((void*)g_cmpa, (void*)my_cmpa, g_o_cmpa);
        g_cmpi_a = (PFN_LStrCmpA)GetProcAddress(k, "lstrcmpiA"); install((void*)g_cmpi_a, (void*)my_cmpi_a, g_o_cmpi_a);
        g_cmpw = (PFN_LStrCmpW)GetProcAddress(k, "lstrcmpW"); install((void*)g_cmpw, (void*)my_cmpw, g_o_cmpw);
        g_cmpi_w = (PFN_LStrCmpW)GetProcAddress(k, "lstrcmpiW"); install((void*)g_cmpi_w, (void*)my_cmpi_w, g_o_cmpi_w);
    }
    logline("HOOKS OK\n");
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    return TRUE;
}
