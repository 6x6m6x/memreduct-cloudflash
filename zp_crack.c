/* ZProtect serial recovery + error suppression DLL (x86, injected). */
#include <windows.h>
#include <stdio.h>

typedef int (WINAPI *PFN_MBA)(HWND, LPCSTR, LPCSTR, UINT);
typedef int (WINAPI *PFN_LStrCmpW)(LPCWSTR, LPCWSTR);
static PFN_MBA g_mba = NULL;
static PFN_LStrCmpW g_lstrcmpw = NULL, g_lstrcmpiw = NULL;
static BYTE g_o_mba[5], g_o_lstrcmpw[5], g_o_lstrcmpiw[5];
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

static void log_wstr(const char *tag, LPCWSTR s) {
    if (!s) return;
    char buf[512];
    __try {
        int n = 0;
        for (int i = 0; i < 128; i++) {
            WCHAR c = s[i];
            if (!c) break;
            if (c >= 0x20 && c < 0x7f) buf[n++] = (char)c;
            else buf[n++] = '?';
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
        for (int i = 0; s[i]; i++) {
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
        for (int i = 0; i < 512; i++) {
            DWORD v = p[i];
            if (v < 0x10000 || v >= 0x7FFF0000) continue;
            WCHAR *s = (WCHAR*)v;
            int n = 0;
            for (; n < 64; n++) {
                WCHAR c = s[n];
                if (!c) break;
                if (c < 0x20 || c > 0x7e) { n = -1; break; }
            }
            if (n >= 4 && n <= 48) {
                char buf[128];
                for (int j = 0; j < n; j++) buf[j] = (char)s[j];
                buf[n] = 0;
                logline("STACKSTR ");
                logline(buf);
                logline("\n");
            }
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

static int WINAPI my_lstrcmpw(LPCWSTR a, LPCWSTR b) {
    log_wstr("CMP_A ", a);
    log_wstr("CMP_B ", b);
    DWORD op;
    VirtualProtect((void*)g_lstrcmpw, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_lstrcmpw, g_o_lstrcmpw, 5);
    VirtualProtect((void*)g_lstrcmpw, 5, op, &op);
    int r = g_lstrcmpw(a, b);
    VirtualProtect((void*)g_lstrcmpw, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_lstrcmpw = 0xE9;
    *(DWORD*)((BYTE*)g_lstrcmpw + 1) = (DWORD)my_lstrcmpw - (DWORD)g_lstrcmpw - 5;
    VirtualProtect((void*)g_lstrcmpw, 5, op, &op);
    return r;
}
static int WINAPI my_lstrcmpiw(LPCWSTR a, LPCWSTR b) {
    log_wstr("CMPI_A ", a);
    log_wstr("CMPI_B ", b);
    DWORD op;
    VirtualProtect((void*)g_lstrcmpiw, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_lstrcmpiw, g_o_lstrcmpiw, 5);
    VirtualProtect((void*)g_lstrcmpiw, 5, op, &op);
    int r = g_lstrcmpiw(a, b);
    VirtualProtect((void*)g_lstrcmpiw, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_lstrcmpiw = 0xE9;
    *(DWORD*)((BYTE*)g_lstrcmpiw + 1) = (DWORD)my_lstrcmpiw - (DWORD)g_lstrcmpiw - 5;
    VirtualProtect((void*)g_lstrcmpiw, 5, op, &op);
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
    HMODULE k = GetModuleHandleA("kernel32.dll");
    HMODULE u = GetModuleHandleA("user32.dll");
    if (u) {
        g_mba = (PFN_MBA)GetProcAddress(u, "MessageBoxA");
        install((void*)g_mba, (void*)my_mba, g_o_mba);
    }
    if (k) {
        g_lstrcmpw = (PFN_LStrCmpW)GetProcAddress(k, "lstrcmpW");
        g_lstrcmpiw = (PFN_LStrCmpW)GetProcAddress(k, "lstrcmpiW");
        install((void*)g_lstrcmpw, (void*)my_lstrcmpw, g_o_lstrcmpw);
        install((void*)g_lstrcmpiw, (void*)my_lstrcmpiw, g_o_lstrcmpiw);
    }
    logline("HOOKS OK\n");
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    return TRUE;
}
