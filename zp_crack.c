/* Minimal ZProtect registration bypass DLL (x86, injected). */
#include <windows.h>

typedef int (WINAPI *PFN_MBA)(HWND, LPCSTR, LPCSTR, UINT);
typedef int (WINAPI *PFN_MBW)(HWND, LPCWSTR, LPCWSTR, UINT);
static PFN_MBA g_mba = NULL;
static PFN_MBW g_mbw = NULL;
static BYTE g_o_mba[5], g_o_mbw[5];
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

static int has_tag(const char *s) {
    static const unsigned char TAG[14] = {
        0x48,0x69,0x67,0x68,0x53,0x65,0x61,0x53,0x61,0x67,0x61,0x44,0x58,0x31
    };
    if (!s) return 0;
    for (int i = 0; s[i]; i++) {
        int j = 0;
        while (j < 14 && s[i + j] == (char)TAG[j]) j++;
        if (j == 14) return 1;
    }
    return 0;
}

static int WINAPI my_mba(HWND h, LPCSTR t, LPCSTR c, UINT u) {
    if (has_tag(t)) {
        logline("SUPPRESS register-error MessageBoxA\n");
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

static int WINAPI my_mbw(HWND h, LPCWSTR t, LPCWSTR c, UINT u) {
    DWORD op;
    VirtualProtect((void*)g_mbw, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_mbw, g_o_mbw, 5);
    VirtualProtect((void*)g_mbw, 5, op, &op);
    int r = g_mbw(h, t, c, u);
    VirtualProtect((void*)g_mbw, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_mbw = 0xE9;
    *(DWORD*)((BYTE*)g_mbw + 1) = (DWORD)my_mbw - (DWORD)g_mbw - 5;
    VirtualProtect((void*)g_mbw, 5, op, &op);
    return r;
}

static void patch_unregistered_flow(void) {
    static const unsigned char SIG[17] = {
        0x53,0x8B,0xCD,0xE8,0x90,0xFE,0xFF,0xFF,0x3D,
        0x2C,0x23,0x00,0x00,0x74,0x0B,0x8B,0xCD
    };
    MEMORY_BASIC_INFORMATION mbi;
    for (DWORD addr = 0x100000; addr < 0x7F000000; ) {
        if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) break;
        DWORD base = (DWORD)mbi.BaseAddress;
        DWORD size = mbi.RegionSize;
        if (size == 0 || base + size <= base) break;
        if (mbi.State == MEM_COMMIT && (mbi.Protect & 0x0F) != PAGE_NOACCESS && size <= 0x2000000) {
            unsigned char *p = (unsigned char*)base;
            for (DWORD i = 0; i + sizeof(SIG) + 5 <= size; i++) {
                if (p[i] != 0x53) continue;
                int j = 0;
                while (j < 17 && p[i + j] == SIG[j]) j++;
                if (j == 17) {
                    DWORD target = base + i + 3;
                    DWORD op;
                    if (VirtualProtect((void*)target, 5, PAGE_EXECUTE_READWRITE, &op)) {
                        unsigned char patch[5] = { 0x33,0xC0,0x90,0x90,0x90 }; /* xor eax,eax; nop*3 */
                        memcpy((void*)target, patch, 5);
                        VirtualProtect((void*)target, 5, op, &op);
                        FlushInstructionCache(GetCurrentProcess(), (void*)target, 5);
                        logline("PATCHED unregistered-dialog call at ");
                        logline("OK\n");
                    }
                    return;
                }
            }
        }
        addr = base + size;
    }
    logline("PATCH SIG NOT FOUND\n");
}

__declspec(dllexport) void StartProbe(void) {
    if (InterlockedExchange(&g_on, 1)) return;
    DeleteFileA("C:\\Users\\Hasee\\AppData\\Local\\Temp\\zp_crack.log");
    patch_unregistered_flow();
    HMODULE u = GetModuleHandleA("user32.dll");
    if (!u) return;
    g_mba = (PFN_MBA)GetProcAddress(u, "MessageBoxA");
    g_mbw = (PFN_MBW)GetProcAddress(u, "MessageBoxW");
    if (g_mba) {
        memcpy(g_o_mba, (void*)g_mba, 5);
        DWORD op; VirtualProtect((void*)g_mba, 5, PAGE_EXECUTE_READWRITE, &op);
        *(BYTE*)g_mba = 0xE9;
        *(DWORD*)((BYTE*)g_mba + 1) = (DWORD)my_mba - (DWORD)g_mba - 5;
        VirtualProtect((void*)g_mba, 5, op, &op);
        FlushInstructionCache(GetCurrentProcess(), (void*)g_mba, 5);
    }
    if (g_mbw) {
        memcpy(g_o_mbw, (void*)g_mbw, 5);
        DWORD op; VirtualProtect((void*)g_mbw, 5, PAGE_EXECUTE_READWRITE, &op);
        *(BYTE*)g_mbw = 0xE9;
        *(DWORD*)((BYTE*)g_mbw + 1) = (DWORD)my_mbw - (DWORD)g_mbw - 5;
        VirtualProtect((void*)g_mbw, 5, op, &op);
        FlushInstructionCache(GetCurrentProcess(), (void*)g_mbw, 5);
    }
    logline("HOOKS OK\n");
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    return TRUE;
}
