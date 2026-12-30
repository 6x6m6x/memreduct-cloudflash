/* Minimal ZProtect registration bypass DLL (x86, injected): skip unregistered dialog. */
#include <windows.h>

typedef int (WINAPI *PFN_MBA)(HWND, LPCSTR, LPCSTR, UINT);
typedef INT_PTR (WINAPI *PFN_DlgIndW)(HINSTANCE, LPCDLGTEMPLATEW, HWND, DLGPROC, LPARAM);
typedef INT_PTR (WINAPI *PFN_DlgIndA)(HINSTANCE, LPCDLGTEMPLATEA, HWND, DLGPROC, LPARAM);
typedef INT_PTR (WINAPI *PFN_DlgParamW)(HINSTANCE, LPCWSTR, HWND, DLGPROC, LPARAM);
typedef HWND (WINAPI *PFN_CreateIndW)(HINSTANCE, LPCDLGTEMPLATEW, HWND, DLGPROC, LPARAM);

static PFN_MBA g_mba = NULL;
static PFN_DlgIndW g_dlgindw = NULL;
static PFN_DlgIndA g_dlginda = NULL;
static PFN_DlgParamW g_dlgparamw = NULL;
static PFN_CreateIndW g_createindw = NULL;
static BYTE g_o_mba[5], g_o_dlgindw[5], g_o_dlginda[5], g_o_dlgparamw[5], g_o_createindw[5];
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

static int has_bytes(const unsigned char *s, int slen, const unsigned char *tag, int tlen) {
    if (!s || slen < tlen) return 0;
    for (int i = 0; i <= slen - tlen; i++) {
        int j = 0;
        while (j < tlen && s[i + j] == tag[j]) j++;
        if (j == tlen) return 1;
    }
    return 0;
}

static int is_unreg_template(const void *tpl) {
    static const unsigned char U16[8] = { 0x1A,0x5C,0x2A,0x67,0xA8,0x6E,0xC6,0x51 }; /* 尚未注册 */
    static const unsigned char GBK[8] = { 0xC9,0xD0,0xB2,0xBB,0xD7,0xA2,0xB2,0xE1 };
    if (!tpl) return 0;
    if (IsBadReadPtr(tpl, 0x200)) return 0;
    return has_bytes((const unsigned char*)tpl, 0x200, U16, 8) ||
           has_bytes((const unsigned char*)tpl, 0x200, GBK, 8);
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

#define HOOK_BEGIN(FN, REAL, ORIG) \
    DWORD op; \
    VirtualProtect((void*)(REAL), 5, PAGE_EXECUTE_READWRITE, &op); \
    memcpy((void*)(REAL), (ORIG), 5); \
    VirtualProtect((void*)(REAL), 5, op, &op);
#define HOOK_END(FN, REAL, ORIG, DET) \
    VirtualProtect((void*)(REAL), 5, PAGE_EXECUTE_READWRITE, &op); \
    *(BYTE*)(REAL) = 0xE9; \
    *(DWORD*)((BYTE*)(REAL) + 1) = (DWORD)(DET) - (DWORD)(REAL) - 5; \
    VirtualProtect((void*)(REAL), 5, op, &op);

static int WINAPI my_mba(HWND h, LPCSTR t, LPCSTR c, UINT u) {
    if (has_tag(t)) { logline("SUPPRESS error MessageBoxA\n"); return 1; }
    HOOK_BEGIN(mba, g_mba, g_o_mba)
    int r = g_mba(h, t, c, u);
    HOOK_END(mba, g_mba, g_o_mba, my_mba)
    return r;
}

static INT_PTR WINAPI my_dlgindw(HINSTANCE h, LPCDLGTEMPLATEW t, HWND p, DLGPROC cb, LPARAM lp) {
    if (is_unreg_template(t)) { logline("SKIP DialogBoxIndirectParamW unregistered\n"); return 1; }
    HOOK_BEGIN(dlgindw, g_dlgindw, g_o_dlgindw)
    INT_PTR r = g_dlgindw(h, t, p, cb, lp);
    HOOK_END(dlgindw, g_dlgindw, g_o_dlgindw, my_dlgindw)
    return r;
}
static INT_PTR WINAPI my_dlginda(HINSTANCE h, LPCDLGTEMPLATEA t, HWND p, DLGPROC cb, LPARAM lp) {
    if (is_unreg_template(t)) { logline("SKIP DialogBoxIndirectParamA unregistered\n"); return 1; }
    HOOK_BEGIN(dlginda, g_dlginda, g_o_dlginda)
    INT_PTR r = g_dlginda(h, t, p, cb, lp);
    HOOK_END(dlginda, g_dlginda, g_o_dlginda, my_dlginda)
    return r;
}
static INT_PTR WINAPI my_dlgparamw(HINSTANCE h, LPCWSTR t, HWND p, DLGPROC cb, LPARAM lp) {
    if (t && (wcsstr(t, L"\u5C1A\u672A\u6CE8\u518C") || wcsstr(t, L"IDD_UNREG"))) {
        logline("SKIP DialogBoxParamW unregistered\n"); return 1;
    }
    HOOK_BEGIN(dlgparamw, g_dlgparamw, g_o_dlgparamw)
    INT_PTR r = g_dlgparamw(h, t, p, cb, lp);
    HOOK_END(dlgparamw, g_dlgparamw, g_o_dlgparamw, my_dlgparamw)
    return r;
}
static HWND WINAPI my_createindw(HINSTANCE h, LPCDLGTEMPLATEW t, HWND p, DLGPROC cb, LPARAM lp) {
    if (is_unreg_template(t)) { logline("SKIP CreateDialogIndirectParamW unregistered\n"); return NULL; }
    HOOK_BEGIN(createindw, g_createindw, g_o_createindw)
    HWND r = g_createindw(h, t, p, cb, lp);
    HOOK_END(createindw, g_createindw, g_o_createindw, my_createindw)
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
    HMODULE u = GetModuleHandleA("user32.dll");
    if (!u) return;
    g_mba = (PFN_MBA)GetProcAddress(u, "MessageBoxA");
    g_dlgindw = (PFN_DlgIndW)GetProcAddress(u, "DialogBoxIndirectParamW");
    g_dlginda = (PFN_DlgIndA)GetProcAddress(u, "DialogBoxIndirectParamA");
    g_dlgparamw = (PFN_DlgParamW)GetProcAddress(u, "DialogBoxParamW");
    g_createindw = (PFN_CreateIndW)GetProcAddress(u, "CreateDialogIndirectParamW");
    install((void*)g_mba, (void*)my_mba, g_o_mba);
    install((void*)g_dlgindw, (void*)my_dlgindw, g_o_dlgindw);
    install((void*)g_dlginda, (void*)my_dlginda, g_o_dlginda);
    install((void*)g_dlgparamw, (void*)my_dlgparamw, g_o_dlgparamw);
    install((void*)g_createindw, (void*)my_createindw, g_o_createindw);
    logline("HOOKS OK\n");
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    return TRUE;
}
