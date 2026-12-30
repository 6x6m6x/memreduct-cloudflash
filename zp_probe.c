/* ZProtect registration probe: MPR.dll proxy + MessageBoxW/ExW/IndirectW inline hooks. */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#pragma comment(linker, "/export:WNetGetConnectionW=_real_WNetGetConnectionW@12")

typedef DWORD (WINAPI *PFN_WNetGetConnectionW)(LPCWSTR, LPWSTR, LPDWORD);
static PFN_WNetGetConnectionW g_real_wnet = NULL;

typedef int (WINAPI *PFN_MessageBoxW)(HWND, LPCWSTR, LPCWSTR, UINT);
typedef int (WINAPI *PFN_MessageBoxExW)(HWND, LPCWSTR, LPCWSTR, UINT, WORD);
typedef int (WINAPI *PFN_MessageBoxIndirectW)(const MSGBOXPARAMSW *);

static PFN_MessageBoxW g_real_mbw = NULL;
static PFN_MessageBoxExW g_real_mbexw = NULL;
static PFN_MessageBoxIndirectW g_real_mbindw = NULL;
static BYTE g_orig_mbw[5], g_orig_mbexw[5], g_orig_mbindw[5];
static LONG g_installed = 0;

DWORD WINAPI real_WNetGetConnectionW(LPCWSTR lpLocalName, LPWSTR lpRemoteName, LPDWORD lpnLength) {
    if (!g_real_wnet) {
        HMODULE m = LoadLibraryA("C:\\Windows\\SysWOW64\\mpr.dll");
        if (!m) m = LoadLibraryA("mpr.dll");
        if (m) g_real_wnet = (PFN_WNetGetConnectionW)GetProcAddress(m, "WNetGetConnectionW");
    }
    if (g_real_wnet) return g_real_wnet(lpLocalName, lpRemoteName, lpnLength);
    if (lpnLength) *lpnLength = 0;
    return 52; /* ERROR_NO_NETWORK */
}

static void logf(const char *fmt, ...) {
    char buf[8192];
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    HANDLE h = CreateFileA("C:\\Users\\Hasee\\AppData\\Local\\Temp\\zp_probe.log",
        GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END);
    DWORD w = 0;
    WriteFile(h, buf, (DWORD)n, &w, NULL);
    CloseHandle(h);
}

static void wstr_to_utf8(LPCWSTR s, char *out, size_t cap) {
    if (!s) { out[0] = 0; return; }
    WideCharToMultiByte(CP_UTF8, 0, s, -1, out, (int)cap, NULL, NULL);
    out[cap - 1] = 0;
}

__declspec(naked) static void get_frame(DWORD *out_ebp, DWORD *out_esp) {
    __asm {
        mov eax, [esp+4]
        mov [eax], ebp
        mov eax, [esp+8]
        lea ecx, [esp+4]
        mov [eax], ecx
        ret
    }
}

static void dump_stack(const char *tag) {
    DWORD ebp = 0, esp = 0;
    get_frame(&ebp, &esp);
    HMODULE exe = GetModuleHandleA(NULL);
    logf("=== %s === exe=%p\n", tag, (void*)exe);
    /* EBP chain */
    for (int i = 0; i < 20; i++) {
        DWORD next = *(DWORD*)ebp;
        DWORD ret = *(DWORD*)(ebp + 4);
        if (!next || !ret || next <= ebp) break;
        logf("  FRAME[%d] ret=%08X next=%08X\n", i, ret, next);
        ebp = next;
    }
    /* scan raw stack for code pointers */
    DWORD *p = (DWORD*)esp;
    for (int i = 0; i < 96; i++) {
        DWORD v = p[i];
        if (v >= 0x400000 && v < 0x7F000000 && (v & 3) == 0) {
            logf("  STACK[%d] %08X\n", i, v);
        }
    }
}

static int WINAPI my_MessageBoxW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType) {
    char t[4096], c[512];
    wstr_to_utf8(lpText, t, sizeof(t));
    wstr_to_utf8(lpCaption, c, sizeof(c));
    logf("MessageBoxW cap='%s' text='%s'\n", c, t);
    dump_stack("MessageBoxW");
    memcpy(g_orig_mbw, (void*)g_real_mbw, 5);
    DWORD op; VirtualProtect((void*)g_real_mbw, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_real_mbw, g_orig_mbw, 5);
    VirtualProtect((void*)g_real_mbw, 5, op, &op);
    int r = g_real_mbw(hWnd, lpText, lpCaption, uType);
    VirtualProtect((void*)g_real_mbw, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_real_mbw = 0xE9;
    *(DWORD*)((BYTE*)g_real_mbw + 1) = (DWORD)my_MessageBoxW - (DWORD)g_real_mbw - 5;
    VirtualProtect((void*)g_real_mbw, 5, op, &op);
    return r;
}

static int WINAPI my_MessageBoxExW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType, WORD wLanguageId) {
    char t[4096], c[512];
    wstr_to_utf8(lpText, t, sizeof(t));
    wstr_to_utf8(lpCaption, c, sizeof(c));
    logf("MessageBoxExW cap='%s' text='%s'\n", c, t);
    dump_stack("MessageBoxExW");
    memcpy(g_orig_mbexw, (void*)g_real_mbexw, 5);
    DWORD op; VirtualProtect((void*)g_real_mbexw, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_real_mbexw, g_orig_mbexw, 5);
    VirtualProtect((void*)g_real_mbexw, 5, op, &op);
    int r = g_real_mbexw(hWnd, lpText, lpCaption, uType, wLanguageId);
    VirtualProtect((void*)g_real_mbexw, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_real_mbexw = 0xE9;
    *(DWORD*)((BYTE*)g_real_mbexw + 1) = (DWORD)my_MessageBoxExW - (DWORD)g_real_mbexw - 5;
    VirtualProtect((void*)g_real_mbexw, 5, op, &op);
    return r;
}

static int WINAPI my_MessageBoxIndirectW(const MSGBOXPARAMSW *mbp) {
    char t[4096], c[512];
    wstr_to_utf8(mbp ? mbp->lpszText : NULL, t, sizeof(t));
    wstr_to_utf8(mbp ? mbp->lpszCaption : NULL, c, sizeof(c));
    logf("MessageBoxIndirectW cap='%s' text='%s'\n", c, t);
    dump_stack("MessageBoxIndirectW");
    memcpy(g_orig_mbindw, (void*)g_real_mbindw, 5);
    DWORD op; VirtualProtect((void*)g_real_mbindw, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_real_mbindw, g_orig_mbindw, 5);
    VirtualProtect((void*)g_real_mbindw, 5, op, &op);
    int r = g_real_mbindw(mbp);
    VirtualProtect((void*)g_real_mbindw, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_real_mbindw = 0xE9;
    *(DWORD*)((BYTE*)g_real_mbindw + 1) = (DWORD)my_MessageBoxIndirectW - (DWORD)g_real_mbindw - 5;
    VirtualProtect((void*)g_real_mbindw, 5, op, &op);
    return r;
}

static void install_jmp(void *target, void *detour, BYTE *orig) {
    memcpy(orig, target, 5);
    DWORD op;
    if (!VirtualProtect(target, 5, PAGE_EXECUTE_READWRITE, &op)) return;
    *(BYTE*)target = 0xE9;
    *(DWORD*)((BYTE*)target + 1) = (DWORD)detour - (DWORD)target - 5;
    VirtualProtect(target, 5, op, &op);
    FlushInstructionCache(GetCurrentProcess(), target, 5);
}

static void init_hooks(void) {
    if (InterlockedExchange(&g_installed, 1)) return;
    HMODULE u = GetModuleHandleA("user32.dll");
    if (!u) return;
    g_real_mbw = (PFN_MessageBoxW)GetProcAddress(u, "MessageBoxW");
    g_real_mbexw = (PFN_MessageBoxExW)GetProcAddress(u, "MessageBoxExW");
    g_real_mbindw = (PFN_MessageBoxIndirectW)GetProcAddress(u, "MessageBoxIndirectW");
    if (g_real_mbw) install_jmp((void*)g_real_mbw, (void*)my_MessageBoxW, g_orig_mbw);
    if (g_real_mbexw) install_jmp((void*)g_real_mbexw, (void*)my_MessageBoxExW, g_orig_mbexw);
    if (g_real_mbindw) install_jmp((void*)g_real_mbindw, (void*)my_MessageBoxIndirectW, g_orig_mbindw);
    logf("HOOKS INSTALLED mbw=%p mbexw=%p mbindw=%p\n",
         (void*)g_real_mbw, (void*)g_real_mbexw, (void*)g_real_mbindw);
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        DeleteFileA("C:\\Users\\Hasee\\AppData\\Local\\Temp\\zp_probe.log");
        init_hooks();
    }
    return TRUE;
}
