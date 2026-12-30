/* ZProtect registration probe: injected x86 DLL hooking MessageBoxA/W family. */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef int (WINAPI *PFN_MessageBoxW)(HWND, LPCWSTR, LPCWSTR, UINT);
typedef int (WINAPI *PFN_MessageBoxExW)(HWND, LPCWSTR, LPCWSTR, UINT, WORD);
typedef int (WINAPI *PFN_MessageBoxIndirectW)(const MSGBOXPARAMSW *);
typedef int (WINAPI *PFN_MessageBoxA)(HWND, LPCSTR, LPCSTR, UINT);
typedef int (WINAPI *PFN_MessageBoxExA)(HWND, LPCSTR, LPCSTR, UINT, WORD);
typedef int (WINAPI *PFN_MessageBoxIndirectA)(const MSGBOXPARAMSA *);

static PFN_MessageBoxW g_mbw = NULL;
static PFN_MessageBoxExW g_mbexw = NULL;
static PFN_MessageBoxIndirectW g_mbindw = NULL;
static PFN_MessageBoxA g_mba = NULL;
static PFN_MessageBoxExA g_mbexa = NULL;
static PFN_MessageBoxIndirectA g_mbinda = NULL;
static BYTE g_o_mbw[5], g_o_mbexw[5], g_o_mbindw[5], g_o_mba[5], g_o_mbexa[5], g_o_mbinda[5];
static LONG g_installed = 0;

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

static void dump_code(DWORD addr, int before, int after) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery((void*)addr, &mbi, sizeof(mbi))) return;
    logf("  REGION @%08X base=%p size=%08X protect=%08X\n",
         addr, mbi.AllocationBase, mbi.RegionSize, mbi.Protect);
    DWORD start = addr - before;
    DWORD len = before + after;
    BYTE *buf = (BYTE*)malloc(len);
    if (!buf) return;
    if (IsBadReadPtr((void*)start, len)) { free(buf); return; }
    memcpy(buf, (void*)start, len);
    for (DWORD i = 0; i < len; i += 16) {
        char line[128]; int p = 0;
        p += sprintf(line + p, "    %08X: ", start + i);
        for (DWORD j = 0; j < 16 && i + j < len; j++)
            p += sprintf(line + p, "%02X ", buf[i + j]);
        logf("%s\n", line);
    }
    free(buf);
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
    for (int i = 0; i < 20; i++) {
        DWORD next = *(DWORD*)ebp;
        DWORD ret = *(DWORD*)(ebp + 4);
        if (!next || !ret || next <= ebp) break;
        logf("  FRAME[%d] ret=%08X next=%08X\n", i, ret, next);
        if (i == 0 || i == 13 || i == 14) dump_code(ret, 0x30, 0x60);
        ebp = next;
    }
    DWORD *p = (DWORD*)esp;
    for (int i = 0; i < 96; i++) {
        DWORD v = p[i];
        if (v >= 0x400000 && v < 0x7F000000 && (v & 3) == 0) {
            logf("  STACK[%d] %08X\n", i, v);
        }
    }
}

/* Explicit wrappers for exact stdcall signatures */
static int WINAPI my_mbw(HWND h, LPCWSTR t, LPCWSTR c, UINT u) {
    char tt[4096], cc[512];
    wstr_to_utf8(t, tt, sizeof(tt)); wstr_to_utf8(c, cc, sizeof(cc));
    logf("MessageBoxW cap='%s' text='%s'\n", cc, tt); dump_stack("MessageBoxW");
    DWORD op; VirtualProtect((void*)g_mbw, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_mbw, g_o_mbw, 5); VirtualProtect((void*)g_mbw, 5, op, &op);
    int r = g_mbw(h, t, c, u);
    VirtualProtect((void*)g_mbw, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_mbw = 0xE9; *(DWORD*)((BYTE*)g_mbw + 1) = (DWORD)my_mbw - (DWORD)g_mbw - 5;
    VirtualProtect((void*)g_mbw, 5, op, &op);
    return r;
}
static int WINAPI my_mbexw(HWND h, LPCWSTR t, LPCWSTR c, UINT u, WORD l) {
    char tt[4096], cc[512];
    wstr_to_utf8(t, tt, sizeof(tt)); wstr_to_utf8(c, cc, sizeof(cc));
    logf("MessageBoxExW cap='%s' text='%s'\n", cc, tt); dump_stack("MessageBoxExW");
    DWORD op; VirtualProtect((void*)g_mbexw, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_mbexw, g_o_mbexw, 5); VirtualProtect((void*)g_mbexw, 5, op, &op);
    int r = g_mbexw(h, t, c, u, l);
    VirtualProtect((void*)g_mbexw, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_mbexw = 0xE9; *(DWORD*)((BYTE*)g_mbexw + 1) = (DWORD)my_mbexw - (DWORD)g_mbexw - 5;
    VirtualProtect((void*)g_mbexw, 5, op, &op);
    return r;
}
static int WINAPI my_mbindw(const MSGBOXPARAMSW *p) {
    char tt[4096], cc[512];
    wstr_to_utf8(p ? p->lpszText : NULL, tt, sizeof(tt));
    wstr_to_utf8(p ? p->lpszCaption : NULL, cc, sizeof(cc));
    logf("MessageBoxIndirectW cap='%s' text='%s'\n", cc, tt); dump_stack("MessageBoxIndirectW");
    DWORD op; VirtualProtect((void*)g_mbindw, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_mbindw, g_o_mbindw, 5); VirtualProtect((void*)g_mbindw, 5, op, &op);
    int r = g_mbindw(p);
    VirtualProtect((void*)g_mbindw, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_mbindw = 0xE9; *(DWORD*)((BYTE*)g_mbindw + 1) = (DWORD)my_mbindw - (DWORD)g_mbindw - 5;
    VirtualProtect((void*)g_mbindw, 5, op, &op);
    return r;
}
static int WINAPI my_mba(HWND h, LPCSTR t, LPCSTR c, UINT u) {
    logf("MessageBoxA cap='%s' text='%s'\n", c ? c : "", t ? t : ""); dump_stack("MessageBoxA");
    static const unsigned char TAG[] = {
        0x48,0x69,0x67,0x68,0x53,0x65,0x61,0x53,0x61,0x67,0x61,0x44,0x58,0x31
    }; /* HighSeaSagaDX1 */
    int hit = 0;
    if (t) {
        for (int i = 0; t[i] && !hit; i++) {
            int j = 0;
            while (j < 14 && t[i + j] == (char)TAG[j]) j++;
            if (j == 14) hit = 1;
        }
    }
    logf("CHECK hit=%d\n", hit);
    if (hit) {
        logf("BYPASS: suppress error MessageBox, return IDOK\n");
        return 1;
    }
    DWORD op; VirtualProtect((void*)g_mba, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_mba, g_o_mba, 5); VirtualProtect((void*)g_mba, 5, op, &op);
    int r = g_mba(h, t, c, u);
    VirtualProtect((void*)g_mba, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_mba = 0xE9; *(DWORD*)((BYTE*)g_mba + 1) = (DWORD)my_mba - (DWORD)g_mba - 5;
    VirtualProtect((void*)g_mba, 5, op, &op);
    return r;
}
static int WINAPI my_mbexa(HWND h, LPCSTR t, LPCSTR c, UINT u, WORD l) {
    logf("MessageBoxExA cap='%s' text='%s'\n", c ? c : "", t ? t : ""); dump_stack("MessageBoxExA");
    DWORD op; VirtualProtect((void*)g_mbexa, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_mbexa, g_o_mbexa, 5); VirtualProtect((void*)g_mbexa, 5, op, &op);
    int r = g_mbexa(h, t, c, u, l);
    VirtualProtect((void*)g_mbexa, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_mbexa = 0xE9; *(DWORD*)((BYTE*)g_mbexa + 1) = (DWORD)my_mbexa - (DWORD)g_mbexa - 5;
    VirtualProtect((void*)g_mbexa, 5, op, &op);
    return r;
}
static int WINAPI my_mbinda(const MSGBOXPARAMSA *p) {
    logf("MessageBoxIndirectA cap='%s' text='%s'\n",
         p && p->lpszCaption ? p->lpszCaption : "", p && p->lpszText ? p->lpszText : "");
    dump_stack("MessageBoxIndirectA");
    DWORD op; VirtualProtect((void*)g_mbinda, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_mbinda, g_o_mbinda, 5); VirtualProtect((void*)g_mbinda, 5, op, &op);
    int r = g_mbinda(p);
    VirtualProtect((void*)g_mbinda, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_mbinda = 0xE9; *(DWORD*)((BYTE*)g_mbinda + 1) = (DWORD)my_mbinda - (DWORD)g_mbinda - 5;
    VirtualProtect((void*)g_mbinda, 5, op, &op);
    return r;
}

typedef INT_PTR (WINAPI *PFN_DlgParamW)(HINSTANCE, LPCWSTR, HWND, DLGPROC, LPARAM);
typedef INT_PTR (WINAPI *PFN_DlgIndW)(HINSTANCE, LPCDLGTEMPLATEW, HWND, DLGPROC, LPARAM);
typedef HWND (WINAPI *PFN_CreateIndW)(HINSTANCE, LPCDLGTEMPLATEW, HWND, DLGPROC, LPARAM);
static PFN_DlgParamW g_dlgparam = NULL;
static PFN_DlgIndW g_dlgind = NULL;
static PFN_CreateIndW g_createind = NULL;
static BYTE g_o_dlgparam[5], g_o_dlgind[5], g_o_createind[5];

static INT_PTR WINAPI my_dlgparam(HINSTANCE h, LPCWSTR t, HWND p, DLGPROC cb, LPARAM lp) {
    logf("DialogBoxParamW tpl=%p owner=%p lp=%08X\n", (void*)t, (void*)p, (DWORD)lp);
    dump_stack("DialogBoxParamW");
    DWORD op; VirtualProtect((void*)g_dlgparam, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_dlgparam, g_o_dlgparam, 5); VirtualProtect((void*)g_dlgparam, 5, op, &op);
    INT_PTR r = g_dlgparam(h, t, p, cb, lp);
    VirtualProtect((void*)g_dlgparam, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_dlgparam = 0xE9; *(DWORD*)((BYTE*)g_dlgparam + 1) = (DWORD)my_dlgparam - (DWORD)g_dlgparam - 5;
    VirtualProtect((void*)g_dlgparam, 5, op, &op);
    return r;
}
static INT_PTR WINAPI my_dlgind(HINSTANCE h, LPCDLGTEMPLATEW t, HWND p, DLGPROC cb, LPARAM lp) {
    logf("DialogBoxIndirectParamW tpl=%p owner=%p lp=%08X\n", (void*)t, (void*)p, (DWORD)lp);
    dump_stack("DialogBoxIndirectParamW");
    DWORD op; VirtualProtect((void*)g_dlgind, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_dlgind, g_o_dlgind, 5); VirtualProtect((void*)g_dlgind, 5, op, &op);
    INT_PTR r = g_dlgind(h, t, p, cb, lp);
    VirtualProtect((void*)g_dlgind, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_dlgind = 0xE9; *(DWORD*)((BYTE*)g_dlgind + 1) = (DWORD)my_dlgind - (DWORD)g_dlgind - 5;
    VirtualProtect((void*)g_dlgind, 5, op, &op);
    return r;
}
static HWND WINAPI my_createind(HINSTANCE h, LPCDLGTEMPLATEW t, HWND p, DLGPROC cb, LPARAM lp) {
    logf("CreateDialogIndirectParamW tpl=%p owner=%p lp=%08X\n", (void*)t, (void*)p, (DWORD)lp);
    dump_stack("CreateDialogIndirectParamW");
    DWORD op; VirtualProtect((void*)g_createind, 5, PAGE_EXECUTE_READWRITE, &op);
    memcpy((void*)g_createind, g_o_createind, 5); VirtualProtect((void*)g_createind, 5, op, &op);
    HWND r = g_createind(h, t, p, cb, lp);
    VirtualProtect((void*)g_createind, 5, PAGE_EXECUTE_READWRITE, &op);
    *(BYTE*)g_createind = 0xE9; *(DWORD*)((BYTE*)g_createind + 1) = (DWORD)my_createind - (DWORD)g_createind - 5;
    VirtualProtect((void*)g_createind, 5, op, &op);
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

__declspec(dllexport) void StartProbe(void) {
    if (InterlockedExchange(&g_installed, 1)) return;
    DeleteFileA("C:\\Users\\Hasee\\AppData\\Local\\Temp\\zp_probe.log");
    HMODULE u = GetModuleHandleA("user32.dll");
    if (!u) return;
    g_mbw = (PFN_MessageBoxW)GetProcAddress(u, "MessageBoxW");
    g_mbexw = (PFN_MessageBoxExW)GetProcAddress(u, "MessageBoxExW");
    g_mbindw = (PFN_MessageBoxIndirectW)GetProcAddress(u, "MessageBoxIndirectW");
    g_mba = (PFN_MessageBoxA)GetProcAddress(u, "MessageBoxA");
    g_mbexa = (PFN_MessageBoxExA)GetProcAddress(u, "MessageBoxExA");
    g_mbinda = (PFN_MessageBoxIndirectA)GetProcAddress(u, "MessageBoxIndirectA");
    if (g_mbw) install_jmp((void*)g_mbw, (void*)my_mbw, g_o_mbw);
    if (g_mbexw) install_jmp((void*)g_mbexw, (void*)my_mbexw, g_o_mbexw);
    if (g_mbindw) install_jmp((void*)g_mbindw, (void*)my_mbindw, g_o_mbindw);
    if (g_mba) install_jmp((void*)g_mba, (void*)my_mba, g_o_mba);
    if (g_mbexa) install_jmp((void*)g_mbexa, (void*)my_mbexa, g_o_mbexa);
    if (g_mbinda) install_jmp((void*)g_mbinda, (void*)my_mbinda, g_o_mbinda);
    g_dlgparam = (PFN_DlgParamW)GetProcAddress(u, "DialogBoxParamW");
    g_dlgind = (PFN_DlgIndW)GetProcAddress(u, "DialogBoxIndirectParamW");
    g_createind = (PFN_CreateIndW)GetProcAddress(u, "CreateDialogIndirectParamW");
    if (g_dlgparam) install_jmp((void*)g_dlgparam, (void*)my_dlgparam, g_o_dlgparam);
    if (g_dlgind) install_jmp((void*)g_dlgind, (void*)my_dlgind, g_o_dlgind);
    if (g_createind) install_jmp((void*)g_createind, (void*)my_createind, g_o_createind);
    logf("HOOKS INSTALLED mbw=%p mba=%p dlgind=%p\n", (void*)g_mbw, (void*)g_mba, (void*)g_dlgind);
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    return TRUE;
}
