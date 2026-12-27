#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include "MinHook.h"

typedef float REAL;
typedef struct { REAL X, Y, Width, Height; } RECTF;

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "gdiplus.lib")

static char g_logpath[MAX_PATH];
static volatile LONG g_logging = 0;

static void logline(const char* fmt, ...) {
    if (InterlockedCompareExchange(&g_logging, 1, 0) != 0) return;
    FILE* f = fopen(g_logpath, "a");
    if (f) {
        va_list ap;
        va_start(ap, fmt);
        vfprintf(f, fmt, ap);
        va_end(ap);
        fputc('\n', f);
        fclose(f);
    }
    InterlockedExchange(&g_logging, 0);
}

static int suppress_enabled(void) {
    char v[8] = {0};
    GetEnvironmentVariableA("DG_SUPPRESS_BANNER", v, sizeof(v));
    return strcmp(v, "1") == 0;
}

static int banner_rect(int w, int h) {
    return w >= 280 && w <= 1200 && h >= 25 && h <= 160;
}

static int has_banner_text_w(const WCHAR* s, int cch) {
    if (!s) return 0;
    int n = (cch == -1) ? (int)wcslen(s) : cch;
    if (n > 4096) n = 4096;
    for (int i = 0; i + 9 < n; i++) {
        if (s[i] == L'A' && s[i+1] == L'l' && s[i+2] == L'l' && s[i+3] == L'-') return 1;
        if (s[i] == L'S' && s[i+1] == L'o' && s[i+2] == L'l' && s[i+3] == L'u' && s[i+4] == L't') return 1;
        if (s[i] == L'P' && s[i+1] == L'a' && s[i+2] == L'r' && s[i+3] == L't' && s[i+4] == L'i') return 1;
        if (s[i] == L'R' && s[i+1] == L'e' && s[i+2] == L'c' && s[i+3] == L'o' && s[i+4] == L'v') return 1;
        if (s[i] == L'D' && s[i+1] == L'i' && s[i+2] == L's' && s[i+3] == L'k' && s[i+4] == L'G') return 1;
    }
    return 0;
}

static void dump_text_w(const char* tag, const WCHAR* s, int cch) {
    if (!has_banner_text_w(s, cch)) return;
    char buf[512];
    int n = (cch == -1) ? (int)wcslen(s) : cch;
    if (n > 200) n = 200;
    int o = 0;
    for (int i = 0; i < n && o < 480; i++) {
        WCHAR c = s[i];
        if (c >= 32 && c < 127) buf[o++] = (char)c;
        else buf[o++] = '.';
    }
    buf[o] = 0;
    logline("%s TEXT tid=%lu cch=%d \"%s\"", tag, GetCurrentThreadId(), cch, buf);
}

typedef int (WINAPI *tDrawTextW)(HDC, LPCWSTR, int, LPRECT, UINT);
typedef int (WINAPI *tDrawTextExW)(HDC, LPWSTR, int, LPRECT, UINT, LPDRAWTEXTPARAMS);
typedef BOOL (WINAPI *tTextOutW)(HDC, int, int, LPCWSTR, int);
typedef BOOL (WINAPI *tExtTextOutW)(HDC, int, int, UINT, const RECT*, LPCWSTR, UINT, const INT*);
typedef BOOL (WINAPI *tBitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
typedef BOOL (WINAPI *tStretchBlt)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD);
typedef BOOL (WINAPI *tAlphaBlend)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
typedef BOOL (WINAPI *tTransparentBlt)(HDC, int, int, int, int, HDC, int, int, int, int, UINT);
typedef int (WINAPI *tGdipDrawImageRectI)(void*, void*, INT, INT, INT, INT);
typedef int (WINAPI *tGdipDrawImageRectRectI)(void*, void*, REAL, REAL, REAL, REAL, REAL, REAL, REAL, REAL, void*, void*, void*);
typedef int (WINAPI *tGdipDrawString)(void*, const WCHAR*, INT, void*, const RECTF*, void*, void*);

static tDrawTextW oDrawTextW;
static tDrawTextExW oDrawTextExW;
static tTextOutW oTextOutW;
static tExtTextOutW oExtTextOutW;
static tBitBlt oBitBlt;
static tStretchBlt oStretchBlt;
static tAlphaBlend oAlphaBlend;
static tTransparentBlt oTransparentBlt;
static tGdipDrawImageRectI oGdipDrawImageRectI;
static tGdipDrawImageRectRectI oGdipDrawImageRectRectI;
static tGdipDrawString oGdipDrawString;

static int WINAPI hkDrawTextW(HDC h, LPCWSTR s, int cch, LPRECT r, UINT f) {
    dump_text_w("DrawTextW", s, cch);
    if (suppress_enabled() && has_banner_text_w(s, cch)) return 0;
    return oDrawTextW(h, s, cch, r, f);
}
static int WINAPI hkDrawTextExW(HDC h, LPWSTR s, int cch, LPRECT r, UINT f, LPDRAWTEXTPARAMS p) {
    dump_text_w("DrawTextExW", s, cch);
    if (suppress_enabled() && has_banner_text_w(s, cch)) return 0;
    return oDrawTextExW(h, s, cch, r, f, p);
}
static BOOL WINAPI hkTextOutW(HDC h, int x, int y, LPCWSTR s, int cch) {
    dump_text_w("TextOutW", s, cch);
    if (suppress_enabled() && has_banner_text_w(s, cch)) return TRUE;
    return oTextOutW(h, x, y, s, cch);
}
static BOOL WINAPI hkExtTextOutW(HDC h, int x, int y, UINT f, const RECT* r, LPCWSTR s, UINT cch, const INT* dx) {
    dump_text_w("ExtTextOutW", s, (int)cch);
    if (suppress_enabled() && has_banner_text_w(s, (int)cch)) return TRUE;
    return oExtTextOutW(h, x, y, f, r, s, cch, dx);
}
static BOOL WINAPI hkBitBlt(HDC d, int x, int y, int w, int h, HDC s, int sx, int sy, DWORD rop) {
    if (banner_rect(w, h)) {
        logline("BitBlt tid=%lu dst=(%d,%d,%d,%d) src=(%d,%d) rop=0x%08x hdc=%p srcdc=%p",
                GetCurrentThreadId(), x, y, w, h, sx, sy, rop, (void*)d, (void*)s);
        if (suppress_enabled()) return TRUE;
    }
    return oBitBlt(d, x, y, w, h, s, sx, sy, rop);
}
static BOOL WINAPI hkStretchBlt(HDC d, int x, int y, int w, int h, HDC s, int sx, int sy, int sw, int sh, DWORD rop) {
    if (banner_rect(w, h) || banner_rect(sw, sh)) {
        logline("StretchBlt tid=%lu dst=(%d,%d,%d,%d) src=(%d,%d,%d,%d) rop=0x%08x hdc=%p srcdc=%p",
                GetCurrentThreadId(), x, y, w, h, sx, sy, sw, sh, rop, (void*)d, (void*)s);
        if (suppress_enabled()) return TRUE;
    }
    return oStretchBlt(d, x, y, w, h, s, sx, sy, sw, sh, rop);
}
static BOOL WINAPI hkAlphaBlend(HDC d, int x, int y, int w, int h, HDC s, int sx, int sy, int sw, int sh, BLENDFUNCTION bf) {
    if (banner_rect(w, h) || banner_rect(sw, sh)) {
        logline("AlphaBlend tid=%lu dst=(%d,%d,%d,%d) src=(%d,%d,%d,%d) hdc=%p srcdc=%p",
                GetCurrentThreadId(), x, y, w, h, sx, sy, sw, sh, (void*)d, (void*)s);
        if (suppress_enabled()) return TRUE;
    }
    return oAlphaBlend(d, x, y, w, h, s, sx, sy, sw, sh, bf);
}
static BOOL WINAPI hkTransparentBlt(HDC d, int x, int y, int w, int h, HDC s, int sx, int sy, int sw, int sh, UINT cr) {
    if (banner_rect(w, h) || banner_rect(sw, sh)) {
        logline("TransparentBlt tid=%lu dst=(%d,%d,%d,%d) src=(%d,%d,%d,%d) hdc=%p srcdc=%p",
                GetCurrentThreadId(), x, y, w, h, sx, sy, sw, sh, (void*)d, (void*)s);
        if (suppress_enabled()) return TRUE;
    }
    return oTransparentBlt(d, x, y, w, h, s, sx, sy, sw, sh, cr);
}
static int WINAPI hkGdipDrawImageRectI(void* g, void* img, INT x, INT y, INT w, INT h) {
    if (banner_rect(w, h)) {
        logline("GdipDrawImageRectI tid=%lu rect=(%d,%d,%d,%d) g=%p img=%p", GetCurrentThreadId(), x, y, w, h, g, img);
        if (suppress_enabled()) return 0;
    }
    return oGdipDrawImageRectI(g, img, x, y, w, h);
}
static int WINAPI hkGdipDrawImageRectRectI(void* g, void* img, REAL dx, REAL dy, REAL dw, REAL dh, REAL sx, REAL sy, REAL sw, REAL sh, void* attr, void* cb, void* cd) {
    if (banner_rect((int)dw, (int)dh) || banner_rect((int)sw, (int)sh)) {
        logline("GdipDrawImageRectRectI tid=%lu dst=(%.0f,%.0f,%.0f,%.0f) src=(%.0f,%.0f,%.0f,%.0f) g=%p img=%p",
                GetCurrentThreadId(), dx, dy, dw, dh, sx, sy, sw, sh, g, img);
        if (suppress_enabled()) return 0;
    }
    return oGdipDrawImageRectRectI(g, img, dx, dy, dw, dh, sx, sy, sw, sh, attr, cb, cd);
}
static int WINAPI hkGdipDrawString(void* g, const WCHAR* s, INT len, void* font, const RECTF* r, void* fmt, void* brush) {
    dump_text_w("GdipDrawString", s, len);
    if (suppress_enabled() && has_banner_text_w(s, len)) return 0;
    return oGdipDrawString(g, s, len, font, r, fmt, brush);
}

#define HOOK(mod, fn, type, hk, orig) do { \
    HMODULE m = GetModuleHandleW(L##mod); \
    if (!m) m = LoadLibraryW(L##mod); \
    if (m) { void* p = (void*)GetProcAddress(m, fn); \
        if (p && MH_CreateHook(p, (void*)(hk), (void**)&(orig)) == MH_OK) { \
            MH_EnableHook(p); logline("HOOK OK %s %s %p", mod, fn, p); \
        } else logline("HOOK FAIL %s %s p=%p err=%d", mod, fn, p, p ? 1 : 0); \
    } else logline("HOOK NO MOD %s", mod); \
} while (0)

__declspec(dllexport) int InitHook(void) {
    WCHAR self[MAX_PATH];
    GetModuleFileNameW((HMODULE)&InitHook, self, MAX_PATH);
    WCHAR* p = wcsrchr(self, L'\\');
    if (p) *p = 0;
    wcscat_s(self, MAX_PATH, L"\\dg_banner_trace.log");
    WideCharToMultiByte(CP_UTF8, 0, self, -1, g_logpath, MAX_PATH, NULL, NULL);
    logline("INIT pid=%lu suppress=%d", GetCurrentProcessId(), suppress_enabled());
    if (MH_Initialize() != MH_OK) { logline("MH_INIT FAIL"); return -1; }
    HOOK("user32.dll", "DrawTextW", tDrawTextW, hkDrawTextW, oDrawTextW);
    HOOK("user32.dll", "DrawTextExW", tDrawTextExW, hkDrawTextExW, oDrawTextExW);
    HOOK("gdi32.dll", "TextOutW", tTextOutW, hkTextOutW, oTextOutW);
    HOOK("gdi32.dll", "ExtTextOutW", tExtTextOutW, hkExtTextOutW, oExtTextOutW);
    HOOK("gdi32.dll", "BitBlt", tBitBlt, hkBitBlt, oBitBlt);
    HOOK("gdi32.dll", "StretchBlt", tStretchBlt, hkStretchBlt, oStretchBlt);
    HOOK("gdi32.dll", "GdiAlphaBlend", tAlphaBlend, hkAlphaBlend, oAlphaBlend);
    HOOK("gdi32.dll", "GdiTransparentBlt", tTransparentBlt, hkTransparentBlt, oTransparentBlt);
    HOOK("gdiplus.dll", "GdipDrawImageRectI", tGdipDrawImageRectI, hkGdipDrawImageRectI, oGdipDrawImageRectI);
    HOOK("gdiplus.dll", "GdipDrawImageRectRectI", tGdipDrawImageRectRectI, hkGdipDrawImageRectRectI, oGdipDrawImageRectRectI);
    HOOK("gdiplus.dll", "GdipDrawString", tGdipDrawString, hkGdipDrawString, oGdipDrawString);
    return 0;
}

__declspec(dllexport) void UninitHook(void) {
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    logline("UNINIT");
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        InitHook();
    } else if (reason == DLL_PROCESS_DETACH) {
        UninitHook();
    }
    return TRUE;
}
