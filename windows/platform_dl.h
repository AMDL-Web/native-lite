#pragma once

/* Small host dynamic-loading abstraction shared by the Windows research
 * harnesses.  The Linux implementation uses dlopen/dlsym; the native Windows
 * implementation uses LoadLibraryA/GetProcAddress while keeping the same
 * call sites. */
#ifdef _WIN32
#include <windows.h>
#include <string.h>
#include <stdio.h>

static void *platform_dlopen(const char *path) {
    return (void *)LoadLibraryA(path);
}

static void *platform_dlsym(void *handle, const char *name) {
    FARPROC proc = GetProcAddress((HMODULE)handle, name);
    void *out = NULL;
    memcpy(&out, &proc, sizeof(out));
    return out;
}

static const char *platform_dlerror(void) {
    static __declspec(thread) char buf[512];
    DWORD err = GetLastError();
    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             NULL, err, 0, buf, (DWORD)sizeof(buf), NULL);
    while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n')) buf[--n] = 0;
    if (!n) snprintf(buf, sizeof(buf), "error %lu", (unsigned long)err);
    return buf;
}

#define PLATFORM_CLIENT_LIBRARY "libdrm_client.dll"
#define PLATFORM_CORE_LIBRARY "libhybris-core.dll"
#else
#include <dlfcn.h>
#define platform_dlopen(path) dlopen((path), RTLD_NOW | RTLD_LOCAL)
#define platform_dlsym dlsym
#define platform_dlerror dlerror
#define PLATFORM_CLIENT_LIBRARY "libdrm_client.so"
#define PLATFORM_CORE_LIBRARY "libhybris-core.so"
#endif
